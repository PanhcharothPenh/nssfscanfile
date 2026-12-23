"""Logic shared by the Telegram bot and the web API: combining analyzer + VirusTotal
results, per-user rate limiting, and Telegram-safe (HTML) report formatting."""
import asyncio
import html
import os
import re
import time
from collections import defaultdict, deque
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from ai_analyzer import SHORTENERS, analyze_url_structure
from config import MAX_URLS_PER_MESSAGE
from vt_scanner import resolve_short_url

FOOTER = "រៀបចំដោយ៖ ការិយាល័យសុវត្ថិភាពបច្ចេកវិទ្យាព័ត៌មាន"

BADGES = {
    "DANGEROUS": "🔴 <b>គ្រោះថ្នាក់ខ្លាំង</b>",
    "SUSPICIOUS": "🟡 <b>គួរឱ្យសង្ស័យ</b>",
    "SAFE": "🟢 <b>មិនឃើញសញ្ញាគ្រោះថ្នាក់</b>",
    "UNKNOWN": "⚪ <b>មិនអាចផ្ទៀងផ្ទាត់បាន (មិនទាន់បានស្កេន)</b>",
    "ANALYZING": "⏳ <b>កំពុងវិភាគ សូមសាកល្បងម្តងទៀតក្រោយមួយនាទី</b>",
}
SCORES = {"DANGEROUS": 90, "SUSPICIOUS": 60, "SAFE": 10, "UNKNOWN": 0, "ANALYZING": 0}
TELEGRAM_LIMIT = 4000

BIG_FILE_HELP = (
    "✅ <b>វិធីពិនិត្យឯកសារនេះ (ងាយស្រួល)៖</b>\n"
    "1️⃣ បើក <b>virustotal.com</b> → ចុច <i>Choose file</i> → ជ្រើសឯកសារ (រហូតដល់ 650MB)។ "
    "ចម្លង Link លទ្ធផល ហើយផ្ញើមកកាន់ Bot ឬមើលលទ្ធផលនៅទីនោះ។\n"
    "2️⃣ ឬផ្ញើលេខ <b>SHA-256</b> របស់ឯកសារមកកាន់ Bot (/hash ជួយបង្ហាញរបៀប)។"
)

HASH_HELP = (
    "💡 <b>ពិនិត្យឯកសារធំបានយ៉ាងងាយ៖</b>\n"
    "1️⃣ នៅលើ Windows បើក PowerShell ក្នុងថតឯកសារ ហើយវាយ៖\n"
    "<code>certutil -hashfile ឈ្មោះឯកសារ SHA256</code>\n"
    "(Mac/Linux៖ <code>shasum -a 256 ឈ្មោះឯកសារ</code>)\n"
    "2️⃣ ចម្លងលេខវែង ៦៤ តួអក្សរ ហើយផ្ញើមកកាន់ Bot ត្រង់ៗ ឬប្រើ <code>/hash លេខនោះ</code>\n"
    "⚠️ វិធីនេះឆ្លើយបានតែឯកសារដែល VirusTotal ធ្លាប់ឃើញ។"
)


class UserRateLimiter:
    """Allow at most ``limit`` actions per user per 60 seconds."""

    def __init__(self, limit: int):
        self.limit = limit
        self._hits: Dict[Any, "deque[float]"] = defaultdict(deque)

    def allow(self, key) -> bool:
        now = time.monotonic()
        q = self._hits[key]
        while q and now - q[0] >= 60:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        # keep memory bounded
        if len(self._hits) > 5000:
            for k in [k for k, v in self._hits.items() if not v][:1000]:
                self._hits.pop(k, None)
        return True


def combine_risk(ai_level: str, vt_reports: Iterable[Dict[str, Any]]) -> str:
    level = ai_level
    for vt in vt_reports:
        st = vt.get("status")
        if st == "DANGEROUS":
            return "DANGEROUS"
        if st == "SUSPICIOUS" and level == "SAFE":
            level = "SUSPICIOUS"
    return level


_SEVERITY_ORDER = {"DANGEROUS": 4, "SUSPICIOUS": 3, "ANALYZING": 2, "UNKNOWN": 1, "SAFE": 0}


def pick_worst_vt_report(vt_reports: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    reports = list(vt_reports)
    if not reports:
        return {}
    return max(reports, key=lambda r: (_SEVERITY_ORDER.get(r.get("status", "UNKNOWN"), 0), r.get("malicious_count", 0)))


async def _expand_short_urls(urls: List[str]) -> Dict[str, str]:
    targets = [u for u in urls if (urlparse(u).hostname or "").lower() in SHORTENERS]
    if not targets:
        return {}
    results = await asyncio.gather(*[resolve_short_url(u) for u in targets], return_exceptions=True)
    expanded: Dict[str, str] = {}
    for src, dest in zip(targets, results):
        if isinstance(dest, str) and dest:
            expanded[src] = dest
    return expanded


async def scan_text(
    analyzer, vt_scanner, text: str, extra_urls: Optional[Iterable[str]] = None
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], str]:
    """Run the analyzer, expand shortened URLs, and scan up to MAX_URLS_PER_MESSAGE links."""
    ai_report = await analyzer.analyze_message(text, extra_urls=extra_urls)
    urls = list(ai_report.get("urls_found", []))[:MAX_URLS_PER_MESSAGE]

    resolved_urls = await _expand_short_urls(urls) if urls else {}
    scan_targets: List[str] = []
    seen_targets = set()

    if resolved_urls:
        ai_report["resolved_urls"] = resolved_urls
        extra_score = 0
        new_factors = list(ai_report.get("threat_factors", []))
        for src, dest in resolved_urls.items():
            for sig in analyze_url_structure(dest):
                extra_score += sig["score"]
                factor = f"🔗 {sig['reason']}"
                if factor not in new_factors:
                    new_factors.append(factor)
            key = dest.lower()
            if key not in seen_targets:
                seen_targets.add(key)
                scan_targets.append(dest)
        if extra_score:
            new_score = min(ai_report["risk_score"] + extra_score, 100)
            if hasattr(analyzer, "_build_result"):
                rebuilt = analyzer._build_result(new_score, new_factors, ai_report.get("urls_found", []))
                rebuilt["resolved_urls"] = resolved_urls
                ai_report = rebuilt
            else:
                ai_report["risk_score"] = new_score
                ai_report["threat_factors"] = new_factors
                if new_score >= 65:
                    ai_report["risk_level"] = "DANGEROUS"
                elif new_score >= 35 and ai_report["risk_level"] == "SAFE":
                    ai_report["risk_level"] = "SUSPICIOUS"

    for u in urls:
        if u.lower() not in seen_targets:
            seen_targets.add(u.lower())
            scan_targets.append(u)

    scan_targets = scan_targets[:MAX_URLS_PER_MESSAGE]
    vt_reports = list(await asyncio.gather(*[vt_scanner.scan_url(u) for u in scan_targets])) if scan_targets else []
    level = combine_risk(ai_report["risk_level"], vt_reports)
    if any(v.get("status") == "DANGEROUS" for v in vt_reports):
        ai_report["risk_score"] = max(ai_report["risk_score"], 90)
    ai_report["risk_level"] = level
    return ai_report, vt_reports, level


def _e(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=False)


def _clip(text: str) -> str:
    return text if len(text) <= TELEGRAM_LIMIT else text[: TELEGRAM_LIMIT - 20] + "\n…(truncated)"


def _vt_line(v: Dict[str, Any]) -> str:
    target = _e(v.get("target", ""))
    if v.get("scanned"):
        return (
            f"• <code>{target}</code> ➔ {_e(v.get('status'))} "
            f"({v.get('malicious_count', 0)} malicious, {v.get('suspicious_count', 0)} suspicious "
            f"of {v.get('total_engines', 0)} engines)"
        )
    label = "កំពុងវិភាគ" if v.get("status") == "ANALYZING" else "មិនទាន់ផ្ទៀងផ្ទាត់"
    return f"• <code>{target}</code> ➔ {label} — {_e(v.get('message', ''))}"


def format_text_report(ai_report: Dict[str, Any], vt_reports: List[Dict[str, Any]]) -> str:
    level = ai_report.get("risk_level", "SAFE")
    parts = [
        "🛡️ <b>លទ្ធផលត្រួតពិនិត្យសារ &amp; តំណភ្ជាប់</b>",
        f"🏷️ <b>ស្ថានភាព៖</b> {BADGES.get(level, level)}",
        f"📝 <b>ខ្លឹមសារសារ៖</b> {_e(ai_report.get('summary_kh', ''))}",
    ]
    if ai_report.get("threat_factors"):
        parts.append("📌 <b>សញ្ញាណហានិភ័យ៖</b>\n" + "\n".join(f"• {_e(f)}" for f in ai_report["threat_factors"]))
    if ai_report.get("resolved_urls"):
        lines = [f"• <code>{_e(s)}</code> ➔ <code>{_e(d)}</code>" for s, d in ai_report["resolved_urls"].items()]
        parts.append("🔀 <b>តំណភ្ជាប់បង្រួម (Expanded URLs)៖</b>\n" + "\n".join(lines))
    if vt_reports:
        parts.append("🌐 <b>លទ្ធផលស្កេនតំណភ្ជាប់ (VirusTotal)៖</b>\n" + "\n".join(_vt_line(v) for v in vt_reports))
    steps = ai_report.get("action_steps") or []
    if steps:
        parts.append("⚠️ <b>សូមអនុវត្ត៖</b>\n" + "\n".join(_e(s.replace("**", "")) for s in steps))
    parts.append(f"💡 <b>ការណែនាំ៖</b> {_e(ai_report.get('recommendation', '').replace('**', ''))}")
    parts.append(f"---\n{FOOTER}")
    return _clip("\n\n".join(parts))


FILE_STEPS = {
    "DANGEROUS": [
        "⛔ កុំចុចបើក ឬដំណើរការឯកសារនេះ។",
        "🚫 Block និង Report គណនីដែលបានផ្ញើ រួចលុបឯកសារនេះចេញភ្លាមៗ។",
        "🆘 <b>បើបានបើករួចហើយ៖</b> ផ្តាច់អ៊ីនធឺណិត ស្កេន Antivirus ប្តូរលេខសម្ងាត់/Log out ធនាគារ &amp; Telegram និងទាក់ទង IT Security។",
    ],
    "SUSPICIOUS": [
        "⚠️ កុំប្រញាប់បើក ឬដំណើរការឯកសារនេះ។",
        "🔍 ផ្ទៀងផ្ទាត់ប្រភពអ្នកផ្ញើឱ្យបានច្បាស់លាស់។",
        "🛡️ ប្រើ Antivirus ស្កេនបន្ថែមមុននឹងបើក។",
    ],
    "SAFE": [
        "✅ ម៉ាស៊ីនស្កេនទាំងអស់មិនរកឃើញមេរោគ។",
        "💡 នេះមិនមែនជាការធានា ១០០% ទេ។ សូមប្រុងប្រយ័ត្នជាប្រចាំ។",
    ],
    "UNKNOWN": [
        "❗ ឯកសារនេះ <b>មិនទាន់ត្រូវបានស្កេន</b>។ កុំសន្មត់ថាវាសុវត្ថិភាព។",
        "🔍 ផ្ទៀងផ្ទាត់ប្រភពអ្នកផ្ញើ មុនពេលបើក។",
    ],
    "ANALYZING": [
        "⏳ ឯកសារត្រូវបានបញ្ជូនទៅ VirusTotal ហើយ។ សូមផ្ញើម្តងទៀតក្រោយមួយនាទី។",
    ],
}


WARNING_BADGE = "🟠 <b>ព្រមាន៖ ឯកសារនេះគួរឱ្យសង្ស័យ</b>"
WARNING_STEPS = [
    "⛔ កុំបើក ឬដំណើរការឯកសារនេះ លុះត្រាតែអ្នកទុកចិត្តអ្នកផ្ញើ ១០០%។",
    "🔍 សួរអ្នកផ្ញើតាមវិធីផ្សេង (ទូរស័ព្ទ) ថាគាត់ផ្ញើឯកសារនេះពិតមែនឬទេ។",
    "🗑️ បើមិនស្គាល់អ្នកផ្ញើ សូមលុបឯកសារ និង Block គណនីនោះ។",
]

DISGUISE_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".txt", ".mp4", ".mp3"}
PACKED_OR_EXEC_EXTS = {".rar", ".zip", ".7z", ".iso", ".exe", ".apk", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jar", ".ps1"}
EXEC_EXTS = {".exe", ".apk", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".jar", ".ps1"}
ARCHIVE_EXTS = {".rar", ".zip", ".7z", ".iso"}
LURE_WORDS = [
    "invitation", "invoice", "payment", "salary", "urgent", "receipt", "contract", "payroll",
    "លិខិតអញ្ជើញ", "វិក្កយបត្រ", "ប្រាក់ខែ", "បន្ទាន់", "ប័ណ្ណ", "សំបុត្រ", "ដំណឹង", "ជូនពរ",
]
BRAND_LURE_TOKENS = {"aba", "acleda", "wing", "canadia", "sathapana", "nssf", "bakong", "khqr"}


def filename_warnings(filename: str) -> Dict[str, Any]:
    """Offline, name-based red flags. This is NOT a malware scan: it never says a file is safe."""
    name = (filename or "").lower()
    stem, ext2 = os.path.splitext(name)
    _, ext1 = os.path.splitext(stem)
    reasons: List[str] = []
    high = False

    if ext1 in DISGUISE_EXTS and ext2 in PACKED_OR_EXEC_EXTS:
        reasons.append(f"ឈ្មោះមាន 2 កន្ទុយ ({ext1}{ext2}): ធ្វើពុតជាឯកសារ <b>{ext1}</b> ប៉ុន្តែជាពិតជា <b>{ext2}</b>")
        high = True
    if ext2 in EXEC_EXTS:
        reasons.append(f"ជាឯកសារដំឡើង/ដំណើរការកម្មវិធី ({ext2}) ដែលអាចដំឡើងមេរោគ")
        high = True
    elif ext2 in ARCHIVE_EXTS:
        reasons.append(f"ជាឯកសារបង្ហាប់ ({ext2}) ដែលអាចលាក់មេរោគ និងជៀសវាងការស្កេន")
    elif ext2 in (".docm", ".xlsm"):
        reasons.append(f"ឯកសារមាន Macro ({ext2}) ដែលអាចដំណើរការកូដអាក្រក់")
        high = True

    tokens = set(re.split(r"[^a-z0-9]+", name))
    brand_hits = sorted(tokens & BRAND_LURE_TOKENS)
    if brand_hits:
        reasons.append(
            f"ឈ្មោះឯកសារភ្ជាប់ឈ្មោះធនាគារ/ស្ថាប័ន ({', '.join(b.upper() for b in brand_hits)}) ដែលជនបោកប្រាស់និយមប្រើបន្លំ"
        )
        if ext2 in PACKED_OR_EXEC_EXTS or ext2 in (".docm", ".xlsm"):
            high = True
    if any(w in name for w in LURE_WORDS):
        reasons.append("ឈ្មោះប្រើពាក្យទាក់ទាញដែលជនបោកប្រាស់ប្រើញឹកញាប់ (លិខិតអញ្ជើញ វិក្កយបត្រ ប្រាក់ខែ…)")
    return {"high": high, "reasons": reasons}


def is_file_flagged(filename: str, vt_result: Dict[str, Any]) -> bool:
    """True when a file should trigger a group-chat warning even if VirusTotal didn't finish."""
    status = vt_result.get("status", "UNKNOWN")
    if status in ("DANGEROUS", "SUSPICIOUS"):
        return True
    if vt_result.get("high_risk_file_type"):
        return True
    if not vt_result.get("scanned") and not vt_result.get("hash_lookup"):
        return bool(filename_warnings(filename)["high"])
    return False


def format_file_report(filename: str, vt_result: Dict[str, Any]) -> str:
    status = vt_result.get("status", "UNKNOWN")
    warn = None
    if not vt_result.get("scanned") and not vt_result.get("hash_lookup"):
        warn = filename_warnings(filename)
    badge = WARNING_BADGE if warn and warn["high"] else BADGES.get(status, status)
    parts = [
        "🛡️ <b>លទ្ធផលត្រួតពិនិត្យឯកសារ</b>",
        f"📁 <b>ឈ្មោះឯកសារ៖</b> <code>{_e(filename)}</code>",
        f"🏷️ <b>ស្ថានភាព៖</b> {badge}",
    ]
    if vt_result.get("scanned"):
        parts.append(
            f"🔬 {vt_result.get('malicious_count', 0)} malicious · {vt_result.get('suspicious_count', 0)} suspicious"
            f" (of {vt_result.get('total_engines', 0)} engines)"
        )
        if vt_result.get("threat_label"):
            parts.append(f"🦠 <b>ប្រភេទមេរោគ៖</b> <code>{_e(vt_result['threat_label'])}</code>")
        if vt_result.get("top_detections"):
            det_str = ", ".join(_e(d) for d in vt_result["top_detections"][:4])
            parts.append(f"🛡️ <b>រកឃើញដោយ៖</b> {det_str}")
        if vt_result.get("type_description"):
            parts.append(f"📄 <b>ប្រភេទឯកសារពិត៖</b> {_e(vt_result['type_description'])}")
        if vt_result.get("sha256"):
            parts.append(f"🔑 <b>SHA-256៖</b> <code>{_e(vt_result['sha256'])}</code>")
        if vt_result.get("permalink"):
            href = html.escape(str(vt_result["permalink"]), quote=True)
            parts.append(f'🔗 <a href="{href}">មើលលទ្ធផលលម្អិតលើ VirusTotal</a>')
    else:
        if vt_result.get("too_large"):
            flagged = bool(warn and warn["high"])
            if not flagged:
                parts.append("ℹ️ ឯកសារធំជាង 20MB Telegram មិនអនុញ្ញាតឱ្យ Bot ទាញយកបានទេ ដូច្នេះ <b>មិនទាន់បានស្កេន</b>។")
            if warn and warn["reasons"]:
                parts.append(
                    "🔎 <b>ហេតុផលនៃការព្រមាន (តាមឈ្មោះឯកសារ)៖</b>\n"
                    + "\n".join(f"• {r}" for r in warn["reasons"])
                )
            elif vt_result.get("risky_file_type"):
                parts.append(
                    f"⚠️ <b>ការព្រមានតាមប្រភេទឯកសារ (មិនមែនជាលទ្ធផលស្កេនទេ)៖</b> "
                    f"{_e(vt_result.get('type_description', ''))} "
                    "ជាប្រភេទដែលជនខិលខូចប្រើញឹកញាប់។ កុំបើកវា លុះត្រាតែអ្នកទុកចិត្តអ្នកផ្ញើ។"
                )
            if not flagged:
                parts.append(BIG_FILE_HELP)
        elif vt_result.get("not_found"):
            parts.append(
                "ℹ️ VirusTotal មិនធ្លាប់ឃើញឯកសារនេះទេ។ នេះ <b>មិនមែន</b>មានន័យថាវាសុវត្ថិភាពទេ "
                "(អាចជាឯកសារថ្មី ឬត្រូវបានកែប្រែ)។"
            )
        elif vt_result.get("message"):
            parts.append(f"ℹ️ {_e(vt_result['message'])}")
        if vt_result.get("high_risk_file_type"):
            parts.append(
                f"⚠️ ប្រភេទឯកសារនេះ ({_e(vt_result.get('type_description', ''))}) ជាប្រភេទដែលជនខិលខូចប្រើញឹកញាប់។"
                " នេះជាការព្រមានអំពីប្រភេទឯកសារ មិនមែនជាលទ្ធផលស្កេនមេរោគទេ។"
            )
    steps = WARNING_STEPS if warn and warn["high"] else FILE_STEPS.get(status, FILE_STEPS["UNKNOWN"])
    parts.append("⚠️ <b>សូមអនុវត្ត៖</b>\n" + "\n".join(steps))
    parts.append(f"---\n{FOOTER}")
    return _clip("\n\n".join(parts))
