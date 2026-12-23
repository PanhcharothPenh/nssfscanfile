from scan_service import UserRateLimiter, combine_risk, format_file_report, format_text_report


def test_file_report_unknown_never_says_safe():
    msg = format_file_report("evil.apk", {
        "status": "UNKNOWN", "scanned": False, "message": "File is larger than 20MB",
        "high_risk_file_type": True, "type_description": "APK"})
    assert "ព្រមាន" in msg
    assert "🟢" not in msg


def test_reports_escape_html():
    msg = format_file_report("<b>x</b>.zip", {"status": "SAFE", "scanned": True, "total_engines": 70})
    assert "&lt;b&gt;" in msg and "<b>x</b>.zip" not in msg
    text = format_text_report(
        {"risk_level": "SAFE", "summary_kh": "a<b", "threat_factors": ["<script>"], "action_steps": [],
         "recommendation": "r"}, [])
    assert "<script>" not in text


def test_reports_fit_telegram_limit():
    ai = {"risk_level": "DANGEROUS", "summary_kh": "x" * 6000, "threat_factors": [], "action_steps": [],
          "recommendation": ""}
    assert len(format_text_report(ai, [])) <= 4000


def test_combine_risk():
    assert combine_risk("SAFE", [{"status": "DANGEROUS"}]) == "DANGEROUS"
    assert combine_risk("SAFE", [{"status": "SUSPICIOUS"}]) == "SUSPICIOUS"
    assert combine_risk("SAFE", [{"status": "UNKNOWN"}]) == "SAFE"
    assert combine_risk("DANGEROUS", [{"status": "SAFE"}]) == "DANGEROUS"


def test_user_rate_limiter():
    rl = UserRateLimiter(2)
    assert [rl.allow(1), rl.allow(1), rl.allow(1), rl.allow(2)] == [True, True, False, True]


def test_large_file_report_explains_hash_workflow():
    from vt_scanner import VirusTotalScanner
    msg = format_file_report("big.rar", VirusTotalScanner(api_key="k").file_too_large_result("big.rar", 30_000_000))
    assert "virustotal.com" in msg and "SHA-256" in msg and "🟢" not in msg


def test_hash_not_found_says_not_safe():
    msg = format_file_report("x", {"status": "UNKNOWN", "scanned": False, "not_found": True})
    assert "មិនមែន" in msg and "🟢" not in msg


def test_large_archive_gets_type_warning_but_never_safe():
    from vt_scanner import VirusTotalScanner
    msg = format_file_report("a.rar", VirusTotalScanner(api_key="k").file_too_large_result("a.rar", 30_000_000))
    assert "ហេតុផលនៃការព្រមាន" in msg and "🟢" not in msg


def test_disguised_archive_gets_warning_not_a_verdict():
    from scan_service import filename_warnings
    from vt_scanner import VirusTotalScanner
    name = "លិខិតអញ្ជើញ_.pdf.rar"
    w = filename_warnings(name)
    assert w["high"] and len(w["reasons"]) >= 2
    msg = format_file_report(name, VirusTotalScanner(api_key="k").file_too_large_result(name, 30_000_000))
    assert "🟠" in msg and "ព្រមាន" in msg and "មិនទាន់" not in msg and "🟢" not in msg and "🔴" not in msg


def test_plain_files_get_no_name_warning():
    from scan_service import filename_warnings
    assert filename_warnings("holiday.mp4") == {"high": False, "reasons": []}
    assert filename_warnings("report.pdf")["high"] is False
    assert filename_warnings("setup.exe")["high"] is True


def test_flagged_big_file_has_no_help_block_but_plain_big_file_does():
    from vt_scanner import VirusTotalScanner
    s = VirusTotalScanner(api_key="k")
    flagged = format_file_report("a.pdf.rar", s.file_too_large_result("a.pdf.rar", 30_000_000))
    assert "virustotal.com" not in flagged and "20MB" not in flagged and "ព្រមាន" in flagged
    plain = format_file_report("holiday.mp4", s.file_too_large_result("holiday.mp4", 30_000_000))
    assert "virustotal.com" in plain and "មិនទាន់បានស្កេន" in plain and "🟢" not in plain


def test_scan_text_expands_short_url_and_flags_destination(monkeypatch):
    import asyncio
    import scan_service
    from ai_analyzer import AIThreatAnalyzer

    async def fake_resolve(url, **kw):
        return "https://aba-login-verify.xyz" if "bit.ly" in url else None

    seen_urls = []

    class FakeVT:
        async def scan_url(self, u):
            seen_urls.append(u)
            return {"scanned": True, "target": u, "status": "SAFE", "malicious_count": 0,
                    "suspicious_count": 0, "total_engines": 70}

    monkeypatch.setattr(scan_service, "resolve_short_url", fake_resolve)
    ai_report, vt_reports, level = asyncio.run(
        scan_service.scan_text(AIThreatAnalyzer(), FakeVT(), "Check https://bit.ly/abc")
    )
    assert ai_report["resolved_urls"]["https://bit.ly/abc"] == "https://aba-login-verify.xyz"
    assert "https://aba-login-verify.xyz" in seen_urls
    assert level in ("SUSPICIOUS", "DANGEROUS")
    rendered = format_text_report(ai_report, vt_reports)
    assert "aba-login-verify.xyz" in rendered


def test_pick_worst_vt_report_and_is_file_flagged():
    from scan_service import is_file_flagged, pick_worst_vt_report

    worst = pick_worst_vt_report([
        {"status": "SAFE", "malicious_count": 0},
        {"status": "DANGEROUS", "malicious_count": 8},
        {"status": "SUSPICIOUS", "malicious_count": 1},
    ])
    assert worst["status"] == "DANGEROUS"
    assert is_file_flagged("invoice.pdf.rar", {"status": "UNKNOWN", "scanned": False, "high_risk_file_type": False})
    assert is_file_flagged("salary.docm", {"status": "UNKNOWN", "scanned": False, "high_risk_file_type": False})
    assert not is_file_flagged("notes.txt", {"status": "UNKNOWN", "scanned": False, "high_risk_file_type": False})


def test_scanned_file_report_shows_threat_details_and_brand_lure_warning():
    from scan_service import filename_warnings

    msg = format_file_report("ABA Tower II 017 .rar", {
        "status": "DANGEROUS",
        "scanned": True,
        "malicious_count": 18,
        "suspicious_count": 0,
        "total_engines": 65,
        "threat_label": "trojan.stealer/lumma",
        "top_detections": ["Microsoft: Trojan:Win32/Lumma"],
        "type_description": "RAR archive",
        "sha256": "b" * 64,
        "permalink": "https://www.virustotal.com/gui/file/" + "b" * 64,
    })
    assert "trojan.stealer/lumma" in msg
    assert "ប្រភេទឯកសារ៖" in msg and "RAR archive" in msg
    assert "បើបានបើករួចហើយ" in msg
    assert "malicious" not in msg
    assert "រកឃើញដោយ" not in msg
    assert "SHA-256" not in msg
    assert "virustotal.com" not in msg

    w_brand = filename_warnings("ABA Tower II 017 .rar")
    assert w_brand["high"] is True
    assert "ABA" in " ".join(w_brand["reasons"])
    # 'aba' inside 'database' must not trigger brand lure
    assert filename_warnings("database_backup.zip")["high"] is False
