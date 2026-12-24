"""NSSF Security Scan - Telegram bot (handlers shared by polling and webhook modes)."""
import asyncio
import base64
import html
import inspect
import logging
import os
import re
import secrets
from typing import Any, Dict, List, Optional

from telegram import BotCommand, InlineKeyboardButton, InlineKeyboardMarkup, InputMediaPhoto, Message, Update
from telegram.constants import ChatAction, ParseMode
from telegram.error import Forbidden, RetryAfter, TelegramError
from telegram.ext import (
    Application,
    BusinessConnectionHandler,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from ai_analyzer import AIThreatAnalyzer, extract_urls
from config import (
    ADMIN_TELEGRAM_IDS,
    DANGEROUS_EXTENSIONS,
    MAX_UPLOAD_BYTES,
    RETENTION_DAYS,
    STORE_MESSAGE_TEXT,
    TELEGRAM_BOT_TOKEN,
    USER_RATE_LIMIT_PER_MIN,
)
from database import (
    adeactivate_subscriber,
    aget_active_subscribers,
    aget_business_connection,
    aget_group_settings,
    aget_soc_stats,
    alog_scan_event,
    apurge_old_scans,
    aset_group_settings,
    aupsert_business_connection,
    aupsert_subscriber,
)
from scan_service import (
    FOOTER,
    HASH_HELP,
    SCORES,
    UserRateLimiter,
    format_file_report,
    format_text_report,
    filename_warnings,
    is_file_flagged,
    pick_worst_vt_report,
    scan_text,
)
from vt_scanner import TTLCache, VirusTotalScanner

logging.basicConfig(format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", level=logging.INFO)
logger = logging.getLogger(__name__)

ai_analyzer = AIThreatAnalyzer()
vt_scanner = VirusTotalScanner()
rate_limiter = UserRateLimiter(USER_RATE_LIMIT_PER_MIN)
_pending_url_rechecks = TTLCache(ttl=3600, max_items=500)
_pending_broadcasts = TTLCache(ttl=900, max_items=100)

HTML = ParseMode.HTML
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GROUP_TYPES = ("group", "supergroup")

WELCOME = (
    "🛡️ <b>NSSF Security Scan</b>\n\n"
    "ជួយការពារអ្នកពីការបោកប្រាស់តាមប្រព័ន្ធអ៊ីនធឺណិត។ គ្រាន់តែផ្ញើតំណភ្ជាប់ (Link) សារ រូបភាព Screenshot ឬឯកសារដែលអ្នកសង្ស័យមកកាន់ Bot "
    "នោះវានឹងវិភាគរកហានិភ័យរួចផ្តល់ការណែនាំភ្លាមៗ។\n\n"
    "✨ <b>លក្ខណៈពិសេស៖</b>\n"
    "1️⃣ <b>វិភាគខ្លឹមសារសារ &amp; រូបភាព៖</b> ស្គាល់ភាសាគំរាមកំហែង ការក្លែងបន្លំធនាគារ ប.ស.ស. និងការបង្ខំឱ្យផ្ទេរប្រាក់\n"
    "2️⃣ <b>ស្កេនតំណភ្ជាប់ &amp; ឯកសារ៖</b> ពន្លាតំណភ្ជាប់បង្រួម (bit.ly…) និងស្កេនតាម VirusTotal (.apk, .exe, .zip, .7z, .pdf …)\n"
    "3️⃣ <b>ការពារ Group Chat៖</b> ទាញ Bot ចូល Group ដើម្បីព្រមានសមាជិក និងប្រើ /protect សម្រាប់លុបសារគ្រោះថ្នាក់ស្វ័យប្រវត្តិ\n"
    "4️⃣ <b>ការពារ Chat ផ្ទាល់ខ្លួន៖</b> ភ្ជាប់ជា Chat Automation (Secretary Mode) ក្នុង Telegram Business\n\n"
    "🔍 <b>ពាក្យបញ្ជា៖</b>\n"
    "/scan &lt;អត្ថបទ/តំណភ្ជាប់ ឬ Reply&gt; - ស្កេនដោយផ្ទាល់\n"
    "/hash &lt;SHA-256&gt; - ពិនិត្យឯកសារធំតាម hash\n"
    "/automation - របៀបភ្ជាប់ Chat Automation\n"
    "/protect - កំណត់ការការពារក្នុង Group (Admin)\n"
    "/report &lt;ពណ៌នា&gt; - រាយការណ៍លទ្ធផលខុស\n"
    "/privacy - ឯកជនភាព\n"
    "/help - មគ្គុទ្ទេសក៍\n\n"
    f"---\n{FOOTER}"
)

HELP = (
    "❓ <b>មគ្គុទ្ទេសក៍ប្រើប្រាស់</b>\n\n"
    "• <b>ផ្ញើសារ ឬតំណភ្ជាប់សង្ស័យ៖</b> Forward ឬចម្លងមកកាន់ Bot ដោយផ្ទាល់ ឬ Reply <code>/scan</code> លើសារនោះ។\n"
    "• <b>ផ្ញើឯកសារ៖</b> ឯកសារទំហំក្រោម 20MB នឹងត្រូវស្កេនតាម VirusTotal។ "
    "ឯកសារធំជាង 20MB មិនអាចស្កេនផ្ទាល់បានទេ ប៉ុន្តែអាចផ្ញើ <code>/hash</code> (SHA-256 របស់ឯកសារ) ដើម្បីពិនិត្យ។\n"
    "• <b>Group Chat៖</b> Bot ព្រមានតែពេលរកឃើញសារ ឬឯកសារដែលគួរឱ្យសង្ស័យប៉ុណ្ណោះ។ Admin អាចប្រើ <code>/protect</code> ដើម្បីបើកការលុបសារគ្រោះថ្នាក់ស្វ័យប្រវត្តិ។\n"
    "• <b>ចំណាំ៖</b> លទ្ធផល «មិនឃើញសញ្ញាគ្រោះថ្នាក់» មិនមែនជាការធានាថាសុវត្ថិភាព ១០០% ទេ។\n"
    "• <b>លទ្ធផលខុស?</b> ចុចប៊ូតុង <i>រាយការណ៍</i> ឬប្រើ /report ដើម្បីជូនដំណឹង។\n\n"
    f"---\n{FOOTER}"
)


def _privacy_text() -> str:
    stored = "អត្ថបទសារ (រហូតដល់ ២០០ តួអក្សរ)" if STORE_MESSAGE_TEXT else "តែ hash និងប្រវែងសារ (មិនរក្សាអត្ថបទសារ)"
    retention = f"{RETENTION_DAYS} ថ្ងៃ" if RETENTION_DAYS > 0 else "គ្មានកំណត់"
    return (
        "🔒 <b>ឯកជនភាព</b>\n\n"
        f"• Bot រក្សាទុក៖ ID អ្នកប្រើ ប្រភេទការស្កេន លទ្ធផល និង {stored}។\n"
        f"• ទិន្នន័យត្រូវលុបស្វ័យប្រវត្តិបន្ទាប់ពី {retention}។\n"
        "• តំណភ្ជាប់ និងឯកសារត្រូវបានបញ្ជូនទៅ VirusTotal ដើម្បីស្កេន។\n"
        "• មិនត្រូវផ្ញើពាក្យសម្ងាត់ ឬលេខកូដ OTP មកកាន់ Bot ឡើយ។"
    )


# --- helpers -------------------------------------------------------------------
def _user_name(msg: Message) -> str:
    u = msg.from_user
    if not u:
        return ""
    name = f"{u.first_name or ''} {u.last_name or ''}".strip()
    return f"{name} (@{u.username})".strip() if u.username else name


def _message_urls(msg: Message) -> List[str]:
    """URLs hidden in text-link entities or inline keyboard buttons (text or caption)."""
    urls: List[str] = []
    seen = set()
    for ent in list(msg.entities or ()) + list(msg.caption_entities or ()):
        if getattr(ent, "type", None) == "text_link" and isinstance(getattr(ent, "url", None), str):
            u = ent.url
            if u not in seen:
                seen.add(u)
                urls.append(u)
    kb = getattr(getattr(msg, "reply_markup", None), "inline_keyboard", None)
    if isinstance(kb, (list, tuple)):
        for row in kb:
            if not isinstance(row, (list, tuple)):
                continue
            for btn in row:
                u = getattr(btn, "url", None)
                if isinstance(u, str) and u and u not in seen:
                    seen.add(u)
                    urls.append(u)
    return urls


def _real_reply_message(msg: Message) -> Optional[Message]:
    reply = getattr(msg, "reply_to_message", None)
    if not reply:
        return None
    if isinstance(getattr(reply, "text", None), str) or isinstance(getattr(reply, "caption", None), str):
        return reply
    doc = getattr(reply, "document", None)
    if doc and isinstance(getattr(doc, "file_id", None), str):
        return reply
    photo = getattr(reply, "photo", None)
    if isinstance(photo, (list, tuple)) and photo:
        return reply
    kb = getattr(getattr(reply, "reply_markup", None), "inline_keyboard", None)
    if isinstance(kb, (list, tuple)):
        return reply
    return None


async def _send_typing(context: ContextTypes.DEFAULT_TYPE, chat_id: int) -> None:
    try:
        bot_obj = getattr(context, "bot", None)
        fn = getattr(bot_obj, "send_chat_action", None)
        if fn:
            res = fn(chat_id=chat_id, action=ChatAction.TYPING)
            if inspect.isawaitable(res):
                await res
    except Exception:
        pass


async def _is_group_admin(context: ContextTypes.DEFAULT_TYPE, chat_id: int, user_id: int) -> bool:
    if ADMIN_TELEGRAM_IDS and user_id in ADMIN_TELEGRAM_IDS:
        return True
    try:
        member = await context.bot.get_chat_member(chat_id, user_id)
        return getattr(member, "status", "") in ("administrator", "creator")
    except Exception:
        return False


def _encode_sha256_token(sha256_hex: str) -> Optional[str]:
    if not isinstance(sha256_hex, str) or len(sha256_hex) != 64:
        return None
    try:
        raw = bytes.fromhex(sha256_hex)
    except ValueError:
        return None
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_sha256_token(token: str) -> Optional[str]:
    try:
        padded = token + "=" * (-len(token) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        return raw.hex() if len(raw) == 32 else None
    except Exception:
        return None


def _text_reply_markup(
    text: str,
    urls: List[str],
    vt_reports: List[Dict[str, Any]],
    level: str,
    in_group: bool,
    target_msg_id: Optional[int],
    deleted: bool,
) -> Optional[InlineKeyboardMarkup]:
    rows: List[List[InlineKeyboardButton]] = []
    needs_recheck = bool(vt_scanner.api_key) and any(
        v.get("status") in ("ANALYZING", "UNKNOWN") for v in vt_reports
    )
    if needs_recheck and urls:
        token = secrets.token_urlsafe(7)
        _pending_url_rechecks.set(token, {"text": text, "urls": list(urls)})
        rows.append([InlineKeyboardButton("🔄 ពិនិត្យតំណភ្ជាប់ម្តងទៀត", callback_data=f"ru:{token}")])

    if in_group and level in ("DANGEROUS", "SUSPICIOUS") and not deleted and isinstance(target_msg_id, int):
        rows.append([InlineKeyboardButton("🗑️ លុបសារនេះ (Admin)", callback_data=f"del:{target_msg_id}")])
    return InlineKeyboardMarkup(rows) if rows else None


def _file_reply_markup(
    result: Dict[str, Any],
    in_group: bool,
    target_msg_id: Optional[int],
    deleted: bool,
) -> Optional[InlineKeyboardMarkup]:
    rows: List[List[InlineKeyboardButton]] = []
    status = result.get("status", "UNKNOWN")
    permalink = result.get("permalink")
    if isinstance(permalink, str) and permalink.startswith("https://"):
        rows.append([InlineKeyboardButton("🔍 មើលលើវេបសាយ", url=permalink)])

    if (
        vt_scanner.api_key
        and not result.get("too_large")
        and status in ("ANALYZING", "UNKNOWN")
    ):
        tok = _encode_sha256_token(result.get("sha256", ""))
        if tok:
            rows.append([InlineKeyboardButton("🔄 ពិនិត្យឯកសារម្តងទៀត", callback_data=f"rf:{tok}")])

    if in_group and status in ("DANGEROUS", "SUSPICIOUS") and not deleted and isinstance(target_msg_id, int):
        rows.append([InlineKeyboardButton("🗑️ លុបសារនេះ (Admin)", callback_data=f"del:{target_msg_id}")])
    return InlineKeyboardMarkup(rows) if rows else None


def _protect_markup(auto_delete: bool) -> InlineKeyboardMarkup:
    label = "🔴 បិទការលុបស្វ័យប្រវត្តិ" if auto_delete else "🟢 បើកការលុបស្វ័យប្រវត្តិ"
    return InlineKeyboardMarkup([[InlineKeyboardButton(label, callback_data="prot:del")]])


def _protect_text(auto_delete: bool) -> str:
    state = "🟢 <b>កំពុងបើក</b> (លុបសារ/ឯកសារគ្រោះថ្នាក់ស្វ័យប្រវត្តិ)" if auto_delete else "⚪ <b>កំពុងបិទ</b> (ព្រមានប៉ុណ្ណោះ)"
    return (
        "🛡️ <b>ការការពារ Group Chat</b>\n\n"
        f"• លុបសារគ្រោះថ្នាក់ខ្លាំង (DANGEROUS) ស្វ័យប្រវត្តិ៖ {state}\n\n"
        "ℹ️ Bot ត្រូវការសិទ្ធិ <i>Delete Messages</i> ក្នុង Group ដើម្បីលុបសារគ្រោះថ្នាក់បាន។"
    )


def _strip_command(text: str) -> str:
    return re.sub(r"^/scan(@\w+)?\s*", "", text, flags=re.IGNORECASE).strip()


def _get_message(update: Update) -> Optional[Message]:
    return getattr(update, "effective_message", None) or getattr(update, "message", None)


def _is_business_message(msg: Optional[Message]) -> bool:
    bc_id = getattr(msg, "business_connection_id", None)
    return isinstance(bc_id, str) and bool(bc_id)


async def _is_business_owner(msg: Optional[Message]) -> bool:
    if not _is_business_message(msg) or not getattr(msg, "from_user", None):
        return False
    conn = await aget_business_connection(msg.business_connection_id)
    return bool(conn and str(msg.from_user.id) == conn.get("owner_user_id"))


async def _too_fast(update: Update) -> bool:
    user_id = update.effective_user.id if update.effective_user else 0
    if rate_limiter.allow(user_id):
        return False
    msg = _get_message(update)
    if (
        msg
        and update.effective_chat
        and update.effective_chat.type == "private"
        and not _is_business_message(msg)
    ):
        await msg.reply_text("⏳ សូមរង់ចាំបន្តិច រួចសាកល្បងម្តងទៀត (ស្កេនញឹកញាប់ពេក)។")
    return True


async def _track_subscriber(msg: Optional[Message]) -> None:
    if not msg or _is_business_message(msg) or not isinstance(getattr(msg, "chat_id", None), int):
        return
    chat = getattr(msg, "chat", None)
    ctype = getattr(chat, "type", "private") or "private"
    await aupsert_subscriber(msg.chat_id, ctype, _user_name(msg))


async def handle_business_connection(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle Telegram Business (Secretary Mode) connect/disconnect events."""
    conn = getattr(update, "business_connection", None)
    if not conn or not getattr(conn, "id", None):
        return
    owner = getattr(conn, "user", None)
    owner_id = getattr(owner, "id", 0) if owner else 0
    user_chat_id = getattr(conn, "user_chat_id", 0)
    is_enabled = bool(getattr(conn, "is_enabled", True))

    await aupsert_business_connection(conn.id, owner_id, user_chat_id, is_enabled)
    if is_enabled and user_chat_id:
        uname = ""
        if owner:
            uname = f"{owner.first_name or ''} {owner.last_name or ''}".strip()
            if getattr(owner, "username", None):
                uname = f"{uname} (@{owner.username})".strip()
        await aupsert_subscriber(user_chat_id, "private", uname)
        try:
            await context.bot.send_message(
                chat_id=user_chat_id,
                text=(
                    "✅ <b>បានភ្ជាប់ Telegram Business (Secretary Mode) រួចរាល់!</b>\n\n"
                    "Bot នឹងជួយស្កេនសារ តំណភ្ជាប់ និងឯកសារដែលចូលមកក្នុង Chat អាជីវកម្មរបស់អ្នកដោយស្វ័យប្រវត្តិ "
                    "ហើយនឹងព្រមានតែពេលរកឃើញហានិភ័យ (🔴 គ្រោះថ្នាក់ / 🟡 សង្ស័យ) ប៉ុណ្ណោះ ដើម្បីកុំឱ្យរំខានអតិថិជន។\n\n"
                    "💡 អ្នកក៏អាចវាយ <code>/scan</code> ក្នុង Chat អាជីវកម្មដើម្បីស្កេនសារដោយផ្ទាល់ផងដែរ។"
                ),
                parse_mode=HTML,
            )
        except Exception as e:
            logger.warning("Could not send business connection confirmation: %s", e)


def _bot_username(context: ContextTypes.DEFAULT_TYPE) -> str:
    uname = getattr(getattr(context, "bot", None), "username", None)
    return uname if isinstance(uname, str) and uname else "nssfscanfile_bot"


def _welcome_markup(bot_username: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🤖 របៀបភ្ជាប់ Chat Automation (Personal Chat)", callback_data="guide:biz")],
        [InlineKeyboardButton("➕ ទាញ Bot ចូល Group", url=f"https://t.me/{bot_username}?startgroup=true")],
    ])


def _business_guide_text(bot_username: str) -> str:
    uname = html.escape(bot_username)
    return (
        "🤖 <b>មគ្គុទ្ទេសក៍ភ្ជាប់ Bot ជា Chat Automation (Personal Chat)</b>\n\n"
        f"ភ្ជាប់ <code>@{uname}</code> ទៅគណនី Telegram ផ្ទាល់ខ្លួនរបស់អ្នក "
        "ដើម្បីឱ្យ Bot ជួយស្កេនសារ តំណភ្ជាប់ និងឯកសារគ្រោះថ្នាក់ដោយស្វ័យប្រវត្តិ៖\n\n"
        "1️⃣ បើក <b>Telegram</b> ➔ ចូលទៅ <b>Settings (ការកំណត់)</b>\n"
        "2️⃣ ចុច <b>Telegram Business</b> <i>(តម្រូវឱ្យមាន Telegram Premium)</i>\n"
        "3️⃣ ចុច <b>Chat Automation</b> (ឬ <b>Chatbot</b>)\n"
        f"4️⃣ វាយស្វែងរក <code>@{uname}</code> រួចជ្រើសរើស\n"
        "5️⃣ បើកសិទ្ធិ <b>Read Messages</b> និង <b>Reply to Messages</b>\n"
        "6️⃣ ជ្រើសរើស <b>All Private Chats</b> (ឬជ្រើស Chat ដែលចង់ការពារ) រួចចុច <b>Done / Save</b>។\n\n"
        "✨ <b>របៀបដំណើរការ៖</b>\n"
        "• ពេលសារ ឬឯកសារ <b>មានសុវត្ថិភាព</b> ➔ Bot <b>ស្ងាត់</b> (មិនរំខានការជជែកទេ)។\n"
        "• ពេលរកឃើញ <b>គ្រោះថ្នាក់ / សង្ស័យ</b> ➔ Bot នឹងព្រមានភ្លាមៗក្នុង Chat នោះ។\n"
        "• សារដែលអ្នកផ្ញើចេញខ្លួនឯង ➔ Bot មិនរំខានឡើយ។\n\n"
        f"---\n{FOOTER}"
    )


# --- commands ------------------------------------------------------------------
async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await _track_subscriber(update.message)
    for name in ("welcome_banner.jpg", "profile_photo.jpg"):
        path = os.path.join(BASE_DIR, "static", "images", name)
        if os.path.exists(path):
            try:
                with open(path, "rb") as f:
                    await update.message.reply_photo(photo=f)
            except Exception as e:
                logger.warning("Could not send banner: %s", e)
            break
    await update.message.reply_text(
        WELCOME, parse_mode=HTML, reply_markup=_welcome_markup(_bot_username(context))
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        HELP, parse_mode=HTML, reply_markup=_welcome_markup(_bot_username(context))
    )


async def automation_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Show step-by-step guide to connect the bot in Telegram Business Chat Automation."""
    msg = _get_message(update)
    if not msg:
        return
    await msg.reply_text(
        _business_guide_text(_bot_username(context)),
        parse_mode=HTML,
        reply_markup=InlineKeyboardMarkup([
            [InlineKeyboardButton("⬅️ ត្រឡប់ទៅម៉ឺនុយដើម", callback_data="guide:home")]
        ]),
    )


async def privacy_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(_privacy_text(), parse_mode=HTML)


async def status_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id if update.effective_user else 0
    if ADMIN_TELEGRAM_IDS and user_id not in ADMIN_TELEGRAM_IDS:
        await update.message.reply_text("⛔ ពាក្យបញ្ជានេះសម្រាប់អ្នកគ្រប់គ្រងប៉ុណ្ណោះ។")
        return
    s = await aget_soc_stats()
    await update.message.reply_text(
        "📊 <b>របាយការណ៍សុវត្ថិភាពប្រព័ន្ធ</b>\n\n"
        f"• ចំនួនស្កេនសរុប៖ {s['total_scans']}\n"
        f"• 🔴 គ្រោះថ្នាក់៖ {s['dangerous_count']}\n"
        f"• 🟡 សង្ស័យ៖ {s['suspicious_count']}\n"
        f"• 🟢 មិនឃើញហានិភ័យ៖ {s['safe_count']}\n"
        f"• ⚪ មិនអាចផ្ទៀងផ្ទាត់៖ {s['unknown_count']}\n"
        f"• 📁 ឯកសារ៖ {s['file_scans']}  🔗 តំណភ្ជាប់៖ {s['url_scans']}",
        parse_mode=HTML,
    )


async def report_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """/report <note> - user flags a wrong result (false positive / false negative)."""
    msg = update.message
    note = " ".join(context.args or []).strip()
    if not note and msg.reply_to_message:
        note = (msg.reply_to_message.text or msg.reply_to_message.caption or "")[:200]
    if not note:
        await msg.reply_text("សូមសរសេរ /report តាមដោយពណ៌នាបញ្ហា ឬ Reply លើសារដែលស្កេនខុស។")
        return
    await alog_scan_event(
        chat_id=msg.chat_id, chat_type=msg.chat.type, sender_id=msg.from_user.id if msg.from_user else 0,
        scan_type="FEEDBACK", input_summary=note, risk_level="FEEDBACK", risk_score=0,
        threat_details={}, user_name=_user_name(msg),
    )
    await msg.reply_text("🙏 អរគុណ! យើងបានទទួលរបាយការណ៍របស់អ្នកហើយ។")


async def protect_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """/protect - group admins configure automatic deletion of DANGEROUS messages."""
    msg = update.message
    chat_type = msg.chat.type
    if chat_type not in GROUP_TYPES:
        await msg.reply_text(
            "🛡️ ពាក្យបញ្ជា <code>/protect</code> ប្រើសម្រាប់អ្នកគ្រប់គ្រង (Admin) ក្នុង Group Chat។\n"
            "សូមទាញ Bot ចូល Group រួចវាយ <code>/protect</code> នៅទីនោះ។",
            parse_mode=HTML,
        )
        return
    user_id = update.effective_user.id if update.effective_user else 0
    if not await _is_group_admin(context, msg.chat_id, user_id):
        await msg.reply_text("⛔ មានតែ Admin របស់ Group ប៉ុណ្ណោះទើបអាចកែប្រែការកំណត់នេះបាន។")
        return
    if context.args:
        arg = context.args[0].lower()
        if arg in ("on", "true", "1"):
            await aset_group_settings(msg.chat_id, True)
        elif arg in ("off", "false", "0"):
            await aset_group_settings(msg.chat_id, False)
    settings = await aget_group_settings(msg.chat_id)
    auto_del = settings["auto_delete"]
    await msg.reply_text(_protect_text(auto_del), parse_mode=HTML, reply_markup=_protect_markup(auto_del))


def _format_broadcast_message(message_text: str) -> str:
    body = html.escape(message_text.strip())
    full = f"📢 <b>សេចក្តីជូនដំណឹងពីអ្នកគ្រប់គ្រង</b>\n\n{body}\n\n---\n{FOOTER}"
    return full if len(full) <= 4000 else full[:3980] + "\n…(truncated)"


async def broadcast_to_subscribers(
    tg_bot, message_text: str, audience: str = "all"
) -> Dict[str, int]:
    """Send an admin announcement to active bot subscribers/groups."""
    subs = await aget_active_subscribers()
    if audience == "private":
        targets = [s for s in subs if s.get("chat_type") == "private"]
    elif audience == "groups":
        targets = [s for s in subs if s.get("chat_type") in GROUP_TYPES]
    else:
        targets = subs

    rendered = _format_broadcast_message(message_text)
    sent = 0
    blocked = 0
    failed = 0
    sem = asyncio.Semaphore(10)

    async def _send_one(sub: Dict[str, str]):
        nonlocal sent, blocked, failed
        cid_raw = sub["chat_id"]
        cid: Any = int(cid_raw) if cid_raw.lstrip("-").isdigit() else cid_raw
        async with sem:
            for attempt in range(2):
                try:
                    await tg_bot.send_message(
                        chat_id=cid, text=rendered, parse_mode=HTML, disable_web_page_preview=True,
                    )
                    sent += 1
                    break
                except RetryAfter as e:
                    if attempt == 0:
                        await asyncio.sleep(min(float(getattr(e, "retry_after", 1)), 5.0))
                        continue
                    failed += 1
                except Forbidden:
                    blocked += 1
                    await adeactivate_subscriber(cid_raw)
                    break
                except (TelegramError, Exception) as e:
                    logger.warning("Broadcast to %s failed: %s", cid_raw, e)
                    failed += 1
                    break
            await asyncio.sleep(0.04)

    if targets:
        await asyncio.gather(*[_send_one(s) for s in targets])
    return {"total": len(targets), "sent": sent, "blocked": blocked, "failed": failed}


async def broadcast_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """/broadcast <message> - restricted to ADMIN_TELEGRAM_IDS."""
    msg = update.message
    user_id = update.effective_user.id if update.effective_user else 0
    if not ADMIN_TELEGRAM_IDS or user_id not in ADMIN_TELEGRAM_IDS:
        await msg.reply_text("⛔ ពាក្យបញ្ជានេះសម្រាប់អ្នកគ្រប់គ្រង (ADMIN_TELEGRAM_IDS) ប៉ុណ្ណោះ។")
        return

    text = " ".join(context.args or []).strip()
    if not text:
        reply = _real_reply_message(msg)
        if reply:
            text = (getattr(reply, "text", None) or getattr(reply, "caption", None) or "").strip()
    if not text:
        await msg.reply_text(
            "📢 <b>របៀបផ្ញើសេចក្តីជូនដំណឹង៖</b>\n"
            "វាយ <code>/broadcast សាររបស់អ្នក</code> ឬ Reply <code>/broadcast</code> លើសារដែលចង់ផ្ញើ។",
            parse_mode=HTML,
        )
        return

    subs = await aget_active_subscribers()
    priv_cnt = sum(1 for s in subs if s.get("chat_type") == "private")
    grp_cnt = sum(1 for s in subs if s.get("chat_type") in GROUP_TYPES)
    tok = secrets.token_urlsafe(7)
    _pending_broadcasts.set(tok, {"text": text, "admin_id": user_id})

    markup = InlineKeyboardMarkup([
        [InlineKeyboardButton(f"✅ ផ្ញើទាំងអស់ ({len(subs)})", callback_data=f"bc:all:{tok}")],
        [
            InlineKeyboardButton(f"👤 អ្នកប្រើផ្ទាល់ ({priv_cnt})", callback_data=f"bc:private:{tok}"),
            InlineKeyboardButton(f"👥 តែ Group ({grp_cnt})", callback_data=f"bc:groups:{tok}"),
        ],
        [InlineKeyboardButton("❌ បោះបង់", callback_data=f"bc:cancel:{tok}")],
    ])
    preview = html.escape(text[:600]) + ("…" if len(text) > 600 else "")
    await msg.reply_text(
        "📢 <b>ត្រួតពិនិត្យសារមុនផ្ញើ (Broadcast Preview)</b>\n\n"
        f"{preview}\n\n"
        f"👥 អ្នកទទួលសកម្មសរុប៖ <b>{len(subs)}</b> (ផ្ទាល់ {priv_cnt} · Group {grp_cnt})",
        parse_mode=HTML,
        reply_markup=markup,
    )


# --- scanning handlers -----------------------------------------------------------
HASH_RE = re.compile(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}")
VT_FILE_LINK_RE = re.compile(r"virustotal\.com/gui/file/([a-fA-F0-9]{64})")


async def _try_auto_delete(target_msg: Message, chat_id: int, in_group: bool, level: str) -> bool:
    if not in_group or level != "DANGEROUS":
        return False
    settings = await aget_group_settings(chat_id)
    if not settings.get("auto_delete"):
        return False
    try:
        res = target_msg.delete()
        if inspect.isawaitable(res):
            await res
        return True
    except Exception as e:
        logger.warning("Could not auto-delete dangerous message in %s: %s", chat_id, e)
        return False


CAPTION_LIMIT = 1024
STATUS_IMAGES = {
    "DANGEROUS": "status_dangerous.png",
    "SUSPICIOUS": "status_suspicious.png",
    "WARNING": "status_warning.png",
    "SAFE": "status_safe.png",
    "UNKNOWN": "status_unknown.png",
    "ANALYZING": "status_unknown.png",
}


def _status_image_path(status_key: str) -> Optional[str]:
    fname = STATUS_IMAGES.get(status_key, "status_unknown.png")
    path = os.path.join(BASE_DIR, "static", "images", fname)
    return path if os.path.isfile(path) else None


def _file_status_key(filename: str, vt_result: Dict[str, Any]) -> str:
    if not vt_result.get("scanned") and not vt_result.get("hash_lookup") and filename_warnings(filename)["high"]:
        return "WARNING"
    return vt_result.get("status", "UNKNOWN")


async def _send_scan_result(
    reply_to: Message,
    report: str,
    status_key: str,
    markup: Optional[InlineKeyboardMarkup] = None,
    progress: Optional[Message] = None,
) -> None:
    """Send scan result as a status card image + caption when supported, falling back to text."""
    img_path = _status_image_path(status_key)
    can_photo = bool(img_path and inspect.iscoroutinefunction(getattr(reply_to, "reply_photo", None)))
    if can_photo:
        try:
            with open(img_path, "rb") as f:
                if len(report) <= CAPTION_LIMIT:
                    await reply_to.reply_photo(
                        photo=f, caption=report, parse_mode=HTML, reply_markup=markup,
                        allow_sending_without_reply=True,
                    )
                else:
                    await reply_to.reply_photo(photo=f, allow_sending_without_reply=True)
                    await reply_to.reply_text(
                        report, parse_mode=HTML, disable_web_page_preview=True,
                        reply_markup=markup, allow_sending_without_reply=True,
                    )
            if progress:
                try:
                    res = progress.delete()
                    if inspect.isawaitable(res):
                        await res
                except Exception:
                    pass
            return
        except Exception as e:
            logger.warning("Failed sending status photo (%s), falling back to text: %s", status_key, e)

    if progress:
        await progress.edit_text(
            report, parse_mode=HTML, disable_web_page_preview=True, reply_markup=markup,
        )
        return

    try:
        await reply_to.reply_text(
            report, parse_mode=HTML, disable_web_page_preview=True,
            reply_markup=markup, allow_sending_without_reply=True,
        )
    except Exception as e:
        logger.warning("reply_text failed in chat %s, trying direct send_message: %s", getattr(reply_to, "chat_id", None), e)
        bot_fn = getattr(reply_to, "get_bot", None)
        tg_bot = bot_fn() if callable(bot_fn) else None
        if tg_bot and inspect.iscoroutinefunction(getattr(tg_bot, "send_message", None)):
            kwargs: Dict[str, Any] = {
                "chat_id": reply_to.chat_id,
                "text": report,
                "parse_mode": HTML,
                "disable_web_page_preview": True,
                "reply_markup": markup,
            }
            thread_id = getattr(reply_to, "message_thread_id", None)
            if isinstance(thread_id, int):
                kwargs["message_thread_id"] = thread_id
            bc_id = getattr(reply_to, "business_connection_id", None)
            if isinstance(bc_id, str) and bc_id:
                kwargs["business_connection_id"] = bc_id
            await tg_bot.send_message(**kwargs)
        else:
            raise


async def _edit_scan_result(
    query,
    report: str,
    status_key: str,
    markup: Optional[InlineKeyboardMarkup] = None,
) -> None:
    msg = getattr(query, "message", None)
    is_photo = bool(msg and isinstance(getattr(msg, "photo", None), (list, tuple)) and msg.photo)
    if is_photo:
        img_path = _status_image_path(status_key)
        if (
            img_path
            and len(report) <= CAPTION_LIMIT
            and inspect.iscoroutinefunction(getattr(query, "edit_message_media", None))
        ):
            with open(img_path, "rb") as f:
                await query.edit_message_media(
                    media=InputMediaPhoto(media=f, caption=report, parse_mode=HTML),
                    reply_markup=markup,
                )
            return
        if len(report) <= CAPTION_LIMIT and inspect.iscoroutinefunction(getattr(query, "edit_message_caption", None)):
            await query.edit_message_caption(caption=report, parse_mode=HTML, reply_markup=markup)
            return
        await msg.reply_text(report, parse_mode=HTML, disable_web_page_preview=True, reply_markup=markup)
        return

    await query.edit_message_text(
        report, parse_mode=HTML, disable_web_page_preview=True, reply_markup=markup,
    )


async def _hash_lookup(update: Update, digest: str):
    """Look a file hash up on VirusTotal (works for files of any size)."""
    msg = _get_message(update)
    if not msg or await _too_fast(update):
        return
    result = await vt_scanner.lookup_hash(digest)
    status = result.get("status", "UNKNOWN")
    await alog_scan_event(
        chat_id=msg.chat_id, chat_type=msg.chat.type, sender_id=msg.from_user.id if msg.from_user else 0,
        scan_type="FILE", input_summary=f"Hash: {digest.lower()}", risk_level=status,
        risk_score=SCORES.get(status, 0), threat_details={"hash": digest.lower()},
        virustotal_details=result, user_name=_user_name(msg),
    )
    in_group = msg.chat.type in GROUP_TYPES
    fname = result.get("filename", digest)
    markup = _file_reply_markup(result, in_group, getattr(msg, "message_id", None), deleted=False)
    await _send_scan_result(
        msg,
        format_file_report(fname, result),
        _file_status_key(fname, result),
        markup=markup,
    )


async def hash_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    arg = (context.args[0] if context.args else "").strip()
    if not HASH_RE.fullmatch(arg):
        await update.message.reply_text(
            "សូមសរសេរ <code>/hash</code> តាមដោយលេខ hash (SHA-256 / SHA-1 / MD5) របស់ឯកសារ។\n\n" + HASH_HELP,
            parse_mode=HTML,
        )
        return
    await _hash_lookup(update, arg)


async def _scan_photo_message(
    source_msg: Message,
    reply_to: Message,
    context: ContextTypes.DEFAULT_TYPE,
    in_group: bool,
    is_business: bool = False,
):
    quiet_mode = in_group or is_business
    if not (ai_analyzer.gemini_key or ai_analyzer.openai_key):
        if not quiet_mode:
            await reply_to.reply_text(
                "🖼️ <b>មិនអាចអានអក្សរពីរូបភាពដោយស្វ័យប្រវត្តិបានទេ។</b>\n"
                "សូមចម្លងអត្ថបទ ឬតំណភ្ជាប់ (Link) ពីរូបភាព រួចផ្ញើមកកាន់ Bot ដោយផ្ទាល់។",
                parse_mode=HTML,
            )
        return

    if not quiet_mode:
        await _send_typing(context, reply_to.chat_id)
    try:
        photo_size = source_msg.photo[-1]
        tg_file = await context.bot.get_file(photo_size.file_id)
        image_bytes = bytes(await tg_file.download_as_bytearray())
        extracted = await ai_analyzer.extract_text_from_image(image_bytes)
    except Exception as e:
        logger.warning("Photo download/OCR failed: %s", e)
        extracted = None

    if not extracted:
        if not quiet_mode:
            await reply_to.reply_text(
                "🖼️ រកមិនឃើញអក្សរ ឬតំណភ្ជាប់ច្បាស់លាស់នៅក្នុងរូបភាពនេះទេ។ សូមសាកល្បងផ្ញើអត្ថបទ ឬតំណភ្ជាប់ដោយផ្ទាល់។"
            )
        return

    ai_report, vt_reports, level = await scan_text(ai_analyzer, vt_scanner, extracted)
    await alog_scan_event(
        chat_id=reply_to.chat_id, chat_type=reply_to.chat.type,
        sender_id=reply_to.from_user.id if reply_to.from_user else 0,
        scan_type="URL" if ai_report.get("urls_found") else "TEXT",
        input_summary=f"[Image OCR] {extracted}", risk_level=level,
        risk_score=ai_report["risk_score"], threat_details=ai_report,
        virustotal_details=pick_worst_vt_report(vt_reports), user_name=_user_name(reply_to),
    )
    if is_business and level not in ("DANGEROUS", "SUSPICIOUS"):
        return
    report = format_text_report(ai_report, vt_reports)
    preview = html.escape(extracted[:180]) + ("…" if len(extracted) > 180 else "")
    header = f"🖼️ <b>អត្ថបទពីរូបភាព៖</b> <i>{preview}</i>\n\n"
    markup = _text_reply_markup(
        extracted, ai_report.get("urls_found", []), vt_reports, level, in_group,
        getattr(source_msg, "message_id", None), deleted=False,
    )
    await _send_scan_result(reply_to, header + report, level, markup=markup)


async def handle_photo(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle photos sent without captions."""
    msg = _get_message(update)
    if not msg or not getattr(msg, "photo", None):
        return
    await _track_subscriber(msg)
    if msg.chat.type in GROUP_TYPES:
        return
    is_business = _is_business_message(msg)
    if is_business and await _is_business_owner(msg):
        return
    if await _too_fast(update):
        return
    await _scan_photo_message(msg, msg, context, in_group=False, is_business=is_business)


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Text, captions and /scan (including replying /scan to another message)."""
    msg = _get_message(update)
    if not msg:
        return
    await _track_subscriber(msg)
    raw = msg.text or msg.caption or ""
    is_command = raw.lower().startswith("/scan")
    is_business = _is_business_message(msg)
    if is_business and not is_command and await _is_business_owner(msg):
        return
    text = _strip_command(raw) if is_command else raw
    extra_urls = _message_urls(msg)
    chat_type = msg.chat.type
    in_group = chat_type in GROUP_TYPES
    quiet_mode = in_group or is_business

    target_msg = msg
    if is_command and not text and not extra_urls:
        reply = _real_reply_message(msg)
        if reply:
            if await _too_fast(update):
                return
            doc = getattr(reply, "document", None)
            if doc and isinstance(getattr(doc, "file_id", None), str):
                await _scan_document_message(
                    reply, msg, context, in_group=in_group, force_reply=True, is_business=is_business,
                )
                return
            reply_photo = getattr(reply, "photo", None)
            if isinstance(reply_photo, (list, tuple)) and reply_photo and not (reply.text or reply.caption):
                await _scan_photo_message(reply, msg, context, in_group=in_group, is_business=is_business)
                return
            target_msg = reply
            text = reply.text or reply.caption or ""
            extra_urls = _message_urls(reply)

    if HASH_RE.fullmatch(text.strip()):
        await _hash_lookup(update, text.strip())
        return
    # A VirusTotal file report link contains the file hash: use it instead of scanning the link.
    vt_link = VT_FILE_LINK_RE.search(text)
    if vt_link:
        await _hash_lookup(update, vt_link.group(1))
        return

    if is_command and not text and not extra_urls:
        await msg.reply_text(
            "🔍 <b>របៀបស្កេន៖</b> សរសេរ <code>/scan</code> តាមដោយសារ ឬតំណភ្ជាប់ "
            "ឬ Reply <code>/scan</code> លើសារ/ឯកសារ ឬ Forward សារចូលក្នុង Chat។",
            parse_mode=HTML,
        )
        return
    if not text and not extra_urls:
        return
    if await _too_fast(update):
        return

    if not quiet_mode:
        await _send_typing(context, msg.chat_id)
    ai_report, vt_reports, level = await scan_text(ai_analyzer, vt_scanner, text, extra_urls)

    sender_id = target_msg.from_user.id if target_msg.from_user else 0
    await alog_scan_event(
        chat_id=msg.chat_id, chat_type=chat_type, sender_id=sender_id,
        scan_type="URL" if ai_report.get("urls_found") else "TEXT",
        input_summary=text, risk_level=level, risk_score=ai_report["risk_score"],
        threat_details=ai_report, virustotal_details=pick_worst_vt_report(vt_reports),
        user_name=_user_name(target_msg),
    )

    # Groups & Telegram Business chats: stay quiet unless something is wrong (or someone used /scan).
    if quiet_mode and not is_command and level not in ("DANGEROUS", "SUSPICIOUS"):
        return

    deleted = await _try_auto_delete(target_msg, msg.chat_id, in_group, level)
    report = format_text_report(ai_report, vt_reports)
    if deleted:
        who = html.escape(_user_name(target_msg) or "សមាជិក")
        report = f"🗑️ <i>សារគ្រោះថ្នាក់ពី {who} ត្រូវបានលុបស្វ័យប្រវត្តិ។</i>\n\n{report}"

    markup = _text_reply_markup(
        text, ai_report.get("urls_found", []), vt_reports, level, in_group,
        getattr(target_msg, "message_id", None), deleted=deleted,
    )
    await _send_scan_result(msg, report, level, markup=markup)


async def _scan_document_message(
    doc_msg: Message,
    reply_to: Message,
    context: ContextTypes.DEFAULT_TYPE,
    in_group: bool,
    force_reply: bool = False,
    is_business: bool = False,
):
    doc = doc_msg.document
    filename = doc.file_name or "unknown_file"
    size = doc.file_size or 0
    ext = os.path.splitext(filename)[1].lower()
    size_mb = round(size / (1024 * 1024), 2)
    quiet_mode = in_group or is_business

    progress = None
    if not quiet_mode or force_reply:
        progress = await reply_to.reply_text(
            f"🔍 កំពុងស្កេនឯកសារ៖ <code>{html.escape(filename)}</code> ({size_mb} MB)…", parse_mode=HTML
        )

    try:
        if size > MAX_UPLOAD_BYTES:
            result = vt_scanner.file_too_large_result(filename, size)
        else:
            tg_file = await context.bot.get_file(doc.file_id)
            data = bytes(await tg_file.download_as_bytearray())
            result = await vt_scanner.scan_file_hash(data, filename)
    except Exception as e:
        logger.error("Error scanning file %s: %s", filename, e)
        result = VirusTotalScanner._unknown(
            "Scan failed because of an internal error. The file was NOT scanned.",
            filename=filename, **VirusTotalScanner._type_hint(ext),
        )

    status = result.get("status", "UNKNOWN")
    await alog_scan_event(
        chat_id=reply_to.chat_id, chat_type=reply_to.chat.type,
        sender_id=doc_msg.from_user.id if doc_msg.from_user else 0,
        scan_type="FILE", input_summary=f"File: {filename} ({ext}, {size_mb}MB)",
        risk_level=status, risk_score=SCORES.get(status, 0),
        threat_details={"filename": filename, "extension": ext, "file_size": size,
                        "description": DANGEROUS_EXTENSIONS.get(ext, "File")},
        virustotal_details=result, user_name=_user_name(doc_msg),
    )

    # In groups & Business chats only speak up for dangerous, suspicious, or flagged risky files (unless /scan reply).
    if quiet_mode and not force_reply and not is_file_flagged(filename, result):
        return

    deleted = await _try_auto_delete(doc_msg, reply_to.chat_id, in_group, status)
    report = format_file_report(filename, result)
    if deleted:
        who = html.escape(_user_name(doc_msg) or "សមាជិក")
        report = f"🗑️ <i>ឯកសារគ្រោះថ្នាក់ពី {who} ត្រូវបានលុបស្វ័យប្រវត្តិ។</i>\n\n{report}"

    markup = _file_reply_markup(
        result, in_group, getattr(doc_msg, "message_id", None), deleted=deleted,
    )
    await _send_scan_result(
        reply_to,
        report,
        _file_status_key(filename, result),
        markup=markup,
        progress=progress,
    )


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    msg = _get_message(update)
    if not msg or not msg.document:
        return
    await _track_subscriber(msg)
    is_business = _is_business_message(msg)
    if is_business and await _is_business_owner(msg):
        return
    if await _too_fast(update):
        return
    await _scan_document_message(
        msg, msg, context, in_group=(msg.chat.type in GROUP_TYPES),
        force_reply=False, is_business=is_business,
    )


async def handle_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle inline button actions: file/URL recheck, false-positive report, admin delete, protect toggle."""
    query = update.callback_query
    if not query or not query.data:
        return
    data = query.data
    user_id = query.from_user.id if query.from_user else 0
    chat = query.message.chat if query.message else None
    chat_id = chat.id if chat else 0
    in_group = bool(chat and chat.type in GROUP_TYPES)

    if data.startswith("rf:"):
        sha256 = _decode_sha256_token(data[3:])
        if not sha256:
            await query.answer("មិនអាចអានលេខ hash បានទេ។", show_alert=True)
            return
        if not rate_limiter.allow(user_id):
            await query.answer("⏳ សូមរង់ចាំបន្តិច រួចសាកល្បងម្តងទៀត។", show_alert=True)
            return
        await query.answer("🔄 កំពុងពិនិត្យលទ្ធផលពី VirusTotal…")
        result = await vt_scanner.lookup_hash(sha256)
        fname = result.get("filename", sha256)
        report = format_file_report(fname, result)
        markup = _file_reply_markup(result, in_group, None, deleted=False)
        try:
            await _edit_scan_result(query, report, _file_status_key(fname, result), markup=markup)
        except Exception:
            pass
        return

    if data.startswith("ru:"):
        cached = _pending_url_rechecks.get(data[3:])
        msg_body = (
            (getattr(query.message, "text", None) or getattr(query.message, "caption", None) or "")
            if query.message else ""
        )
        if not cached and msg_body:
            # Stateless fallback for serverless (e.g. Vercel) when memory cache misses.
            msg_urls = [
                u for u in extract_urls(msg_body)
                if "virustotal.com/gui/" not in u.lower()
            ]
            if msg_urls:
                cached = {"text": msg_body, "urls": msg_urls}
        if not cached:
            await query.answer("ទិន្នន័យផុតកំណត់ហើយ សូមផ្ញើតំណភ្ជាប់ម្តងទៀត។", show_alert=True)
            return
        if not rate_limiter.allow(user_id):
            await query.answer("⏳ សូមរង់ចាំបន្តិច រួចសាកល្បងម្តងទៀត។", show_alert=True)
            return
        await query.answer("🔄 កំពុងពិនិត្យតំណភ្ជាប់ម្តងទៀត…")
        ai_report, vt_reports, level = await scan_text(
            ai_analyzer, vt_scanner, cached["text"], cached["urls"]
        )
        markup = _text_reply_markup(
            cached["text"], ai_report.get("urls_found", []), vt_reports, level, in_group, None, deleted=False
        )
        try:
            await _edit_scan_result(query, format_text_report(ai_report, vt_reports), level, markup=markup)
        except Exception:
            pass
        return

    if data.startswith("rpt:"):
        parts = data.split(":", 2)
        scan_kind = parts[1] if len(parts) > 1 else "UNKNOWN"
        risk_lbl = parts[2] if len(parts) > 2 else "UNKNOWN"
        snippet = (
            (getattr(query.message, "text", None) or getattr(query.message, "caption", None) or "")[:180]
            if query.message else ""
        )
        uname = ""
        if query.from_user:
            u = query.from_user
            uname = f"{u.first_name or ''} {u.last_name or ''}".strip()
            if u.username:
                uname = f"{uname} (@{u.username})".strip()
        await alog_scan_event(
            chat_id=chat_id, chat_type=chat.type if chat else "private",
            sender_id=user_id, scan_type="FEEDBACK",
            input_summary=f"[Button {scan_kind}/{risk_lbl}] {snippet}",
            risk_level="FEEDBACK", risk_score=0, threat_details={"button": data},
            user_name=uname,
        )
        await query.answer("🙏 អរគុណ! យើងបានទទួលរបាយការណ៍របស់អ្នកហើយ។", show_alert=True)
        return

    if data.startswith("del:"):
        if not in_group or not await _is_group_admin(context, chat_id, user_id):
            await query.answer("⛔ មានតែ Admin របស់ Group ប៉ុណ្ណោះទើបលុបបាន។", show_alert=True)
            return
        try:
            target_id = int(data[4:])
            await context.bot.delete_message(chat_id=chat_id, message_id=target_id)
            await query.answer("🗑️ បានលុបសារគ្រោះថ្នាក់ហើយ។")
            if query.message:
                note = "\n\n🗑️ <i>សារដើមត្រូវបានលុបដោយ Admin។</i>"
                if isinstance(getattr(query.message, "photo", None), (list, tuple)) and query.message.photo:
                    cap = getattr(query.message, "caption_html", None) or html.escape(
                        getattr(query.message, "caption", "") or ""
                    )
                    await query.edit_message_caption(caption=(cap + note)[:CAPTION_LIMIT], parse_mode=HTML)
                else:
                    await query.edit_message_text(
                        query.message.text_html + note,
                        parse_mode=HTML, disable_web_page_preview=True,
                    )
        except Exception as e:
            logger.warning("Admin delete callback failed: %s", e)
            await query.answer("មិនអាចលុបសារបានទេ (ប្រហែលខ្វះសិទ្ធិ Delete Messages)។", show_alert=True)
        return

    if data == "prot:del":
        if not in_group or not await _is_group_admin(context, chat_id, user_id):
            await query.answer("⛔ មានតែ Admin របស់ Group ប៉ុណ្ណោះទើបអាចកែប្រែបាន។", show_alert=True)
            return
        cur = await aget_group_settings(chat_id)
        updated = await aset_group_settings(chat_id, not cur.get("auto_delete", False))
        auto_del = updated["auto_delete"]
        await query.answer("✅ បានធ្វើបច្ចុប្បន្នភាពការការពារ Group។")
        try:
            await query.edit_message_text(
                _protect_text(auto_del), parse_mode=HTML, reply_markup=_protect_markup(auto_del)
            )
        except Exception:
            pass
        return

    if data.startswith("bc:"):
        if not ADMIN_TELEGRAM_IDS or user_id not in ADMIN_TELEGRAM_IDS:
            await query.answer("⛔ សម្រាប់ Admin ប៉ុណ្ណោះ។", show_alert=True)
            return
        parts = data.split(":", 2)
        audience = parts[1] if len(parts) > 1 else "cancel"
        tok = parts[2] if len(parts) > 2 else ""
        if audience == "cancel":
            _pending_broadcasts._data.pop(tok, None)
            await query.answer("បានបោះបង់។")
            try:
                await query.edit_message_text("❌ ការផ្ញើសេចក្តីជូនដំណឹងត្រូវបានបោះបង់។")
            except Exception:
                pass
            return
        draft = _pending_broadcasts.get(tok)
        if not draft:
            await query.answer("សារព្រាងផុតកំណត់ហើយ សូមប្រើ /broadcast ម្តងទៀត។", show_alert=True)
            return
        _pending_broadcasts._data.pop(tok, None)
        await query.answer("📢 កំពុងផ្ញើសេចក្តីជូនដំណឹង…")
        stats = await broadcast_to_subscribers(context.bot, draft["text"], audience=audience)
        await alog_scan_event(
            chat_id=chat_id, chat_type=chat.type if chat else "private",
            sender_id=user_id, scan_type="BROADCAST",
            input_summary=f"[Broadcast:{audience}] {draft['text'][:160]}",
            risk_level="SAFE", risk_score=0, threat_details=stats,
            user_name=getattr(query.from_user, "username", "") or str(user_id),
        )
        try:
            await query.edit_message_text(
                "✅ <b>ផ្ញើសេចក្តីជូនដំណឹងរួចរាល់</b>\n\n"
                f"• គោលដៅ៖ {stats['total']}\n"
                f"• ផ្ញើជោគជ័យ៖ <b>{stats['sent']}</b>\n"
                f"• បាន Block Bot៖ {stats['blocked']}\n"
                f"• បរាជ័យផ្សេងទៀត៖ {stats['failed']}",
                parse_mode=HTML,
            )
        except Exception:
            pass
        return

    if data == "guide:biz":
        await query.answer()
        try:
            await query.edit_message_text(
                _business_guide_text(_bot_username(context)),
                parse_mode=HTML,
                reply_markup=InlineKeyboardMarkup([
                    [InlineKeyboardButton("⬅️ ត្រឡប់ទៅម៉ឺនុយដើម", callback_data="guide:home")]
                ]),
            )
        except Exception:
            pass
        return

    if data == "guide:home":
        await query.answer()
        try:
            await query.edit_message_text(
                WELCOME,
                parse_mode=HTML,
                reply_markup=_welcome_markup(_bot_username(context)),
            )
        except Exception:
            pass
        return


async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE):
    logger.error("Unhandled error while processing update: %s", context.error, exc_info=context.error)


# --- application -----------------------------------------------------------------
async def _daily_purge(context: ContextTypes.DEFAULT_TYPE):
    await apurge_old_scans()


async def post_init(app: Application):
    try:
        await app.bot.set_my_description(
            "🛡️ NSSF Security Scan\nផ្ញើតំណភ្ជាប់ សារ ឬឯកសារសង្ស័យមកកាន់ Bot ដើម្បីពិនិត្យការបោកប្រាស់ និងមេរោគ។ ចុច START ដើម្បីចាប់ផ្តើម។"
        )
        await app.bot.set_my_short_description("🔒 ស្កេន និងការពារសារ តំណភ្ជាប់ ឯកសារបោកប្រាស់")
        await app.bot.set_my_commands([
            BotCommand("scan", "🔍 ស្កេនសារ ឬតំណភ្ជាប់សង្ស័យ"),
            BotCommand("hash", "🔑 ពិនិត្យឯកសារធំតាម hash"),
            BotCommand("automation", "🤖 របៀបភ្ជាប់ Chat Automation"),
            BotCommand("protect", "🛡️ ការពារ Group (Admin)"),
            BotCommand("report", "📝 រាយការណ៍លទ្ធផលខុស"),
            BotCommand("privacy", "🔒 ឯកជនភាព"),
            BotCommand("help", "❓ មគ្គុទ្ទេសក៍"),
            BotCommand("start", "🚀 ចាប់ផ្តើម"),
        ])
    except Exception as e:
        logger.error("Error setting bot profile: %s", e)
    await apurge_old_scans()


def register_handlers(app: Application) -> Application:
    app.add_handler(BusinessConnectionHandler(handle_business_connection))
    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(CommandHandler("automation", automation_command))
    app.add_handler(CommandHandler("privacy", privacy_command))
    app.add_handler(CommandHandler("status", status_command))
    app.add_handler(CommandHandler("protect", protect_command))
    app.add_handler(CommandHandler("broadcast", broadcast_command))
    app.add_handler(CommandHandler("report", report_command))
    app.add_handler(CommandHandler("scan", handle_message))
    app.add_handler(CommandHandler("hash", hash_command))
    app.add_handler(CallbackQueryHandler(handle_callback))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.PHOTO & ~filters.CAPTION, handle_photo))
    app.add_handler(MessageHandler((filters.TEXT | filters.CAPTION) & ~filters.COMMAND, handle_message))
    app.add_error_handler(error_handler)
    return app


def build_application(with_post_init: bool = True) -> Application:
    builder = Application.builder().token(TELEGRAM_BOT_TOKEN)
    if with_post_init:
        builder = builder.post_init(post_init)
    app = builder.build()
    if app.job_queue is not None:
        app.job_queue.run_repeating(_daily_purge, interval=24 * 3600, first=3600)
    return register_handlers(app)


def main():
    if not TELEGRAM_BOT_TOKEN:
        logger.warning("TELEGRAM_BOT_TOKEN is not configured. Bot disabled.")
        return
    logger.info("Telegram Security Bot is starting (polling)...")
    build_application().run_polling(drop_pending_updates=True, allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
