import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import bot


def make_update(text=None, chat_type="private", caption=None, user_id=1):
    msg = MagicMock()
    msg.text, msg.caption = text, caption
    msg.entities, msg.caption_entities = [], []
    msg.chat_id, msg.chat = 5, SimpleNamespace(type=chat_type)
    msg.from_user = SimpleNamespace(id=user_id, first_name="A", last_name="", username="a")
    msg.reply_text = AsyncMock()
    return SimpleNamespace(message=msg, effective_user=msg.from_user, effective_chat=msg.chat), msg


def run_handler(update):
    bot.rate_limiter = bot.UserRateLimiter(100)
    asyncio.run(bot.handle_message(update, MagicMock()))


def test_build_application_registers_handlers(monkeypatch):
    monkeypatch.setattr(bot, "TELEGRAM_BOT_TOKEN", "123456:TEST-TOKEN")
    app = bot.build_application(with_post_init=False)
    assert app is not None


def test_private_chat_always_replies(monkeypatch):
    logged = []
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock(side_effect=lambda **k: logged.append(k)))
    upd, msg = make_update("hello friend")
    run_handler(upd)
    msg.reply_text.assert_awaited_once()
    assert logged[0]["risk_level"] == "SAFE"


def test_group_stays_silent_for_safe_but_warns_for_scam(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    upd, msg = make_update("lunch at noon?", chat_type="supergroup")
    run_handler(upd)
    msg.reply_text.assert_not_awaited()

    upd, msg = make_update("URGENT ABA account suspended, send OTP https://aba-verify.xyz", chat_type="supergroup")
    run_handler(upd)
    msg.reply_text.assert_awaited_once()
    assert "parse_mode" in msg.reply_text.await_args.kwargs


def test_scan_command_without_args_shows_usage(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    upd, msg = make_update("/scan")
    run_handler(upd)
    assert "/scan" in msg.reply_text.await_args.args[0]


def test_large_file_is_reported_as_not_scanned(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    upd, msg = make_update()
    msg.document = SimpleNamespace(file_name="big.apk", file_size=60_000_000, file_id="f")
    progress = MagicMock(edit_text=AsyncMock())
    msg.reply_text = AsyncMock(return_value=progress)
    bot.rate_limiter = bot.UserRateLimiter(100)
    asyncio.run(bot.handle_document(upd, MagicMock()))
    text = progress.edit_text.await_args.args[0]
    assert "ព្រមាន" in text and "🟢" not in text


def test_pasted_hash_triggers_lookup(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    seen = []

    async def fake_lookup(digest):
        seen.append(digest)
        return {"status": "DANGEROUS", "scanned": True, "filename": "evil.rar", "malicious_count": 9,
                "suspicious_count": 0, "total_engines": 70}

    monkeypatch.setattr(bot.vt_scanner, "lookup_hash", fake_lookup)
    upd, msg = make_update("a" * 64)
    run_handler(upd)
    assert seen == ["a" * 64]
    assert "🔴" in msg.reply_text.await_args.args[0]


def test_hash_command_without_valid_hash_shows_help():
    upd, msg = make_update("/hash nothing")
    bot.rate_limiter = bot.UserRateLimiter(100)
    asyncio.run(bot.hash_command(upd, SimpleNamespace(args=["nothing"])))
    assert "certutil" in msg.reply_text.await_args.args[0]


def test_virustotal_report_link_uses_its_hash(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    seen = []

    async def fake_lookup(digest):
        seen.append(digest)
        return {"status": "SAFE", "scanned": True, "filename": "f", "malicious_count": 0,
                "suspicious_count": 0, "total_engines": 70}

    monkeypatch.setattr(bot.vt_scanner, "lookup_hash", fake_lookup)
    h = "b" * 64
    upd, msg = make_update(f"https://www.virustotal.com/gui/file/{h}/detection")
    run_handler(upd)
    assert seen == [h]


def test_inline_button_urls_are_scanned(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    btn = SimpleNamespace(url="https://aba-verify.xyz/claim")
    upd, msg = make_update("Click below to verify your ABA account urgently")
    msg.reply_markup = SimpleNamespace(inline_keyboard=[[btn]])
    run_handler(upd)
    reply = msg.reply_text.await_args.args[0]
    assert "aba-verify.xyz" in reply


def test_scan_command_can_scan_replied_message(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    upd, msg = make_update("/scan", chat_type="supergroup")
    reply_msg = SimpleNamespace(
        text="URGENT ABA account suspended send OTP https://aba-verify.xyz",
        caption=None, entities=[], caption_entities=[], reply_markup=None,
        document=None, photo=None,
        from_user=SimpleNamespace(id=99, first_name="Scammer", last_name="", username="scam"),
        message_id=77,
    )
    msg.reply_to_message = reply_msg
    run_handler(upd)
    assert "🔴" in msg.reply_text.await_args.args[0]


def test_group_warns_on_disguised_archive_file(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    upd, msg = make_update(chat_type="supergroup")
    msg.document = SimpleNamespace(file_name="invoice.pdf.rar", file_size=60_000_000, file_id="f")
    bot.rate_limiter = bot.UserRateLimiter(100)
    asyncio.run(bot.handle_document(upd, MagicMock()))
    msg.reply_text.assert_awaited_once()
    assert "ព្រមាន" in msg.reply_text.await_args.args[0]


def test_group_auto_delete_when_protect_enabled(monkeypatch, tmp_path):
    import importlib
    monkeypatch.setenv("DB_PATH", str(tmp_path / "protect.db"))
    import config, database
    importlib.reload(config)
    importlib.reload(database)
    importlib.reload(bot)

    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    database.set_group_settings(5, auto_delete=True)

    upd, msg = make_update(
        "URGENT ABA account suspended, send OTP https://aba-verify.xyz",
        chat_type="supergroup",
    )
    msg.delete = AsyncMock()
    run_handler(upd)
    msg.delete.assert_awaited_once()
    assert "ត្រូវបានលុបស្វ័យប្រវត្តិ" in msg.reply_text.await_args.args[0]


def test_callback_recheck_file_and_report_and_admin_delete(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    bot.rate_limiter = bot.UserRateLimiter(100)
    h = "c" * 64
    tok = bot._encode_sha256_token(h)

    async def fake_lookup(digest):
        return {"status": "DANGEROUS", "scanned": True, "filename": "bad.exe",
                "malicious_count": 12, "suspicious_count": 0, "total_engines": 70,
                "sha256": digest, "permalink": f"https://www.virustotal.com/gui/file/{digest}"}

    monkeypatch.setattr(bot.vt_scanner, "lookup_hash", fake_lookup)
    monkeypatch.setattr(bot.vt_scanner, "api_key", "k")

    query = MagicMock()
    query.data = f"rf:{tok}"
    query.from_user = SimpleNamespace(id=1, first_name="A", last_name="", username="a")
    query.message = SimpleNamespace(chat=SimpleNamespace(id=5, type="private"), text="old")
    query.answer = AsyncMock()
    query.edit_message_text = AsyncMock()
    asyncio.run(bot.handle_callback(SimpleNamespace(callback_query=query), MagicMock()))
    assert "🔴" in query.edit_message_text.await_args.args[0]
    markup = query.edit_message_text.await_args.kwargs["reply_markup"]
    btn_texts = [b.text for row in markup.inline_keyboard for b in row]
    assert "🔍 មើលលើវេបសាយ" in btn_texts
    assert not any("🚩" in t for t in btn_texts)

    # One-tap report
    query.data = "rpt:TEXT:SAFE"
    query.answer.reset_mock()
    asyncio.run(bot.handle_callback(SimpleNamespace(callback_query=query), MagicMock()))
    assert query.answer.await_args.kwargs.get("show_alert") is True

    # Non-admin cannot delete in group
    ctx = MagicMock()
    ctx.bot.get_chat_member = AsyncMock(return_value=SimpleNamespace(status="member"))
    query.data = "del:42"
    query.message = SimpleNamespace(chat=SimpleNamespace(id=5, type="supergroup"), text_html="warn")
    query.answer.reset_mock()
    asyncio.run(bot.handle_callback(SimpleNamespace(callback_query=query), ctx))
    assert "Admin" in query.answer.await_args.args[0]

    # Admin can delete in group
    ctx.bot.get_chat_member = AsyncMock(return_value=SimpleNamespace(status="administrator"))
    ctx.bot.delete_message = AsyncMock()
    asyncio.run(bot.handle_callback(SimpleNamespace(callback_query=query), ctx))
    ctx.bot.delete_message.assert_awaited_once_with(chat_id=5, message_id=42)


def test_photo_handler_with_mocked_ocr(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    monkeypatch.setattr(bot.ai_analyzer, "gemini_key", "g-key")
    monkeypatch.setattr(
        bot.ai_analyzer, "extract_text_from_image",
        AsyncMock(return_value="URGENT ABA suspended send OTP https://aba-verify.xyz"),
    )
    upd, msg = make_update()
    msg.photo = [SimpleNamespace(file_id="p1")]
    ctx = MagicMock()
    tg_file = MagicMock()
    tg_file.download_as_bytearray = AsyncMock(return_value=bytearray(b"fakejpg"))
    ctx.bot.get_file = AsyncMock(return_value=tg_file)
    bot.rate_limiter = bot.UserRateLimiter(100)

    asyncio.run(bot.handle_photo(upd, ctx))
    reply = msg.reply_text.await_args.args[0]
    assert "អត្ថបទពីរូបភាព" in reply and "🔴" in reply


def test_callback_url_recheck_works_statelessly_from_message_text(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    bot.rate_limiter = bot.UserRateLimiter(100)
    bot._pending_url_rechecks._data.clear()

    async def fake_scan_url(url):
        return {
            "scanned": True, "target": url, "status": "DANGEROUS",
            "malicious_count": 8, "suspicious_count": 0, "total_engines": 70,
        }

    monkeypatch.setattr(bot.vt_scanner, "scan_url", fake_scan_url)

    query = MagicMock()
    query.data = "ru:coldstart"
    query.from_user = SimpleNamespace(id=1, first_name="A", last_name="", username="a")
    query.message = SimpleNamespace(
        chat=SimpleNamespace(id=5, type="private"),
        text="• https://evil-phish.xyz ➔ កំពុងវិភាគ",
    )
    query.answer = AsyncMock()
    query.edit_message_text = AsyncMock()
    asyncio.run(bot.handle_callback(SimpleNamespace(callback_query=query), MagicMock()))
    assert "🔴" in query.edit_message_text.await_args.args[0]


def test_admin_broadcast_command_and_delivery(monkeypatch, tmp_path):
    from telegram.error import Forbidden
    import importlib

    monkeypatch.setenv("DB_PATH", str(tmp_path / "bc.db"))
    import config, database
    importlib.reload(config)
    importlib.reload(database)
    importlib.reload(bot)

    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    database.upsert_subscriber(101, "private", "User1")
    database.upsert_subscriber(102, "private", "BlockedUser")
    database.upsert_subscriber(-100999, "supergroup", "Group1")

    # Non-admin rejected
    monkeypatch.setattr(bot, "ADMIN_TELEGRAM_IDS", {1})
    upd_u, msg_u = make_update("/broadcast hello", user_id=2)
    asyncio.run(bot.broadcast_command(upd_u, SimpleNamespace(args=["hello"])))
    assert "⛔" in msg_u.reply_text.await_args.args[0]

    # Admin gets preview with confirmation buttons
    upd_a, msg_a = make_update("/broadcast Beware of fake ABA links", user_id=1)
    asyncio.run(bot.broadcast_command(upd_a, SimpleNamespace(args=["Beware", "of", "fake", "ABA", "links"])))
    markup = msg_a.reply_text.await_args.kwargs["reply_markup"]
    cb_all = markup.inline_keyboard[0][0].callback_data
    assert cb_all.startswith("bc:all:")

    # Confirm sends to all, deactivates Forbidden user
    async def fake_send_message(chat_id, **kw):
        if chat_id == 102:
            raise Forbidden("bot was blocked by the user")

    ctx = MagicMock()
    ctx.bot.send_message = AsyncMock(side_effect=fake_send_message)
    query = MagicMock()
    query.data = cb_all
    query.from_user = SimpleNamespace(id=1, first_name="Admin", last_name="", username="adm")
    query.message = SimpleNamespace(chat=SimpleNamespace(id=1, type="private"))
    query.answer = AsyncMock()
    query.edit_message_text = AsyncMock()

    asyncio.run(bot.handle_callback(SimpleNamespace(callback_query=query), ctx))
    summary = query.edit_message_text.await_args.args[0]
    assert "ផ្ញើជោគជ័យ៖ <b>2</b>" in summary and "Block Bot៖ 1" in summary
    remaining = {s["chat_id"] for s in database.get_active_subscribers()}
    assert "102" not in remaining and "101" in remaining and "-100999" in remaining


def test_scan_sends_status_image_card_and_falls_back_when_long(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    monkeypatch.setattr(bot, "aupsert_subscriber", AsyncMock())

    # 1) Dangerous text -> status_dangerous.png + caption
    upd, msg = make_update("URGENT ABA suspended send OTP https://aba-verify.xyz")
    msg.reply_photo = AsyncMock()
    run_handler(upd)
    msg.reply_photo.assert_awaited_once()
    assert "status_dangerous.png" in msg.reply_photo.await_args.kwargs["photo"].name
    assert "🔴" in msg.reply_photo.await_args.kwargs["caption"]
    msg.reply_text.assert_not_awaited()

    # 2) Long report > 1024 chars -> photo first, full text separately
    long_urls = " ".join(
        f"https://very-long-subdomain-testing-caption-limit-{i}-0123456789abcdef.com/verify/login/session/check"
        for i in range(5)
    )
    upd2, msg2 = make_update(f"Check {long_urls}")
    msg2.reply_photo = AsyncMock()
    run_handler(upd2)
    msg2.reply_photo.assert_awaited_once()
    assert "caption" not in msg2.reply_photo.await_args.kwargs
    msg2.reply_text.assert_awaited_once()

    # 3) File warning -> status_warning.png and deletes progress message
    upd3, msg3 = make_update()
    msg3.document = SimpleNamespace(file_name="ABA Tower II 017 .rar", file_size=60_000_000, file_id="f")
    msg3.reply_photo = AsyncMock()
    progress = MagicMock(edit_text=AsyncMock(), delete=AsyncMock())
    msg3.reply_text = AsyncMock(return_value=progress)
    bot.rate_limiter = bot.UserRateLimiter(100)
    asyncio.run(bot.handle_document(upd3, MagicMock()))
    assert "status_warning.png" in msg3.reply_photo.await_args.kwargs["photo"].name
    progress.delete.assert_awaited_once()


def test_callback_updates_photo_media_on_recheck(monkeypatch):
    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    bot.rate_limiter = bot.UserRateLimiter(100)
    h = "d" * 64
    tok = bot._encode_sha256_token(h)

    monkeypatch.setattr(
        bot.vt_scanner, "lookup_hash",
        AsyncMock(return_value={
            "status": "SAFE", "scanned": True, "filename": "ok.pdf",
            "malicious_count": 0, "suspicious_count": 0, "total_engines": 70, "sha256": h,
        }),
    )
    monkeypatch.setattr(bot.vt_scanner, "api_key", "k")

    query = MagicMock()
    query.data = f"rf:{tok}"
    query.from_user = SimpleNamespace(id=1, first_name="A", last_name="", username="a")
    query.message = SimpleNamespace(chat=SimpleNamespace(id=5, type="private"), photo=[SimpleNamespace(file_id="p")])
    query.answer = AsyncMock()
    query.edit_message_media = AsyncMock()
    asyncio.run(bot.handle_callback(SimpleNamespace(callback_query=query), MagicMock()))
    query.edit_message_media.assert_awaited_once()
    media = query.edit_message_media.await_args.kwargs["media"]
    assert "🟢" in media.caption


def test_telegram_business_secretary_mode(monkeypatch, tmp_path):
    import importlib

    monkeypatch.setenv("DB_PATH", str(tmp_path / "biz.db"))
    import config, database
    importlib.reload(config)
    importlib.reload(database)
    importlib.reload(bot)

    monkeypatch.setattr(bot, "alog_scan_event", AsyncMock())
    bot.rate_limiter = bot.UserRateLimiter(100)

    # 1) Business connection event records owner & sends confirmation
    conn = SimpleNamespace(
        id="bc-123",
        user=SimpleNamespace(id=500, first_name="Owner", last_name="", username="owner"),
        user_chat_id=500,
        is_enabled=True,
    )
    ctx = MagicMock()
    ctx.bot.send_message = AsyncMock()
    asyncio.run(bot.handle_business_connection(SimpleNamespace(business_connection=conn), ctx))
    ctx.bot.send_message.assert_awaited_once()
    assert database.get_business_connection("bc-123")["owner_user_id"] == "500"

    # 2) Customer safe message -> stays silent
    upd_safe, msg_safe = make_update("Hello, is this available?", user_id=999)
    msg_safe.business_connection_id = "bc-123"
    upd_safe = SimpleNamespace(
        message=None, effective_message=msg_safe,
        effective_user=msg_safe.from_user, effective_chat=msg_safe.chat,
    )
    asyncio.run(bot.handle_message(upd_safe, MagicMock()))
    msg_safe.reply_text.assert_not_awaited()

    # 3) Owner outgoing scam-looking reply -> skipped (unless /scan)
    upd_owner, msg_owner = make_update("URGENT ABA suspended OTP https://aba-verify.xyz", user_id=500)
    msg_owner.business_connection_id = "bc-123"
    upd_owner = SimpleNamespace(
        message=None, effective_message=msg_owner,
        effective_user=msg_owner.from_user, effective_chat=msg_owner.chat,
    )
    asyncio.run(bot.handle_message(upd_owner, MagicMock()))
    msg_owner.reply_text.assert_not_awaited()

    # 4) Customer dangerous scam message -> warns in business chat
    upd_scam, msg_scam = make_update("URGENT ABA suspended send OTP https://aba-verify.xyz", user_id=999)
    msg_scam.business_connection_id = "bc-123"
    msg_scam.reply_photo = AsyncMock()
    upd_scam = SimpleNamespace(
        message=None, effective_message=msg_scam,
        effective_user=msg_scam.from_user, effective_chat=msg_scam.chat,
    )
    asyncio.run(bot.handle_message(upd_scam, MagicMock()))
    msg_scam.reply_photo.assert_awaited_once()
    assert "🔴" in msg_scam.reply_photo.await_args.kwargs["caption"]

    # 5) Customer disguised dangerous file -> warns without sending progress text
    upd_doc, msg_doc = make_update(user_id=999)
    msg_doc.business_connection_id = "bc-123"
    msg_doc.document = SimpleNamespace(file_name="invoice.pdf.rar", file_size=60_000_000, file_id="f")
    msg_doc.reply_photo = AsyncMock()
    upd_doc = SimpleNamespace(
        message=None, effective_message=msg_doc,
        effective_user=msg_doc.from_user, effective_chat=msg_doc.chat,
    )
    asyncio.run(bot.handle_document(upd_doc, MagicMock()))
    msg_doc.reply_text.assert_not_awaited()
    msg_doc.reply_photo.assert_awaited_once()


def test_start_and_automation_guide_buttons(monkeypatch):
    monkeypatch.setattr(bot, "aupsert_subscriber", AsyncMock())
    upd, msg = make_update("/start")
    msg.reply_photo = AsyncMock()
    ctx = MagicMock()
    ctx.bot.username = "nssfscanfile_bot"
    asyncio.run(bot.start_command(upd, ctx))
    markup = msg.reply_text.await_args.kwargs["reply_markup"]
    assert markup.inline_keyboard[0][0].callback_data == "guide:biz"

    query = MagicMock()
    query.data = "guide:biz"
    query.from_user = SimpleNamespace(id=1, first_name="A", last_name="", username="a")
    query.message = SimpleNamespace(chat=SimpleNamespace(id=5, type="private"))
    query.answer = AsyncMock()
    query.edit_message_text = AsyncMock()
    asyncio.run(bot.handle_callback(SimpleNamespace(callback_query=query), ctx))
    guide_txt = query.edit_message_text.await_args.args[0]
    assert "Chat Automation" in guide_txt and "@nssfscanfile_bot" in guide_txt

    query.data = "guide:home"
    asyncio.run(bot.handle_callback(SimpleNamespace(callback_query=query), ctx))
    assert "NSSF Security Scan" in query.edit_message_text.await_args.args[0]


def test_send_scan_result_falls_back_to_direct_send_when_reply_fails():
    from telegram.error import BadRequest

    upd, msg = make_update("test", chat_type="supergroup")
    msg.message_thread_id = 7
    msg.business_connection_id = None
    msg.reply_photo = AsyncMock(side_effect=BadRequest("Not enough rights to send photos"))
    msg.reply_text = AsyncMock(side_effect=BadRequest("Message to be replied not found"))
    fake_bot = SimpleNamespace(send_message=AsyncMock())
    msg.get_bot = lambda: fake_bot

    asyncio.run(bot._send_scan_result(msg, "danger alert", "DANGEROUS"))
    fake_bot.send_message.assert_awaited_once()
    kw = fake_bot.send_message.await_args.kwargs
    assert kw["chat_id"] == 5 and kw["message_thread_id"] == 7 and kw["text"] == "danger alert"
