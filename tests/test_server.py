import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("ADMIN_TOKEN", "")
    monkeypatch.setenv("WEBHOOK_SECRET", "hook-secret")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "")
    monkeypatch.setenv("SUPABASE_URL", "")
    import config, database, scan_service, vt_scanner, ai_analyzer  # noqa: F401
    for m in (config, database, scan_service, vt_scanner, ai_analyzer):
        importlib.reload(m)
    import server
    importlib.reload(server)
    return TestClient(server.app)


def test_dashboard_routes_open_without_admin_token(client):
    for path in ("/api/stats", "/api/scans", "/api/users", "/api/subscribers"):
        assert client.get(path).status_code == 200


def test_webhook_needs_telegram_secret(client):
    assert client.post("/api/webhook", json={}).status_code == 403
    assert client.post("/api/webhook", json={}, headers={"X-Telegram-Bot-Api-Secret-Token": "bad"}).status_code == 403
    ok = client.post("/api/webhook", json={}, headers={"X-Telegram-Bot-Api-Secret-Token": "hook-secret"})
    assert ok.status_code == 200


def test_scan_text_and_stats_roundtrip(client):
    r = client.post("/api/scan/text", json={
        "text": "URGENT ABA account suspended, send OTP https://aba-verify.xyz"})
    assert r.status_code == 200
    body = r.json()
    assert body["highest_risk"] in ("SUSPICIOUS", "DANGEROUS")
    # VirusTotal not configured -> honest UNKNOWN, not a fake verdict
    assert all(v["status"] == "UNKNOWN" for v in body["vt_reports"])
    stats = client.get("/api/stats").json()
    assert stats["total_scans"] == 1


def test_message_text_not_stored_by_default(client):
    secret = "my private message about lunch"
    client.post("/api/scan/text", json={"text": secret})
    logs = client.get("/api/scans").json()
    assert secret not in logs[0]["input_summary"]
    assert logs[0]["input_summary"].startswith("[msg ")


def test_upload_size_limit(client, monkeypatch):
    import server
    monkeypatch.setattr(server, "MAX_UPLOAD_BYTES", 1024)
    r = client.post("/api/scan/file", files={"file": ("a.zip", b"x" * 2048)})
    assert r.status_code == 413
    r = client.post("/api/scan/file", files={"file": ("a.zip", b"x" * 10)})
    assert r.status_code == 200 and r.json()["risk_level"] == "UNKNOWN"


def test_rate_limit(client, monkeypatch):
    import server
    from scan_service import UserRateLimiter
    monkeypatch.setattr(server, "web_rate_limiter", UserRateLimiter(2))
    codes = [client.post("/api/scan/text", json={"text": "hello"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_web_broadcast_and_rate_limit(client, monkeypatch):
    import bot
    import server

    fake_tg_app = SimpleNamespace(bot=SimpleNamespace(), initialize=AsyncMock())
    monkeypatch.setattr(server, "get_telegram_app", lambda: fake_tg_app)
    monkeypatch.setattr(server, "_telegram_ready", True)
    monkeypatch.setattr(
        bot,
        "broadcast_to_subscribers",
        AsyncMock(return_value={"total": 3, "sent": 2, "blocked": 1, "failed": 0}),
    )

    r1 = client.post("/api/broadcast", json={"message": "Security alert!", "audience": "all"})
    assert r1.status_code == 200
    assert r1.json()["sent"] == 2 and r1.json()["blocked"] == 1
    r2 = client.post("/api/broadcast", json={"message": "Second alert", "audience": "private"})
    assert r2.status_code == 200
    r3 = client.post("/api/broadcast", json={"message": "Third alert", "audience": "all"})
    assert r3.status_code == 429
