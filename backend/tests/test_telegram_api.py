"""Свой адрес API Telegram у канала (прокси): проверка при сохранении, запрет внутренних адресов,
запросы на заданный адрес, токен не попадает в ошибки и журнал доставки.

Адреса документационные (192.0.2.0/24, example.invalid).
"""

import ipaddress

import httpx
import pytest
from sqlalchemy import select

from app.models import NotifyDelivery
from app.notify import deliver, senders
from app.sessions import utcnow
from tests.conftest import elevate
from tests.test_alerts import TOKEN, _channel

PROXY = "https://tg-api.example.invalid"
PROXY_IP = ipaddress.ip_address("192.0.2.80")


def test_validate_telegram_api_url():
    ok = {"https://tg-api.example.invalid": "https://tg-api.example.invalid",
          " https://tg-api.example.invalid/ ": "https://tg-api.example.invalid",
          "HTTPS://TG-API.example.invalid:8443/tg/": "https://tg-api.example.invalid:8443/tg",
          "https://192.0.2.80/proxy": "https://192.0.2.80/proxy",
          "": ""}
    for raw, norm in ok.items():
        cfg = senders.validate("telegram", {"token": TOKEN, "chat_id": "1", "api_url": raw})
        assert cfg["api_url"] == norm, raw
        assert senders.public_config("telegram", cfg)["api_url"] == norm
    bad = ["http://tg-api.example.invalid",  # токен в пути запроса - только https
           "https://user:pw@tg-api.example.invalid", "https://tg-api.example.invalid/?x=1",
           "https://tg-api.example.invalid/#x", "https://tg-api.example.invalid/a b",
           "https://tg-api\n.example.invalid",
           "ftp://tg-api.example.invalid", "tg-api.example.invalid", "https://", "https://127.0.0.1",
           "https://169.254.169.254/latest", "https://[::1]:8443", "https://tg-api.example.invalid:99999",
           "https://" + "a" * 300 + ".example.invalid"]
    for raw in bad:
        with pytest.raises(ValueError, match="bad_telegram_api"):
            senders.validate("telegram", {"token": TOKEN, "api_url": raw})


async def test_channel_api_keeps_and_clears_api_url(app, admin):
    await elevate(admin)
    r = await admin.post("/api/notify/channels", json={"name": "tg", "type": "telegram", "config": {
        "token": TOKEN, "chat_id": "1", "api_url": "https://127.0.0.1/"}})
    assert r.status_code == 400 and r.json()["detail"] == "bad_telegram_api"
    r = await admin.post("/api/notify/channels", json={"name": "tg", "type": "telegram", "config": {
        "token": TOKEN, "chat_id": "1", "api_url": PROXY + "/"}})
    assert r.status_code == 201, r.text
    ch = r.json()
    assert ch["config"]["api_url"] == PROXY and TOKEN not in r.text
    # смена chat_id не трогает адрес, пустой адрес возвращает api.telegram.org
    r = await admin.patch(f"/api/notify/channels/{ch['id']}", json={"config": {"chat_id": "2", "token": ""}})
    assert r.json()["config"]["api_url"] == PROXY
    r = await admin.patch(f"/api/notify/channels/{ch['id']}", json={"config": {"api_url": "", "token": ""}})
    assert r.json()["config"]["api_url"] == ""
    await admin.delete(f"/api/notify/channels/{ch['id']}")


class Proxy:
    def __init__(self, fail: str = ""):
        self.calls: list[httpx.Request] = []
        self.fail = fail

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        if self.fail == "connect":
            raise httpx.ConnectError(f"cannot connect to {req.url}")
        if self.fail == "echo":
            return httpx.Response(401, json={"ok": False, "error_code": 401,
                                             "description": f"Unauthorized {req.url.path}"})
        if req.url.path.endswith("/getUpdates"):
            return httpx.Response(200, json={"ok": True, "result": [
                {"update_id": 1, "message": {"chat": {"id": -100500, "title": "ops", "type": "group"}}}]})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})


async def test_requests_go_to_channel_api_url(monkeypatch):
    checked = []

    async def fake_check(host, port, what):
        checked.append((host, port, what))
        return PROXY_IP

    monkeypatch.setattr(senders, "check_address", fake_check)
    proxy = Proxy()
    cfg = {"token": TOKEN, "chat_id": "-100500", "api_url": PROXY + ":8443/tg"}
    async with httpx.AsyncClient(transport=httpx.MockTransport(proxy.handler)) as http:
        await senders.telegram(http, cfg, "hello")
        chats = await senders.telegram_chats(http, cfg)
    assert chats == [{"id": "-100500", "title": "ops", "type": "group"}]
    assert checked == [("tg-api.example.invalid", 8443, "telegram api")] * 2
    for req, method in zip(proxy.calls, ("sendMessage", "getUpdates"), strict=True):
        # соединение на проверенный адрес, имя - в Host и SNI
        assert req.url.host == "192.0.2.80" and req.url.port == 8443
        assert req.url.path == f"/tg/bot{TOKEN}/{method}"
        assert req.headers["host"] == "tg-api.example.invalid:8443"
        assert req.extensions["sni_hostname"] == "tg-api.example.invalid"
    # без своего адреса - как раньше, api.telegram.org (или KASKAN_TELEGRAM_API)
    proxy.calls.clear()
    async with httpx.AsyncClient(transport=httpx.MockTransport(proxy.handler)) as http:
        await senders.telegram(http, {"token": TOKEN, "chat_id": "1", "api_url": ""}, "hello")
    assert str(proxy.calls[0].url) == f"{senders.TELEGRAM_API}/bot{TOKEN}/sendMessage"


async def test_internal_api_url_is_refused_before_request():
    proxy = Proxy()
    async with httpx.AsyncClient(transport=httpx.MockTransport(proxy.handler)) as http:
        for url in ("https://127.0.0.1", "https://169.254.169.254", "https://[::1]", "https://localhost"):
            with pytest.raises(senders.SendError) as err:
                await senders.telegram(http, {"token": TOKEN, "chat_id": "1", "api_url": url}, "hello")
            assert TOKEN not in str(err.value)
    assert proxy.calls == []


async def test_token_not_in_errors_and_delivery_log(app, factory, monkeypatch):
    async def fake_check(host, port, what):
        return PROXY_IP

    monkeypatch.setattr(senders, "check_address", fake_check)
    for mode in ("connect", "echo"):
        proxy = Proxy(fail=mode)
        async with factory() as db, httpx.AsyncClient(transport=httpx.MockTransport(proxy.handler)) as http:
            ch = _channel(id=None, config={"token": TOKEN, "chat_id": "1", "api_url": PROXY}, pending_action="test")
            db.add(ch)
            await db.flush()
            await deliver.process_channel(db, http, ch, "", utcnow())
            ch.pending_action = "discover"
            await deliver.process_channel(db, http, ch, "", utcnow())
            await db.flush()
            log = (await db.scalars(select(NotifyDelivery).where(NotifyDelivery.channel_id == ch.id))).all()
            assert len(proxy.calls) == 2 and [d.status for d in log] == ["failed", "failed"]
            assert ch.last_error and TOKEN not in ch.last_error
            assert all(TOKEN not in d.error for d in log)
            assert "***" in ch.last_error  # токен в адресе или ответе прокси вырезан
            await db.rollback()
