"""Сбои отправки в notifier: любое исключение - пауза и запись в журнал, без повторной отправки уже ушедшего.

Раньше исключение не типа SendError (UnicodeEncodeError у пароля SMTP не в ASCII, ошибка httpx вне
HTTPError) выходило из process_channel мимо _fail: курсор и sent_ids не записывались, паузы не было, и
канал каждые 5 с получал те же сообщения снова. Адреса и токены синтетические.
"""

import asyncio
import json

import httpx
import pytest

from app.notify import deliver, senders, watch
from app.sessions import utcnow
from tests.test_alerts import TOKEN, _add_alerts, _channel


class FlakyTelegram:
    """Первое сообщение уходит, на втором транспорт падает не HTTPError (как сбой внутри httpx)."""

    def __init__(self, broken: bool = True):
        self.sent: list[str] = []
        self.broken = broken

    def handler(self, req: httpx.Request) -> httpx.Response:
        if self.broken and self.sent:
            raise RuntimeError(f"transport crashed on {req.url}")
        self.sent.append(json.loads(req.content)["text"])
        return httpx.Response(200, json={"ok": True, "result": {"message_id": len(self.sent)}})


async def test_unexpected_error_pauses_channel_and_does_not_resend(app, factory):
    tg = FlakyTelegram()
    async with factory() as db, httpx.AsyncClient(transport=httpx.MockTransport(tg.handler)) as http:
        rows = await _add_alerts(db, ("finding_new", "critical"), ("port_opened", "high"))
        ch = _channel(id=None, last_alert_id=rows[0].id - 1)
        db.add(ch)
        await db.flush()
        now = utcnow() + deliver.HOLD
        # второе сообщение упало: исключение не выходит наружу, канал на паузе, первое помечено отправленным
        assert await deliver.process_channel(db, http, ch, "", now) == 1
        assert ch.fail_count == 1 and ch.next_try_at is not None and ch.next_try_at > now
        assert "RuntimeError" in ch.last_error and TOKEN not in ch.last_error
        assert ch.last_alert_id == rows[0].id
        # пауза еще идет: следующий проход (через 5 с) ничего не шлет
        assert await deliver.process_channel(db, http, ch, "", now) == 0
        assert len(tg.sent) == 1
        # после паузы уходит только второе событие, первое не повторяется
        tg.broken = False
        assert await deliver.process_channel(db, http, ch, "", ch.next_try_at) == 1
        assert len(tg.sent) == 2 and "port_opened" in tg.sent[1] and "port_opened" not in tg.sent[0]
        assert ch.last_alert_id == rows[1].id and ch.fail_count == 0
        await db.rollback()


async def test_sent_ids_are_recorded_after_each_message(app, factory, monkeypatch):
    """Проход прервался после первого сообщения (остановка notifier): отправленное уже записано в канал."""
    calls = []

    async def send(http, ch, parts, panel_url, names, bundle):
        calls.append([a.id for a in parts])
        if len(calls) == 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(deliver, "send_message", send)
    async with factory() as db, httpx.AsyncClient() as http:
        rows = await _add_alerts(db, ("finding_new", "critical"), ("port_opened", "high"))
        # курсор двигается только в конце прохода: до него отправленное помнит sent_ids
        ch = _channel(id=None, last_alert_id=rows[0].id - 1)
        db.add(ch)
        await db.flush()
        with pytest.raises(asyncio.CancelledError):
            await deliver.process_channel(db, http, ch, "", utcnow() + deliver.HOLD)
        assert calls == [[rows[0].id], [rows[1].id]]
        assert ch.sent_ids == [rows[0].id]
        await db.rollback()


async def test_digest_unexpected_error_pauses_channel(app, factory, monkeypatch):
    async def boom(*args, **kwargs):
        raise KeyError("render failed")

    monkeypatch.setattr(deliver, "send_text", boom)
    async with factory() as db, httpx.AsyncClient() as http:
        await _add_alerts(db, ("port_opened", "medium"))
        now = utcnow()
        ch = _channel(id=None, mode="digest", digest_hour=now.hour, min_severity="low")
        db.add(ch)
        await db.flush()
        assert await deliver.process_channel(db, http, ch, "", now) == 0
        assert ch.fail_count == 1 and ch.next_try_at > now and ch.last_digest_at is None
        # текст исключения может содержать секреты канала: в журнал - только тип
        assert ch.last_error == "internal error: KeyError"
        await db.rollback()


async def test_test_action_failure_is_logged(app, factory):
    def handler(req: httpx.Request) -> httpx.Response:
        raise RuntimeError(f"crash at {req.url}")

    async with factory() as db, httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        ch = _channel(id=None, pending_action="test", enabled=False)
        db.add(ch)
        await db.flush()
        await deliver.process_channel(db, http, ch, "", utcnow())
        assert ch.pending_action == "" and "RuntimeError" in ch.last_error and TOKEN not in ch.last_error
        await db.rollback()


async def test_unexpected_errors_become_send_error_without_secrets():
    secret_path = "/hooks/T000/B000/secretsecretsecret"

    def handler(req: httpx.Request) -> httpx.Response:
        raise RuntimeError(f"crash at https://hooks.example.invalid{secret_path} token={TOKEN}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        with pytest.raises(senders.SendError) as err:
            await senders.webhook(http, {"url": f"https://192.0.2.50{secret_path}", "secret": "k"}, {"type": "test"})
        assert "secretsecretsecret" not in str(err.value) and "RuntimeError" in str(err.value)
        with pytest.raises(senders.SendError) as err:
            await senders.telegram(http, {"token": TOKEN, "chat_id": "1"}, "hi")
        assert TOKEN not in str(err.value)


async def test_smtp_non_ascii_login_is_a_clear_error(monkeypatch):
    def never(*args, **kwargs):
        raise AssertionError("SMTP must not be contacted")

    monkeypatch.setattr(senders, "_smtp_send", never)
    cfg = {"host": "192.0.2.25", "port": 587, "security": "starttls", "username": "ops",
           "password": "пароль", "from": "kaskan@example.invalid", "to": ["ops@example.invalid"]}
    with pytest.raises(senders.SendError, match="ASCII") as err:
        await senders.email(cfg, "s", "b")
    assert "пароль" not in str(err.value)


async def test_smtp_unexpected_error_hides_password(monkeypatch):
    def crash(cfg, subject, body, pin):
        raise UnicodeEncodeError("ascii", cfg["password"], 0, 1, "ordinal not in range(128)")

    monkeypatch.setattr(senders, "_smtp_send", crash)
    cfg = {"host": "192.0.2.25", "port": 587, "security": "starttls", "username": "ops",
           "password": "Secret-ascii-pw", "from": "kaskan@example.invalid", "to": ["ops@example.invalid"]}
    with pytest.raises(senders.SendError) as err:
        await senders.email(cfg, "s", "b")
    assert "UnicodeEncodeError" in str(err.value) and "Secret-ascii-pw" not in str(err.value)


def test_validate_smtp_login():
    base = {"host": "smtp.example.invalid", "port": 587, "from": "kaskan@example.invalid",
            "to": ["ops@example.invalid"]}
    for login in ({"username": "ops", "password": "пароль"}, {"username": "опс", "password": "p"}):
        with pytest.raises(ValueError, match="bad_smtp_login"):
            senders.validate("email", base | login)
    # логин без шифрования ушел бы открытым текстом
    with pytest.raises(ValueError, match="smtp_login_plain"):
        senders.validate("email", base | {"security": "none", "username": "ops", "password": "p"})
    # релей без логина на 25 порту - можно
    assert senders.validate("email", base | {"port": 25, "security": "none"})["security"] == "none"


async def test_rdap_redirect_goes_to_checked_address(monkeypatch):
    """Адрес RDAP-сервера реестра проверяется и закрепляется: второй резолв при запросе не уводит внутрь."""
    async def fake_getaddrinfo(host, port, **kw):
        return [(2, 1, 6, "", ("8.8.4.4", port))]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.url.host, req.headers["host"], req.extensions.get("sni_hostname")))
        if req.url.host == "rdap.org":
            return httpx.Response(302, headers={"location": "https://reg.example.invalid/domain/c.example"})
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        r = await watch.rdap_get(http, "https://rdap.org/domain/c.example")
    assert r.status_code == 200
    assert seen[1] == ("8.8.4.4", "reg.example.invalid", "reg.example.invalid")
