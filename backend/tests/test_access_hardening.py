"""Регрессии пакета «доступ» по ревью 15.12.2026: лимиты входа и кодов 2FA, секреты каналов при
смене адресата, подтверждение пароля для чувствительных действий, фоновые запросы и простой
сессии, смена пароля при 2FA, флаг Secure, переполнение лимитера, поиск, права ролей базы."""

import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError

from app import ratelimit, secretbox, totp
from app.bootstrap import ensure_admin
from app.config import get_settings
from app.models import AuditLog, NotifyChannel, Session, Vuln

from .conftest import ADMIN_PASSWORD, elevate, login, make_asset, make_client, next_code

VICTIM, VICTIM_PW = "victim", "Victim-pass-0001"
OWN, OWN_PW = "attacker", "Attacker-pass-0001"
WRONG = "wrong-password-1"


def client_from(app, ip: str) -> httpx.AsyncClient:
    """Клиент с другого адреса (в тестах KASKAN_TRUSTED_PROXY_HOPS=0: адрес - сам peer)."""
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 40000)),
                             base_url="http://test", headers={"x-kaskan-request": "1"})


async def _user(admin, name: str, pw: str, role: str = "viewer") -> None:
    await elevate(admin)
    r = await admin.post("/api/users", json={"username": name, "role": role, "password": pw})
    assert r.status_code == 201, r.text


async def _count(factory, action: str) -> int:
    async with factory() as db:
        return await db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == action))


def _wrong_code(secret: str) -> str:
    valid = {totp.code_at(secret, time.time() + d) for d in (-60, -30, 0, 30, 60)}
    return next(c for c in ("000000", "111111", "222222", "333333", "444444") if c not in valid)


async def _enable_2fa(admin) -> str:
    await elevate(admin)
    secret = (await admin.post("/api/auth/2fa/setup")).json()["secret"]
    r = await admin.post("/api/auth/2fa/enable", json={"otp": next_code(secret)})
    assert r.status_code == 200, r.text
    return secret


# ---------------------------------------------------------------- лимиты входа
async def test_own_login_does_not_reset_guessing_of_other_account(app, admin):
    # Раньше удачный вход обнулял счетчик адреса целиком: пользователь со своей учеткой делал
    # 9 попыток по чужому логину, входил сам - и перебирал дальше без блокировки.
    await _user(admin, VICTIM, VICTIM_PW)
    await _user(admin, OWN, OWN_PW)
    ratelimit.reset_all()
    async with make_client(app) as c:
        for _ in range(3):
            for _ in range(3):
                assert (await login(c, VICTIM, WRONG)).status_code == 401
            assert (await login(c, OWN, OWN_PW)).status_code == 200
        # десятая неудача с адреса включает блокировку, свой вход ее не снял
        assert (await login(c, VICTIM, WRONG)).status_code == 401
        assert (await login(c, VICTIM, VICTIM_PW)).status_code == 429
        assert (await login(c, OWN, OWN_PW)).status_code == 429


async def test_own_typos_are_forgiven_after_success(client):
    # свои опечатки с того же адреса удачный вход по-прежнему прощает
    for _ in range(2):
        for _ in range(ratelimit.MAX_FAILURES - 1):
            assert (await login(client, password=WRONG)).status_code == 401
        assert (await login(client)).status_code == 200


async def test_account_counter_spans_addresses(app, admin, factory):
    await _user(admin, VICTIM, VICTIM_PW)
    limit, done, i = ratelimit.LIMITS["user"], 0, 0
    while done < limit:
        i += 1
        async with client_from(app, f"198.51.100.{i}") as c:
            for _ in range(min(ratelimit.MAX_FAILURES - 1, limit - done)):
                assert (await login(c, VICTIM, WRONG)).status_code == 401
                done += 1
    async with client_from(app, "203.0.113.9") as c:
        r = await login(c, VICTIM, VICTIM_PW)
        assert r.status_code == 429 and r.json()["detail"] == "rate_limited"
        # адрес не заблокирован: другая учетка с него входит
        assert (await login(c)).status_code == 200
    assert await _count(factory, "login_lockout") >= 1


async def test_totp_guessing_is_capped_per_account(app, admin, factory):
    # Верный пароль (подсмотренный) не дает перебирать коды 2FA ни сменой адресов, ни своим входом.
    await _user(admin, OWN, OWN_PW)
    secret = await _enable_2fa(admin)
    for i in range(ratelimit.MAX_FAILURES):
        async with client_from(app, f"198.51.100.{i // 5 + 1}") as c:
            r = await login(c, otp=_wrong_code(secret))
            assert r.status_code == 401 and r.json()["detail"] == "2fa_invalid", r.text
            if i % 5 == 4:
                assert (await login(c, OWN, OWN_PW)).status_code == 200
    async with client_from(app, "203.0.113.20") as c:
        r = await login(c, otp=next_code(secret, time.time() + 30))
        assert r.status_code == 429, r.text
    assert await _count(factory, "totp_lockout") == 1
    assert await _count(factory, "login_2fa_fail") == ratelimit.MAX_FAILURES


async def test_password_change_with_2fa_needs_code_or_elevation(app, admin, factory):
    secret = await _enable_2fa(admin)
    async with factory() as db:
        await db.execute(update(Session).values(elevated_until=None))
        await db.commit()
    body = {"current_password": ADMIN_PASSWORD, "new_password": "New-admin-pass-0002"}
    r = await admin.post("/api/auth/password", json=body)
    assert r.status_code == 403 and r.json()["detail"] == "elevation_required"
    r = await admin.post("/api/auth/password", json={**body, "otp": _wrong_code(secret)})
    assert r.status_code == 400 and r.json()["detail"] == "wrong_code"
    r = await admin.post("/api/auth/password", json={**body, "otp": totp.code_at(secret, time.time() + 30)})
    assert r.status_code == 204, r.text
    async with make_client(app) as c:
        assert (await login(c, password="New-admin-pass-0002")).json()["detail"] == "2fa_required"


async def test_password_change_with_2fa_after_elevation(app, admin):
    secret = await _enable_2fa(admin)
    # сессия уже подтверждена (elevate при включении 2FA): код второй раз не нужен
    assert secret
    r = await admin.post("/api/auth/password", json={"current_password": ADMIN_PASSWORD,
                                                      "new_password": "New-admin-pass-0003"})
    assert r.status_code == 204, r.text


# ---------------------------------------------------------------- лимитер
def test_full_table_of_locked_keys_does_not_close_login(monkeypatch):
    ratelimit.reset_all()
    monkeypatch.setattr(ratelimit, "_MAX_KEYS", 5)
    for i in range(5):
        for _ in range(ratelimit.MAX_FAILURES):
            ratelimit.record_failure(f"login:198.51.100.{i}", now=100.0)
    # раньше новый адрес при полной таблице заблокированных считался заблокированным
    assert not ratelimit.is_locked("login:203.0.113.7", now=101.0)
    ratelimit.record_failure("login:203.0.113.7", now=101.0)
    assert not ratelimit.is_locked("login:203.0.113.7", now=102.0)
    # ключи по учетке - своя таблица, наплыв адресов их не вытесняет
    for _ in range(ratelimit.LIMITS["user"]):
        ratelimit.record_failure("user:victim", "198.51.100.1", now=100.0)
    for i in range(20):
        ratelimit.record_failure(f"login:192.0.2.{i}", now=103.0)
    assert ratelimit.is_locked("user:victim", now=104.0)
    ratelimit.reset_all()


def test_forgive_tag_keeps_other_tags():
    ratelimit.reset_all()
    key = "login:192.0.2.50"
    for _ in range(4):
        ratelimit.record_failure(key, "victim", now=100.0)
    for _ in range(3):
        ratelimit.record_failure(key, "own", now=100.0)
    ratelimit.forgive_tag(key, "own")
    ratelimit.forgive(key, "victim")
    assert len(ratelimit._tables["login"][key]) == 3
    ratelimit.forgive_tag(key, "victim")
    assert key not in ratelimit._tables["login"]
    ratelimit.reset_all()


# ---------------------------------------------------------------- каналы
EMAIL = {"host": "smtp.example.invalid", "port": 587, "security": "starttls", "username": "kaskan",
         "password": "smtp-secret-1", "from": "kaskan@example.invalid", "to": ["ops@example.invalid"]}
TG_TOKEN = "123456789:" + "A" * 35


@pytest.fixture(autouse=True)
async def _drop_channels(request):
    # каналы conftest не очищает, а другие тесты берут первый канал из базы
    yield
    if "app" in request.fixturenames:
        async with request.getfixturevalue("app").state.session_factory() as db:
            await db.execute(text("DELETE FROM notify_channels"))
            await db.commit()


async def _channel(admin, type_: str, config: dict) -> int:
    await elevate(admin)
    r = await admin.post("/api/notify/channels", json={"name": f"ch-{type_}", "type": type_, "config": config})
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def test_channel_address_change_requires_secret(app, admin, factory):
    cid = await _channel(admin, "email", EMAIL)
    # адресат тот же - пустой пароль по-прежнему «оставить как был»
    r = await admin.patch(f"/api/notify/channels/{cid}", json={"config": {**EMAIL, "password": "",
                                                                          "to": ["sec@example.invalid"]}})
    assert r.status_code == 200, r.text
    # security=none с логином отклоняется раньше (smtp_login_plain), смена шифрования - ssl
    for change in ({"host": "smtp.other.example.invalid"}, {"port": 2525}, {"security": "ssl"}):
        r = await admin.patch(f"/api/notify/channels/{cid}", json={"config": {**EMAIL, "password": "", **change}})
        assert r.status_code == 400 and r.json()["detail"] == "channel_secret_required", (change, r.text)
    r = await admin.patch(f"/api/notify/channels/{cid}", json={"config": {**EMAIL, "password": "smtp-secret-2",
                                                                          "host": "smtp2.example.invalid"}})
    assert r.status_code == 200, r.text
    async with factory() as db:
        ch = await db.get(NotifyChannel, cid)
        cfg = secretbox.unseal_channel("email", ch.config)
    assert cfg["host"] == "smtp2.example.invalid" and cfg["password"] == "smtp-secret-2"


async def test_telegram_and_webhook_address_change_requires_secret(app, admin):
    tg = await _channel(admin, "telegram", {"token": TG_TOKEN, "chat_id": "1"})
    r = await admin.patch(f"/api/notify/channels/{tg}", json={"config": {"chat_id": "2"}})
    assert r.status_code == 200, r.text  # другой чат того же бота - токен никуда не уходит
    r = await admin.patch(f"/api/notify/channels/{tg}", json={"config": {"api_url": "https://tg.example.invalid"}})
    assert r.status_code == 400 and r.json()["detail"] == "channel_secret_required"
    # обратно на официальный адрес - можно без токена
    r = await admin.patch(f"/api/notify/channels/{tg}", json={"config": {"api_url": "https://tg.example.invalid",
                                                                         "token": TG_TOKEN}})
    assert r.status_code == 200, r.text
    r = await admin.patch(f"/api/notify/channels/{tg}", json={"config": {"api_url": ""}})
    assert r.status_code == 200 and r.json()["config"]["api_url"] == "", r.text
    hook = await _channel(admin, "webhook", {"url": "https://hooks.example.invalid/a", "secret": "sig-1"})
    r = await admin.patch(f"/api/notify/channels/{hook}", json={"config": {"url": "https://other.example.invalid/b"}})
    assert r.status_code == 400 and r.json()["detail"] == "channel_secret_required"
    r = await admin.patch(f"/api/notify/channels/{hook}", json={"config": {"url": "https://other.example.invalid/b",
                                                                           "secret": "sig-2"}})
    assert r.status_code == 200, r.text
    # без подписи смена адреса секретов не уводит
    bare = await _channel(admin, "webhook", {"url": "https://hooks.example.invalid/c"})
    r = await admin.patch(f"/api/notify/channels/{bare}", json={"config": {"url": "https://other.example.invalid/d"}})
    assert r.status_code == 200, r.text


async def test_channel_changes_and_test_need_elevation_and_are_audited(app, admin, factory):
    cid = await _channel(admin, "webhook", {"url": "https://hooks.example.invalid/a"})
    async with make_client(app) as fresh:
        assert (await login(fresh)).status_code == 200
        for method, path, body in (("post", f"/api/notify/channels/{cid}/test", None),
                                   ("patch", f"/api/notify/channels/{cid}", {"enabled": False}),
                                   ("delete", f"/api/notify/channels/{cid}", None)):
            r = await fresh.request(method.upper(), path, json=body)
            assert r.status_code == 403 and r.json()["detail"] == "elevation_required", (path, r.text)
    r = await admin.post(f"/api/notify/channels/{cid}/test")
    assert r.status_code == 200, r.text
    async with factory() as db:
        row = await db.scalar(select(AuditLog).where(AuditLog.action == "notify_channel_test"))
    assert row is not None and row.detail == "https://hooks.example.invalid"


# ---------------------------------------------------------------- подтверждение пароля
async def test_dast_enable_needs_elevation_disable_does_not(app, admin):
    a = await make_asset(admin)
    async with make_client(app) as fresh:
        assert (await login(fresh)).status_code == 200
        r = await fresh.post(f"/api/assets/{a['id']}/active-tests", json={"enabled": True})
        assert r.status_code == 403 and r.json()["detail"] == "elevation_required"
        r = await fresh.post(f"/api/assets/{a['id']}/active-tests", json={"enabled": False})
        assert r.status_code == 200, r.text


# ---------------------------------------------------------------- сессия
async def _seen(factory) -> datetime:
    async with factory() as db:
        return await db.scalar(select(Session.last_seen_at))


async def test_background_poll_does_not_extend_session(app, admin, factory):
    old = datetime.now(UTC) - timedelta(minutes=30)
    async with factory() as db:
        await db.execute(update(Session).values(last_seen_at=old))
        await db.commit()
    bg = {"x-kaskan-background": "1"}
    for path in ("/api/jobs/state", "/api/auth/me"):
        assert (await admin.get(path, headers=bg)).status_code == 200
    assert abs((await _seen(factory) - old).total_seconds()) < 1
    # явный запрос продлевает, как раньше
    assert (await admin.get("/api/auth/me")).status_code == 200
    assert await _seen(factory) > old + timedelta(minutes=29)
    # простой истек - фоновый запрос сессию не оживляет
    idle = get_settings().session_idle_minutes
    async with factory() as db:
        await db.execute(update(Session).values(last_seen_at=datetime.now(UTC) - timedelta(minutes=idle + 1)))
        await db.commit()
    assert (await admin.get("/api/jobs/state", headers=bg)).status_code == 401


@pytest.mark.parametrize(("panel_url", "proto", "secure"), [
    ("", "https", True),
    ("", "", False),
    ("https://panel.example.invalid", "", True),
    ("http://127.0.0.1:18140", "https", False),
])
async def test_cookie_secure_flag(app, monkeypatch, panel_url, proto, secure):
    monkeypatch.setattr(get_settings(), "panel_url", panel_url)
    async with make_client(app) as c:
        r = await c.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD},
                         headers={"x-forwarded-proto": proto} if proto else {})
    assert r.status_code == 200, r.text
    cookie = r.headers["set-cookie"].lower()
    assert ("; secure" in cookie) is secure, cookie


async def test_emergency_admin_reset_is_audited(app, factory, monkeypatch):
    monkeypatch.setattr(get_settings(), "admin_password_reset", True)
    await ensure_admin(factory, get_settings())
    assert await _count(factory, "admin_reset") == 1


# ---------------------------------------------------------------- поиск
async def test_vuln_search_treats_wildcards_literally(app, admin, factory):
    async with factory() as db:
        db.add_all([Vuln(id="CVE-2099-9001", title="100% CPU in examplesoft", description="", severity="HIGH",
                         state="PUBLISHED"),
                    Vuln(id="CVE-2099-9002", title="Other bug", description="plain text", severity="LOW",
                         state="PUBLISHED")])
        await db.commit()
    ids = lambda r: sorted(v["id"] for v in r.json())  # noqa: E731
    assert ids(await admin.get("/api/vulns", params={"q": "%"})) == ["CVE-2099-9001"]
    assert ids(await admin.get("/api/vulns", params={"q": "_"})) == []
    assert ids(await admin.get("/api/vulns", params={"q": "plain"})) == ["CVE-2099-9002"]
    assert (await admin.get("/api/vulns", params={"q": "a\x00b"})).status_code == 200
    assert (await admin.get("/api/findings", params={"q": "%"})).status_code == 200


async def test_statement_timeout_is_recognized(factory):
    from app.api.vulns import _query_canceled

    async with factory() as db:
        await db.execute(text("SET LOCAL statement_timeout = '10ms'"))
        with pytest.raises(DBAPIError) as err:
            await db.execute(text("SELECT pg_sleep(1)"))
        await db.rollback()
    assert _query_canceled(err.value)


# ---------------------------------------------------------------- база
async def test_trigger_search_path_has_pg_temp_last(app, factory):
    async with factory() as db:
        cfg = await db.scalar(text("SELECT array_to_string(proconfig, ';') FROM pg_proc "
                                   "WHERE proname = 'kaskan_data_changed'"))
    assert cfg == "search_path=pg_catalog, public, pg_temp"
