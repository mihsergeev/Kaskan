import re
import time
from datetime import timedelta

from sqlalchemy import select, update

from app import buildinfo, ratelimit, totp
from app.models import AuditLog, Session
from app.sessions import COOKIE_NAME, utcnow

from .conftest import ADMIN_PASSWORD, ADMIN_USER, elevate, login, make_client


async def test_health(client):
    r = await client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["db"] == "ok" and body["version"]
    # номер сборки: в health и в заголовке любого ответа API, один и тот же
    assert re.fullmatch(r"[0-9a-f]{12}", body["build"])
    assert r.headers["x-kaskan-build"] == body["build"]
    assert (await client.get("/api/auth/me")).headers["x-kaskan-build"] == body["build"]


def test_build_id_follows_code_not_line_endings(tmp_path):
    (tmp_path / "app" / "__pycache__").mkdir(parents=True)
    (tmp_path / "app" / "main.py").write_bytes(b"x = 1\n")
    (tmp_path / "requirements.lock").write_bytes(b"a==1\n")
    first = buildinfo.compute(tmp_path)
    # байткод и переводы строк не меняют номер, правка кода и зависимостей - меняет
    (tmp_path / "app" / "__pycache__" / "main.cpython-314.pyc").write_bytes(b"\x00")
    (tmp_path / "app" / "main.py").write_bytes(b"x = 1\r\n")
    assert buildinfo.compute(tmp_path) == first and len(first) == buildinfo.LENGTH
    (tmp_path / "app" / "main.py").write_bytes(b"x = 2\n")
    second = buildinfo.compute(tmp_path)
    (tmp_path / "requirements.lock").write_bytes(b"a==2\n")
    assert len({first, second, buildinfo.compute(tmp_path)}) == 3


async def test_login_sets_strict_httponly_cookie(client):
    r = await login(client)
    assert r.status_code == 200
    assert r.json()["username"] == ADMIN_USER and r.json()["role"] == "admin"
    cookie = r.headers["set-cookie"].lower()
    assert f"{COOKIE_NAME}=" in cookie
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/api" in cookie
    assert "no-store" in r.headers["cache-control"]
    me = await client.get("/api/auth/me")
    assert me.status_code == 200 and me.json()["username"] == ADMIN_USER


async def test_wrong_password_and_unknown_user_look_the_same(client):
    a = await login(client, password="wrong-password-1")
    b = await login(client, username="nobody", password="wrong-password-1")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json() == {"detail": "invalid_credentials"}
    assert (await client.get("/api/auth/me")).status_code == 401


async def test_mutating_request_without_csrf_header_is_refused(app):
    import httpx

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.post("/api/auth/login", json={"username": ADMIN_USER, "password": ADMIN_PASSWORD})
        assert r.status_code == 403 and r.json()["detail"] == "csrf"
        assert (await c.get("/api/health")).status_code == 200


async def test_bruteforce_lockout_blocks_even_correct_password(client, factory):
    for _ in range(ratelimit.MAX_FAILURES):
        assert (await login(client, password="wrong-password-1")).status_code == 401
    r = await login(client)
    assert r.status_code == 429 and r.json()["detail"] == "rate_limited"
    async with factory() as db:
        actions = set((await db.scalars(select(AuditLog.action))).all())
    assert {"login_fail", "login_lockout", "login_blocked"} <= actions


async def test_logout_revokes_session_on_server(app, admin):
    stolen = admin.cookies.get(COOKIE_NAME)
    assert (await admin.post("/api/auth/logout")).status_code == 204
    async with make_client(app) as other:
        other.cookies.set(COOKIE_NAME, stolen, domain="test", path="/api")
        assert (await other.get("/api/auth/me")).status_code == 401


async def test_idle_session_expires(admin, factory):
    async with factory() as db:
        await db.execute(update(Session).values(last_seen_at=utcnow() - timedelta(days=1)))
        await db.commit()
    assert (await admin.get("/api/auth/me")).status_code == 401
    async with factory() as db:
        assert (await db.scalars(select(Session))).all() == []


async def test_password_change_keeps_current_and_revokes_others(app, admin):
    async with make_client(app) as second:
        assert (await login(second)).status_code == 200
        bad = await admin.post("/api/auth/password",
                               json={"current_password": "nope-nope-1", "new_password": "New-password-0002"})
        assert bad.status_code == 400 and bad.json()["detail"] == "wrong_password"
        ok = await admin.post("/api/auth/password",
                              json={"current_password": ADMIN_PASSWORD, "new_password": "New-password-0002"})
        assert ok.status_code == 204
        assert (await admin.get("/api/auth/me")).status_code == 200
        assert (await second.get("/api/auth/me")).status_code == 401
        assert (await login(second)).status_code == 401
        assert (await login(second, password="New-password-0002")).status_code == 200


async def test_sessions_list_and_revoke_others(app, admin):
    async with make_client(app) as second:
        await login(second)
        rows = (await admin.get("/api/auth/sessions")).json()
        assert len(rows) == 2 and sum(r["current"] for r in rows) == 1
        assert (await admin.post("/api/auth/sessions/revoke-others")).status_code == 204
        assert (await second.get("/api/auth/me")).status_code == 401
        assert len((await admin.get("/api/auth/sessions")).json()) == 1


async def test_two_factor_flow_with_replay_protection(app, admin):
    # без повторного подтверждения 2FA не настраивается
    r = await admin.post("/api/auth/2fa/setup")
    assert r.status_code == 403 and r.json()["detail"] == "elevation_required"
    await elevate(admin)
    setup = await admin.post("/api/auth/2fa/setup")
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/Kaskan")

    assert (await admin.post("/api/auth/2fa/enable", json={"otp": "000000"})).status_code in (400,)
    enable_code = totp.code_at(secret, time.time())
    r = await admin.post("/api/auth/2fa/enable", json={"otp": enable_code})
    assert r.status_code == 200 and r.json()["totp_enabled"] is True

    async with make_client(app) as c:
        r = await login(c)
        assert r.status_code == 401 and r.json()["detail"] == "2fa_required"
        # уже использованный код не принимается повторно
        r = await login(c, otp=enable_code)
        assert r.status_code == 401 and r.json()["detail"] == "2fa_invalid"
        login_code = totp.code_at(secret, time.time() + 30)
        assert (await login(c, otp=login_code)).status_code == 200
        async with make_client(app) as d:
            r = await login(d, otp=login_code)
            assert r.status_code == 401 and r.json()["detail"] == "2fa_invalid"


async def test_elevation_requires_otp_when_2fa_enabled(admin):
    await elevate(admin)
    secret = (await admin.post("/api/auth/2fa/setup")).json()["secret"]
    await admin.post("/api/auth/2fa/enable", json={"otp": totp.code_at(secret, time.time())})
    r = await admin.post("/api/auth/elevate", json={"password": ADMIN_PASSWORD})
    assert r.status_code == 400 and r.json()["detail"] == "wrong_code"
    await elevate(admin, otp=totp.code_at(secret, time.time() + 30))
    r = await admin.post("/api/auth/2fa/disable")
    assert r.status_code == 200 and r.json()["totp_enabled"] is False
    assert (await admin.post("/api/auth/2fa/disable")).json()["detail"] == "2fa_not_enabled"


async def test_2fa_disable_requires_elevation(admin, factory):
    await elevate(admin)
    secret = (await admin.post("/api/auth/2fa/setup")).json()["secret"]
    await admin.post("/api/auth/2fa/enable", json={"otp": totp.code_at(secret, time.time())})
    async with factory() as db:
        await db.execute(update(Session).values(elevated_until=None))
        await db.commit()
    r = await admin.post("/api/auth/2fa/disable")
    assert r.status_code == 403 and r.json()["detail"] == "elevation_required"


async def test_me_reports_elevation(admin):
    assert (await admin.get("/api/auth/me")).json()["elevated_until"] is None
    await elevate(admin)
    assert (await admin.get("/api/auth/me")).json()["elevated_until"] is not None


async def test_body_size_limit(client):
    r = await client.post("/api/auth/login", content=b"x" * (1024 * 1024 + 1),
                          headers={"content-type": "application/json"})
    assert r.status_code == 413
