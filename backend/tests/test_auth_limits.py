"""Лимит попыток входа и подтверждения паролем под параллельными запросами."""

import asyncio
import time

from sqlalchemy import func, select

from app import ratelimit, totp
from app.models import AuditLog

from .conftest import elevate, login, make_client, next_code

BURST = 3 * ratelimit.MAX_FAILURES


async def test_parallel_login_guesses_are_capped_by_lockout(app):
    # Пачка одновременных запросов: каждый проходил проверку блокировки до того, как первый
    # успевал записать неудачу (argon2 считается в потоке), и перебор получал не 10 попыток
    # на окно, а сколько запросов влезло в пачку.
    async with make_client(app) as c:
        rs = await asyncio.gather(*(login(c, password=f"wrong-password-{i:03}") for i in range(BURST)))
    codes = sorted(r.status_code for r in rs)
    assert codes.count(401) == ratelimit.MAX_FAILURES, codes
    assert codes.count(429) == BURST - ratelimit.MAX_FAILURES, codes


async def test_parallel_elevate_guesses_are_capped_by_lockout(admin):
    rs = await asyncio.gather(*(admin.post("/api/auth/elevate", json={"password": f"wrong-password-{i:03}"})
                                for i in range(BURST)))
    codes = sorted(r.status_code for r in rs)
    assert codes.count(400) == ratelimit.MAX_FAILURES, codes
    assert codes.count(429) == BURST - ratelimit.MAX_FAILURES, codes


async def test_parallel_password_change_guesses_are_capped_by_lockout(admin):
    rs = await asyncio.gather(*(admin.post("/api/auth/password", json={
        "current_password": f"wrong-password-{i:03}", "new_password": "New-admin-pass-0002"})
        for i in range(BURST)))
    codes = sorted(r.status_code for r in rs)
    assert codes.count(400) == ratelimit.MAX_FAILURES, codes
    assert codes.count(429) == BURST - ratelimit.MAX_FAILURES, codes


async def test_correct_password_still_works_after_some_failures(client):
    for _ in range(ratelimit.MAX_FAILURES - 1):
        assert (await login(client, password="wrong-password-1")).status_code == 401
    assert (await login(client)).status_code == 200
    # успешный вход обнуляет счетчик, как и раньше
    for _ in range(ratelimit.MAX_FAILURES - 1):
        assert (await login(client, password="wrong-password-1")).status_code == 401
    assert (await login(client)).status_code == 200


async def test_two_factor_prompt_is_not_counted_as_failure(app, admin):
    await elevate(admin)
    secret = (await admin.post("/api/auth/2fa/setup")).json()["secret"]
    assert (await admin.post("/api/auth/2fa/enable", json={"otp": next_code(secret)})).status_code == 200
    async with make_client(app) as c:
        for _ in range(ratelimit.MAX_FAILURES - 1):
            assert (await login(c, password="wrong-password-1")).status_code == 401
        # верный пароль без кода: интерфейс так узнает, что нужен код; это не неудачная попытка
        r = await login(c)
        assert r.status_code == 401 and r.json()["detail"] == "2fa_required"
        r = await login(c, otp=totp.code_at(secret, time.time() + 30))
        assert r.status_code == 200, r.text


async def test_blocked_logins_do_not_flood_audit_log(client, factory):
    for _ in range(ratelimit.MAX_FAILURES):
        assert (await login(client, password="wrong-password-1")).status_code == 401
    # Заблокированный адрес шлет дальше без ограничений: каждая попытка писала строку в журнал
    # (хранится от года), без входа можно было забить диск и утопить в шуме настоящие события.
    for _ in range(25):
        assert (await login(client, password="wrong-password-1")).status_code == 429
    async with factory() as db:
        blocked = await db.scalar(select(func.count()).select_from(AuditLog)
                                  .where(AuditLog.action == "login_blocked"))
    assert blocked == 1


def test_forgive_leaves_no_empty_entry():
    ratelimit.reset_all()
    ratelimit.forgive("login:192.0.2.1")  # нечего снимать - не ошибка
    ratelimit.record_failure("login:192.0.2.1")
    ratelimit.forgive("login:192.0.2.1")
    # пустая очередь ломала бы вытеснение (_make_room берет последний элемент)
    assert "login:192.0.2.1" not in ratelimit._tables.get("login", {})
    assert not ratelimit.is_locked("login:192.0.2.1")


def test_block_notice_once_per_lockout():
    ratelimit.reset_all()
    assert ratelimit.notice_due("login:192.0.2.2", now=1000.0)
    assert not ratelimit.notice_due("login:192.0.2.2", now=1000.0 + ratelimit.LOCKOUT - 1)
    assert ratelimit.notice_due("login:192.0.2.2", now=1000.0 + ratelimit.LOCKOUT)
    ratelimit.clear("login:192.0.2.2")
    assert ratelimit.notice_due("login:192.0.2.2", now=1000.0 + ratelimit.LOCKOUT + 1)
