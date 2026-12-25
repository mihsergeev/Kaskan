"""Адрес клиента в API: X-Forwarded-For только от своего прокси (nginx фронтенда).

Сосед по сетям бэкенда (сканер в scanapi, feeds, matcher, notifier в db) ходит в uvicorn напрямую. Его
X-Forwarded-For не должен попадать в журнал и ключ лимита входа. Адреса синтетические (RFC 5737).
"""

import httpx
import pytest
from sqlalchemy import select

from app import clientip
from app.config import get_settings
from app.models import AuditLog


@pytest.fixture
def one_proxy(monkeypatch):
    clientip.reset()
    monkeypatch.setattr(get_settings(), "trusted_proxy_hops", 1)
    monkeypatch.setattr(get_settings(), "trusted_proxies", "192.0.2.10")
    yield
    clientip.reset()


async def _failed_login(app, peer: str, xff: str) -> None:
    transport = httpx.ASGITransport(app=app, client=(peer, 40000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test",
                                 headers={"x-kaskan-request": "1", "x-forwarded-for": xff}) as c:
        r = await c.post("/api/auth/login", json={"username": "nobody", "password": "Wrong-password-1"})
    assert r.status_code == 401, r.text


async def _last_fail_ip(factory) -> str:
    async with factory() as db:
        row = await db.scalar(select(AuditLog).where(AuditLog.action == "login_fail").order_by(AuditLog.id.desc()))
    return row.ip


async def test_forwarded_for_only_from_own_proxy(app, factory, one_proxy):
    # nginx фронтенда: адрес клиента - тот, что дописал прокси
    await _failed_login(app, "192.0.2.10", "198.51.100.7")
    assert await _last_fail_ip(factory) == "198.51.100.7"
    # сосед по сети scanapi/db с подделанным заголовком: адрес соединения
    await _failed_login(app, "192.0.2.50", "198.51.100.8")
    assert await _last_fail_ip(factory) == "192.0.2.50"


async def test_neighbour_cannot_rotate_login_limit_key(app, one_proxy):
    """Подмена X-Forwarded-For на каждой попытке не дает соседу новый ключ лимита входа."""
    from app import ratelimit

    for i in range(ratelimit.MAX_FAILURES):
        await _failed_login(app, "192.0.2.50", f"198.51.100.{i + 20}")
    assert ratelimit.is_locked("login:192.0.2.50")
    assert not any(ratelimit.is_locked(f"login:198.51.100.{i + 20}") for i in range(ratelimit.MAX_FAILURES))
