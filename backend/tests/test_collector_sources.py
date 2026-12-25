"""Автосписок адресов коллектора (KASKAN_COLLECTOR_IPS=auto).

Когда панель закрыта списком адресов, прокси пропускает пути коллектора всем,
а бэкенд пускает регистрацию, отчеты и опрос агента только с адресов,
записанных в подключении. Отказ запоминается, админ разрешает адрес из окна.
"""

import pytest

from app.collector import service
from app.config import get_settings
from tests.conftest import elevate, make_asset, make_client

PANEL = "https://kaskan.example.invalid"
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGthc2thbi1zeW50aGV0aWMtdGVzdC1rZXktMDAwMDAx"


@pytest.fixture
def auto(monkeypatch):
    monkeypatch.setattr(get_settings(), "collector_ips", "auto")
    # адрес сервера берется из X-Forwarded-For одного своего прокси, как за nginx фронта
    monkeypatch.setattr(get_settings(), "trusted_proxy_hops", 1)


async def _connection(admin, asset_id, mode="once", **extra):
    await elevate(admin)
    r = await admin.post(f"/api/assets/{asset_id}/connections", json={"mode": mode, "panel_url": PANEL, **extra})
    assert r.status_code == 201, r.text
    return r.json()


async def _hello(app, token, ip):
    async with make_client(app) as c:
        return await c.post("/api/collector/hello", headers={"authorization": f"Bearer {token}", "x-forwarded-for": ip})


async def _state(admin, asset_id):
    return (await admin.get(f"/api/assets/{asset_id}/connections")).json()[0]


async def test_default_source_is_the_server_address(app, admin, auto):
    a = await make_asset(admin, target="198.51.100.20")
    created = await _connection(admin, a["id"])
    assert created["connection"]["source_ips"] == "198.51.100.20"
    info = (await admin.get("/api/collector/info")).json()
    assert info["ip_check"] is True

    r = await _hello(app, created["token"], "198.51.100.99")
    assert r.status_code == 403
    assert r.json()["detail"] == {"code": "ip_denied", "reason": "198.51.100.99"}
    # отказ виден в подключении: окно покажет адрес и предложит его разрешить
    assert (await _state(admin, a["id"]))["last_error"] == "ip_denied:198.51.100.99"

    r = await _hello(app, created["token"], "198.51.100.20")
    assert r.status_code == 200 and r.json() == {"ok": True, "mode": "once"}
    state = await _state(admin, a["id"])
    assert state["last_error"] == "" and state["remote_ip"] == "198.51.100.20"


async def test_admin_allows_the_denied_address(app, admin, auto):
    a = await make_asset(admin, target="198.51.100.21")
    created = await _connection(admin, a["id"], "ssh")
    token, conn_id = created["token"], created["connection"]["id"]
    async with make_client(app) as c:
        body = {"mode": "ssh", "hostname": "web-1", "host_keys": [HOST_KEY]}
        headers = {"authorization": f"Bearer {token}", "x-forwarded-for": "203.0.113.50"}
        r = await c.post("/api/collector/enroll", headers=headers, json=body)
        assert r.status_code == 403 and r.json()["detail"]["code"] == "ip_denied"
        # отказ по адресу не тратит токен установки
        r = await admin.put(f"/api/connections/{conn_id}/sources", json={"source_ips": "198.51.100.21, 203.0.113.50"})
        assert r.status_code == 200, r.text
        assert r.json()["source_ips"] == "198.51.100.21, 203.0.113.50" and r.json()["last_error"] == ""
        r = await c.post("/api/collector/enroll", headers=headers, json=body)
        assert r.status_code == 200, r.text
    audit = [e["action"] for e in (await admin.get("/api/audit")).json()]
    assert "connection_sources" in audit


async def test_explicit_sources_and_static_list(app, admin, auto, monkeypatch):
    a = await make_asset(admin, target="198.51.100.22")
    created = await _connection(admin, a["id"], source_ips="203.0.113.0/24")
    assert created["connection"]["source_ips"] == "203.0.113.0/24"
    assert (await _hello(app, created["token"], "203.0.113.77")).status_code == 200
    # адрес объекта не добавляется сам, если адреса указаны явно
    assert (await _hello(app, created["token"], "198.51.100.22")).status_code == 403
    monkeypatch.setattr(get_settings(), "agent_allow_ips", "198.51.100.0/24")
    assert (await _hello(app, created["token"], "198.51.100.22")).status_code == 200


async def test_any_mode_keeps_old_behaviour(app, admin):
    a = await make_asset(admin, target="198.51.100.23")
    created = await _connection(admin, a["id"])
    assert (await admin.get("/api/collector/info")).json()["ip_check"] is False
    assert (await _hello(app, created["token"], "203.0.113.9")).status_code == 200


async def test_hello_needs_a_valid_token(app, auto):
    r = await _hello(app, "kse_" + "x" * 40, "198.51.100.20")
    assert r.status_code == 401


async def test_bad_sources_are_refused(app, admin):
    a = await make_asset(admin, target="198.51.100.24")
    for bad in ("10.0.0.0/8", "not-an-ip", ", ".join(f"192.0.2.{i}" for i in range(20))):
        r = await admin.post(f"/api/assets/{a['id']}/connections",
                             json={"mode": "once", "panel_url": PANEL, "source_ips": bad})
        assert r.status_code == 400 and r.json()["detail"] == "bad_sources", bad


def test_source_allowed_handles_mapped_and_garbage():
    class C:
        source_ips = "198.51.100.0/24, junk"

    assert service.source_allowed(C(), "::ffff:198.51.100.7", "", "auto")
    assert not service.source_allowed(C(), "not-an-ip", "", "auto")
    assert service.source_allowed(C(), "203.0.113.1", "", "any")
    assert service.normalize_sources("198.51.100.7/32 198.51.100.7, 2001:db8::/48") == "198.51.100.7, 2001:db8::/48"
