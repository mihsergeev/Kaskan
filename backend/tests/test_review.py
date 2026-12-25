"""Регрессии по security-ревью этапа 10."""

import csv
import io

import httpx
import pytest
from sqlalchemy import select, update

from app import secretbox
from app.models import ApiToken, ClusterAccess, HostConnection, User
from app.notify import senders, watch
from app.reports.export import to_csv
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client
from tests.test_collector import _connection
from tests.test_k8s import API, ca_pem, jwt

PW_OPERATOR = "Operator-pass-000123"


async def test_target_change_drops_cluster_token_and_connections(app, admin, factory):
    """Оператор не может увести токен кластера, сменив адрес актива на свой сервер."""
    c = await make_asset(admin, kind="cluster", target=API)
    await elevate(admin)
    r = await admin.put(f"/api/assets/{c['id']}/cluster-access", json={"token": jwt(), "ca_pem": ca_pem()})
    assert r.status_code == 200
    h = await make_asset(admin, target="192.0.2.31")
    conn = await _connection(admin, h["id"], "ssh")

    await admin.post("/api/users", json={"username": "oper", "role": "operator", "password": PW_OPERATOR})
    async with make_client(app) as op:
        await login(op, "oper", PW_OPERATOR)
        r = await op.patch(f"/api/assets/{c['id']}", json={"target": "https://198.51.100.9:6443"})
        assert r.status_code == 200, r.text
        r = await op.patch(f"/api/assets/{h['id']}", json={"target": "192.0.2.32"})
        assert r.status_code == 200, r.text
        # имя и теги меняются без последствий для доступа
        assert (await op.patch(f"/api/assets/{h['id']}", json={"name": "renamed"})).status_code == 200
    assert (await admin.get(f"/api/assets/{c['id']}/cluster-access")).json()["configured"] is False
    async with factory() as db:
        assert await db.get(ClusterAccess, c["id"]) is None
        row = await db.get(HostConnection, conn["connection"]["id"])
        assert row.status == "revoked" and row.enroll_token_hash is None


async def test_ci_token_follows_role_and_password(app, admin, factory):
    await elevate(admin)
    await admin.post("/api/users", json={"username": "oper", "role": "operator", "password": PW_OPERATOR})
    async with make_client(app) as op:
        await login(op, "oper", PW_OPERATOR)
        await elevate(op, PW_OPERATOR)
        tok = (await op.post("/api/tokens", json={"name": "ci", "scopes": ["ci"]})).json()["token"]
    hdr = {"authorization": f"Bearer {tok}"}
    async with make_client(app) as c:
        r = await c.post("/api/ci/sbom?project=a", content=b"{}", headers=hdr)
        assert r.status_code not in (401, 403), r.text  # права есть, отказ только по содержимому
        # роль понизили в обход API (токен уцелел): ci-токен зрителя не отправляет SBOM
        async with factory() as db:
            await db.execute(update(User).where(User.username == "oper").values(role="viewer"))
            await db.commit()
        assert (await c.post("/api/ci/sbom?project=a", content=b"{}", headers=hdr)).status_code == 403
    # сброс пароля админом отзывает токены пользователя
    async with factory() as db:
        uid = (await db.scalar(select(User.id).where(User.username == "oper")))
        assert await db.scalar(select(ApiToken.id).where(ApiToken.user_id == uid)) is not None
    await elevate(admin)
    r = await admin.post(f"/api/users/{uid}/password", json={"password": "New-operator-pass-77"})
    assert r.status_code == 204
    async with factory() as db:
        assert await db.scalar(select(ApiToken.id).where(ApiToken.user_id == uid)) is None


async def test_role_change_revokes_tokens(app, admin, factory):
    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        await elevate(v, PW_VIEWER)
        tok = (await v.post("/api/tokens", json={"name": "r", "scopes": ["read"]})).json()["token"]
        assert (await v.get("/api/findings", headers={"authorization": f"Bearer {tok}"})).status_code == 200
    async with factory() as db:
        uid = await db.scalar(select(User.id).where(User.username == "view"))
    await elevate(admin)
    assert (await admin.patch(f"/api/users/{uid}", json={"role": "operator"})).status_code == 200
    async with make_client(app) as c:
        assert (await c.get("/api/findings", headers={"authorization": f"Bearer {tok}"})).status_code == 401


def test_csv_quotes_every_field():
    """Excel с русской локалью делит по ";": без кавычек x;=HYPERLINK(...) стал бы формулой."""
    from app.reports.export import FIELDS
    value = 'x;=HYPERLINK("http://198.51.100.7")'
    body = to_csv([{k: (value if k == "title" else "v") for k in FIELDS}]).lstrip("﻿")
    lines = body.splitlines()
    assert all(line.startswith('"') and line.endswith('"') for line in lines)
    # разбор по ";" без учета кавычек (как Excel) не дает ячейки, начинающейся с формулы
    assert not any(cell.lstrip(' "').startswith(("=", "+", "-", "@")) for cell in lines[1].split(";")[1:])
    assert next(csv.reader(io.StringIO(lines[1])))[FIELDS.index("title")] == "x;'=HYPERLINK(\"http://198.51.100.7\")"
    from app.reports.export import safe_cell
    assert safe_cell("a; \"+cmd") == "a; \"'+cmd" and safe_cell("ok;text") == "ok;text"
    # перевод строки и табуляция внутри значения - тоже начало новой ячейки, если кавычки CSV не соблюдаются
    assert safe_cell("text\n=HYPERLINK(\"https://example.invalid\")") == "text\n'=HYPERLINK(\"https://example.invalid\")"
    assert safe_cell("a\r\n  @SUM(1)") == "a\r\n  '@SUM(1)" and safe_cell("a\t+1") == "a\t'+1"
    assert safe_cell("line 1\nline 2") == "line 1\nline 2"


async def test_webhook_pins_resolved_address(monkeypatch):
    seen = {}

    async def fake_getaddrinfo(host, port, **kw):
        seen["resolved"] = host
        return [(2, 1, 6, "", ("192.0.2.77", port))]

    import asyncio
    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)

    def handler(req):
        seen["url"], seen["host"] = str(req.url), req.headers["host"]
        seen["sni"] = req.extensions.get("sni_hostname")
        return httpx.Response(204)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        await senders.webhook(http, {"url": "https://hooks.example.invalid/T0/secret-path?x=1", "secret": ""},
                              {"type": "test"})
        # соединение - на проверенный адрес, имя - в Host и SNI
        assert seen["url"] == "https://192.0.2.77/T0/secret-path?x=1"
        assert seen["host"] == "hooks.example.invalid" and seen["sni"] == "hooks.example.invalid"
        # имена сервисов docker (db, backend) и служебные адреса - нельзя
        for url in ("http://db:5432/x", "http://backend:8000/api"):
            with pytest.raises(senders.SendError, match="full domain"):
                await senders.webhook(http, {"url": url, "secret": ""}, {"type": "test"})
    with pytest.raises(senders.SendError):
        await senders.check_address("169.254.169.254", 25, "smtp")


def test_webhook_url_is_secret():
    cfg = secretbox.seal_channel("webhook", senders.validate(
        "webhook", {"url": "https://hooks.example.invalid/services/T0/B1/secretpart", "secret": "s"}))
    assert secretbox.is_sealed(cfg["url"]) and "secretpart" not in str(cfg)
    assert senders.public_config("webhook", cfg) == {"url": "https://hooks.example.invalid", "secret_set": True}
    plain = secretbox.unseal_channel("webhook", cfg)
    assert plain["url"].endswith("/secretpart")
    # старая запись без endpoint получает его при шифровании
    old = secretbox.seal_channel("webhook", {"url": "https://h.example.invalid/k/123", "secret": ""})
    assert old["endpoint"] == "https://h.example.invalid"


async def test_rdap_redirect_only_to_public_https(monkeypatch):
    async def fake_getaddrinfo(host, port, **kw):
        return [(2, 1, 6, "", ({"rdap.example.invalid": "192.0.2.5", "inner.example.invalid": "10.0.0.5"}
                               .get(host, "8.8.8.8"), port))]

    import asyncio
    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)

    def handler(req):
        if req.url.host == "rdap.org" and req.url.path.endswith("/a.example"):
            return httpx.Response(302, headers={"location": "https://inner.example.invalid/domain/a.example"})
        if req.url.host == "rdap.org" and req.url.path.endswith("/b.example"):
            return httpx.Response(302, headers={"location": "http://reg.example.invalid/domain/b.example"})
        if req.url.host == "rdap.org":
            return httpx.Response(302, headers={"location": "https://reg.example.invalid/domain/c.example"})
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        for d in ("a.example", "b.example"):
            with pytest.raises(ValueError, match="disallowed"):
                await watch.rdap_get(http, "https://rdap.org/domain/" + d)
        r = await watch.rdap_get(http, "https://rdap.org/domain/c.example")
        assert r.status_code == 200
