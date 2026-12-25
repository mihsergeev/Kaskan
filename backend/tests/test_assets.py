import asyncio

from app import verify

from .conftest import add_rule, elevate, login, make_asset, make_client

PW = "Viewer-pass-0001"


async def test_asset_crud_and_normalization(admin):
    a = await make_asset(admin, "site", "Example.COM/path", name="Сайт")
    # объект админа: активные проверки разрешены сразу
    assert a["target"] == "https://example.com" and a["scope_hint"] == "approved"
    assert a["scan_approved"] is True and a["scan_approved_by"] == "admin" and a["allow_internal"] is False
    r = await admin.post("/api/assets", json={"name": "dup", "kind": "site", "target": "https://example.com/"})
    assert r.status_code == 409 and r.json()["detail"] == "asset_exists"
    assert r.headers["X-Kaskan-Existing-Asset-Id"] == str(a["id"])
    r = await admin.post("/api/assets", json={"name": "x", "kind": "site", "target": "ftp://example.com"})
    assert r.status_code == 422 and r.json()["detail"] == {"code": "bad_target", "reason": "bad_scheme"}

    r = await admin.patch(f"/api/assets/{a['id']}", json={"criticality": "critical", "tags": ["prod", "web", "prod"]})
    assert r.json()["criticality"] == "critical" and r.json()["tags"] == ["prod", "web"]
    assert (await admin.get("/api/assets?tag=prod")).json()[0]["id"] == a["id"]
    assert (await admin.get("/api/assets?q=EXAMPLE")).json()[0]["id"] == a["id"]
    assert (await admin.get("/api/assets?kind=host")).json() == []
    assert (await admin.delete(f"/api/assets/{a['id']}")).status_code == 204
    assert (await admin.get(f"/api/assets/{a['id']}")).status_code == 404


async def test_concurrent_asset_create_conflict_points_to_winner(admin):
    await elevate(admin)  # объект админа одобряется сразу - с подтверждением пароля
    responses = await asyncio.gather(
        admin.post("/api/assets", json={"name": "First", "kind": "site", "target": "example.invalid/path"}),
        admin.post("/api/assets", json={"name": "Second", "kind": "site", "target": "https://EXAMPLE.INVALID"}),
    )
    created, duplicate = sorted(responses, key=lambda response: response.status_code)
    assert created.status_code == 201
    assert duplicate.status_code == 409 and duplicate.json()["detail"] == "asset_exists"
    asset = created.json()
    assert duplicate.headers["X-Kaskan-Existing-Asset-Id"] == str(asset["id"])
    assert (await admin.get(f"/api/assets/{asset['id']}")).json() == asset


async def test_groups(admin):
    g = (await admin.post("/api/groups", json={"name": "Прод"})).json()
    assert (await admin.post("/api/groups", json={"name": "Прод"})).status_code == 409
    a = await make_asset(admin, group_id=g["id"])
    groups = (await admin.get("/api/groups")).json()
    assert groups[0]["asset_count"] == 1
    assert (await admin.get(f"/api/assets?group_id={g['id']}")).json()[0]["id"] == a["id"]
    r = await admin.patch(f"/api/assets/{a['id']}", json={"clear_group": True})
    assert r.json()["group_id"] is None
    assert (await admin.post("/api/assets", json={"name": "x", "kind": "host", "target": "192.0.2.11",
                                                  "group_id": 999})).status_code == 404
    assert (await admin.delete(f"/api/groups/{g['id']}")).status_code == 204


async def test_viewer_is_read_only(app, admin):
    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW})
    a = await make_asset(admin)
    async with make_client(app) as v:
        await login(v, "view", PW)
        assert (await v.get("/api/assets")).status_code == 200
        r = await v.post("/api/assets", json={"name": "x", "kind": "host", "target": "192.0.2.12"})
        assert r.status_code == 403
        assert (await v.patch(f"/api/assets/{a['id']}", json={"name": "y"})).status_code == 403
        assert (await v.post(f"/api/assets/{a['id']}/jobs", json={"profile": "passive"})).status_code == 403
        assert (await v.post("/api/scope-rules", json={"kind": "cidr", "value": "10.0.0.0/24"})).status_code == 403
        assert (await v.post("/api/jobs/stop-all")).status_code == 403


async def test_scope_rules_admin(admin):
    # правило области расширяет, что можно сканировать: нужен повторный пароль
    await elevate(admin)
    r = await admin.post("/api/scope-rules", json={"kind": "cidr", "value": "10.20.40.0/24"})
    assert r.status_code == 201, r.text
    rule = await add_rule(admin, "cidr", "10.20.30.9/24")
    assert rule["value"] == "10.20.30.0/24"
    r = await admin.post("/api/scope-rules", json={"kind": "cidr", "value": "127.0.0.0/8"})
    assert r.status_code == 422 and r.json()["detail"]["reason"] == "forbidden_network"
    assert (await admin.post("/api/scope-rules", json={"kind": "cidr", "value": "10.20.30.0/24"})).status_code == 409
    a = await make_asset(admin, "host", "10.20.30.120")
    # одобрен админом, а внутренний адрес разрешает ручное правило
    assert a["scope_hint"] == "approved" and a["allow_internal"] is False and a["internal"] is True
    assert (await admin.delete(f"/api/scope-rules/{rule['id']}")).status_code == 204
    assert (await admin.get(f"/api/assets/{a['id']}")).json()["scope_hint"] == "none"
    await admin.delete(f"/api/assets/{a['id']}/scan-approval")
    await add_rule(admin, "cidr", "10.20.30.0/24")
    assert (await admin.get(f"/api/assets/{a['id']}")).json()["scope_hint"] == "rule"


async def test_scope_check_explains_and_gives_verification(admin, fake_dns):
    fake_dns["example.com"] = ["8.8.8.8"]
    a = await make_asset(admin, "site", "example.com")
    assert (await admin.get(f"/api/assets/{a['id']}/scope")).json()["ips"] == ["8.8.8.8"]
    await admin.delete(f"/api/assets/{a['id']}/scan-approval")
    r = (await admin.get(f"/api/assets/{a['id']}/scope")).json()
    assert r["allowed"] is False and r["reason"] == "not_approved"
    assert r["verify"]["dns_name"] == "example.com"
    assert r["verify"]["dns_value"].startswith("kaskan-verify=")
    assert r["verify"]["http_urls"] == ["https://example.com/.well-known/kaskan-verify.txt"]
    assert (await admin.get(f"/api/assets/{a['id']}/scope?profile=passive")).json()["allowed"] is True


async def test_verify_dns_and_http(admin, monkeypatch, fake_dns):
    fake_dns["example.com"] = ["8.8.8.8"]
    a = await make_asset(admin, "site", "example.com")
    # подтверждение владения - отдельный путь к активным проверкам, без разрешения админа
    await admin.delete(f"/api/assets/{a['id']}/scan-approval")
    token = (await admin.get(f"/api/assets/{a['id']}/scope")).json()["verify"]["token"]

    async def no_txt(name):
        return ["v=spf1 -all"]

    monkeypatch.setattr(verify, "txt_records", no_txt)
    r = await admin.post(f"/api/assets/{a['id']}/verify", json={"method": "dns"})
    assert r.status_code == 400 and r.json()["detail"] == {"code": "verify_failed", "reason": "token_not_found"}

    async def txt(name):
        return [f"kaskan-verify={token}"] if name == "_kaskan-verify.example.com" else []

    monkeypatch.setattr(verify, "txt_records", txt)
    r = await admin.post(f"/api/assets/{a['id']}/verify", json={"method": "dns"})
    assert r.status_code == 200 and r.json()["verified_method"] == "dns" and r.json()["scope_hint"] == "verified"
    assert (await admin.get(f"/api/assets/{a['id']}/scope")).json()["allowed"] is True

    # смена цели сбрасывает подтверждение и выдает новый токен; админ, сменивший цель, разрешает ее
    r = await admin.patch(f"/api/assets/{a['id']}", json={"target": "www.example.com"})
    assert r.json()["verified_method"] == "" and r.json()["scope_hint"] == "approved"
    assert (await admin.get(f"/api/assets/{a['id']}/scope")).json()["verify"]["token"] != token


async def test_verify_http_refuses_private_and_checks_body(admin, monkeypatch, fake_dns):
    fake_dns["intra.example.com"] = ["10.0.0.5"]
    a = await make_asset(admin, "site", "intra.example.com")
    r = await admin.post(f"/api/assets/{a['id']}/verify", json={"method": "http"})
    assert r.json()["detail"] == {"code": "verify_failed", "reason": "private_use_scope"}

    fake_dns["example.com"] = ["8.8.8.8"]
    b = await make_asset(admin, "site", "example.com")
    token = (await admin.get(f"/api/assets/{b['id']}/scope")).json()["verify"]["token"]
    seen = []

    async def fetch(url, ip=None):
        seen.append(url)
        return f"  {token}\n"

    monkeypatch.setattr(verify, "fetch_well_known", fetch)
    r = await admin.post(f"/api/assets/{b['id']}/verify", json={"method": "http"})
    assert r.status_code == 200 and r.json()["verified_method"] == "http"
    assert seen == ["https://example.com/.well-known/kaskan-verify.txt"]

    n = await make_asset(admin, "network", "192.0.2.0/24")
    r = await admin.post(f"/api/assets/{n['id']}/verify", json={"method": "dns"})
    assert r.json()["detail"]["reason"] == "network_use_scope"
