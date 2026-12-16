"""Массовые действия над объектами: POST /api/assets/bulk."""

from tests.conftest import PW_VIEWER, add_rule, elevate, login, make_asset, make_client, scanner_client


async def make_group(client, name, **fields):
    response = await client.post("/api/groups", json={"name": name, **fields})
    assert response.status_code == 201, response.text
    return response.json()


async def bulk(client, ids, action, **extra):
    return await client.post("/api/assets/bulk", json={"ids": ids, "action": action, **extra})


async def group_of(client, asset_id):
    return (await client.get(f"/api/assets/{asset_id}")).json()["group_id"]


async def audit_entries(admin, action):
    return [e for e in (await admin.get("/api/audit", params={"action": action, "limit": 500})).json()]


async def test_bulk_move_to_group_and_ungrouped(admin):
    prod = await make_group(admin, "Prod")
    other = await make_group(admin, "Other")
    a = await make_asset(admin, target="192.0.2.21")
    b = await make_asset(admin, target="192.0.2.22", group_id=other["id"])
    c = await make_asset(admin, target="192.0.2.23", group_id=prod["id"])
    untouched = await make_asset(admin, target="192.0.2.24", group_id=other["id"])

    r = await bulk(admin, [a["id"], b["id"], c["id"]], "move", group_id=prod["id"])
    # c уже был в группе: затронуты только перенесенные
    assert r.status_code == 200 and r.json() == {"affected": 2}
    assert [await group_of(admin, x["id"]) for x in (a, b, c)] == [prod["id"]] * 3
    assert await group_of(admin, untouched["id"]) == other["id"]
    counts = {g["id"]: g["asset_count"] for g in (await admin.get("/api/groups")).json()}
    assert counts == {prod["id"]: 3, other["id"]: 1}

    r = await bulk(admin, [a["id"], c["id"]], "move", group_id=None)
    assert r.status_code == 200 and r.json() == {"affected": 2}
    assert [await group_of(admin, x["id"]) for x in (a, b, c)] == [None, prod["id"], None]
    ungrouped = (await admin.get("/api/assets", params={"ungrouped": True})).json()
    assert {x["id"] for x in ungrouped} == {a["id"], c["id"]}

    r = await bulk(admin, [a["id"]], "move", group_id=999)
    assert r.status_code == 404 and r.json()["detail"] == {"code": "not_found", "reason": "group"}
    assert await group_of(admin, a["id"]) is None


async def test_bulk_delete_cascades_and_stops_scanner(app, admin):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.121")
    b = await make_asset(admin, "host", "10.20.30.122")
    keep = await make_asset(admin, "host", "10.20.30.123")
    r = await admin.post("/api/schedules", json={"asset_id": b["id"], "interval_minutes": 60})
    assert r.status_code == 201, r.text
    job = (await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "discovery", "profile": "standard"})).json()
    async with scanner_client(app) as s:
        assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 200
        r = await bulk(admin, [a["id"], b["id"]], "delete")
        assert r.status_code == 200 and r.json() == {"affected": 2}
        r = await s.post(f"/internal/jobs/{job['id']}/progress", json={"runner": "s1", "progress": 5})
        assert r.json() == {"cancel": True}
    for x in (a, b):
        assert (await admin.get(f"/api/assets/{x['id']}")).status_code == 404
    assert (await admin.get(f"/api/schedules?asset_id={b['id']}")).json() == []
    assert (await admin.get(f"/api/jobs/{job['id']}")).status_code == 404
    assert (await admin.get(f"/api/assets/{keep['id']}")).status_code == 200


async def test_bulk_missing_id_rejects_whole_request(admin):
    group = await make_group(admin, "Prod")
    a = await make_asset(admin, target="192.0.2.31")
    b = await make_asset(admin, target="192.0.2.32")
    for action, extra in (("delete", {}), ("move", {"group_id": group["id"]})):
        r = await bulk(admin, [a["id"], 999999, b["id"], 999998], action, **extra)
        assert r.status_code == 404, r.text
        assert r.json()["detail"] == {"code": "not_found", "reason": "assets", "ids": [999998, 999999]}
    # ничего не удалено и не перенесено, в журнале пусто
    assert [await group_of(admin, x["id"]) for x in (a, b)] == [None, None]
    assert await audit_entries(admin, "asset_delete") == []
    assert await audit_entries(admin, "asset_update") == []


async def test_bulk_validation_and_limit(admin):
    a = await make_asset(admin, target="192.0.2.41")
    assert (await bulk(admin, [], "delete")).status_code == 422
    assert (await bulk(admin, list(range(1, 502)), "delete")).status_code == 422
    # 500 - еще в пределах лимита: дальше проверка существования
    r = await bulk(admin, list(range(10_000, 10_500)), "delete")
    assert r.status_code == 404 and len(r.json()["detail"]["ids"]) == 500
    assert (await bulk(admin, [a["id"], a["id"]], "delete")).status_code == 422
    assert (await bulk(admin, [0], "delete")).status_code == 422
    assert (await bulk(admin, [2**31], "delete")).status_code == 422
    assert (await bulk(admin, [a["id"]], "rename")).status_code == 422
    # перенос без group_id не должен молча увести объекты в «Без группы»
    assert (await bulk(admin, [a["id"]], "move")).status_code == 422
    assert (await bulk(admin, [a["id"]], "delete", group_id=1)).status_code == 422
    assert (await admin.get(f"/api/assets/{a['id']}")).status_code == 200


async def test_bulk_viewer_denied_operator_allowed(app, admin):
    await elevate(admin)
    for username, role in (("bulk-viewer", "viewer"), ("bulk-operator", "operator")):
        r = await admin.post("/api/users", json={"username": username, "role": role, "password": PW_VIEWER})
        assert r.status_code == 201, r.text
    group = await make_group(admin, "Prod")
    a = await make_asset(admin, target="192.0.2.51")
    b = await make_asset(admin, target="192.0.2.52")
    async with make_client(app) as viewer:
        assert (await login(viewer, "bulk-viewer", PW_VIEWER)).status_code == 200
        assert (await bulk(viewer, [a["id"]], "move", group_id=group["id"])).status_code == 403
        assert (await bulk(viewer, [a["id"], b["id"]], "delete")).status_code == 403
    assert await group_of(admin, a["id"]) is None
    assert (await admin.get(f"/api/assets/{b['id']}")).status_code == 200
    async with make_client(app) as operator:
        assert (await login(operator, "bulk-operator", PW_VIEWER)).status_code == 200
        r = await bulk(operator, [a["id"], b["id"]], "move", group_id=group["id"])
        assert r.status_code == 200 and r.json() == {"affected": 2}
        r = await bulk(operator, [a["id"], b["id"]], "delete")
        assert r.status_code == 200 and r.json() == {"affected": 2}


async def test_bulk_audit_per_asset(admin):
    group = await make_group(admin, "Prod")
    a = await make_asset(admin, target="192.0.2.61")
    b = await make_asset(admin, "site", "example.invalid")
    await bulk(admin, [a["id"], b["id"]], "move", group_id=group["id"])
    moved = await audit_entries(admin, "asset_update")
    assert sorted((e["target"], e["detail"], e["username"]) for e in moved) == [
        ("host:192.0.2.61", "group", "admin"), ("site:https://example.invalid", "group", "admin")]
    await bulk(admin, [a["id"], b["id"]], "delete")
    deleted = await audit_entries(admin, "asset_delete")
    assert sorted(e["target"] for e in deleted) == ["host:192.0.2.61", "site:https://example.invalid"]
