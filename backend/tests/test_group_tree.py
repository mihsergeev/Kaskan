import asyncio

from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client


async def make_group(client, name, **fields):
    response = await client.post("/api/groups", json={"name": name, **fields})
    assert response.status_code == 201, response.text
    return response.json()


async def test_group_tree_filters_assets_and_reports(admin):
    root = await make_group(admin, "Root")
    child = await make_group(admin, "Child", parent_id=root["id"])
    grandchild = await make_group(admin, "Grandchild", parent_id=child["id"])
    other = await make_group(admin, "Other")
    direct = await make_asset(admin, target="192.0.2.11", name="direct-asset", group_id=root["id"])
    nested = await make_asset(admin, target="192.0.2.12", name="nested-asset", group_id=grandchild["id"])
    await make_asset(admin, target="192.0.2.13", name="other-asset", group_id=other["id"])
    ungrouped = await make_asset(admin, target="192.0.2.14", name="ungrouped-asset")

    groups = {g["id"]: g for g in (await admin.get("/api/groups")).json()}
    assert groups[root["id"]]["parent_id"] is None
    assert groups[child["id"]]["parent_id"] == root["id"]
    assert groups[grandchild["id"]]["parent_id"] == child["id"]
    assert [groups[g["id"]]["asset_count"] for g in (root, child, grandchild)] == [1, 0, 1]

    response = await admin.get("/api/assets", params={"group_id": root["id"]})
    assert {asset["id"] for asset in response.json()} == {direct["id"], nested["id"]}
    response = await admin.get("/api/assets", params={"group_id": child["id"], "q": "nested"})
    assert [asset["id"] for asset in response.json()] == [nested["id"]]
    response = await admin.get("/api/assets", params={"group_id": 999})
    assert response.status_code == 200 and response.json() == []
    response = await admin.get("/api/assets", params={"ungrouped": True, "q": "asset"})
    assert response.status_code == 200 and [asset["id"] for asset in response.json()] == [ungrouped["id"]]
    response = await admin.get("/api/assets", params={"ungrouped": True, "group_id": root["id"]})
    assert response.status_code == 422 and response.json()["detail"] == "conflict"

    report = await admin.get("/api/reports/html", params={"scope": "group", "id": root["id"], "lang": "en"})
    assert report.status_code == 200, report.text
    assert "direct-asset" in report.text and "nested-asset" in report.text and "other-asset" not in report.text
    assert "ungrouped-asset" not in report.text


async def test_move_group_preserves_fields_and_rejects_cycles(admin):
    root = await make_group(admin, "Root")
    child = await make_group(admin, "Child", parent_id=root["id"], description="Original description")
    grandchild = await make_group(admin, "Grandchild", parent_id=child["id"])
    await make_asset(admin, group_id=child["id"])

    for invalid_parent in (root["id"], grandchild["id"]):
        response = await admin.patch(f"/api/groups/{root['id']}", json={"parent_id": invalid_parent})
        assert response.status_code == 409 and response.json()["detail"] == "group_cycle"
    response = await admin.patch(f"/api/groups/{root['id']}", json={"parent_id": 999})
    assert response.status_code == 404 and response.json()["detail"] == {"code": "not_found", "reason": "group"}
    response = await admin.post("/api/groups", json={"name": "Missing parent", "parent_id": 999})
    assert response.status_code == 404

    response = await admin.patch(f"/api/groups/{child['id']}", json={"name": "Renamed"})
    assert response.status_code == 200
    assert response.json() == (child | {"name": "Renamed", "asset_count": 1})
    response = await admin.patch(f"/api/groups/{child['id']}", json={"parent_id": None})
    assert response.status_code == 200 and response.json()["parent_id"] is None
    response = await admin.patch(f"/api/groups/{root['id']}", json={"parent_id": grandchild["id"]})
    assert response.status_code == 200 and response.json()["parent_id"] == grandchild["id"]
    groups = {g["id"]: g for g in (await admin.get("/api/groups")).json()}
    assert groups[grandchild["id"]]["parent_id"] == child["id"]


async def test_delete_group_promotes_direct_children_and_assets(admin):
    root = await make_group(admin, "Root")
    child = await make_group(admin, "Child", parent_id=root["id"])
    grandchild = await make_group(admin, "Grandchild", parent_id=child["id"])
    leaf = await make_group(admin, "Leaf", parent_id=grandchild["id"])
    direct = await make_asset(admin, target="192.0.2.11", group_id=child["id"])
    nested = await make_asset(admin, target="192.0.2.12", group_id=grandchild["id"])

    assert (await admin.delete(f"/api/groups/{child['id']}")).status_code == 204
    groups = {g["id"]: g for g in (await admin.get("/api/groups")).json()}
    assert child["id"] not in groups
    assert groups[root["id"]]["asset_count"] == 1
    assert groups[grandchild["id"]]["parent_id"] == root["id"]
    assert groups[leaf["id"]]["parent_id"] == grandchild["id"]
    assets = {asset["id"]: asset for asset in (await admin.get("/api/assets")).json()}
    assert assets[direct["id"]]["group_id"] == root["id"]
    assert assets[nested["id"]]["group_id"] == grandchild["id"]

    assert (await admin.delete(f"/api/groups/{root['id']}")).status_code == 204
    groups = {g["id"]: g for g in (await admin.get("/api/groups")).json()}
    assert groups[grandchild["id"]]["parent_id"] is None
    assert groups[leaf["id"]]["parent_id"] == grandchild["id"]
    assets = {asset["id"]: asset for asset in (await admin.get("/api/assets")).json()}
    assert assets[direct["id"]]["group_id"] is None
    assert assets[nested["id"]]["group_id"] == grandchild["id"]


async def test_concurrent_moves_cannot_create_cycle(admin):
    first = await make_group(admin, "First")
    second = await make_group(admin, "Second")
    responses = await asyncio.gather(
        admin.patch(f"/api/groups/{first['id']}", json={"parent_id": second["id"]}),
        admin.patch(f"/api/groups/{second['id']}", json={"parent_id": first["id"]}),
    )
    assert sorted(r.status_code for r in responses) == [200, 409]
    assert next(r for r in responses if r.status_code == 409).json()["detail"] == "group_cycle"
    groups = {g["id"]: g for g in (await admin.get("/api/groups")).json()}
    assert sum(group["parent_id"] is None for group in groups.values()) == 1


async def test_asset_save_resolves_group_name_and_preserves_omitted_membership(admin):
    asset = await make_asset(admin, group_name="  Production  ")
    root, = (await admin.get("/api/groups")).json()
    assert root["name"] == "Production" and root["parent_id"] is None
    assert asset["group_id"] == root["id"]

    child = await make_group(admin, "Backend", parent_id=root["id"])
    path = f"/api/assets/{asset['id']}"
    moved = await admin.patch(path, json={"group_name": "Backend"})
    assert moved.status_code == 200 and moved.json()["group_id"] == child["id"]
    edited = await admin.patch(path, json={"name": "Renamed"})
    assert edited.status_code == 200 and edited.json()["group_id"] == child["id"]
    cleared = await admin.patch(path, json={"clear_group": True})
    assert cleared.status_code == 200 and cleared.json()["group_id"] is None
    created = await admin.patch(path, json={"group_name": "Services"})
    assert created.status_code == 200
    groups = {g["name"]: g for g in (await admin.get("/api/groups")).json()}
    assert groups["Services"]["parent_id"] is None and created.json()["group_id"] == groups["Services"]["id"]


async def test_failed_asset_save_does_not_leave_groups(admin):
    existing = await make_asset(admin)
    edited = await make_asset(admin, target="192.0.2.11")
    failed_create = await admin.post("/api/assets", json={
        "name": "Duplicate", "kind": "host", "target": existing["target"], "group_name": "Failed create",
    })
    assert failed_create.status_code == 409 and failed_create.json()["detail"] == "asset_exists"
    path = f"/api/assets/{edited['id']}"
    failed_edit = await admin.patch(path, json={"target": existing["target"], "group_name": "Failed edit"})
    assert failed_edit.status_code == 409 and failed_edit.json()["detail"] == "asset_exists"
    assert (await admin.get(path)).json() == edited
    for invalid in ("  ", "x" * 65, "Invalid\0name"):
        assert (await admin.patch(path, json={"group_name": invalid})).status_code == 422
    conflict = await admin.patch(path, json={"clear_group": True, "group_name": "Conflict"})
    assert conflict.status_code == 422 and conflict.json()["detail"] == "conflict"
    assert (await admin.get("/api/groups")).json() == []


async def test_concurrent_asset_saves_reuse_new_group(admin):
    first, second = await asyncio.gather(
        make_asset(admin, target="192.0.2.11", group_name="Concurrent"),
        make_asset(admin, target="192.0.2.12", group_name="Concurrent"),
    )
    group, = (await admin.get("/api/groups")).json()
    assert group["name"] == "Concurrent" and group["asset_count"] == 2
    assert first["group_id"] == second["group_id"] == group["id"]
    records = (await admin.get("/api/audit", params={"action": "group_create"})).json()
    assert [record["target"] for record in records] == ["Concurrent"]


async def test_operator_can_manage_group_membership(app, admin):
    await elevate(admin)
    response = await admin.post("/api/users", json={"username": "group-operator", "role": "operator",
                                                    "password": PW_VIEWER})
    assert response.status_code == 201, response.text
    async with make_client(app) as operator:
        assert (await login(operator, "group-operator", PW_VIEWER)).status_code == 200
        root = await make_group(operator, "Root")
        child = await make_group(operator, "Child", parent_id=root["id"])
        asset = await make_asset(operator, group_name="Operator group")
        assert asset["group_id"] is not None
        response = await operator.patch(f"/api/assets/{asset['id']}", json={"group_id": child["id"]})
        assert response.status_code == 200 and response.json()["group_id"] == child["id"]
        response = await operator.patch(f"/api/groups/{child['id']}", json={"parent_id": None})
        assert response.status_code == 200 and response.json()["parent_id"] is None
        assert (await operator.delete(f"/api/groups/{child['id']}")).status_code == 204
        response = await operator.get(f"/api/assets/{asset['id']}")
        assert response.status_code == 200 and response.json()["group_id"] is None
