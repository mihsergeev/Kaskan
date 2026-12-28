"""Вид интерфейса пользователя (users.ui_mode): полный или простой. Только представление: права задает роль,
смена вида не отзывает сессии и токены и ничего не открывает."""

from sqlalchemy import select

from app.models import AuditLog

from .conftest import elevate, login, make_client

PW = "Operator-pass-0001"


async def _create(admin, username: str, role: str = "viewer", **extra):
    r = await admin.post("/api/users", json={"username": username, "role": role, "password": PW, **extra})
    assert r.status_code == 201, r.text
    return r.json()


async def test_default_is_full_for_existing_and_new_users(admin):
    me = (await admin.get("/api/auth/me")).json()
    assert me["ui_mode"] == "full"
    await elevate(admin)
    assert (await _create(admin, "ops", "operator"))["ui_mode"] == "full"
    assert {u["ui_mode"] for u in (await admin.get("/api/users")).json()} == {"full"}


async def test_own_mode_change_keeps_session_and_rights(app, admin, factory):
    await elevate(admin)
    await _create(admin, "view")
    async with make_client(app) as v:
        await login(v, "view", PW)
        r = await v.put("/api/auth/ui-mode", json={"ui_mode": "simple"})
        assert r.status_code == 200 and r.json()["ui_mode"] == "simple" and r.json()["role"] == "viewer"
        # сессия жива, роль та же: простой вид не дает и не отнимает прав
        me = (await v.get("/api/auth/me")).json()
        assert me["ui_mode"] == "simple" and me["role"] == "viewer"
        assert (await v.get("/api/users")).status_code == 403
        assert (await v.get("/api/findings")).status_code == 200
        assert (await v.put("/api/auth/ui-mode", json={"ui_mode": "full"})).json()["ui_mode"] == "full"
    async with factory() as db:
        actions = (await db.scalars(select(AuditLog.detail).where(AuditLog.action == "ui_mode_set"))).all()
    assert actions == ["simple", "full"]


async def test_bad_value_is_rejected(admin, factory):
    for bad in ("SIMPLE", "expert", "", None, 1):
        assert (await admin.put("/api/auth/ui-mode", json={"ui_mode": bad})).status_code == 422
    assert (await admin.put("/api/auth/ui-mode", json={})).status_code == 422
    await elevate(admin)
    r = await admin.post("/api/users", json={"username": "ops", "role": "viewer", "password": PW, "ui_mode": "x"})
    assert r.status_code == 422
    assert (await admin.put("/api/settings/ui-mode-default", json={"ui_mode": "x"})).status_code == 422
    assert (await admin.get("/api/auth/me")).json()["ui_mode"] == "full"


async def test_admin_sets_mode_of_other_user_without_revoking(app, admin):
    await elevate(admin)
    uid = (await _create(admin, "view", ui_mode="simple"))["id"]
    async with make_client(app) as v:
        await login(v, "view", PW)
        assert (await v.get("/api/auth/me")).json()["ui_mode"] == "simple"
        r = await admin.patch(f"/api/users/{uid}", json={"ui_mode": "full"})
        assert r.status_code == 200 and r.json()["ui_mode"] == "full"
        # роль и сессия не тронуты: в отличие от смены роли, вид не выкидывает из панели
        me = await v.get("/api/auth/me")
        assert me.status_code == 200 and me.json()["ui_mode"] == "full" and me.json()["role"] == "viewer"
        # пустой PATCH и тот же вид - без изменений
        assert (await admin.patch(f"/api/users/{uid}", json={"ui_mode": "full"})).json()["ui_mode"] == "full"
        assert (await admin.patch(f"/api/users/{uid}", json={"ui_mode": "bad"})).status_code == 422


async def test_only_admin_changes_other_users_and_default(app, admin):
    await elevate(admin)
    target = (await _create(admin, "target"))["id"]
    await _create(admin, "ops", "operator")
    async with make_client(app) as c:
        await login(c, "ops", PW)
        await elevate(c, PW)
        assert (await c.patch(f"/api/users/{target}", json={"ui_mode": "simple"})).status_code == 403
        assert (await c.get("/api/settings/ui-mode-default")).status_code == 403
        assert (await c.put("/api/settings/ui-mode-default", json={"ui_mode": "simple"})).status_code == 403
    users = {u["username"]: u["ui_mode"] for u in (await admin.get("/api/users")).json()}
    assert users["target"] == "full"


async def test_default_for_new_users_applies_only_to_new(admin):
    await elevate(admin)
    old = (await _create(admin, "old"))["id"]
    assert (await admin.get("/api/settings/ui-mode-default")).json() == {"ui_mode": "full"}
    r = await admin.put("/api/settings/ui-mode-default", json={"ui_mode": "simple"})
    assert r.status_code == 200 and r.json() == {"ui_mode": "simple"}
    assert (await admin.get("/api/settings/ui-mode-default")).json() == {"ui_mode": "simple"}
    assert (await _create(admin, "fresh"))["ui_mode"] == "simple"
    # явное значение при создании важнее настройки
    assert (await _create(admin, "expert", ui_mode="full"))["ui_mode"] == "full"
    users = {u["id"]: u["ui_mode"] for u in (await admin.get("/api/users")).json()}
    assert users[old] == "full"
    # сам админ (существующий) не переключился
    assert (await admin.get("/api/auth/me")).json()["ui_mode"] == "full"


async def test_api_tokens_cannot_change_view(app, admin):
    await elevate(admin)
    uid = (await _create(admin, "view"))["id"]
    tokens = {}
    for scopes in (["read"], ["ci"], ["read", "ci"]):
        r = await admin.post("/api/tokens", json={"name": "t" + "-".join(scopes), "scopes": scopes})
        assert r.status_code in (200, 201), r.text
        tokens["+".join(scopes)] = r.json()["token"]
    async with make_client(app) as anon:
        for name, tok in tokens.items():
            h = {"authorization": f"Bearer {tok}"}
            r = await anon.put("/api/auth/ui-mode", json={"ui_mode": "simple"}, headers=h)
            assert r.status_code == 403, name
            r = await anon.patch(f"/api/users/{uid}", json={"ui_mode": "simple"}, headers=h)
            assert r.status_code == 403, name
            r = await anon.put("/api/settings/ui-mode-default", json={"ui_mode": "simple"}, headers=h)
            assert r.status_code == 403, name
    assert (await admin.get("/api/auth/me")).json()["ui_mode"] == "full"
    assert (await admin.get("/api/settings/ui-mode-default")).json() == {"ui_mode": "full"}
