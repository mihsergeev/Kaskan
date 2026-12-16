from sqlalchemy import select, update

from app.models import AuditLog, User

from .conftest import elevate, login, make_client

PW = "Operator-pass-0001"


async def _create(admin, username: str, role: str, password: str = PW):
    return await admin.post("/api/users", json={"username": username, "role": role, "password": password})


async def test_user_management_requires_elevation(admin):
    r = await _create(admin, "ops", "operator")
    assert r.status_code == 403 and r.json()["detail"] == "elevation_required"
    await elevate(admin)
    r = await _create(admin, "ops", "operator")
    assert r.status_code == 201 and r.json()["role"] == "operator"


async def test_elevation_expires(admin, factory):
    from app.models import Session

    await elevate(admin)
    async with factory() as db:
        await db.execute(update(Session).values(elevated_until=None))
        await db.commit()
    assert (await _create(admin, "ops", "operator")).status_code == 403


async def test_duplicate_username_is_case_insensitive(admin):
    await elevate(admin)
    assert (await _create(admin, "Ops", "viewer")).status_code == 201
    r = await _create(admin, "ops", "viewer")
    assert r.status_code == 409 and r.json()["detail"] == "user_exists"


async def test_invalid_username_and_weak_password(admin):
    await elevate(admin)
    assert (await _create(admin, "bad name", "viewer")).status_code == 422
    assert (await _create(admin, "-dash", "viewer")).status_code == 422
    assert (await _create(admin, "shorty", "viewer", password="short")).status_code == 422
    r = await _create(admin, "samesame12", "viewer", password="SameSame12")
    assert r.status_code == 400 and r.json()["detail"] == "weak_password"


async def test_viewer_and_operator_cannot_manage_users_or_read_audit(app, admin):
    await elevate(admin)
    await _create(admin, "ops", "operator")
    await _create(admin, "view", "viewer")
    for name in ("ops", "view"):
        async with make_client(app) as c:
            assert (await login(c, name, PW)).status_code == 200
            await elevate(c, PW)
            assert (await c.get("/api/users")).status_code == 403
            assert (await c.get("/api/audit")).status_code == 403
            assert (await _create(c, "x" + name, "admin")).status_code == 403


async def test_admin_cannot_change_or_delete_self(admin):
    await elevate(admin)
    me = (await admin.get("/api/auth/me")).json()["id"]
    for r in (
        await admin.patch(f"/api/users/{me}", json={"role": "viewer"}),
        await admin.patch(f"/api/users/{me}", json={"disabled": True}),
        await admin.delete(f"/api/users/{me}"),
    ):
        assert r.status_code == 400 and r.json()["detail"] == "self_action"


async def test_last_active_admin_is_protected(admin, factory):
    """Защиту не обойти и через гонку: если активных админов кроме цели нет,
    понижение отклоняется, даже когда действующий админ уже сам понижен."""
    await elevate(admin)
    other = (await _create(admin, "admin2", "admin")).json()["id"]
    async with factory() as db:
        # имитируем параллельный запрос, который уже понизил действующего админа
        await db.execute(update(User).where(User.username == "admin").values(role="operator"))
        await db.commit()
    # действующий запрос прошел проверку роли раньше, поэтому дергаем функцию напрямую
    from fastapi import HTTPException

    from app.api.users import _ensure_other_admin

    async with factory() as db:
        target = await db.get(User, other)
        try:
            await _ensure_other_admin(db, target)
        except HTTPException as exc:
            assert exc.detail == "last_admin"
        else:
            raise AssertionError("last admin was not protected")


async def test_disable_revokes_sessions_and_blocks_login(app, admin):
    await elevate(admin)
    uid = (await _create(admin, "ops", "operator")).json()["id"]
    async with make_client(app) as c:
        await login(c, "ops", PW)
        assert (await admin.patch(f"/api/users/{uid}", json={"disabled": True})).status_code == 200
        assert (await c.get("/api/auth/me")).status_code == 401
        r = await login(c, "ops", PW)
        assert r.status_code == 401 and r.json()["detail"] == "invalid_credentials"


async def test_role_change_applies_immediately(app, admin):
    await elevate(admin)
    uid = (await _create(admin, "ops", "operator")).json()["id"]
    async with make_client(app) as c:
        await login(c, "ops", PW)
        await admin.patch(f"/api/users/{uid}", json={"role": "viewer"})
        assert (await c.get("/api/auth/me")).status_code == 401
        await login(c, "ops", PW)
        assert (await c.get("/api/auth/me")).json()["role"] == "viewer"


async def test_password_reset_and_2fa_reset(app, admin, factory):
    await elevate(admin)
    uid = (await _create(admin, "ops", "operator")).json()["id"]
    async with factory() as db:
        await db.execute(update(User).where(User.id == uid).values(totp_enabled=True, totp_secret="JBSWY3DPEHPK3PXP"))
        await db.commit()
    assert (await admin.post(f"/api/users/{uid}/password", json={"password": "Reset-pass-0003"})).status_code == 204
    r = await admin.post(f"/api/users/{uid}/reset-2fa")
    assert r.status_code == 200 and r.json()["totp_enabled"] is False
    async with make_client(app) as c:
        assert (await login(c, "ops", PW)).status_code == 401
        assert (await login(c, "ops", "Reset-pass-0003")).status_code == 200


async def test_delete_user_and_audit_trail(admin, factory):
    await elevate(admin)
    uid = (await _create(admin, "ops", "operator")).json()["id"]
    assert (await admin.delete(f"/api/users/{uid}")).status_code == 204
    assert (await admin.delete(f"/api/users/{uid}")).status_code == 404
    names = [u["username"] for u in (await admin.get("/api/users")).json()]
    assert names == ["admin"]
    audit = (await admin.get("/api/audit?limit=50")).json()
    actions = [a["action"] for a in audit]
    assert "user_create" in actions and "user_delete" in actions and "elevate" in actions
    async with factory() as db:
        row = await db.scalar(select(AuditLog).where(AuditLog.action == "user_create"))
        assert row.target == "ops" and row.username == "admin"
