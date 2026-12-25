"""Разрешение активных проверок - свойство объекта: выдача, отказы, снятие, перенос из правил области."""

import secrets
from contextlib import asynccontextmanager

from sqlalchemy import select

from app import scan_approval, targets
from app.models import AppSetting, Asset, AuditLog, ScopeRule

from .conftest import add_rule, elevate, login, make_asset, make_client, scanner_client

PW_OPERATOR = "Operator-pass-000789"
PW_VIEWER = "Viewer-pass-0002"


@asynccontextmanager
async def _user(app, admin, role: str, password: str):
    await elevate(admin)
    r = await admin.post("/api/users", json={"username": role[:4] + "1", "role": role, "password": password})
    assert r.status_code == 201, r.text
    async with make_client(app) as c:
        assert (await login(c, role[:4] + "1", password)).status_code == 200
        yield c


async def _scope(c, asset_id, profile="standard"):
    return (await c.get(f"/api/assets/{asset_id}/scope", params={"profile": profile})).json()


async def _job(c, asset_id, profile="standard"):
    return await c.post(f"/api/assets/{asset_id}/jobs", json={"kind": "discovery", "profile": profile})


async def _audit(admin, action):
    return [e for e in (await admin.get("/api/audit", params={"action": action})).json()]


async def test_admin_asset_is_approved_on_create(admin, fake_dns):
    fake_dns["shop.example.com"] = ["8.8.8.8"]
    a = await make_asset(admin, "site", "shop.example.com")
    assert a["scan_approved"] is True and a["scan_approved_by"] == "admin" and a["scan_approved_at"]
    assert a["scope_hint"] == "approved"
    assert (await _scope(admin, a["id"]))["ips"] == ["8.8.8.8"]
    assert (await _job(admin, a["id"])).status_code == 201
    # никаких правил области: разрешение живет в объекте
    assert (await admin.get("/api/scope-rules")).json() == []
    entries = await _audit(admin, "asset_scan_approve")
    assert len(entries) == 1 and entries[0]["target"] == "site:https://shop.example.com"
    assert entries[0]["detail"] == "create"


async def test_operator_asset_waits_for_admin(app, admin):
    async with _user(app, admin, "operator", PW_OPERATOR) as op:
        # оператор не может сам разрешить внутреннюю сеть
        body = {"name": "srv", "kind": "host", "target": "8.8.8.8"}
        assert (await op.post("/api/assets", json={**body, "allow_internal": True})).status_code == 403
        r = await op.post("/api/assets", json=body)
        assert r.status_code == 201
        a = r.json()
        assert a["scan_approved"] is False and a["scope_hint"] == "none"
        r = await _job(op, a["id"])
        assert r.status_code == 403 and r.json()["detail"] == {"code": "out_of_scope", "reason": "not_approved"}
        r = await op.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "passive"})
        assert r.status_code == 201
        assert (await op.post(f"/api/assets/{a['id']}/scan-approval", json={})).status_code == 403
        # админ разрешает - оператор запускает активную проверку
        r = await admin.post(f"/api/assets/{a['id']}/scan-approval", json={})
        assert r.status_code == 200 and r.json()["scan_approved"] is True and r.json()["scope_hint"] == "approved"
        assert (await _job(op, a["id"])).status_code == 201
        # оператор сменил адрес - разрешение снято, объект снова ждет админа
        r = await op.patch(f"/api/assets/{a['id']}", json={"target": "8.8.4.4"})
        assert r.json()["scan_approved"] is False and r.json()["scope_hint"] == "none"
        assert (await op.patch(f"/api/assets/{a['id']}", json={"allow_internal": True})).status_code == 403
    revoked = await _audit(admin, "asset_scan_revoke")
    assert revoked[0]["username"] == "oper1" and revoked[0]["detail"] == "target changed"
    approved = await _audit(admin, "asset_scan_approve")
    assert [e["username"] for e in approved] == ["admin"]


async def test_viewer_and_operator_cannot_approve_or_revoke(app, admin):
    a = await make_asset(admin, "host", "8.8.8.8")
    async with _user(app, admin, "viewer", PW_VIEWER) as v:
        assert (await v.post(f"/api/assets/{a['id']}/scan-approval", json={})).status_code == 403
        assert (await v.delete(f"/api/assets/{a['id']}/scan-approval")).status_code == 403
        r = await v.post("/api/assets/target-check", json={"items": [{"kind": "host", "target": "10.0.0.1"}]})
        assert r.status_code == 403
    async with _user(app, admin, "operator", PW_OPERATOR) as op:
        assert (await op.post(f"/api/assets/{a['id']}/scan-approval", json={})).status_code == 403
        assert (await op.delete(f"/api/assets/{a['id']}/scan-approval")).status_code == 403
        r = await op.post("/api/assets/target-check", json={"items": [{"kind": "host", "target": "10.0.0.1"}]})
        assert r.status_code == 403
    assert (await admin.get(f"/api/assets/{a['id']}")).json()["scan_approved"] is True


async def test_private_address_needs_allow_internal(admin):
    a = await make_asset(admin, "host", "10.20.30.5")
    assert a["scan_approved"] is True and a["allow_internal"] is False and a["internal"] is True
    assert a["scope_hint"] == "none"
    r = await _job(admin, a["id"])
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "internal_not_allowed"
    assert (await _job(admin, a["id"], "passive")).status_code == 201
    # «Разрешить проверки внутренней сети» на карточке
    await elevate(admin)
    r = await admin.post(f"/api/assets/{a['id']}/scan-approval", json={"allow_internal": True})
    assert r.json()["allow_internal"] is True and r.json()["scope_hint"] == "approved"
    assert (await _scope(admin, a["id"]))["ips"] == ["10.20.30.5"]

    b = await make_asset(admin, "host", "10.20.30.6", allow_internal=True)
    assert b["allow_internal"] is True and (await _scope(admin, b["id"]))["allowed"]
    net = await make_asset(admin, "network", "192.0.2.0/24", allow_internal=True)
    check = await _scope(admin, net["id"])
    assert check["allowed"] and check["ips"][0] == "192.0.2.1"
    # публичная цель: галочка внутренней сети не сохраняется
    pub = await make_asset(admin, "host", "8.8.8.8", allow_internal=True)
    assert pub["scan_approved"] is True and pub["allow_internal"] is False
    details = [e["detail"] for e in await _audit(admin, "asset_scan_approve")]
    assert "create, internal" in details and "internal" in details


async def test_target_check_and_domain_rebinding(app, admin, fake_dns):
    fake_dns["intra.example.com"] = ["10.0.0.5"]
    fake_dns["pub.example.com"] = ["8.8.8.8"]
    fake_dns["meta.example.com"] = ["169.254.169.254"]
    items = [{"kind": "site", "target": "intra.example.com"}, {"kind": "site", "target": "pub.example.com"},
             {"kind": "host", "target": "192.0.2.7"}, {"kind": "network", "target": "10.1.0.0/24"},
             {"kind": "site", "target": "meta.example.com"}, {"kind": "host", "target": "127.0.0.1"},
             {"kind": "site", "target": "ftp://x.example.com"}]
    r = await admin.post("/api/assets/target-check", json={"items": items})
    got = [(i["target"], i["internal"], i["forbidden"], i["error"]) for i in r.json()["items"]]
    assert got == [("https://intra.example.com", True, False, ""), ("https://pub.example.com", False, False, ""),
                   ("192.0.2.7", True, False, ""), ("10.1.0.0/24", True, False, ""),
                   ("https://meta.example.com", False, True, ""), ("127.0.0.1", False, True, ""),
                   ("", False, False, "bad_scheme")]

    # имя во внутренней сети: без галочки - только пассивно, с галочкой - разрешено
    a = await make_asset(admin, "site", "intra.example.com")
    assert (await _scope(admin, a["id"]))["reason"] == "internal_not_allowed"
    b = await make_asset(admin, "host", "intra.example.com", allow_internal=True)
    assert b["allow_internal"] is True and (await _scope(admin, b["id"]))["ips"] == ["10.0.0.5"]

    # публичное имя, которое потом стало указывать внутрь: галочка при создании не сохраняется,
    # задача, поставленная раньше, при выдаче сканеру отклоняется по свежему DNS
    c = await make_asset(admin, "site", "pub.example.com", allow_internal=True)
    assert c["allow_internal"] is False
    job = (await _job(admin, c["id"])).json()
    fake_dns["pub.example.com"] = ["10.0.0.7"]
    async with scanner_client(app) as s:
        assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 204
    d = (await admin.get(f"/api/jobs/{job['id']}")).json()
    assert d["status"] == "failed" and d["error"] == "out_of_scope:internal_not_allowed"
    # и позже включить внутреннюю сеть такому имени админ может только явно
    await elevate(admin)
    r = await admin.post(f"/api/assets/{c['id']}/scan-approval", json={"allow_internal": True})
    assert r.json()["allow_internal"] is True and (await _scope(admin, c["id"]))["ips"] == ["10.0.0.7"]


async def test_forbidden_is_never_allowed(admin, fake_dns):
    await elevate(admin)
    fake_dns["meta.example.com"] = ["169.254.169.254"]
    for kind, target in (("host", "127.0.0.1"), ("site", "meta.example.com"), ("host", "::1")):
        a = await make_asset(admin, kind, target, allow_internal=True)
        r = await admin.post(f"/api/assets/{a['id']}/scan-approval", json={"allow_internal": True})
        assert r.status_code == 200
        for profile in ("standard", "deep"):
            assert (await _scope(admin, a["id"], profile))["reason"] == "forbidden_address"
        r = await _job(admin, a["id"])
        assert r.status_code == 403 and r.json()["detail"]["reason"] == "forbidden_address"


async def test_delete_asset_leaves_no_permission(app, admin):
    a = await make_asset(admin, "host", "8.8.8.8")
    assert (await admin.delete(f"/api/assets/{a['id']}")).status_code == 204
    # раньше правило /32 оставалось в области и разрешало новый объект оператора
    assert (await admin.get("/api/scope-rules")).json() == []
    async with _user(app, admin, "operator", PW_OPERATOR) as op:
        b = (await op.post("/api/assets", json={"name": "again", "kind": "host", "target": "8.8.8.8"})).json()
        assert b["scan_approved"] is False
        assert (await _scope(op, b["id"]))["reason"] == "not_approved"
        c = (await op.post("/api/assets", json={"name": "again", "kind": "site", "target": "https://8.8.8.8"})).json()
        r = await op.post("/api/assets/bulk", json={"ids": [b["id"]], "action": "delete"})
        assert r.status_code == 200
        assert (await _scope(op, c["id"]))["reason"] == "not_approved"


async def test_two_assets_on_one_ip(admin):
    host = await make_asset(admin, "host", "10.20.30.40", allow_internal=True)
    site = await make_asset(admin, "site", "https://10.20.30.40:8443", allow_internal=True)
    assert (await admin.delete(f"/api/assets/{host['id']}")).status_code == 204
    assert (await _scope(admin, site["id"]))["ips"] == ["10.20.30.40"]
    other = await make_asset(admin, "host", "8.8.8.8")
    same = await make_asset(admin, "site", "https://8.8.8.8")
    r = await admin.post("/api/assets/bulk", json={"ids": [other["id"]], "action": "delete"})
    assert r.status_code == 200
    assert (await _scope(admin, same["id"]))["allowed"]


async def test_revoke_and_admin_target_change(admin):
    a = await make_asset(admin, "host", "10.20.30.50", allow_internal=True)
    r = await admin.delete(f"/api/assets/{a['id']}/scan-approval")
    assert r.status_code == 200
    body = r.json()
    assert body["scan_approved"] is False and body["allow_internal"] is False and body["scan_approved_by"] == ""
    assert (await _scope(admin, a["id"]))["reason"] == "internal_not_allowed"
    # повторное снятие ничего не пишет в журнал
    await admin.delete(f"/api/assets/{a['id']}/scan-approval")
    entries = await _audit(admin, "asset_scan_revoke")
    assert len(entries) == 1 and entries[0]["detail"] == "internal, approved by admin"
    assert entries[0]["target"] == "host:10.20.30.50"
    # ручное правило продолжает действовать и без разрешения объекта
    await add_rule(admin, "cidr", "10.20.30.0/24")
    assert (await _scope(admin, a["id"]))["allowed"]
    # админ сменил адрес - объект снова одобрен, внутренняя сеть - по флагу в запросе
    r = await admin.patch(f"/api/assets/{a['id']}", json={"target": "10.20.31.50", "allow_internal": True})
    assert r.json()["scan_approved"] is True and r.json()["allow_internal"] is True
    entries = await _audit(admin, "asset_scan_approve")
    assert entries[0]["detail"] == "target changed, internal"


# ---------------------------------------------------------------- перенос из правил области
async def _seed(factory, assets: list[tuple], rules: list[tuple]) -> None:
    async with factory() as db:
        for name, kind, target, *rest in assets:
            parsed = targets.parse(kind, target)
            db.add(Asset(name=name, kind=kind, target=parsed.target, verify_token=secrets.token_urlsafe(8),
                         verified_method=rest[0] if rest else ""))
        for kind, value, note in rules:
            db.add(ScopeRule(kind=kind, value=value, note=note, created_by="admin"))
        await db.commit()


async def _migrate(factory):
    async with factory() as db:
        result = await scan_approval.migrate(db)
        await db.commit()
    async with factory() as db:
        assets = {a.name: a for a in (await db.scalars(select(Asset))).all()}
        rules = {(r.kind, r.value): r.note for r in (await db.scalars(select(ScopeRule))).all()}
        audit = [(e.action, e.target) for e in (await db.scalars(select(AuditLog).order_by(AuditLog.id))).all()]
    return result, assets, rules, audit


async def test_migration_moves_rules_to_assets(factory, fake_dns):
    fake_dns["app.example.com"] = ["8.8.4.8"]
    fake_dns["other.example.com"] = ["8.8.4.4"]
    fake_dns["ver.example.com"] = ["8.8.8.4"]
    fake_dns["intra.example.com"] = ["10.9.9.20"]
    await _seed(factory, [
        ("A", "host", "8.8.8.8"),                    # правило /32 под объект - перенос и удаление
        ("B", "host", "10.1.2.3"),                   # внутренний /32 - перенос с внутренней сетью
        ("C", "site", "app.example.com"),            # доменное правило под объект
        ("D", "host", "10.9.9.9"),                   # ручная подсеть - перенос, правило остается
        ("E", "host", "9.9.9.9"),                    # не разрешен - остается неодобренным
        ("F", "site", "other.example.com"),          # разрешен правилом объекта G
        ("G", "host", "8.8.4.4"),
        ("H", "host", "1.0.0.1"),                    # правило равно цели, но заведено вручную
        ("I", "site", "ver.example.com", "dns"),     # подтвержден владением
        ("J", "site", "intra.example.com"),          # имя во внутренней ручной подсети
        ("K", "network", "10.9.8.0/24"),             # подсеть-объект с правилом под нее
        ("L", "host", "127.0.0.1"),                  # служебный - никогда
    ], [
        ("cidr", "8.8.8.8/32", "A"), ("cidr", "10.1.2.3/32", "B"), ("domain", "app.example.com", "C"),
        ("cidr", "10.9.9.0/24", "lab"), ("cidr", "8.8.4.4/32", "G"), ("cidr", "1.0.0.1/32", "manual"),
        ("cidr", "10.9.8.0/24", "K"), ("cidr", "1.1.1.1/32", "deleted asset"), ("cidr", "127.0.0.0/30", "L"),
    ])
    result, assets, rules, audit = await _migrate(factory)
    assert result == {"approved": 10, "rules_removed": 5, "unresolved": False}
    flags = {n: (a.scan_approved, a.allow_internal) for n, a in assets.items()}
    assert flags == {
        "A": (True, False), "B": (True, True), "C": (True, False), "D": (True, True), "E": (False, False),
        "F": (True, False), "G": (True, False), "H": (True, False), "I": (True, False), "J": (True, True),
        "K": (True, True), "L": (False, False),
    }
    assert assets["A"].scan_approved_by == "system" and assets["A"].scan_approved_at is not None
    # удалены только правила, созданные под цель объекта; ручные и чужие остались
    assert rules == {("cidr", "10.9.9.0/24"): "lab", ("cidr", "1.0.0.1/32"): "manual",
                     ("cidr", "1.1.1.1/32"): "deleted asset", ("cidr", "127.0.0.0/30"): "L"}
    assert sum(1 for action, _ in audit if action == "asset_scan_approve") == 10
    assert sorted(t for action, t in audit if action == "scope_rule_delete") == [
        "cidr:10.1.2.3/32", "cidr:10.9.8.0/24", "cidr:8.8.4.4/32", "cidr:8.8.8.8/32", "domain:app.example.com"]
    async with factory() as db:
        assert await db.get(AppSetting, scan_approval.MIGRATED_KEY) is not None
        # второй раз перенос не выполняется
        assert await scan_approval.migrate(db) is None


async def test_migration_keeps_cidr_rules_while_a_name_does_not_resolve(admin, factory, fake_dns):
    fake_dns["later.example.com"] = []
    await _seed(factory, [
        ("K", "host", "8.8.8.8"),
        ("M", "site", "later.example.com"),   # сейчас не резолвится, но может указать на 8.8.8.8
        ("N", "site", "gone.example.com"),    # доменное правило: одобрение не зависит от DNS
    ], [("cidr", "8.8.8.8/32", "K"), ("domain", "gone.example.com", "N")])
    result, assets, rules, _ = await _migrate(factory)
    assert result == {"approved": 2, "rules_removed": 1, "unresolved": True}
    assert assets["K"].scan_approved and assets["N"].scan_approved and not assets["M"].scan_approved
    assert rules == {("cidr", "8.8.8.8/32"): "K"}
    # что было разрешено, разрешено и сейчас
    fake_dns["later.example.com"] = ["8.8.8.8"]
    fake_dns["gone.example.com"] = ["8.8.4.4"]
    for a in assets.values():
        assert (await _scope(admin, a.id))["allowed"], a.name


async def test_verify_does_not_carry_over_to_target_changed_meanwhile(app, admin, fake_dns, monkeypatch):
    """Регрессия: пока шла проверка владения (секунды DNS/HTTP), оператор сменил цель,
    и подтверждение старой цели записывалось на новую - активные проверки чужого адреса без админа."""
    from app import verify

    fake_dns["own.example.invalid"] = ["203.0.113.10"]
    fake_dns["victim.example.invalid"] = ["198.51.100.20"]
    async with _user(app, admin, "operator", PW_OPERATOR) as op:
        a = (await op.post("/api/assets", json={"name": "own", "kind": "site",
                                                "target": "own.example.invalid"})).json()
        token = (await _scope(op, a["id"]))["verify"]["token"]

        async def txt(name):
            # пока панель ждет DNS, цель меняется отдельным запросом
            r = await op.patch(f"/api/assets/{a['id']}", json={"target": "victim.example.invalid"})
            assert r.status_code == 200, r.text
            return [f"kaskan-verify={token}"] if name == "own.example.invalid" else []

        monkeypatch.setattr(verify, "txt_records", txt)
        r = await op.post(f"/api/assets/{a['id']}/verify", json={"method": "dns"})
        assert r.status_code == 400 and r.json()["detail"] == {"code": "verify_failed", "reason": "target_changed"}
        got = (await op.get(f"/api/assets/{a['id']}")).json()
        assert got["target"] == "https://victim.example.invalid" and got["verified_method"] == ""
        assert got["scope_hint"] == "none"


async def test_revoke_stops_running_active_scan(app, admin):
    """Регрессия: снятое разрешение не останавливало уже идущий активный скан (глубокий - часами)."""
    # документационные адреса - не глобальные, панель считает их внутренними
    a = await make_asset(admin, "host", "203.0.113.30", allow_internal=True)
    b = await make_asset(admin, "host", "203.0.113.31", allow_internal=True)
    await add_rule(admin, "cidr", "203.0.113.31/32")
    jobs_ = [(await _job(admin, x["id"])).json()["id"] for x in (a, b)]
    async with scanner_client(app) as s:
        for _ in jobs_:
            assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 200
        for x in (a, b):
            assert (await admin.delete(f"/api/assets/{x['id']}/scan-approval")).status_code == 200
        beat = {"runner": "s1", "progress": 5}
        # разрешения больше нет - стоп; объект b остается в области по ручному правилу - скан идет
        assert (await s.post(f"/internal/jobs/{jobs_[0]}/progress", json=beat)).json() == {"cancel": True}
        assert (await s.post(f"/internal/jobs/{jobs_[1]}/progress", json=beat)).json() == {"cancel": False}


async def test_expired_verification_does_not_count(admin, factory, fake_dns):
    """Регрессия: метка допуска (scope_hint) и снятие разрешения считали владение подтвержденным по одному
    verified_method, без срока подтверждения (verify.VERIFY_TTL): после снятия разрешения объект с подтверждением
    годичной давности оставался «verified», и идущий активный скан не останавливался, хотя запуск по нему уже
    запрещен (jobs - через verify.is_verified)."""
    import datetime as dt

    from app import verify
    from app.sessions import utcnow

    fake_dns["old-proof.example.invalid"] = ["8.8.8.8"]
    fake_dns["fresh-proof.example.invalid"] = ["8.8.4.4"]
    old = await make_asset(admin, "site", "old-proof.example.invalid")
    fresh = await make_asset(admin, "site", "fresh-proof.example.invalid")
    async with factory() as db:
        for aid, age in ((old["id"], verify.VERIFY_TTL + dt.timedelta(days=1)), (fresh["id"], dt.timedelta(days=1))):
            a = await db.get(Asset, aid)
            a.verified_method, a.verified_at = "dns", utcnow() - age
        await db.commit()
    r = await admin.delete(f"/api/assets/{old['id']}/scan-approval")
    assert r.status_code == 200 and r.json()["scope_hint"] == "none"
    assert (await admin.get(f"/api/assets/{old['id']}")).json()["scope_hint"] == "none"
    r = await admin.delete(f"/api/assets/{fresh['id']}/scan-approval")
    assert r.status_code == 200 and r.json()["scope_hint"] == "verified"
