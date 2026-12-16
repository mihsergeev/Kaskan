"""Порог показа: права, журнал, наследование (объект > группа по дереву > общий порог), сроки,
пересчет действующего уровня, KEV и горячие, пауза, оповещения, отчеты, поиск Ctrl K, каталог CVE
и перенос данных старого заглушения миграцией 0030.

Адреса и CVE синтетические (192.0.2.0/24, CVE-2099-*).
"""

import asyncio
import datetime as dt

import httpx
from sqlalchemy import select, text, update

from app import findings, jobs, threshold
from app.models import Alert, Asset, AssetGroup, AuditLog, Finding, Job, Vuln
from app.notify import deliver
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client
from tests.test_alerts import FakeTelegram, _channel

PW_OPERATOR = "Operator-pass-0001"
REASON = "maintenance window, vendor is replacing the box"
ALL8 = {"Finding 1 critical", "Finding 2 high", "Finding 3 medium", "Finding 4 low", "Finding 5 high P1",
        "Finding 6 critical P2", "Finding 7 critical P3", "Finding 8 high P4"}


def _f(asset_id: int, n: int, *, source: str = "service", severity: str = "medium", priority: str = "",
       status: str = "open", cves: list[str] | None = None) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"fp-{asset_id}-{n}", source=source, rule_id=f"rule.{n}",
                   title=f"Finding {n} {severity} {priority}".strip(), severity=severity, priority=priority,
                   status=status, location=f"192.0.2.50:{n}", cves=cves or [])


async def _mixed(factory, asset_id: int) -> None:
    """Находки сканов всех важностей и уязвимости пакетов P1-P4."""
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, severity="critical"), _f(asset_id, 2, severity="high"),
            _f(asset_id, 3, severity="medium"), _f(asset_id, 4, severity="low"),
            _f(asset_id, 5, source="pkg", severity="high", priority="P1"),
            _f(asset_id, 6, source="pkg", severity="critical", priority="P2"),
            _f(asset_id, 7, source="pkg", severity="critical", priority="P3"),
            _f(asset_id, 8, source="image", severity="high", priority="P4"),
        ])
        await db.commit()


async def _titles(c, **params) -> set[str]:
    r = await c.get("/api/findings", params={"limit": 1000, **params})
    assert r.status_code == 200, r.text
    return {f["title"] for f in r.json()}


async def _show(c, asset_id: int) -> dict:
    r = await c.get(f"/api/assets/{asset_id}")
    assert r.status_code == 200, r.text
    return r.json()["show"]


async def _group(c, name: str, parent_id: int | None = None) -> dict:
    r = await c.post("/api/groups", json={"name": name, "parent_id": parent_id})
    assert r.status_code == 201, r.text
    return r.json()


async def _users(admin) -> None:
    await elevate(admin)
    for name, role, pw in (("view", "viewer", PW_VIEWER), ("oper", "operator", PW_OPERATOR)):
        r = await admin.post("/api/users", json={"username": name, "role": role, "password": pw})
        assert r.status_code == 201, r.text


async def _audit(factory, like: str) -> list[AuditLog]:
    async with factory() as db:
        return list((await db.scalars(select(AuditLog).where(AuditLog.action.like(like))
                                      .order_by(AuditLog.id))).all())


# ---------------------------------------------------------------- права и журнал
async def test_show_api_rights_validation_and_audit(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.50", "srv-50")
    assert a["show"]["level"] == "all" and a["show"]["source"] == "global" and a["muted_open"] == 0
    await _users(admin)
    url = f"/api/assets/{a['id']}/show"
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.put(url, json={"level": "pause"})).status_code == 403
        assert (await v.delete(url)).status_code == 403
        assert (await v.get(f"{url}/preview")).status_code == 200
        assert (await v.get("/api/show-settings")).json() == {"level": "all", "kev": True}
        assert (await v.get("/api/show-overrides")).json() == []
        assert (await v.put("/api/show-settings", json={"level": "high"})).status_code == 403
    async with make_client(app) as op:
        await login(op, "oper", PW_OPERATOR)
        # общий порог - только админ
        assert (await op.put("/api/show-settings", json={"level": "high", "kev": True})).status_code == 403
        assert (await op.put(url, json={"level": "below"})).status_code == 422
        assert (await op.put(url, json={"level": "pause", "reason": "x" * 501})).status_code == 422
        r = await op.put(url, json={"level": "pause", "until": (utcnow() - dt.timedelta(hours=1)).isoformat()})
        assert r.status_code == 400 and r.json()["detail"] == "bad_date"
        assert (await op.put("/api/assets/999999/show", json={"level": "pause"})).status_code == 404

        until = utcnow() + dt.timedelta(days=7)
        r = await op.put(url, json={"level": "pause", "until": until.isoformat(), "reason": REASON})
        assert r.status_code == 200, r.text
        s = r.json()["show"]
        assert s["level"] == "pause" and s["source"] == "own" and s["by"] == "oper" and s["reason"] == REASON
        assert dt.datetime.fromisoformat(s["until"]) == until
        assert s["inherited"] == "all" and s["inherited_source"] == "global"
        listed = {x["id"]: x for x in (await op.get("/api/assets")).json()}
        assert listed[a["id"]]["show"]["level"] == "pause"

        # причина необязательна, пробелы схлопываются
        r = await op.put(url, json={"level": "high", "reason": "  only urgent\n please "})
        s = r.json()["show"]
        assert s["level"] == "high" and s["until"] is None and s["reason"] == "only urgent please"
        r = await op.put(url, json={"level": "medium"})
        assert r.status_code == 200 and r.json()["show"]["reason"] == ""

        r = await op.delete(url)
        assert r.status_code == 200 and r.json()["show"]["source"] == "global"
        assert (await op.delete(url)).status_code == 200  # повтор - без ошибки и без записи в журнал

    rows = await _audit(factory, "asset_show%")
    assert [(x.action, x.username) for x in rows] == [
        ("asset_show_set", "oper"), ("asset_show_change", "oper"), ("asset_show_change", "oper"),
        ("asset_show_clear", "oper")]
    assert rows[0].target == "host:192.0.2.50" and REASON in rows[0].detail and "pause until" in rows[0].detail
    assert "high until forever" in rows[1].detail


# ---------------------------------------------------------------- видимость
async def test_pause_hides_from_lists_summaries_and_reports(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.51", "muted-srv")
    b = await make_asset(admin, "host", "192.0.2.52", "normal-srv")
    await _mixed(factory, a["id"])
    async with factory() as db:
        db.add_all([_f(b["id"], 1, severity="critical"), _f(b["id"], 5, source="pkg", priority="P1")])
        await db.commit()
    before = (await admin.get("/api/findings/summary")).json()
    assert before["open"]["critical"] == 2 and before["packages"]["P1"] == 2 and before["muted"] == 0

    r = await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause", "reason": REASON})
    assert r.status_code == 200
    assert r.json()["findings"] == {} and r.json()["packages"] == {} and r.json()["muted_open"] == 8

    rows = (await admin.get("/api/findings", params={"status": "all"})).json()
    assert {f["asset_id"] for f in rows} == {b["id"]} and not any(f["muted"] for f in rows)
    assert (await admin.get("/api/findings", params={"asset_id": a["id"]})).json() == []
    shown = (await admin.get("/api/findings", params={"muted": 1, "asset_id": a["id"]})).json()
    assert len(shown) == 8 and all(f["muted"] for f in shown)
    both = (await admin.get("/api/findings", params={"muted": 1})).json()
    assert {f["asset_id"]: f["muted"] for f in both} == {a["id"]: True, b["id"]: False}

    s = (await admin.get("/api/findings/summary")).json()
    assert s["open"]["critical"] == 1 and s["open"]["medium"] == 0 and s["packages"] == {"P1": 1}
    assert s["muted"] == 8
    trends = (await admin.get("/api/overview/trends")).json()
    assert trends["new_findings_high"][-1] == 1 and trends["new_packages_urgent"][-1] == 1

    # отчет: находок объекта на паузе нет, но строка о нем есть (в любом варианте отчета)
    for audience in ("audit", "exec", "ops"):
        body = (await admin.get("/api/reports/html", params={"audience": audience})).text
        assert ("Порог показа и пауза:</b> <b>muted-srv</b> (пауза: не видно ничего, свой порог объекта, "
                "бессрочно, скрыто: 8") in body
        assert "Finding 1 critical" in body and "rule.7" not in body
    audit = (await admin.get("/api/reports/html", params={"audience": "audit", "lang": "en"})).text
    assert "<h3>Display threshold and pause (1)</h3>" in audit and REASON in audit
    full = (await admin.get("/api/reports/html", params={"muted": 1})).text
    assert "Скрытые находки включены в отчет" in full and "Finding 3 medium" in full
    preview = (await admin.get("/api/reports/preview")).json()
    assert preview["critical"] == 1 and preview["p1"] == 1
    assert preview["muted"] == [{"asset": "muted-srv", "level": "pause", "source": "own", "group": "",
                                 "until": None, "hidden": 8}]
    assert (await admin.get("/api/reports/preview", params={"muted": 1})).json()["critical"] == 4

    csv = (await admin.get("/api/exports/findings", params={"format": "csv"})).text
    assert "muted-srv" not in csv and "normal-srv" in csv
    assert "muted-srv" in (await admin.get("/api/exports/findings", params={"format": "csv", "muted": 1})).text
    assert (await admin.get("/api/exports/preview")).json()["total"] == 2
    assert (await admin.get("/api/exports/preview", params={"muted": "true"})).json()["total"] == 10

    # снятие - все снова видно
    await admin.delete(f"/api/assets/{a['id']}/show")
    assert (await admin.get("/api/findings/summary")).json() == before


async def test_levels_hide_only_below_threshold(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.53", "srv-53")
    await _mixed(factory, a["id"])
    url = f"/api/assets/{a['id']}/show"
    prev = (await admin.get(f"{url}/preview")).json()
    assert prev == {"total": 8, "levels": {"all": 8, "medium": 6, "high": 4, "critical": 2}, "levels_no_kev": None}

    r = await admin.put(url, json={"level": "critical"})
    assert r.json()["findings"] == {"critical": 1} and r.json()["packages"] == {"P1": 1}
    assert r.json()["muted_open"] == 6
    # находки сканов - по важности, уязвимости пакетов - по приоритету (P2 с важностью critical скрыта)
    assert await _titles(admin) == {"Finding 1 critical", "Finding 5 high P1"}

    r = await admin.put(url, json={"level": "high"})
    assert r.json()["findings"] == {"critical": 1, "high": 1} and r.json()["packages"] == {"P1": 1, "P2": 1}
    assert await _titles(admin) == {"Finding 1 critical", "Finding 2 high", "Finding 5 high P1",
                                    "Finding 6 critical P2"}
    assert len(await _titles(admin, muted=1)) == 8
    s = (await admin.get("/api/findings/summary")).json()
    assert s["open"] == {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
    assert s["packages"] == {"P1": 1, "P2": 1} and s["muted"] == 4

    # средние и выше: low и P4 скрыты, P3 видна
    r = await admin.put(url, json={"level": "medium"})
    assert r.json()["muted_open"] == 2
    assert await _titles(admin) == ALL8 - {"Finding 4 low", "Finding 8 high P4"}

    # свое «все» видно все и при общем пороге выше
    await admin.put("/api/show-settings", json={"level": "critical", "kev": True})
    r = await admin.put(url, json={"level": "all"})
    assert r.json()["muted_open"] == 0 and r.json()["show"]["inherited"] == "critical"
    assert await _titles(admin) == ALL8


async def test_expired_value_stops_hiding_and_is_cleared(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.54", "srv-54")
    await _mixed(factory, a["id"])
    until = utcnow() + dt.timedelta(days=1)
    r = await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause", "reason": REASON,
                                                              "until": until.isoformat()})
    assert r.status_code == 200 and await _titles(admin) == set()

    # срок вышел: значение не действует сразу, еще до фонового цикла
    past = utcnow() - dt.timedelta(minutes=1)
    async with factory() as db:
        await db.execute(update(Asset).where(Asset.id == a["id"]).values(show_until=past, show_eff_until=past))
        await db.commit()
    assert await _titles(admin) == ALL8
    got = (await admin.get(f"/api/assets/{a['id']}")).json()
    assert got["show"]["source"] == "global" and got["muted_open"] == 0 and got["findings"]["critical"] == 1

    async with factory() as db:
        done = await jobs.maintenance(db)
        assert done["show_expired"] == 1
    async with factory() as db:
        asset = await db.get(Asset, a["id"])
        assert asset.show_level == "" and asset.show_reason == "" and asset.show_until is None
        assert asset.show_eff == "all" and asset.show_eff_until is None
        log = (await db.scalars(select(AuditLog).where(AuditLog.action == "asset_show_expired"))).all()
        assert len(log) == 1 and log[0].username == "system" and "set by admin" in log[0].detail
        assert (await jobs.maintenance(db))["show_expired"] == 0


def test_python_rules():
    now = utcnow()
    asset = Asset(show_eff="critical", show_eff_until=None, show_eff_next="all", show_kev=True)
    assert threshold.hides_finding(asset, _f(1, 1, severity="high"), now)
    assert not threshold.hides_finding(asset, _f(1, 1, severity="critical"), now)
    assert not threshold.hides_finding(asset, _f(1, 1, source="pkg", severity="low", priority="P1"), now)
    assert threshold.hides_finding(asset, _f(1, 1, source="pkg", severity="critical", priority="P2"), now)
    assert not threshold.hides_finding(asset, _f(1, 1, severity="medium"), now, kev=True)  # KEV - и ниже порога
    assert threshold.hides_severity(asset, "high", now) and not threshold.hides_severity(asset, "critical", now)
    asset.show_eff = "medium"
    assert not threshold.hides_finding(asset, _f(1, 1, severity="medium"), now)
    assert threshold.hides_finding(asset, _f(1, 1, severity="low"), now)
    assert not threshold.hides_finding(asset, _f(1, 1, source="image", priority="P3"), now)
    assert threshold.hides_finding(asset, _f(1, 1, source="pkg", priority="P4"), now)
    assert threshold.hides_finding(asset, _f(1, 1, source="pkg", priority=""), now)
    assert not threshold.hides_severity(asset, "medium", now) and threshold.hides_severity(asset, "low", now)
    asset.show_kev = False
    assert threshold.hides_finding(asset, _f(1, 1, severity="low"), now, kev=True)
    asset.show_eff, asset.show_kev = "pause", True
    assert threshold.hides_finding(asset, _f(1, 1, severity="critical"), now, kev=True)  # пауза сильнее KEV
    assert threshold.hides_severity(asset, "critical", now)
    # срок вышел - действует следующий уровень
    asset.show_eff_until, asset.show_eff_next = now - dt.timedelta(seconds=1), "all"
    assert threshold.level_of(asset, now) == "all" and not threshold.hides_severity(asset, "low", now)
    assert not threshold.hides_finding(None, _f(1, 1), now)


def test_resolve_chain_and_next_level():
    now = utcnow()
    soon, later, past = now + dt.timedelta(hours=1), now + dt.timedelta(hours=2), now - dt.timedelta(hours=1)
    G = threshold.GroupRow
    groups = {1: G(1, "root", None, "all", None), 2: G(2, "mid", 1, "", None), 3: G(3, "leaf", 2, "critical", soon)}
    cfg = threshold.Settings("medium", True)
    r = threshold.resolve(None, 3, groups, cfg, now)
    assert (r.current.level, r.current.source, r.current.group_name, r.current.until) == ("critical", "group", "leaf",
                                                                                          soon)
    assert r.next_level == "all"  # после срока leaf - root
    r = threshold.resolve(threshold.own_value("pause", later), 3, groups, cfg, now)
    assert (r.current.level, r.current.source) == ("pause", "own")
    assert (r.inherited.level, r.inherited.group_name) == ("critical", "leaf")
    assert r.next_level == "all"  # к сроку объекта leaf уже истечет
    r = threshold.resolve(threshold.own_value("high", past), 3, groups, cfg, now)
    assert r.current.level == "critical"  # свое истекло - не действует
    assert threshold.resolve(None, 2, groups, cfg, now).current.group_name == "root"
    r = threshold.resolve(None, None, groups, cfg, now)
    assert (r.current.level, r.current.source, r.next_level) == ("medium", "global", "medium")
    # цикл в данных, импортированных вне API, не зацикливает обход
    loop = {5: G(5, "a", 6, "", None), 6: G(6, "b", 5, "", None)}
    assert threshold.resolve(None, 5, loop, cfg, now).current.source == "global"


# ---------------------------------------------------------------- наследование и пересчет
async def test_inheritance_own_over_group_tree_over_global(app, admin, factory):
    root = await _group(admin, "Prod")
    child = await _group(admin, "Prod-db", root["id"])
    a = await make_asset(admin, "host", "192.0.2.70", "db-70", group_id=child["id"])
    await _mixed(factory, a["id"])
    r = await admin.put("/api/show-settings", json={"level": "medium", "kev": True})
    assert r.status_code == 200 and r.json() == {"level": "medium", "kev": True}
    s = await _show(admin, a["id"])
    assert (s["level"], s["source"]) == ("medium", "global")
    assert await _titles(admin) == ALL8 - {"Finding 4 low", "Finding 8 high P4"}

    # группа выше по дереву показывает все, хотя общий порог - средние и выше
    r = await admin.put(f"/api/groups/{root['id']}/show", json={"level": "all", "reason": "prod: everything"})
    assert r.status_code == 200 and r.json()["show"]["level"] == "all" and r.json()["show"]["by"] == "admin"
    s = await _show(admin, a["id"])
    assert (s["level"], s["source"], s["group_name"]) == ("all", "group", "Prod")
    assert await _titles(admin) == ALL8

    # ближайшая группа со своим значением важнее
    await admin.put(f"/api/groups/{child['id']}/show", json={"level": "critical"})
    s = await _show(admin, a["id"])
    assert (s["level"], s["source"], s["group_name"], s["group_id"]) == ("critical", "group", "Prod-db", child["id"])
    assert await _titles(admin) == {"Finding 1 critical", "Finding 5 high P1"}

    # свое значение объекта важнее групп; «по умолчанию» - от ближайшей группы
    await admin.put(f"/api/assets/{a['id']}/show", json={"level": "high"})
    s = await _show(admin, a["id"])
    assert (s["level"], s["source"]) == ("high", "own")
    assert (s["inherited"], s["inherited_source"], s["inherited_group_name"]) == ("critical", "group", "Prod-db")
    assert len(await _titles(admin)) == 4

    await admin.delete(f"/api/assets/{a['id']}/show")
    await admin.delete(f"/api/groups/{child['id']}/show")
    assert (await _show(admin, a["id"]))["group_name"] == "Prod"
    r = await admin.delete(f"/api/groups/{root['id']}/show")
    assert r.status_code == 200 and r.json()["show"] is None
    s = await _show(admin, a["id"])
    assert (s["level"], s["source"]) == ("medium", "global")
    groups = {g["name"]: g["show"] for g in (await admin.get("/api/groups")).json()}
    assert groups == {"Prod": None, "Prod-db": None}

    assert [x.action for x in await _audit(factory, "group_show%")] == [
        "group_show_set", "group_show_set", "group_show_clear", "group_show_clear"]
    settings_log = await _audit(factory, "show_settings")
    assert len(settings_log) == 1 and settings_log[0].detail == "all -> medium, kev on"


async def test_group_value_expires_and_is_cleared(app, admin, factory):
    g = await _group(admin, "Test")
    a = await make_asset(admin, "host", "192.0.2.73", "srv-73", group_id=g["id"])
    await _mixed(factory, a["id"])
    until = utcnow() + dt.timedelta(days=1)
    r = await admin.put(f"/api/groups/{g['id']}/show", json={"level": "pause", "until": until.isoformat(),
                                                              "reason": "migration"})
    assert r.status_code == 200
    assert await _titles(admin) == set()
    s = await _show(admin, a["id"])
    assert (s["level"], s["source"], s["reason"]) == ("pause", "group", "migration")
    assert dt.datetime.fromisoformat(s["until"]) == until

    # срок группы вышел: перестает действовать сразу при чтении, до фонового цикла
    past = utcnow() - dt.timedelta(minutes=1)
    async with factory() as db:
        await db.execute(update(AssetGroup).where(AssetGroup.id == g["id"]).values(show_until=past))
        await db.execute(update(Asset).where(Asset.group_id == g["id"]).values(show_eff_until=past))
        await db.commit()
    assert await _titles(admin) == ALL8
    assert (await _show(admin, a["id"]))["source"] == "global"
    assert {x["name"]: x["show"] for x in (await admin.get("/api/groups")).json()} == {"Test": None}

    async with factory() as db:
        assert (await jobs.maintenance(db))["show_expired"] == 1
    async with factory() as db:
        group = await db.get(AssetGroup, g["id"])
        assert group.show_level == "" and group.show_until is None and group.show_reason == ""
        asset = await db.get(Asset, a["id"])
        assert asset.show_eff == "all" and asset.show_eff_until is None
    log = await _audit(factory, "group_show_expired")
    assert len(log) == 1 and log[0].username == "system" and log[0].target == "Test"
    assert "pause until" in log[0].detail and "set by admin" in log[0].detail


async def test_recompute_on_move_parent_change_create_and_delete(app, admin, factory):
    crit = await _group(admin, "Critical-only")
    plain = await _group(admin, "Plain")
    await admin.put(f"/api/groups/{crit['id']}/show", json={"level": "critical"})
    a = await make_asset(admin, "host", "192.0.2.80", "srv-80", group_id=plain["id"])
    await _mixed(factory, a["id"])
    only_crit = {"Finding 1 critical", "Finding 5 high P1"}

    async def titles() -> set[str]:
        return await _titles(admin, asset_id=a["id"])

    assert await titles() == ALL8
    r = await admin.patch(f"/api/assets/{a['id']}", json={"group_id": crit["id"]})
    assert r.status_code == 200 and r.json()["show"]["level"] == "critical"
    assert await titles() == only_crit
    r = await admin.post("/api/assets/bulk", json={"ids": [a["id"]], "action": "move", "group_id": plain["id"]})
    assert r.status_code == 200, r.text
    assert await titles() == ALL8
    # подгруппа наследует значение родителя
    r = await admin.patch(f"/api/groups/{plain['id']}", json={"parent_id": crit["id"]})
    assert r.status_code == 200, r.text
    assert await titles() == only_crit
    assert (await _show(admin, a["id"]))["group_name"] == "Critical-only"
    # новый объект в группе сразу под ее порогом
    b = await make_asset(admin, "host", "192.0.2.81", "srv-81", group_id=crit["id"])
    assert b["show"]["level"] == "critical"
    async with factory() as db:
        assert (await db.get(Asset, b["id"])).show_eff == "critical"
    # группа удалена: ее значение больше ни на что не действует
    assert (await admin.delete(f"/api/groups/{crit['id']}")).status_code == 204
    assert await titles() == ALL8
    async with factory() as db:
        rows = (await db.execute(select(Asset.id, Asset.show_eff).where(Asset.id.in_([a["id"], b["id"]])))).all()
    assert {x.show_eff for x in rows} == {"all"}
    # снять группу у объекта - тоже пересчет
    await admin.put(f"/api/groups/{plain['id']}/show", json={"level": "high"})
    assert len(await titles()) == 4
    r = await admin.patch(f"/api/assets/{a['id']}", json={"clear_group": True})
    assert r.status_code == 200 and r.json()["show"]["source"] == "global"
    assert await titles() == ALL8


async def test_global_threshold_kev_exception_and_pause(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.71", "app-71")
    b = await make_asset(admin, "host", "192.0.2.72", "app-72")
    async with factory() as db:
        db.add_all([Vuln(id="CVE-2099-5001", title="Exploited flaw", severity="medium", kev=True),
                    Vuln(id="CVE-2099-5002", title="Quiet flaw", severity="medium")])
        db.add_all([
            _f(a["id"], 1, severity="medium", cves=["CVE-2099-5001"]),
            _f(a["id"], 2, severity="medium", cves=["CVE-2099-5002"]),
            _f(a["id"], 3, severity="low"),
            _f(a["id"], 4, source="pkg", severity="medium", priority="P3", cves=["CVE-2099-5001"]),
            _f(b["id"], 1, severity="critical"),
        ])
        await db.commit()
    everything = {"Finding 1 medium", "Finding 2 medium", "Finding 3 low", "Finding 4 medium P3", "Finding 1 critical"}
    assert await _titles(admin) == everything

    r = await admin.put("/api/show-settings", json={"level": "high", "kev": True})
    assert r.status_code == 200
    # KEV видны и ниже общего порога
    assert await _titles(admin) == {"Finding 1 medium", "Finding 4 medium P3", "Finding 1 critical"}
    prev = (await admin.get("/api/show-settings/preview")).json()
    assert prev == {"total": 5, "levels": {"all": 5, "medium": 4, "high": 3, "critical": 3},
                    "levels_no_kev": {"all": 5, "medium": 4, "high": 1, "critical": 1}}
    assert (await admin.get(f"/api/assets/{a['id']}/show/preview")).json()["levels"] == {
        "all": 4, "medium": 3, "high": 2, "critical": 2}

    await admin.put("/api/show-settings", json={"level": "high", "kev": False})
    assert await _titles(admin) == {"Finding 1 critical"}
    async with factory() as db:
        assert (await db.get(Asset, a["id"])).show_kev is False

    # пауза сильнее флага KEV
    await admin.put("/api/show-settings", json={"level": "high", "kev": True})
    await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause"})
    assert await _titles(admin) == {"Finding 1 critical"}
    # общий порог не действует на объект со своим значением: превью считает его по своему
    prev = (await admin.get("/api/show-settings/preview")).json()
    assert prev["levels"] == {"all": 1, "medium": 1, "high": 1, "critical": 1}

    await admin.put("/api/show-settings", json={"level": "all", "kev": True})
    await admin.delete(f"/api/assets/{a['id']}/show")
    assert await _titles(admin) == everything
    assert [x.detail for x in await _audit(factory, "show_settings")] == [
        "all -> high, kev on", "high -> high, kev off", "high -> high, kev on", "high -> all, kev on"]


async def test_overrides_list_and_group_preview(app, admin, factory):
    lab = await _group(admin, "Lab")
    sub = await _group(admin, "Lab-2", lab["id"])
    x = await make_asset(admin, "host", "192.0.2.90", "lab-x", group_id=lab["id"])
    y = await make_asset(admin, "host", "192.0.2.91", "lab-y", group_id=sub["id"])
    z = await make_asset(admin, "site", "https://old.example.invalid", "old.example.invalid")
    await _mixed(factory, x["id"])
    await _mixed(factory, y["id"])
    await admin.put(f"/api/groups/{lab['id']}/show", json={"level": "critical"})
    until = utcnow() + dt.timedelta(days=7)
    await admin.put(f"/api/assets/{z['id']}/show", json={"level": "pause", "until": until.isoformat(),
                                                          "reason": "moving to a new server"})
    await admin.put(f"/api/assets/{y['id']}/show", json={"level": "high"})
    # истекшее, но еще не снятое значение в список не попадает
    async with factory() as db:
        await db.execute(update(Asset).where(Asset.id == y["id"])
                         .values(show_until=utcnow() - dt.timedelta(minutes=1)))
        await db.commit()
    rows = (await admin.get("/api/show-overrides")).json()
    assert [(r["kind"], r["name"], r["level"]) for r in rows] == [
        ("group", "Lab", "critical"), ("asset", "old.example.invalid", "pause")]
    assert rows[0]["asset_count"] == 2 and rows[0]["by"] == "admin"
    assert rows[1]["asset_kind"] == "site" and rows[1]["reason"] == "moving to a new server"
    assert dt.datetime.fromisoformat(rows[1]["until"]) == until

    # превью группы - по объектам, на которые действует ее значение (y со своим значением тоже:
    # его срок вышел)
    prev = (await admin.get(f"/api/groups/{lab['id']}/show/preview")).json()
    assert prev == {"total": 16, "levels": {"all": 16, "medium": 12, "high": 8, "critical": 4},
                    "levels_no_kev": None}
    await admin.put(f"/api/assets/{y['id']}/show", json={"level": "high"})
    await admin.put(f"/api/groups/{sub['id']}/show", json={"level": "all"})
    prev = (await admin.get(f"/api/groups/{lab['id']}/show/preview")).json()
    assert prev["total"] == 8 and prev["levels"]["critical"] == 2
    assert (await admin.get("/api/groups/999999/show/preview")).status_code == 404


# ---------------------------------------------------------------- оповещения
async def _ingest(factory, asset_id: int, items: list[dict], sources: list[str]) -> None:
    async with factory() as db:
        job = Job(asset_id=asset_id, kind="collect", profile="passive", status="succeeded")
        db.add(job)
        await db.flush()
        await findings.ingest(db, job, items, sources, sources=sources)
        await db.commit()


async def test_alerts_below_threshold_are_not_delivered(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.55", "srv-55")
    await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause", "reason": REASON})
    pkg = [{"source": "pkg", "rule_id": f"CVE-2099-{i:04d}", "title": f"CVE-2099-{i:04d} in examplelib",
            "severity": "critical", "location": f"deb:examplelib|{i}", "package": "examplelib",
            "priority": "P1" if i == 0 else "P3"} for i in range(3)]
    await _ingest(factory, a["id"], pkg, ["pkg"])
    feed = (await admin.get("/api/alerts")).json()
    # событие записано в ленту с пометкой, но в счетчик «новых» не входит
    assert len(feed) == 1 and feed[0]["kind"] == "vulns_new" and feed[0]["muted"] is True
    assert (await admin.get("/api/alerts/unseen-count")).json()["count"] == 0

    # порог: находки не ниже порога - обычное событие, остальное - с пометкой
    await admin.put(f"/api/assets/{a['id']}/show", json={"level": "critical", "reason": REASON})
    scan = [{"source": "service", "rule_id": "service.redis_noauth", "title": "Redis without authentication",
             "severity": "critical", "location": "192.0.2.55:6379"},
            {"source": "http", "rule_id": "http.hsts_missing", "title": "HSTS header is missing", "severity": "low",
             "location": "https://192.0.2.55"},
            {"source": "pkg", "rule_id": "CVE-2099-0100", "title": "CVE-2099-0100 in otherlib", "severity": "high",
             "location": "deb:otherlib|0", "package": "otherlib", "priority": "P1"}]
    await _ingest(factory, a["id"], scan[:2], ["service", "http"])
    await _ingest(factory, a["id"], scan[2:], ["pkg"])
    feed = (await admin.get("/api/alerts", params={"kind": "finding_new"})).json()
    assert {("Redis" in x["text_en"], x["muted"]) for x in feed} == {(True, False), (False, True)}
    async with factory() as db:
        rows = (await db.scalars(select(Alert).where(Alert.kind == "vulns_new").order_by(Alert.id))).all()
        assert [r.muted for r in rows] == [True, False]  # второй раз - P1, не ниже порога

    # канал получает только видимое
    tg = FakeTelegram()
    async with factory() as db, httpx.AsyncClient(transport=httpx.MockTransport(tg.handler)) as http:
        ch = _channel(min_severity="low")
        db.add(ch)
        await db.flush()
        sent = await deliver.process_channel(db, http, ch, "", utcnow() + deliver.HOLD)
        assert sent == 2
        texts = " ".join(m["text"] for m in tg.sent)
        assert "Redis" in texts and "HSTS" not in texts and "examplelib" not in texts and "otherlib" in texts
        await db.rollback()

    # событие без находки (новый порт) сравнивается с порогом по своей важности
    from app import alerts as alerts_mod
    async with factory() as db:
        asset = await db.get(Asset, a["id"])
        high = await alerts_mod.emit(db, "port_opened", "high", "порт", "port", asset=asset)
        crit = await alerts_mod.emit(db, "kev_added", "critical", "kev", "kev", asset=asset)
        assert high.muted is True and crit.muted is False
        await db.rollback()


async def test_global_threshold_alerts_and_kev(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.56", "srv-56")
    async with factory() as db:
        db.add(Vuln(id="CVE-2099-5101", title="Exploited flaw", severity="medium", kev=True))
        await db.commit()
    await admin.put("/api/show-settings", json={"level": "high", "kev": True})
    items = [{"source": "nuclei", "rule_id": "cve-2099-5101", "title": "Exploited panel", "severity": "medium",
              "location": "https://192.0.2.56", "cves": ["CVE-2099-5101"]},
             {"source": "nuclei", "rule_id": "tech.banner", "title": "Version banner", "severity": "medium",
              "location": "https://192.0.2.56/x"}]
    await _ingest(factory, a["id"], items, ["nuclei"])
    feed = (await admin.get("/api/alerts", params={"kind": "finding_new"})).json()
    assert {("Exploited" in x["text_en"], x["muted"]) for x in feed} == {(True, False), (False, True)}
    from app import alerts as alerts_mod
    async with factory() as db:
        asset = await db.get(Asset, a["id"])
        assert (await alerts_mod.emit(db, "port_opened", "medium", "порт", "port", asset=asset)).muted is True
        assert (await alerts_mod.emit(db, "port_opened", "high", "порт", "port", asset=asset)).muted is False
        await db.rollback()
    # пауза: KEV тоже без оповещения
    await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause"})
    items[0]["location"] = "https://192.0.2.56/again"
    await _ingest(factory, a["id"], items[:1], ["nuclei"])
    async with factory() as db:
        last = (await db.scalars(select(Alert).where(Alert.kind == "finding_new").order_by(Alert.id.desc()))).first()
        assert last.muted is True


async def test_hot_ignores_threshold_but_not_pause(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.57", "srv-57")
    b = await make_asset(admin, "host", "192.0.2.58", "srv-58")
    now = utcnow()
    async with factory() as db:
        # не массовое ПО: в «Горячее» попадает только потому, что есть у нас
        for cve in ("CVE-2099-3001", "CVE-2099-3002"):
            db.add(Vuln(id=cve, state="PUBLISHED", published=now - dt.timedelta(days=1), title=f"{cve} example",
                        cvss_score=9.8, severity="critical", epss=0.6,
                        affected=[{"vendor": "ExampleSoft", "product": "examplelib"}]))
        db.add_all([_f(a["id"], 1, source="pkg", severity="critical", priority="P2", cves=["CVE-2099-3001"]),
                    _f(b["id"], 1, source="pkg", severity="critical", priority="P2", cves=["CVE-2099-3001"]),
                    _f(a["id"], 2, source="pkg", severity="critical", priority="P2", cves=["CVE-2099-3002"])])
        await db.commit()

    async def hot() -> dict[str, int]:
        return {x["id"]: x["assets"] for x in (await admin.get("/api/alerts/hot")).json()["items"]}

    assert await hot() == {"CVE-2099-3001": 2, "CVE-2099-3002": 1}
    await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause", "reason": REASON})
    assert await hot() == {"CVE-2099-3001": 1}
    # ниже порога (P2 при «только критичные») горячее все равно считается: так велит общий порог
    await admin.put(f"/api/assets/{a['id']}/show", json={"level": "critical", "reason": REASON})
    assert await hot() == {"CVE-2099-3001": 2, "CVE-2099-3002": 1}
    await admin.put("/api/show-settings", json={"level": "all", "kev": False})
    assert await hot() == {"CVE-2099-3001": 1}


# ---------------------------------------------------------------- поиск и каталог CVE
async def test_search_hides_findings_below_threshold_but_finds_the_asset(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.59", "quiet-srv")
    await _mixed(factory, a["id"])
    url = f"/api/assets/{a['id']}/show"

    async def found(**params) -> dict[str, bool]:
        r = await admin.get("/api/search", params={"q": "Finding", **params})
        assert r.status_code == 200, r.text
        return {f["title"]: f["muted"] for f in r.json()["findings"]}

    async def asset_paused() -> bool:
        body = (await admin.get("/api/search", params={"q": "quiet-s"})).json()
        assert [x["id"] for x in body["assets"]] == [a["id"]]  # объект находится и на паузе
        return body["assets"][0]["paused"]

    assert len(await found()) == 8 and not any((await found()).values()) and await asset_paused() is False

    # пауза: находок объекта в поиске нет, с muted=1 - все с пометкой
    until = utcnow() + dt.timedelta(days=1)
    r = await admin.put(url, json={"level": "pause", "reason": REASON, "until": until.isoformat()})
    assert r.status_code == 200
    assert await found() == {} and await asset_paused() is True
    shown = await found(muted=1)
    assert len(shown) == 8 and all(shown.values())
    async with factory() as db:
        f9 = _f(a["id"], 9, source="pkg", severity="critical", priority="P3", cves=["CVE-2099-4100"])
        f9.title = "examplelib flaw"
        db.add(f9)
        await db.commit()
    assert (await admin.get("/api/search", params={"q": "CVE-2099-4100"})).json()["findings"] == []

    # только критичные: видно critical и P1, остальное - только с muted=1
    await admin.put(url, json={"level": "critical", "reason": REASON})
    assert await found() == {"Finding 1 critical": False, "Finding 5 high P1": False}
    assert await asset_paused() is False
    shown = await found(muted=1)
    assert len(shown) == 8 and sum(shown.values()) == 6

    # срок вышел: пауза не действует еще до фонового цикла
    await admin.put(url, json={"level": "pause", "reason": REASON, "until": until.isoformat()})
    past = utcnow() - dt.timedelta(minutes=1)
    async with factory() as db:
        await db.execute(update(Asset).where(Asset.id == a["id"]).values(show_until=past, show_eff_until=past))
        await db.commit()
    assert len(await found()) == 8 and not any((await found()).values()) and await asset_paused() is False


async def test_vuln_catalog_ignores_findings_below_threshold(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.60", "quiet-db")
    b = await make_asset(admin, "host", "192.0.2.61", "loud-db")
    async with factory() as db:
        db.add_all([Vuln(id=f"CVE-2099-42{i:02d}", title=f"Example flaw {i}", severity="high") for i in range(1, 5)])
        db.add_all([
            _f(a["id"], 1, severity="critical", cves=["CVE-2099-4201"]),
            _f(a["id"], 2, severity="medium", cves=["CVE-2099-4202"]),
            _f(a["id"], 3, source="pkg", severity="critical", priority="P2", cves=["CVE-2099-4203"]),
            _f(a["id"], 4, source="pkg", severity="high", priority="P3", status="accepted", cves=["CVE-2099-4204"]),
            _f(b["id"], 1, source="pkg", severity="high", priority="P3", cves=["CVE-2099-4204"]),
        ])
        await db.commit()
    url = f"/api/assets/{a['id']}/show"

    async def in_use() -> tuple[int, set[str]]:
        stats = (await admin.get("/api/vulns/stats")).json()
        ids = {v["id"] for v in (await admin.get("/api/vulns", params={"in_use": 1})).json()}
        return stats["in_use"], ids

    async def card(cve: str, **params) -> tuple[list[tuple[str, bool]], int]:
        r = await admin.get(f"/api/vulns/{cve}", params=params)
        assert r.status_code == 200, r.text
        return [(x["asset_name"], x["muted"]) for x in r.json()["assets"]], r.json()["muted"]

    everything = {"CVE-2099-4201", "CVE-2099-4202", "CVE-2099-4203", "CVE-2099-4204"}
    assert await in_use() == (4, everything)
    assert await card("CVE-2099-4204") == ([("quiet-db", False), ("loud-db", False)], 0)

    # пауза: «есть у нас» - только то, что есть на остальных объектах
    r = await admin.put(url, json={"level": "pause", "reason": REASON})
    assert r.status_code == 200
    assert await in_use() == (1, {"CVE-2099-4204"})
    assert await card("CVE-2099-4201") == ([], 1)
    assert await card("CVE-2099-4204") == ([("loud-db", False)], 1)
    assert await card("CVE-2099-4201", muted=1) == ([("quiet-db", True)], 1)

    # высокие и выше: critical и P2 видны, medium и P3 (в том числе принятая) - нет
    await admin.put(url, json={"level": "high", "reason": REASON})
    assert await in_use() == (3, {"CVE-2099-4201", "CVE-2099-4203", "CVE-2099-4204"})
    assert await card("CVE-2099-4201") == ([("quiet-db", False)], 0)
    assert await card("CVE-2099-4202") == ([], 1)
    assert await card("CVE-2099-4204") == ([("loud-db", False)], 1)

    await admin.delete(url)
    assert await in_use() == (4, everything)


# ---------------------------------------------------------------- миграция 0030
async def test_migration_moves_mute_to_threshold_and_back(app, admin, factory):
    from tests.test_retention import _alembic, _head

    ids = [(await make_asset(admin, target=f"192.0.2.{100 + i}"))["id"] for i in range(4)]
    until = utcnow() + dt.timedelta(days=5)
    old = text("UPDATE assets SET mute_mode = :mode, mute_min = :min, mute_until = :until, mute_reason = :reason, "
               "mute_by = 'oper', mute_at = now() WHERE id = :id")
    await asyncio.to_thread(_alembic, "downgrade", "0029")
    try:
        async with factory() as db:
            await db.execute(old, {"mode": "all", "min": "", "until": until, "reason": "old box", "id": ids[0]})
            await db.execute(old, {"mode": "below", "min": "critical", "until": None, "reason": "r1", "id": ids[1]})
            await db.execute(old, {"mode": "below", "min": "high", "until": None, "reason": "r2", "id": ids[2]})
            await db.commit()
    finally:
        await asyncio.to_thread(_alembic, "upgrade", "head")
        await factory.kw["bind"].dispose()  # у соединений пула могли остаться планы старой схемы
    async with factory() as db:
        assert await db.scalar(text("SELECT version_num FROM alembic_version")) == _head()
        rows = (await db.execute(text(
            "SELECT show_level, show_until, show_reason, show_by, show_eff, show_eff_until FROM assets "
            "WHERE id = ANY(:ids) ORDER BY id"), {"ids": ids})).all()
    assert [r.show_level for r in rows] == ["pause", "critical", "high", ""]
    assert (rows[0].show_until, rows[0].show_reason, rows[0].show_by) == (until, "old box", "oper")
    assert [(r.show_eff, r.show_eff_until) for r in rows] == [
        ("pause", until), ("critical", None), ("high", None), ("all", None)]
    assert (await _show(admin, ids[0]))["level"] == "pause"

    # откат: уровней all и medium у заглушения не было - они снимаются
    await admin.put(f"/api/assets/{ids[3]}/show", json={"level": "medium", "reason": "lossy"})
    await asyncio.to_thread(_alembic, "downgrade", "0029")
    try:
        async with factory() as db:
            back = (await db.execute(text(
                "SELECT mute_mode, mute_min, mute_until, mute_reason FROM assets WHERE id = ANY(:ids) ORDER BY id"),
                {"ids": ids})).all()
    finally:
        await asyncio.to_thread(_alembic, "upgrade", "head")
        await factory.kw["bind"].dispose()
    assert [tuple(r) for r in back] == [("all", "", until, "old box"), ("below", "critical", None, "r1"),
                                        ("below", "high", None, "r2"), ("", "", None, "")]
