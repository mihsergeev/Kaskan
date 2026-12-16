"""Ряды по дням для обзора."""

from app.models import Finding
from app.sessions import utcnow
from tests.conftest import make_asset


async def test_trends(app, admin, factory):
    a = await make_asset(admin, target="192.0.2.40")
    await make_asset(admin, target="192.0.2.41")
    async with factory() as db:
        db.add_all([
            Finding(asset_id=a["id"], fingerprint="t1", source="tls", rule_id="tls.x", title="x", severity="high"),
            Finding(asset_id=a["id"], fingerprint="t2", source="tls", rule_id="tls.y", title="y", severity="low"),
            Finding(asset_id=a["id"], fingerprint="t3", source="pkg", rule_id="CVE-2099-0001", title="z",
                    severity="high", priority="P1"),
            # уязвимость образа - пакетная, в находки скана не попадает
            Finding(asset_id=a["id"], fingerprint="t4", source="image", rule_id="CVE-2099-0002", title="w",
                    severity="critical", priority="P2"),
        ])
        await db.commit()
    r = await admin.get("/api/overview/trends?days=7")
    assert r.status_code == 200, r.text
    t = r.json()
    assert len(t["days"]) == 7 and t["days"][-1] == utcnow().date().isoformat()
    assert t["assets"][-1] == 2 and len(t["new_cves"]) == 7
    assert t["new_findings_high"][-1] == 1 and t["new_packages_urgent"][-1] == 2
    assert (await admin.get("/api/overview/trends?days=3")).status_code == 422


async def test_findings_overdue_filter(app, admin, factory):
    """Плитка «Просрочено» ведет на список с этим фильтром: в нем те же записи, что в сводке."""
    import datetime as dt

    a = await make_asset(admin, target="192.0.2.42")
    now = utcnow()
    async with factory() as db:
        db.add_all([
            Finding(asset_id=a["id"], fingerprint="o1", source="pkg", rule_id="CVE-2099-0101", title="late",
                    severity="high", priority="P1", due_at=now - dt.timedelta(days=1)),
            Finding(asset_id=a["id"], fingerprint="o2", source="pkg", rule_id="CVE-2099-0102", title="fresh",
                    severity="high", priority="P1", due_at=now + dt.timedelta(days=5)),
        ])
        await db.commit()
    rows = (await admin.get("/api/findings?kind=packages&overdue=true")).json()
    assert [r["rule_id"] for r in rows] == ["CVE-2099-0101"]
    assert (await admin.get("/api/findings/summary")).json()["packages_overdue"] == 1
    assert len((await admin.get("/api/findings?kind=packages&priority=P1")).json()) == 2
