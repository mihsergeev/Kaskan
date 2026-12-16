"""Задачи объекта строятся по всем открытым находкам сканов, а не по первым MAX_FINDINGS.

Раньше вкладка «Задачи» карточки и отчет группировали только первые MAX_FINDINGS находок (самые важные), и у
объекта с сотнями критичных и высоких находок средние и низкие выпадали из задач «Запланировать» и «Низкий
приоритет» - расходились с плитками и «По объектам» обзора (fix_tasks.all_by_asset читает все находки).
Предел остается только у списка находок в отчете.

Данные синтетические: адреса 192.0.2.0/24, имена example.invalid.
"""

from app import fix_tasks as ft
from app import reports
from app.models import Asset, Finding
from app.sessions import utcnow
from tests.conftest import make_asset

CRIT, HIGH = 200, 120  # вместе больше MAX_FINDINGS: средние и низкие идут после первых 300


def _scan(aid: int, n: int, rule: str, sev: str, *, remediation: str = "") -> Finding:
    return Finding(asset_id=aid, fingerprint=f"lim-{n}", source="host", rule_id=rule, title=f"{rule} title",
                   severity=sev, status="open", location=f"192.0.2.77:{1000 + n}/tcp", remediation=remediation)


async def test_card_tasks_use_all_scan_findings(app, admin, factory):
    assert CRIT + HIGH > reports.MAX_FINDINGS
    a = await make_asset(admin, target="192.0.2.77", name="lim-77.example.invalid")
    aid = a["id"]
    rows, n = [], 0
    for rule, sev, k in (("host.synthetic_critical", "critical", CRIT), ("host.synthetic_high", "high", HIGH),
                         # средняя того же правила, что высокие: та же задача, на одну находку больше
                         ("host.synthetic_high", "medium", 1),
                         ("host.reboot_required", "medium", 3), ("host.motd_banner", "low", 2),
                         ("host.info_only", "info", 2)):
        for _ in range(k):
            n += 1
            rows.append(_scan(aid, n, rule, sev, remediation=f"fix {rule}"))
    async with factory() as db:
        db.add_all(rows)
        await db.commit()

    async with factory() as db:
        every = (await ft.all_by_asset(db, [aid], utcnow()))[aid]
    want = sorted((t.key, t.tier, t.count) for t in every)
    assert {t.tier for t in every} == {"fix", "plan", "low"}

    body = (await admin.get(f"/api/assets/{aid}/tasks")).json()
    card = body["fix_tasks"]
    # ступени fix/plan/low карточки - те же задачи с тем же числом находок, что у обзора
    assert sorted((t["key"], t["tier"], t["count"]) for t in card) == want
    assert [(t["key"], t["tier"]) for t in card if not t["counted"]] == [
        ("rule:host.reboot_required", "plan"), ("rule:host.motd_banner", "low"), ("rule:host.info_only", "low")]
    high = next(t for t in card if t["key"] == "rule:host.synthetic_high")
    assert (high["tier"], high["count"]) == ("fix", HIGH + 1)
    # группы задач и их списки находок (task_finding_ids, без предела) - по одним ключам и одним находкам
    assert sum(g["count"] for g in body["tasks"]) == n
    assert all(len(g["finding_ids"]) == g["count"] for g in body["tasks"])

    v = (await admin.get("/api/overview/vulns")).json()
    tiers: dict[str, list] = {}
    for t in card:
        tiers.setdefault(t["tier"], []).append(t)
    for tier in ("plan", "low"):
        assert v[f"{tier}_tasks"] == len(tiers[tier])
        assert v[f"{tier}_task_findings"] == sum(t["count"] for t in tiers[tier])
        assert v[f"{tier}_task_assets"] == 1
    row = next(r for r in v["by_asset"] if r["id"] == aid)
    assert row["total"] == len(tiers["fix"]) == v["tasks"]

    # отчет и предпросмотр: те же группы по всем находкам, а список находок - первые MAX_FINDINGS, важные первыми
    p = (await admin.get("/api/reports/preview", params={"scope": "asset", "id": aid})).json()
    assert p["rows"]["tasks"] == len(body["tasks"])
    assert p["rows"]["findings"] == reports.MAX_FINDINGS
    async with factory() as db:
        rep = await reports.gather(db, "asset", aid)
        groups = {g.key: g for g in (await reports.asset_task_groups(db, await db.get(Asset, aid), utcnow()))}
    ar = rep.assets[0]
    assert len(ar.findings) == reports.MAX_FINDINGS
    assert [f.severity for f in ar.findings] == ["critical"] * CRIT + ["high"] * (reports.MAX_FINDINGS - CRIT)
    assert {g.key: g.count for g in ar.groups} == {k: g.count for k, g in groups.items()}
    assert sorted((t.key, t.tier, t.count) for t in ar.fix) == want
    # описание и рекомендация группы - у ее первой находки, хоть их и читаем отдельно
    assert all(g.remediation == f"fix {k.removeprefix('rule:')}" for k, g in groups.items())
