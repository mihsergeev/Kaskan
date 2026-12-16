"""Короткие факты снимка (host_snapshots.summary): список объектов и обзор не читают report.

- факты в списке (контейнеры, ОС) те же, что раньше считались из report в SQL;
- запросы списка объектов и первой страницы отчета не выбирают host_snapshots.report и sbom;
- summary считается при вставке и при смене report, миграция 0045 заполняет последние снимки.

Данные синтетические: адреса 192.0.2.0/24 и 2001:db8::/32.
"""

import datetime as dt
import importlib.util
import re
from pathlib import Path

from sqlalchemy import case, event, func, select, text, update
from sqlalchemy.dialects.postgresql import distinct_on

from app import reports, snapshot_facts
from app.hardening.catalog import VERSION as HVERSION
from app.models import Asset, HardeningResult, HostSnapshot
from app.sessions import utcnow
from tests.conftest import make_asset
from tests.test_collector import make_report

HEAVY = re.compile(r"host_snapshots\.(report|sbom)\b")
MIGRATION = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "0045_snapshot_summary.py"
REPORT = {
    "host": {"hostname": "web-71", "os": {"id": "ubuntu", "version_id": "26.04", "pretty_name": "Ubuntu 26.04 LTS"},
             "kernel": {"release": "7.0.0-28-generic"}, "virtualization": "kvm"},
    "docker": {"present": True, "version": "29.10.1", "containers": [{"name": f"app-{i}"} for i in range(4)]},
    "listening": [
        {"address": "0.0.0.0", "port": 22, "proto": "tcp"},  # noqa: S104 - адрес из отчета, не привязка
        {"address": "127.0.0.1", "port": 5432, "proto": "tcp"},
        {"address": "192.0.2.71", "port": 443, "proto": "tcp"},
        {"address": "192.0.2.80", "port": 8080, "proto": "tcp"},
        {"address": "[2001:db8::71]", "port": 443, "proto": "tcp"},
        {"address": "fe80::1", "port": 546, "proto": "udp"},
        {"address": "not-an-ip", "port": 1, "proto": "tcp"},
        {"address": "192.0.2.80", "port": 8443, "proto": "tcp"},
    ],
    # объемная часть отчета, которую список читать не должен
    "services": [f"svc-{i}.service" for i in range(500)],
}


def test_summarize_host_and_cluster():
    s = snapshot_facts.summarize("agent", REPORT)
    assert s == {"os_name": "Ubuntu 26.04 LTS", "kernel": "7.0.0-28-generic", "virtualization": "kvm",
                 "docker": True, "docker_version": "29.10.1", "containers": 4,
                 "addresses": ["192.0.2.71", "192.0.2.80", "2001:db8::71"],
                 # веб-порты без процесса и контейнера: порт известен, кто на нем - нет
                 "web": [{"port": p, "name": "", "origin": ""} for p in (443, 8080, 8443)], "kubernetes": ""}
    k = snapshot_facts.summarize("k8s", {"version": {"git_version": "v1.35.2"}, "nodes": [{}, {}, {}]})
    assert k == {"k8s": "v1.35.2", "nodes": 3}
    # недоверенный ввод: чужие типы не ломают и не попадают в факты
    bad = snapshot_facts.summarize("ssh", {"host": "x", "docker": {"present": "yes", "containers": "many"},
                                           "listening": [None, 5, {"address": ["192.0.2.1"]}]})
    assert bad["containers"] is None and bad["docker"] is False and bad["addresses"] == [] and bad["os_name"] == ""
    assert snapshot_facts.summarize("ssh", None)["addresses"] == []


async def _snapshots(admin, factory) -> tuple[dict, dict]:
    host = await make_asset(admin, "host", "192.0.2.71", "srv-71")
    bare = await make_asset(admin, "host", "192.0.2.72", "srv-72")
    now = utcnow()
    async with factory() as db:
        db.add_all([
            HostSnapshot(asset_id=host["id"], mode="agent", collected_at=now - dt.timedelta(days=1),
                         hostname="web-71", os_id="ubuntu", os_version="26.04",
                         report={"docker": {"present": True, "containers": [{"name": "old"}]}}),
            HostSnapshot(asset_id=host["id"], mode="agent", collected_at=now, hostname="web-71", os_id="ubuntu",
                         os_version="26.04", package_count=812, report=REPORT),
            # без docker и без pretty_name: ОС из os_id и версии, контейнеров нет
            HostSnapshot(asset_id=bare["id"], mode="ssh", collected_at=now, hostname="srv-72", os_id="debian",
                         os_version="13", report={"host": {"os": {"id": "debian"}}}),
        ])
        await db.flush()
        # оценка защищенности уже посчитана: сводки не пересчитывают ее (это читало бы report)
        for snap in (await db.scalars(select(HostSnapshot).where(HostSnapshot.collected_at == now))).all():
            db.add(HardeningResult(asset_id=snap.asset_id, snapshot_id=snap.id, kind="host", version=HVERSION,
                                   checks=[]))
        await db.commit()
    return host, bare


async def _old_facts(factory) -> dict[int, tuple]:
    """Как список считал факты до summary: из report последнего снимка в SQL."""
    latest = (select(HostSnapshot.id).ext(distinct_on(HostSnapshot.asset_id))
              .order_by(HostSnapshot.asset_id, HostSnapshot.collected_at.desc()).subquery())
    containers = HostSnapshot.report[("docker", "containers")]
    async with factory() as db:
        rows = await db.execute(
            select(HostSnapshot.asset_id,
                   case((func.jsonb_typeof(containers) == "array", func.jsonb_array_length(containers))),
                   HostSnapshot.os_id, HostSnapshot.os_version,
                   HostSnapshot.report[("host", "os", "pretty_name")].astext)
            .join(latest, latest.c.id == HostSnapshot.id))
        return {a: (n, (os_id or "")[:64], ((pretty or "").strip() or f"{os_id} {ver}".strip())[:200])
                for a, n, os_id, ver, pretty in rows}


def _capture(factory, statements: list[str]):
    def listen(conn, cursor, statement, params, context, executemany):
        statements.append(statement)

    sync_engine = factory.kw["bind"].sync_engine
    event.listen(sync_engine, "before_cursor_execute", listen)
    return lambda: event.remove(sync_engine, "before_cursor_execute", listen)


async def test_list_facts_match_old_and_skip_report(app, admin, factory):
    host, bare = await _snapshots(admin, factory)
    old = await _old_facts(factory)

    statements: list[str] = []
    stop = _capture(factory, statements)
    try:
        rows = (await admin.get("/api/assets")).json()
        preview = await admin.get("/api/reports/preview?scope=all")
    finally:
        stop()
    assert preview.status_code == 200, preview.text
    facts = {r["id"]: r["facts"] for r in rows}
    for asset_id, (n, os_id, os_name) in old.items():
        assert (facts[asset_id]["containers"], facts[asset_id]["os_id"], facts[asset_id]["os_name"]) == \
            (n, os_id, os_name)
    assert facts[host["id"]]["containers"] == 4 and facts[host["id"]]["os_name"] == "Ubuntu 26.04 LTS"
    assert facts[bare["id"]]["containers"] is None and facts[bare["id"]]["os_name"] == "debian 13"

    snaps = [s for s in statements if "host_snapshots" in s]
    assert snaps, "список и обзор читают снимки"
    for s in snaps:
        assert not HEAVY.search(s), s
    # адрес в обзоре - цель и имя сервера из снимка
    assert {r["address"] for r in preview.json()["risk"]} <= {"192.0.2.71 · web-71"}


async def test_host_info_from_summary(app, admin, factory):
    host, _ = await _snapshots(admin, factory)
    async with factory() as db:
        asset = await db.get(Asset, host["id"])
        snaps = await reports.latest_snapshots(db, [asset])
        info = reports.host_info(asset, snaps[asset.id])
    assert info["os"] == "Ubuntu 26.04 LTS" and info["kernel"] == "7.0.0-28-generic" and info["packages"] == 812
    assert info["containers"] == 4 and info["docker"] == "29.10.1" and info["hostname"] == "web-71"
    # цель объекта не повторяется в адресах сервера
    assert info["addresses"] == ["192.0.2.80", "2001:db8::71"]


async def test_summary_follows_report_and_backfill(app, admin, factory):
    host, bare = await _snapshots(admin, factory)
    async with factory() as db:
        snap = await db.scalar(select(HostSnapshot).where(HostSnapshot.asset_id == bare["id"]))
        assert snap.summary["containers"] is None
        # отчет меняется на месте (самопроверка панели так делает): summary вслед за ним
        snap.report = {"docker": {"present": True, "containers": [{"name": "a"}, {"name": "b"}]}}
        await db.commit()
    rows = (await admin.get("/api/assets")).json()
    assert {r["id"]: r["facts"]["containers"] for r in rows}[bare["id"]] == 2

    # миграция 0045: снимки до нее - с пустым summary; заполняются только последние
    async with factory() as db:
        await db.execute(update(HostSnapshot).values(summary={}))
        await db.commit()
    spec = importlib.util.spec_from_file_location("migration_0045", MIGRATION)
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    engine = factory.kw["bind"]
    async with engine.begin() as conn:
        assert await conn.run_sync(mig.backfill) == 2
    async with factory() as db:
        got = dict((await db.execute(select(HostSnapshot.collected_at, HostSnapshot.summary)
                                     .where(HostSnapshot.asset_id == host["id"]))).all())
        rows = (await db.execute(text("select count(*) from host_snapshots where summary = '{}'::jsonb"))).scalar()
    newest, oldest = max(got), min(got)
    assert got[newest] == snapshot_facts.summarize("agent", REPORT) and got[oldest] == {}
    assert rows == 1
    facts = {r["id"]: r["facts"] for r in (await admin.get("/api/assets")).json()}
    assert facts[host["id"]]["containers"] == 4 and facts[bare["id"]]["containers"] == 2


async def test_preview_recomputes_score_after_light_snapshots(app, admin, factory):
    """Оценки нет (новая логика проверок): первая страница отчета пересчитывает ее по полному отчету,
    хотя снимок уже загружен в сессию без report (latest_snapshots)."""
    a = await make_asset(admin, "host", "192.0.2.73", "srv-73")
    rep = make_report()
    rep.pop("sbom", None)
    rep.pop("packages", None)
    async with factory() as db:
        db.add(HostSnapshot(asset_id=a["id"], mode="agent", collected_at=utcnow(), hostname="web-1",
                            os_id="debian", os_version="11", report=rep))
        await db.commit()
    p = await admin.get("/api/reports/preview?scope=all")
    assert p.status_code == 200, p.text
    assert p.json()["score"] is not None
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(HardeningResult)) == 1
