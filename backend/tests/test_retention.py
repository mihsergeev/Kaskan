"""Сроки хранения истории: ночная чистка, настройки и права; повторное сопоставление не
переписывает находки, компактный кэш matcher; миграция 0018 не падает на занятой таблице.

Данные синтетические, адреса документационные.
"""

import asyncio
import os
import time
from datetime import datetime, timedelta

from sqlalchemy import func, select, text

from app import findings, retention
from app.match import merge, osv_engine, service
from app.models import Alert, AuditLog, Finding, FindingEvent, HostSnapshot, Job
from app.sessions import utcnow
from tests.conftest import HERE, PW_VIEWER, TEST_DB_URL, elevate, login, make_asset, make_client

PW_OPERATOR = "Operator-pass-0001"
NIGHT = datetime(2099, 1, 1, 23, 30, tzinfo=utcnow().tzinfo)


def _ago(days: float) -> datetime:
    return utcnow() - timedelta(days=days)


def _job(asset_id: int, days: float, kind: str = "external", status: str = "succeeded") -> Job:
    t = _ago(days)
    return Job(asset_id=asset_id, kind=kind, profile="standard", status=status, created_at=t,
               finished_at=t if status != "running" else None)


def _snap(asset_id: int, days: float, job: Job | None = None) -> HostSnapshot:
    return HostSnapshot(asset_id=asset_id, mode="agent", collected_at=_ago(days), report={},
                        job_id=job.id if job else None)


def _finding(asset_id: int, rule: str, *, status: str = "open", fixed_days: float | None = None,
             job: Job | None = None) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=findings.fingerprint("scan", rule, "192.0.2.10"), source="scan",
                   rule_id=rule, title=rule, severity="low", status=status, location="192.0.2.10",
                   fixed_at=_ago(fixed_days) if fixed_days is not None else None, last_job_id=job.id if job else None)


async def _count(db, model, *where) -> int:
    return await db.scalar(select(func.count()).select_from(model).where(*where)) or 0


async def test_purge_removes_only_rows_older_than_the_term(admin, factory):
    a = (await make_asset(admin))["id"]
    lone = (await make_asset(admin, target="192.0.2.11"))["id"]
    async with factory() as db:
        j_old = _job(a, 800)                                  # старая, не последняя своего вида
        j_ref = _job(a, 800)                                  # старая, но на нее ссылается находка
        j_new = _job(a, 1)                                    # свежая
        j_only = _job(a, 800, kind="discovery")               # старая, но последняя своего вида
        j_running = _job(a, 800, kind="collect", status="running")
        j_snap_kept = _job(a, 800, kind="collect")            # на нее ссылается последний снимок
        j_snap_gone = _job(a, 800, kind="collect")            # снимок удалится - удалится и она
        j_collect_new = _job(a, 1, kind="collect")
        db.add_all([j_old, j_ref, j_new, j_only, j_running, j_snap_kept, j_snap_gone, j_collect_new])
        await db.flush()
        db.add_all([_snap(a, 800, j_snap_gone), _snap(a, 400), _snap(a, 1, j_snap_kept), _snap(lone, 800)])
        f_open = _finding(a, "open-rule", job=j_ref)
        f_fixed_old = _finding(a, "fixed-old", status="fixed", fixed_days=800)
        f_fixed_new = _finding(a, "fixed-new", status="fixed", fixed_days=10)
        db.add_all([f_open, f_fixed_old, f_fixed_new])
        await db.flush()
        db.add_all([
            FindingEvent(finding_id=f_open.id, kind="opened", ts=_ago(800)),
            FindingEvent(finding_id=f_open.id, kind="status:open->accepted", ts=_ago(1)),
            FindingEvent(finding_id=f_fixed_old.id, kind="fixed", ts=_ago(1)),
            Alert(kind="finding_new", created_at=_ago(800)),
            Alert(kind="finding_new", created_at=_ago(1)),
            AuditLog(action="login_ok", ts=_ago(800)),
            AuditLog(action="login_ok", ts=_ago(400)),
        ])
        await db.commit()
        ids = {"old": j_old.id, "snap_gone": j_snap_gone.id, "fixed_old": f_fixed_old.id}

    # недавнее не считается к удалению
    async with factory() as db:
        usage = {u["key"]: u for u in await retention.usage(db, await retention.get_days(db))}
    assert usage["jobs"]["expired"] == 1  # j_snap_gone держит старый снимок до его удаления
    assert usage["alerts"]["expired"] == 1 and usage["host_snapshots"]["expired"] == 2
    assert usage["fixed_findings"]["days"] == 0 and usage["fixed_findings"]["expired"] == 0

    state = await retention.run(factory)
    assert state["deleted"] == {"finding_events": 1, "host_snapshots": 2, "jobs": 2, "alerts": 1, "audit_log": 1}
    assert state["unfinished"] == []
    async with factory() as db:
        left = set((await db.scalars(select(Job.id))).all())
        assert ids["old"] not in left and ids["snap_gone"] not in left and len(left) == 6
        assert await _count(db, HostSnapshot, HostSnapshot.asset_id == a) == 1
        assert await _count(db, HostSnapshot, HostSnapshot.asset_id == lone) == 1  # единственный снимок остается
        assert await _count(db, FindingEvent) == 2 and await _count(db, Alert) == 1
        assert await _count(db, AuditLog, AuditLog.ts < _ago(700)) == 0
        assert await _count(db, AuditLog, AuditLog.ts < _ago(300)) == 1  # 400 дней - меньше двух лет
        # закрытые находки по умолчанию не удаляются
        assert await _count(db, Finding) == 3
        # чистка записана в журнал действий
        rec = (await db.scalars(select(AuditLog).where(AuditLog.action == "retention_purge"))).one()
        assert rec.username == "system" and "jobs=2" in rec.detail

    # включили удаление закрытых находок: старая уходит вместе со своими событиями
    async with factory() as db:
        await retention.set_days(db, {"fixed_findings": 365})
        await db.commit()
    state = await retention.run(factory)
    assert state["deleted"]["fixed_findings"] == 1
    async with factory() as db:
        assert await db.get(Finding, ids["fixed_old"]) is None
        assert await _count(db, Finding) == 2 and await _count(db, FindingEvent) == 1


async def test_purge_goes_in_batches(admin, factory, monkeypatch):
    monkeypatch.setattr(retention, "BATCH", 3)
    async with factory() as db:
        db.add_all([Alert(kind="finding_new", created_at=_ago(400)) for _ in range(7)])
        db.add(Alert(kind="finding_new", created_at=_ago(10)))
        await db.commit()
    assert (await retention.run(factory))["deleted"]["alerts"] == 7
    monkeypatch.setattr(retention, "MAX_BATCHES", 1)
    async with factory() as db:
        db.add_all([Alert(kind="finding_new", created_at=_ago(400)) for _ in range(5)])
        await db.commit()
    # потолок пачек за ночь: остаток - следующей ночью
    state = await retention.run(factory)
    assert state["deleted"]["alerts"] == 3 and state["unfinished"] == ["alerts"]


async def test_nightly_schedule(factory):
    assert retention.due({}, NIGHT)
    assert not retention.due({}, NIGHT.replace(hour=12))
    assert not retention.due({"started_at": (NIGHT - timedelta(hours=1)).isoformat()}, NIGHT)
    assert retention.due({"at": (NIGHT - timedelta(hours=21)).isoformat()}, NIGHT)
    assert await retention.maybe_run(factory, NIGHT.replace(hour=12)) is None
    assert (await retention.maybe_run(factory, NIGHT))["at"] == NIGHT.isoformat()
    # второй проход той же ночью (или второй экземпляр бэкенда) не чистит
    assert await retention.maybe_run(factory, NIGHT + timedelta(minutes=10)) is None
    assert await retention.maybe_run(factory, NIGHT + timedelta(days=1)) is not None


async def test_settings_read_write_and_audit(admin, factory):
    r = await admin.get("/api/settings/retention")
    assert r.status_code == 200, r.text
    body = r.json()
    cats = {c["key"]: c for c in body["categories"]}
    assert set(cats) == {c.key for c in retention.CATEGORIES}
    assert cats["jobs"]["days"] == 180 and cats["audit_log"]["days"] == 730 and cats["fixed_findings"]["days"] == 0
    assert min(d for d in cats["audit_log"]["choices"] if d) >= 365
    assert cats["audit_log"]["rows"] >= 1 and cats["audit_log"]["size"] > 0  # вход админа записан
    assert body["last_run_at"] is None and cats["jobs"]["deleted"] is None
    assert [x["table"] for x in body["references"]] == ["vulns", "osv_advisories", "osv_affected"]

    # без подтверждения пароля не меняется
    r = await admin.put("/api/settings/retention", json={"days": {"jobs": 365}})
    assert r.status_code == 403 and r.json()["detail"] == "elevation_required"
    await elevate(admin)
    for bad in ({"jobs": 7}, {"audit_log": 90}, {"planets": 30}, {"jobs": True}):
        r = await admin.put("/api/settings/retention", json={"days": bad})
        assert r.status_code in (400, 422), (bad, r.text)
    r = await admin.put("/api/settings/retention", json={"days": {"jobs": 365, "fixed_findings": 730}})
    assert r.status_code == 200, r.text
    cats = {c["key"]: c for c in r.json()["categories"]}
    assert cats["jobs"]["days"] == 365 and cats["fixed_findings"]["days"] == 730 and cats["alerts"]["days"] == 180
    async with factory() as db:
        assert (await retention.get_days(db))["jobs"] == 365
        rec = (await db.scalars(select(AuditLog).where(AuditLog.action == "retention_set"))).one()
    assert rec.username == "admin" and "jobs: 180->365" in rec.detail and "fixed_findings: 0->730" in rec.detail

    await retention.run(factory)
    body = (await admin.get("/api/settings/retention")).json()
    assert body["last_run_at"] and {c["key"]: c["deleted"] for c in body["categories"]}["jobs"] == 0


async def test_settings_admin_only(app, admin):
    await elevate(admin)
    for name, role, pw in (("view", "viewer", PW_VIEWER), ("oper", "operator", PW_OPERATOR)):
        r = await admin.post("/api/users", json={"username": name, "role": role, "password": pw})
        assert r.status_code == 201, r.text
        async with make_client(app) as c:
            await login(c, name, pw)
            assert (await c.get("/api/settings/retention")).status_code == 403
            assert (await c.put("/api/settings/retention", json={"days": {"jobs": 90}})).status_code == 403
    async with make_client(app) as anon:
        assert (await anon.get("/api/settings/retention")).status_code == 401


# ---------------------------------------------------------------- раздувание findings и host_match
async def test_rematch_of_the_same_snapshot_does_not_rewrite_findings(admin, factory):
    a = (await make_asset(admin))["id"]
    item = {"source": "pkg", "rule_id": "CVE-2099-7001", "title": "CVE-2099-7001 in openssl", "severity": "high",
            "location": "deb:openssl", "priority": "P3", "description": "Synthetic flaw. " * 50}

    async def xmin(db) -> str:
        return await db.scalar(text("SELECT xmin::text FROM findings"))

    async with factory() as db:
        job = Job(asset_id=a, kind="collect", profile="passive", status="succeeded")
        db.add(job)
        await db.flush()
        await findings.ingest(db, job, [item], ["pkg"], sources=["pkg"])
        await db.commit()
        first, seen = await xmin(db), (await db.scalars(select(Finding.last_seen_at))).one()
        # база OSV обновилась, снимок тот же: строка не переписывается, last_seen_at не двигается
        stats = await findings.ingest(db, job, [item], ["pkg"], sources=["pkg"])
        await db.commit()
        assert stats["updated"] == 1 and await xmin(db) == first
        assert (await db.scalars(select(Finding.last_seen_at))).one() == seen
        # изменилось содержание (CVE попала в KEV) - строка обновляется
        await findings.ingest(db, job, [{**item, "priority": "P1"}], ["pkg"], sources=["pkg"])
        await db.commit()
        changed = await xmin(db)
        assert changed != first
        # новый снимок - новое наблюдение
        job2 = Job(asset_id=a, kind="collect", profile="passive", status="succeeded")
        db.add(job2)
        await db.flush()
        await findings.ingest(db, job2, [{**item, "priority": "P1"}], ["pkg"], sources=["pkg"])
        await db.commit()
        f = (await db.scalars(select(Finding))).one()
        assert await xmin(db) != changed and f.last_job_id == job2.id and f.last_seen_at > seen


def test_matcher_cache_is_compact_and_lossless():
    ms = [
        osv_engine.Match(engine="grype", vuln_id="CVE-2099-7002", pkg_key="deb:linux", name="linux",
                         version="6.8.0-1", type="deb", fix="6.8.0-2", fix_state="fixed", severity="high", cvss=7.8,
                         aliases=["UBUNTU-CVE-2099-7002", "CVE-2099-7002"], advisory="USN-0000-1"),
        osv_engine.Match(engine="grype", vuln_id="CVE-2099-7002", pkg_key="deb:linux", name="linux",
                         version="6.8.0-1", type="deb", fix_state="not-fixed", cvss=0.0),
        osv_engine.Match(engine="grype", vuln_id="GHSA-xxxx-yyyy-zzzz", pkg_key="python:x@1.0", name="x",
                         version="1.0", type="python"),
    ]
    cached = service._cache(ms)
    assert all("aliases" not in c and "advisory" not in c and "engine" not in c for c in cached)
    assert "fix" not in cached[1] and cached[1]["cvss"] == 0.0
    back = service._matches(cached, "grype")
    assert merge.merge({"grype": back}, {"grype"}) == merge.merge({"grype": ms}, {"grype"})
    # кэш старого вида (полный asdict) по-прежнему читается
    import dataclasses
    old = service._matches([dataclasses.asdict(m) for m in ms], "grype")
    assert [m.vuln_id for m in old] == [m.vuln_id for m in ms] and old[0].aliases == ms[0].aliases


# ---------------------------------------------------------------- миграция 0018
def _alembic(cmd: str, rev: str) -> None:
    from alembic import command
    from alembic.config import Config

    # без файла alembic.ini: его fileConfig отключил бы уже созданные логгеры панели
    cfg = Config()
    cfg.set_main_option("script_location", os.path.join(HERE, "alembic"))
    cfg.attributes["db_url"] = TEST_DB_URL
    getattr(command, cmd)(cfg, rev)


def _head() -> str:
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    cfg = Config()
    cfg.set_main_option("script_location", os.path.join(HERE, "alembic"))
    return ScriptDirectory.from_config(cfg).get_current_head()


async def test_migration_skips_vacuum_of_a_busy_table(app, factory):
    await asyncio.to_thread(_alembic, "downgrade", "0017")
    try:
        async with factory() as db:
            # чужая транзакция держит findings: VACUUM FULL ждет lock_timeout и пропускается
            await db.execute(text("SELECT count(*) FROM findings"))
            started = time.monotonic()
            try:
                await asyncio.wait_for(asyncio.to_thread(_alembic, "upgrade", "0018"), 60)
            finally:
                await db.rollback()
            waited = time.monotonic() - started
    finally:
        await asyncio.to_thread(_alembic, "upgrade", "head")
    assert waited >= 4
    async with factory() as db:
        # после теста база снова на последней миграции (за 0018 могут идти следующие)
        assert await db.scalar(text("SELECT version_num FROM alembic_version")) == _head()
        names = set((await db.scalars(text(
            "SELECT indexname FROM pg_indexes WHERE tablename IN ('findings', 'host_snapshots')"))).all())
    assert {"ix_findings_last_job_id", "ix_host_snapshots_job_id"} <= names


FK_WITHOUT_INDEX = text("""
    SELECT c.conrelid::regclass::text || '.' || a.attname
    FROM pg_constraint c
    JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
    WHERE c.contype = 'f' AND c.confdeltype IN ('c', 'n') AND c.connamespace = 'public'::regnamespace
      AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1])
    ORDER BY 1
""")


async def test_on_delete_foreign_keys_are_indexed(factory):
    """ON DELETE CASCADE / SET NULL - запрос по ссылающейся таблице на каждую удаленную строку: без индекса
    чистка снимков проходила image_sboms и hardening_results на каждый снимок, удаление объекта - всю
    ленту событий (миграция 0064)."""
    async with factory() as db:
        assert (await db.scalars(FK_WITHOUT_INDEX)).all() == []
