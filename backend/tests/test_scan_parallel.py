"""Несколько задач сразу и глубокий скан вне ночного окна.

- сканер получает задачу, только пока у него их меньше настройки панели (по умолчанию 2, от 1 до 5);
- две задачи одного объекта одновременно не выдаются, даже двум сканерам сразу;
- глубокий скан с выбором «сразу» (только админ) выдается вне окна, плановый глубокий ждет окна.
"""

import asyncio
import datetime as dt
from contextlib import asynccontextmanager

from sqlalchemy import select, update

from app import jobs
from app.models import Asset, Job, Schedule
from app.sessions import utcnow

from .conftest import add_rule, elevate, login, make_asset, make_client, scanner_client

PW_OPERATOR = "Operator-pass-000790"


async def _assets(admin, n: int) -> list[dict]:
    await add_rule(admin, "cidr", "192.0.2.0/24")
    return [await make_asset(admin, "host", f"192.0.2.{30 + i}") for i in range(n)]


async def _job(c, asset_id: int, kind: str = "discovery", profile: str = "standard", **extra):
    return await c.post(f"/api/assets/{asset_id}/jobs", json={"kind": kind, "profile": profile, **extra})


async def _claim(s, runner: str, running: list[int] | None = None):
    body: dict = {"runner": runner}
    if running is not None:
        body["running"] = running
    r = await s.post("/internal/jobs/claim", json=body)
    assert r.status_code in (200, 204), r.text
    return r.json() if r.status_code == 200 else None


async def _close_window(admin) -> None:
    now = dt.datetime.now(dt.UTC)
    closed = f"{(now.hour + 2) % 24:02d}:00-{(now.hour + 3) % 24:02d}:00"
    assert (await admin.put("/api/settings/deep-window", json={"window": closed})).status_code == 200


@asynccontextmanager
async def _operator(app, admin):
    await elevate(admin)
    r = await admin.post("/api/users", json={"username": "oper2", "role": "operator", "password": PW_OPERATOR})
    assert r.status_code == 201, r.text
    async with make_client(app) as c:
        assert (await login(c, "oper2", PW_OPERATOR)).status_code == 200
        yield c


async def test_limit_per_scanner_and_setting(app, admin):
    a, b, c, d = await _assets(admin, 4)
    ids = [(await _job(admin, x["id"])).json()["id"] for x in (a, b, c, d)]
    assert jobs.PARALLEL_DEFAULT == 2
    assert (await admin.get("/api/settings/scan-parallel")).json() == {"value": 2}
    async with scanner_client(app) as s:
        first = await _claim(s, "s1", [])
        second = await _claim(s, "s1", [first["id"]])
        assert [first["id"], second["id"]] == ids[:2]
        # у сканера уже две задачи: по настройке (2) третья не выдается
        assert await _claim(s, "s1", [first["id"], second["id"]]) is None
        # старый сканер без списка: его задачи считаются по базе
        assert await _claim(s, "s1") is None
        # лимит - на сканер: второй сканер свою задачу получает
        other = await _claim(s, "s2", [])
        assert other["id"] == ids[2]
        # админ поднял до 3: сканер узнает со следующим запросом, без перезапуска
        assert (await admin.put("/api/settings/scan-parallel", json={"value": 3})).status_code == 200
        third = await _claim(s, "s1", [first["id"], second["id"]])
        assert third["id"] == ids[3]
        # снижение не трогает идущие задачи, новые не выдаются, пока их не станет меньше
        assert (await admin.put("/api/settings/scan-parallel", json={"value": 1})).status_code == 200
        assert (await admin.get(f"/api/jobs/{third['id']}")).json()["status"] == "running"
    state = (await admin.get("/api/jobs/state")).json()
    assert state["running"] == 4 and state["parallel"] == 1
    for bad in (0, 6):
        assert (await admin.put("/api/settings/scan-parallel", json={"value": bad})).status_code == 422
    audit = (await admin.get("/api/audit", params={"action": "scan_parallel_set"})).json()
    assert [e["detail"] for e in audit][:2] == ["1", "3"]


async def test_one_job_per_asset(app, admin):
    a, b = await _assets(admin, 2)
    disc = (await _job(admin, a["id"])).json()
    ext = (await _job(admin, a["id"], "external", "standard")).json()
    other = (await _job(admin, b["id"])).json()
    async with scanner_client(app) as s:
        assert (await _claim(s, "s1", []))["id"] == disc["id"]
        # внешний скан того же объекта ждет, хотя место у сканера есть: выдается задача другого объекта
        assert (await _claim(s, "s1", [disc["id"]]))["id"] == other["id"]
        assert await _claim(s, "s2", []) is None
        r = await s.post(f"/internal/jobs/{disc['id']}/finish", json={"runner": "s1", "status": "succeeded"})
        assert r.json() == {"accepted": True}
        assert (await _claim(s, "s2", []))["id"] == ext["id"]


async def test_concurrent_claims_never_share_an_asset(app, admin, factory):
    """Гонка двух сканеров: оба видят объект свободным, второй ждет блокировку объекта и после нее
    видит, что задача объекта уже выдана."""
    (a,) = await _assets(admin, 1)
    disc = (await _job(admin, a["id"])).json()
    ext = (await _job(admin, a["id"], "external", "standard")).json()
    async with factory() as first:
        # первый сканер выбрал задачу и держит объект, но еще не закоммитил выдачу
        await first.get(Asset, a["id"], with_for_update={"key_share": True})
        await first.execute(update(Job).where(Job.id == disc["id"])
                            .values(status="running", runner="s1", started_at=utcnow(), heartbeat_at=utcnow()))
        async with factory() as second:
            waiting = asyncio.create_task(jobs.claim(second, "s2", []))
            await asyncio.sleep(0.5)
            assert not waiting.done()  # ждет блокировку объекта
            await first.commit()
            assert await asyncio.wait_for(waiting, 10) is None
    async with factory() as db:
        assert (await db.get(Job, ext["id"])).status == "queued"
    # и без подстроенной гонки: два запроса сразу получают не больше одной задачи объекта
    await admin.post(f"/api/jobs/{ext['id']}/cancel")
    async with factory() as db:
        await db.execute(update(Job).where(Job.id == disc["id"]).values(status="succeeded"))
        await db.commit()
    assert (await _job(admin, a["id"])).status_code == 201
    assert (await _job(admin, a["id"], "external", "passive")).status_code == 201
    async with scanner_client(app) as s1, scanner_client(app) as s2:
        got = await asyncio.gather(_claim(s1, "s1", []), _claim(s2, "s2", []))
    assert sum(1 for g in got if g) == 1
    async with factory() as db:
        running = (await db.scalars(select(Job).where(Job.asset_id == a["id"], Job.status == "running"))).all()
        assert len(running) == 1


async def test_deep_run_now_at_launch(app, admin):
    a, b = await _assets(admin, 2)
    await _close_window(admin)
    # по умолчанию (API без выбора) глубокий скан ждет окна, как раньше
    waits = (await _job(admin, b["id"], "external", "deep")).json()
    assert waits["skip_window"] is False
    now = (await _job(admin, a["id"], "external", "deep", run_now=True)).json()
    assert now["skip_window"] is True and now["profile"] == "deep"
    async with scanner_client(app) as s:
        spec = await _claim(s, "s1", [])
        assert spec["id"] == now["id"] and spec["profile"] == "deep"
        assert spec["max_seconds"] == jobs.DEEP_MAX_MINUTES * 60
        assert await _claim(s, "s1", [spec["id"]]) is None  # вторая глубокая ждет окна
    audit = (await admin.get("/api/audit", params={"action": "job_run_now"})).json()
    assert any(e["target"] == f"#{now['id']}" for e in audit)
    # run_now у не глубокого профиля ничего не меняет
    c = await make_asset(admin, "host", "192.0.2.60")
    std = (await _job(admin, c["id"], "external", "standard", run_now=True)).json()
    assert std["skip_window"] is False


async def test_scheduled_deep_waits_for_window(app, admin, factory):
    (a,) = await _assets(admin, 1)
    await _close_window(admin)
    async with factory() as db:
        sch = Schedule(asset_id=a["id"], kind="external", profile="deep", interval_minutes=1440,
                       next_run_at=utcnow() - dt.timedelta(minutes=1), created_by="admin")
        db.add(sch)
        await db.commit()
        assert await jobs.scheduler_tick(db, utcnow()) == 1
        await db.commit()
        job = await db.scalar(select(Job).where(Job.schedule_id == sch.id))
        assert job.skip_window is False
    async with scanner_client(app) as s:
        assert await _claim(s, "s1", []) is None
    # ручной запуск «сразу» перехватывает плановую задачу в очереди и снимает ожидание окна
    took = (await _job(admin, a["id"], "external", "deep", run_now=True)).json()
    assert took["id"] == job.id and took["skip_window"] is True and took["schedule_id"] is None
    async with scanner_client(app) as s:
        assert (await _claim(s, "s1", []))["id"] == job.id


async def test_operator_cannot_skip_window(app, admin):
    (a,) = await _assets(admin, 1)
    async with _operator(app, admin) as oper:
        r = await _job(oper, a["id"], "external", "deep", run_now=True)
        assert r.status_code == 403 and r.json()["detail"] == "run_now_admin_only"
        # без выбора оператор ставит глубокий скан в ночное окно
        r = await _job(oper, a["id"], "external", "deep")
        assert r.status_code == 201 and r.json()["skip_window"] is False
        # для не глубокого профиля флаг ничего не значит и не мешает
        r = await _job(oper, a["id"], "discovery", "standard", run_now=True)
        assert r.status_code == 201
        assert (await oper.put("/api/settings/scan-parallel", json={"value": 5})).status_code == 403
        assert (await oper.get("/api/settings/scan-parallel")).json()["value"] == jobs.PARALLEL_DEFAULT
