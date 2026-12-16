from datetime import timedelta

from sqlalchemy import select, update

from app import jobs
from app.models import Job, Schedule
from app.sessions import utcnow

from .conftest import add_rule, make_asset, scanner_client


async def _job(admin, asset_id, profile="standard"):
    return await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "discovery", "profile": profile})


async def test_enqueue_respects_scope(admin, fake_dns):
    fake_dns["example.com"] = ["8.8.8.8"]
    site = await make_asset(admin, "site", "example.com")
    # объект админа одобрен сразу; без разрешения - только пассивные проверки
    assert (await admin.delete(f"/api/assets/{site['id']}/scan-approval")).status_code == 200
    r = await _job(admin, site["id"])
    assert r.status_code == 403 and r.json()["detail"] == {"code": "out_of_scope", "reason": "not_approved"}
    assert (await _job(admin, site["id"], "passive")).status_code == 201

    srv = await make_asset(admin, "host", "10.20.30.120")
    r = await _job(admin, srv["id"])
    assert r.json()["detail"]["reason"] == "internal_not_allowed"
    await add_rule(admin, "cidr", "10.20.30.0/24")
    r = await _job(admin, srv["id"])
    assert r.status_code == 201 and r.json()["status"] == "queued" and r.json()["asset_name"] == "10.20.30.120"
    # вторая активная задача того же вида не ставится
    r = await _job(admin, srv["id"])
    assert r.status_code == 409 and r.json()["detail"] == "already_active"

    lo = await make_asset(admin, "host", "127.0.0.1")
    assert (await _job(admin, lo["id"])).json()["detail"]["reason"] == "forbidden_address"
    # глубокий профиль - только для внешнего скана
    assert (await _job(admin, srv["id"], "deep")).json()["detail"] in ("bad_profile", "already_active")


async def test_internal_api_requires_token(app):
    import httpx

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        assert (await c.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 401
        r = await c.post("/internal/jobs/claim", json={"runner": "s1"}, headers={"authorization": "Bearer wrong"})
        assert r.status_code == 401
    async with scanner_client(app) as s:
        r = await s.post("/internal/jobs/claim", json={"runner": "s1"}, headers={"x-forwarded-for": "1.2.3.4"})
        assert r.status_code == 403
        assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 204


async def test_full_job_lifecycle(app, admin):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    srv = await make_asset(admin, "host", "10.20.30.120")
    job = (await _job(admin, srv["id"])).json()
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        assert spec["id"] == job["id"] and spec["targets"]["ips"] == ["10.20.30.120"]
        assert spec["asset"]["host"] == "10.20.30.120" and spec["max_seconds"] == 900
        assert (await s.post("/internal/jobs/claim", json={"runner": "s2"})).status_code == 204

        r = await s.post(f"/internal/jobs/{job['id']}/progress",
                         json={"runner": "s1", "progress": 40, "message": "ports"})
        assert r.json() == {"cancel": False}
        # чужой раннер не может трогать задачу
        r = await s.post(f"/internal/jobs/{job['id']}/progress", json={"runner": "s2", "progress": 50})
        assert r.json() == {"cancel": True}
        d = (await admin.get(f"/api/jobs/{job['id']}")).json()
        assert d["status"] == "running" and d["progress"] == 40 and d["message"] == "ports"

        r = await s.post(f"/internal/jobs/{job['id']}/finish",
                         json={"runner": "s1", "status": "succeeded", "result": {"open_ports": [22]}})
        assert r.json() == {"accepted": True}
        r = await s.post(f"/internal/jobs/{job['id']}/finish", json={"runner": "s1", "status": "failed"})
        assert r.json() == {"accepted": False}
    d = (await admin.get(f"/api/jobs/{job['id']}")).json()
    assert d["status"] == "succeeded" and d["result"] == {"open_ports": [22]} and d["progress"] == 100
    a = (await admin.get(f"/api/assets/{srv['id']}")).json()
    assert a["last_job_at"] is not None and a["last_job_status"] == "succeeded"
    assert a["last_job_kind"] == "discovery" and a["last_job_profile"] == "standard"
    # после завершения можно ставить снова
    assert (await _job(admin, srv["id"])).status_code == 201


async def test_cancel_queued_and_running(app, admin):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.120")
    b = await make_asset(admin, "host", "10.20.30.121")
    ja = (await _job(admin, a["id"])).json()
    async with scanner_client(app) as s:
        await s.post("/internal/jobs/claim", json={"runner": "s1"})
        jb = (await _job(admin, b["id"])).json()
        r = await admin.post(f"/api/jobs/{jb['id']}/cancel")
        assert r.json()["status"] == "cancelled"
        r = await admin.post(f"/api/jobs/{ja['id']}/cancel")
        assert r.json()["status"] == "running" and r.json()["cancel_requested"] is True
        r = await s.post(f"/internal/jobs/{ja['id']}/progress", json={"runner": "s1", "progress": 10})
        assert r.json() == {"cancel": True}
        await s.post(f"/internal/jobs/{ja['id']}/finish", json={"runner": "s1", "status": "succeeded"})
    assert (await admin.get(f"/api/jobs/{ja['id']}")).json()["status"] == "cancelled"
    assert (await admin.post(f"/api/jobs/{ja['id']}/cancel")).json()["detail"] == "not_active"


async def test_stop_all_and_resume(app, admin):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.120")
    b = await make_asset(admin, "host", "10.20.30.121")
    ja = (await _job(admin, a["id"])).json()
    async with scanner_client(app) as s:
        await s.post("/internal/jobs/claim", json={"runner": "s1"})
        jb = (await _job(admin, b["id"])).json()
        state = (await admin.post("/api/jobs/stop-all")).json()
        assert state == {"paused": True, "queued": 0, "running": 1, "parallel": jobs.PARALLEL_DEFAULT}
        assert (await admin.get(f"/api/jobs/{jb['id']}")).json()["status"] == "cancelled"
        r = await s.post(f"/internal/jobs/{ja['id']}/progress", json={"runner": "s1", "progress": 10})
        assert r.json() == {"cancel": True}
        r = await _job(admin, b["id"])
        assert r.status_code == 409 and r.json()["detail"] == "scans_paused"
        assert (await admin.post("/api/jobs/resume")).json()["paused"] is False
        assert (await _job(admin, b["id"])).status_code == 201
        assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 200


async def test_deep_site_by_domain_in_scope(app, admin, fake_dns):
    # регрессия: для глубокого профиля имя не резолвилось и выходило no_addresses
    fake_dns["example.com"] = ["8.8.8.8"]
    await add_rule(admin, "domain", "example.com")
    site = await make_asset(admin, "site", "https://example.com")
    r = await admin.get(f"/api/assets/{site['id']}/scope", params={"profile": "deep"})
    assert r.json()["allowed"] and r.json()["ips"] == ["8.8.8.8"], r.text
    r = await admin.post(f"/api/assets/{site['id']}/jobs", json={"kind": "external", "profile": "deep"})
    assert r.status_code == 201, r.text
    hour = utcnow().hour
    window = f"{(hour + 23) % 24:02d}:00-{(hour + 2) % 24:02d}:00"  # окно открыто сейчас
    assert (await admin.put("/api/settings/deep-window", json={"window": window})).status_code == 200
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
    assert spec["profile"] == "deep" and spec["targets"]["ips"] == ["8.8.8.8"]
    fake_dns.clear()  # имя перестало резолвиться: это реальный сбой DNS, а не отказ по области
    r = await admin.get(f"/api/assets/{site['id']}/scope", params={"profile": "deep"})
    assert r.json()["reason"] == "no_addresses"


async def test_scope_rechecked_at_claim(app, admin, fake_dns):
    rule = await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.120")
    job = (await _job(admin, a["id"])).json()
    await admin.delete(f"/api/scope-rules/{rule['id']}")
    async with scanner_client(app) as s:
        assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 204
    d = (await admin.get(f"/api/jobs/{job['id']}")).json()
    assert d["status"] == "failed" and d["error"] == "out_of_scope:internal_not_allowed"


async def test_revoked_approval_rechecked_at_claim(app, admin, fake_dns):
    fake_dns["example.com"] = ["8.8.8.8"]
    a = await make_asset(admin, "site", "example.com")
    job = (await _job(admin, a["id"])).json()
    await admin.delete(f"/api/assets/{a['id']}/scan-approval")
    async with scanner_client(app) as s:
        assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 204
    d = (await admin.get(f"/api/jobs/{job['id']}")).json()
    assert d["status"] == "failed" and d["error"] == "out_of_scope:not_approved"


async def test_reaper_marks_lost_jobs(app, admin, factory):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.120")
    job = (await _job(admin, a["id"])).json()
    async with scanner_client(app) as s:
        await s.post("/internal/jobs/claim", json={"runner": "s1"})
    async with factory() as db:
        await db.execute(update(Job).values(heartbeat_at=utcnow() - timedelta(minutes=5)))
        await db.commit()
        assert (await jobs.maintenance(db))["reaped"] == 1
    d = (await admin.get(f"/api/jobs/{job['id']}")).json()
    assert d["status"] == "failed" and d["error"] == "runner_lost"


async def test_timed_out_job_ignores_late_scanner(app, admin, factory):
    """Задача с живым пульсом, но дольше лимита: сначала отмена, потом timeout; поздний итог не принимается."""
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.120")
    job = (await _job(admin, a["id"])).json()
    limit = timedelta(minutes=jobs.JOB_KINDS["discovery"]["max_minutes"])
    async with scanner_client(app) as s:
        await s.post("/internal/jobs/claim", json={"runner": "s1"})
        async with factory() as db:
            await db.execute(update(Job).values(started_at=utcnow() - limit - timedelta(minutes=1)))
            await db.commit()
            assert (await jobs.maintenance(db))["reaped"] == 0
        r = await s.post(f"/internal/jobs/{job['id']}/progress", json={"runner": "s1", "progress": 50})
        assert r.json() == {"cancel": True}  # пульс жив, но срок вышел: сканер должен остановиться
        async with factory() as db:
            await db.execute(update(Job).values(started_at=utcnow() - limit - timedelta(minutes=3)))
            await db.commit()
            assert (await jobs.maintenance(db))["reaped"] == 1
        # сканер, который не остановился, шлет пульс и итог по уже закрытой задаче
        r = await s.post(f"/internal/jobs/{job['id']}/progress", json={"runner": "s1", "progress": 90})
        assert r.json() == {"cancel": True}
        r = await s.post(f"/internal/jobs/{job['id']}/finish",
                         json={"runner": "s1", "status": "succeeded", "result": {"open_ports": [22]}})
        assert r.json() == {"accepted": False}
        d = (await admin.get(f"/api/jobs/{job['id']}")).json()
        assert d["status"] == "failed" and d["error"] == "timeout" and d["result"] is None
        assert d["progress"] == 50
        # закрытая задача не держит очередь: та же проверка ставится и выдается снова
        again = await _job(admin, a["id"])
        assert again.status_code == 201
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        assert spec["id"] == again.json()["id"]


async def test_scheduler_enqueues_due_and_records_refusals(admin, factory):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    ok = await make_asset(admin, "host", "10.20.30.120")
    bad = await make_asset(admin, "host", "192.0.2.50")
    for asset in (ok, bad):
        r = await admin.post("/api/schedules", json={"asset_id": asset["id"], "profile": "standard",
                                                     "interval_minutes": 60})
        assert r.status_code == 201
    assert (await admin.post("/api/schedules", json={"asset_id": ok["id"], "interval_minutes": 5})).status_code == 422

    async with factory() as db:
        assert (await jobs.maintenance(db))["queued"] == 0  # первый запуск через минуту
        now = utcnow() + timedelta(minutes=2)
        assert (await jobs.maintenance(db, now))["queued"] == 1
        rows = (await db.scalars(select(Schedule).order_by(Schedule.id))).all()
        assert rows[0].last_status == "ok" and rows[1].last_status == "out_of_scope:internal_not_allowed"
        # следующий запуск - в той же фазе, что и первый (через час после него), а не от момента прохода
        assert now + timedelta(minutes=58) < rows[0].next_run_at <= now + timedelta(minutes=60)
        # повторный проход в то же время ничего не ставит
        assert (await jobs.maintenance(db, now))["queued"] == 0
    active = (await admin.get("/api/jobs?status=active")).json()
    assert len(active) == 1 and active[0]["requested_by"] == "scheduler" and active[0]["schedule_id"] == 1

    sched = (await admin.get(f"/api/schedules?asset_id={ok['id']}")).json()[0]
    r = await admin.patch(f"/api/schedules/{sched['id']}", json={"enabled": False})
    assert r.json()["enabled"] is False
    assert (await admin.delete(f"/api/schedules/{sched['id']}")).status_code == 204


async def test_scheduler_skips_while_paused(admin, factory):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.120")
    await admin.post("/api/schedules", json={"asset_id": a["id"], "interval_minutes": 60})
    await admin.post("/api/jobs/stop-all")
    async with factory() as db:
        assert (await jobs.maintenance(db, utcnow() + timedelta(minutes=5)))["queued"] == 0
    assert (await admin.get("/api/jobs?status=active")).json() == []


async def test_deleting_asset_stops_its_job(app, admin):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.120")
    job = (await _job(admin, a["id"])).json()
    async with scanner_client(app) as s:
        await s.post("/internal/jobs/claim", json={"runner": "s1"})
        await admin.delete(f"/api/assets/{a['id']}")
        r = await s.post(f"/internal/jobs/{job['id']}/progress", json={"runner": "s1", "progress": 5})
        assert r.json() == {"cancel": True}


async def test_manual_run_takes_over_queued_scheduled_job(app, admin, factory):
    """Ночная проверка в очереди не мешает ручному запуску: он ее перехватывает и идет первым."""
    await add_rule(admin, "cidr", "10.20.30.0/24")
    srv = await make_asset(admin, "host", "10.20.30.121")
    other = await make_asset(admin, "host", "10.20.30.122")
    async with factory() as db:
        asset = await db.get(jobs.Asset, srv["id"])
        sch = Schedule(asset_id=srv["id"], kind="discovery", profile="passive", interval_minutes=1440,
                       next_run_at=utcnow(), created_by="admin")
        db.add(sch)
        await db.flush()
        nightly = await jobs.enqueue(db, asset, "discovery", "passive", "scheduler", schedule_id=sch.id)
        await db.commit()
    # плановая другого объекта стоит раньше по id
    assert (await _job(admin, other["id"])).status_code == 201

    r = await _job(admin, srv["id"], "standard")
    assert r.status_code == 201 and r.json()["id"] == nightly
    async with factory() as db:
        job = await db.get(Job, nightly)
        want = ("standard", None, jobs.MANUAL_PRIORITY, "admin")
        assert (job.profile, job.schedule_id, job.priority, job.requested_by) == want
    # повторный ручной запуск той же проверки - отказ, как и раньше
    r = await _job(admin, srv["id"])
    assert r.status_code == 409 and r.json()["detail"] == "already_active"
    # ручные задачи забираются раньше плановых
    async with factory() as db:
        first = await db.scalar(select(Job).where(Job.status == "queued").order_by(Job.priority, Job.id).limit(1))
        assert first.priority == jobs.MANUAL_PRIORITY


async def test_running_job_is_not_taken_over(app, admin, factory):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    srv = await make_asset(admin, "host", "10.20.30.123")
    async with factory() as db:
        asset = await db.get(jobs.Asset, srv["id"])
        sch = Schedule(asset_id=srv["id"], kind="discovery", profile="passive", interval_minutes=1440,
                       next_run_at=utcnow(), created_by="admin")
        db.add(sch)
        await db.flush()
        job_id = await jobs.enqueue(db, asset, "discovery", "passive", "scheduler", schedule_id=sch.id)
        await db.execute(update(Job).where(Job.id == job_id).values(status="running", runner="s1"))
        await db.commit()
    r = await _job(admin, srv["id"])
    assert r.status_code == 409 and r.json()["detail"] == "already_active"


async def test_claim_stops_after_budget_and_leaves_rest_queued(app, admin, fake_dns, monkeypatch):
    # перед каждой задачей claim резолвит DNS: без общего срока запрос мог идти дольше таймаута сканера,
    # и выданная задача пропадала (runner_lost). По сроку - None, остальные ждут следующего запроса
    rule = await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.120")
    b = await make_asset(admin, "host", "10.20.30.121")
    first = (await _job(admin, a["id"])).json()
    second = (await _job(admin, b["id"])).json()
    await admin.delete(f"/api/scope-rules/{rule['id']}")  # первая отпадет по области и потратит срок
    await add_rule(admin, "cidr", "10.20.30.121/32")
    monkeypatch.setattr(jobs, "CLAIM_BUDGET", -1.0)
    async with scanner_client(app) as s:
        assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 204
    assert (await admin.get(f"/api/jobs/{first['id']}")).json()["status"] == "failed"
    assert (await admin.get(f"/api/jobs/{second['id']}")).json()["status"] == "queued"
    monkeypatch.setattr(jobs, "CLAIM_BUDGET", 5.0)
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
    assert spec["id"] == second["id"]
