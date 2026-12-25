"""Регрессии ревью API и контроля доступа: блокировка объекта при смене цели, подтверждение пароля для
одобрения сканов и подключений коллектора, пределы загрузок отчетов и SBOM, пул соединений отчетов,
выгрузка без отчетного предела объектов, блок учетки и браузер с меткой входа, 422 на сохраненную
неразборчивую цель, профиль расписания, переходы статусов находок, вставка задач ролью matcher,
экранирование поиска. Данные синтетические, адреса документационные."""

import asyncio
import gzip
import json
import os

import pytest
from sqlalchemy import select, text, update

from app import datacache, devicemark, ratelimit, reports
from app.api import ci as ci_api
from app.api import collector as collector_api
from app.models import Asset, CiCheck, Finding, HostSnapshot, Job, PanelError
from app.sessions import utcnow
from tests.conftest import ADMIN_PASSWORD, ADMIN_USER, elevate, login, make_asset, make_client
from tests.test_collector import PANEL, _agent, gz, make_report
from tests.test_db_roles import denied, roles  # noqa: F401 - фикстура
from tests.test_scan_approval import PW_OPERATOR, _user


# ---------------------------------------------------------------- 1. смена цели под блокировкой
async def test_retarget_waits_for_concurrent_approval_and_drops_it(app, admin, factory):
    """Оператор меняет цель, пока админ одобряет объект (approve_scans держит строку FOR UPDATE). Без
    блокировки в update_asset смена цели читала объект до одобрения, не снимала его и переносила на новую
    цель; теперь она ждет фиксации одобрения, видит его и снимает."""
    async with _user(app, admin, "operator", PW_OPERATOR) as op:
        a = (await op.post("/api/assets", json={"name": "srv", "kind": "host", "target": "198.51.100.10"})).json()
        assert a["scan_approved"] is False
        async with factory() as locker:
            row = await locker.get(Asset, a["id"], with_for_update=True)
            patch = asyncio.create_task(op.patch(f"/api/assets/{a['id']}", json={"target": "198.51.100.11"}))
            await asyncio.sleep(0.5)
            assert not patch.done()  # ждет блокировку строки
            row.scan_approved, row.scan_approved_by, row.scan_approved_at = True, "admin", utcnow()
            await locker.commit()
        r = await patch
    assert r.status_code == 200, r.text
    assert r.json()["target"] == "198.51.100.11" and r.json()["scan_approved"] is False
    async with factory() as db:
        assert (await db.get(Asset, a["id"])).scan_approved is False


# ---------------------------------------------------------------- 2. одобрение - с подтверждением пароля
async def test_admin_create_and_retarget_need_elevation(admin, fake_dns):
    body = {"name": "srv", "kind": "host", "target": "198.51.100.20"}
    r = await admin.post("/api/assets", json=body)
    assert r.status_code == 403 and r.json()["detail"] == "elevation_required"
    r = await admin.post("/api/assets", json={**body, "allow_internal": True})
    assert r.status_code == 403 and r.json()["detail"] == "elevation_required"
    assert (await admin.get("/api/assets")).json() == []  # ничего не создано
    await elevate(admin)
    a = (await admin.post("/api/assets", json=body)).json()
    assert a["scan_approved"] is True and a["scan_approved_by"] == "admin"


async def test_admin_retarget_without_elevation_changes_nothing(admin, factory):
    a = await make_asset(admin, "host", "198.51.100.21")
    async with factory() as db:  # подтверждение пароля истекло
        await db.execute(text("UPDATE sessions SET elevated_until = NULL"))
        await db.commit()
    r = await admin.patch(f"/api/assets/{a['id']}", json={"target": "198.51.100.22"})
    assert r.status_code == 403 and r.json()["detail"] == "elevation_required"
    got = (await admin.get(f"/api/assets/{a['id']}")).json()
    assert got["target"] == "198.51.100.21" and got["scan_approved"] is True
    # остальные поля - без подтверждения
    r = await admin.patch(f"/api/assets/{a['id']}", json={"name": "renamed"})
    assert r.status_code == 200 and r.json()["name"] == "renamed"
    await elevate(admin)
    r = await admin.patch(f"/api/assets/{a['id']}", json={"target": "198.51.100.22"})
    assert r.status_code == 200 and r.json()["target"] == "198.51.100.22" and r.json()["scan_approved"] is True


async def test_surface_add_and_collector_access_need_elevation(admin, factory):
    host = await make_asset(admin, "host", "198.51.100.23")
    site = await make_asset(admin, "site", "https://shop.example.invalid")
    async with factory() as db:
        await db.execute(text("UPDATE sessions SET elevated_until = NULL"))
        await db.commit()
    calls = [
        ("post", f"/api/assets/{site['id']}/surface/add", {"names": ["new.shop.example.invalid"]}),
        ("post", f"/api/assets/{host['id']}/connections", {"mode": "agent", "panel_url": PANEL}),
        ("post", "/api/connections/1/token", {"panel_url": PANEL}),
        ("put", "/api/connections/1/sources", {"source_ips": "198.51.100.30"}),
        ("put", "/api/collector/ssh-from", {"ssh_from": "198.51.100.31"}),
    ]
    for method, url, body in calls:
        r = await getattr(admin, method)(url, json=body)
        assert r.status_code == 403 and r.json()["detail"] == "elevation_required", (url, r.text)


# ---------------------------------------------------------------- 3, 5. места загрузок отчетов
async def test_agent_report_slot_is_taken_before_reading_body(app, admin):
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    hdr = {"authorization": f"Bearer {token}"}
    async with make_client(app) as c:
        conn_id = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]["id"]
        # загрузка того же подключения уже идет - вторая получает 429 до чтения тела
        with collector_api.upload_slot(("connection", conn_id)):
            r = await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)
            assert r.status_code == 429 and r.json()["detail"] == "upload_busy" and r.headers["retry-after"]
        # заняты все места (другие подключения) - тоже 429
        slots = [collector_api.upload_slot(("connection", -i)) for i in range(collector_api.UPLOADS_PARALLEL)]
        for s in slots:
            s.__enter__()
        try:
            assert (await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)).status_code == 429
        finally:
            for s in slots:
                s.__exit__(None, None, None)
        r = await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)
        assert r.status_code == 200, r.text
    assert collector_api._busy_uploads() == set()


async def test_file_upload_reads_body_without_transaction_and_with_timeout(app, admin, monkeypatch):
    a = await make_asset(admin)
    seen = {}
    real = collector_api.read_limited

    async def spy(request, limit, seconds=None):
        seen["seconds"] = seconds
        seen["checked_out"] = app.state.engine.pool.checkedout()
        return await real(request, limit, seconds)

    monkeypatch.setattr(collector_api, "read_limited", spy)
    with collector_api.upload_slot(("asset", a["id"])):
        r = await admin.post(f"/api/assets/{a['id']}/report", content=gz(make_report()))
        assert r.status_code == 429
    r = await admin.post(f"/api/assets/{a['id']}/report", content=gz(make_report()))
    assert r.status_code == 200, r.text
    assert seen == {"seconds": collector_api.REPORT_READ_SECONDS, "checked_out": 0}


# ---------------------------------------------------------------- 6. SBOM потоком
async def test_sbom_download_streams_large_document(admin, factory):
    a = await make_asset(admin)
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(make_report()))).status_code == 200
    # несколько мегабайт, плохо сжимаемых: распаковка идет многими кусками
    doc = json.dumps({"bomFormat": "CycloneDX", "pad": os.urandom(3 * 1024 * 1024).hex()}).encode()
    async with factory() as db:
        snap = await db.scalar(select(HostSnapshot).where(HostSnapshot.asset_id == a["id"]))
        snap.sbom = gzip.compress(doc)
        await db.commit()
        snap_id = snap.id
    r = await admin.get(f"/api/snapshots/{snap_id}/sbom")
    assert r.status_code == 200 and r.content == doc
    assert r.headers["content-type"] == "application/vnd.cyclonedx+json"
    assert r.headers["content-disposition"].startswith('attachment; filename="sbom-')


# ---------------------------------------------------------------- 4. отчеты и пул соединений
async def test_reports_release_main_connection_and_run_two_at_a_time(app, admin, monkeypatch):
    await make_asset(admin, "host", "198.51.100.40")
    real = reports.parallel
    state = {"active": 0, "max": 0, "in_tx": []}

    async def spy(db, jobs):
        state["in_tx"].append(db.in_transaction())
        state["active"] += 1
        state["max"] = max(state["max"], state["active"])
        try:
            await asyncio.sleep(0.05)
            return await real(db, jobs)
        finally:
            state["active"] -= 1

    monkeypatch.setattr(reports, "parallel", spy)
    rs = await asyncio.gather(*(admin.get("/api/reports/html", params={"scope": "all"}) for _ in range(8)))
    assert all(r.status_code == 200 for r in rs), [r.status_code for r in rs]
    assert state["in_tx"] == [False] * 8  # основная сессия не держит соединение во время parallel
    assert 1 <= state["max"] <= reports.REPORTS_PARALLEL


async def test_report_preview_cache_ignores_id_for_all(admin):
    await make_asset(admin, "host", "198.51.100.41")
    datacache.reset()
    for i in (None, 1, 2, 999):
        params = {"scope": "all"} | ({"id": i} if i is not None else {})
        assert (await admin.get("/api/reports/preview", params=params)).status_code == 200
    assert datacache.stats["miss"] == 1 and datacache.stats["hit"] == 3


# ---------------------------------------------------------------- 7. выгрузка без отчетного предела
async def test_export_is_not_cut_at_report_asset_limit(admin, factory, monkeypatch):
    ids = [(await make_asset(admin, "host", f"198.51.100.{50 + i}", f"srv-{i}"))["id"] for i in range(3)]
    async with factory() as db:
        for i in ids:
            db.add(Finding(asset_id=i, fingerprint=f"fp-exp-{i}", source="host", rule_id="host.test",
                           title="t", severity="high", location=f"loc-{i}"))
        await db.commit()
    monkeypatch.setattr(reports, "MAX_ASSETS", 1)  # раньше выгрузка брала MAX_ASSETS + 1 объектов
    r = await admin.get("/api/exports/findings", params={"format": "json"})
    body = r.json()
    assert len(body["findings"]) == 3 and body["truncated"] is False and "x-kaskan-truncated" not in r.headers
    pv = (await admin.get("/api/exports/preview")).json()
    assert pv["total"] == 3 and pv["truncated"] is False
    # сверх своего предела выгрузка обрезается явно
    monkeypatch.setattr(reports, "EXPORT_MAX_ASSETS", 2)
    r = await admin.get("/api/exports/findings", params={"format": "csv"})
    assert r.headers["x-kaskan-truncated"] == "1"
    body = (await admin.get("/api/exports/findings", params={"format": "json"})).json()
    assert len(body["findings"]) == 2 and body["truncated"] is True and body["assets"] == 2
    assert (await admin.get("/api/exports/preview")).json()["truncated"] is True


# ---------------------------------------------------------------- 8. блок учетки и метка браузера
async def test_account_lock_spares_browser_that_signed_in_before(app):
    async with make_client(app) as known, make_client(app) as fresh:
        assert (await login(known)).status_code == 200
        assert known.cookies.get(devicemark.COOKIE)
        await known.post("/api/auth/logout")
        # чужой перебор с разных адресов исчерпал лимит учетки
        for i in range(ratelimit.limit("user:x")):
            ratelimit.record_failure(f"user:{ADMIN_USER}", f"203.0.113.{i}")
        assert (await login(fresh)).status_code == 429
        r = await login(known)
        assert r.status_code == 200, r.text
        # метка - только для своей учетки и неподдельная
        mark = next(c for c in known.cookies.jar if c.name == devicemark.COOKIE)
        forged = mark.value.rsplit(".", 1)[0] + ".AAAA"
        fresh.cookies.set(devicemark.COOKIE, forged, domain=mark.domain, path=mark.path)
        assert (await login(fresh)).status_code == 429
        # из браузера с меткой подбор все равно упирается в лимит по адресу
        for _ in range(ratelimit.MAX_FAILURES):
            assert (await login(known, password="wrong-" + ADMIN_PASSWORD)).status_code in (401, 429)
        assert (await login(known)).status_code == 429


def test_device_mark_is_bound_to_user_version_and_age():
    value = devicemark.issue(7, 3, now=1_000_000)
    assert devicemark.valid(value, 7, 3, now=1_000_100)
    assert not devicemark.valid(value, 8, 3, now=1_000_100)
    assert not devicemark.valid(value, 7, 4, now=1_000_100)  # пароль сменили
    assert not devicemark.valid(value, 7, 3, now=1_000_000 + devicemark.TTL + 1)
    assert not devicemark.valid(value + "x", 7, 3, now=1_000_100)
    assert not devicemark.valid("7.3.1000000", 7, 3, now=1_000_100)


# ---------------------------------------------------------------- 9. сохраненная цель, которую не разобрать
async def test_stored_bad_target_gives_422(admin, factory):
    a = await make_asset(admin, "host", "198.51.100.60")
    async with factory() as db:
        await db.execute(update(Asset).where(Asset.id == a["id"]).values(target="bad..host"))
        await db.commit()
    r = await admin.get(f"/api/assets/{a['id']}/scope")
    assert r.status_code == 422 and r.json()["detail"]["code"] == "bad_target"
    r = await admin.post(f"/api/assets/{a['id']}/verify", json={"method": "dns"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "bad_target"
    r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "discovery", "profile": "standard"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "bad_target"


# ---------------------------------------------------------------- 10. профиль расписания
async def test_schedule_deep_profile_only_for_external(admin):
    a = await make_asset(admin, "host", "198.51.100.61")
    r = await admin.post("/api/schedules", json={"asset_id": a["id"], "kind": "discovery", "profile": "deep",
                                                 "interval_minutes": 60})
    assert r.status_code == 400 and r.json()["detail"] == "bad_profile"
    r = await admin.post("/api/schedules", json={"asset_id": a["id"], "kind": "discovery", "profile": "standard",
                                                 "interval_minutes": 60})
    assert r.status_code == 201
    r2 = await admin.patch(f"/api/schedules/{r.json()['id']}", json={"profile": "deep"})
    assert r2.status_code == 400 and r2.json()["detail"] == "bad_profile"
    r = await admin.post("/api/schedules", json={"asset_id": a["id"], "kind": "external", "profile": "deep",
                                                 "interval_minutes": 1440})
    assert r.status_code == 201


# ---------------------------------------------------------------- 11. переходы статусов находок
async def test_finding_status_transitions(admin, factory):
    a = await make_asset(admin, "host", "198.51.100.62")
    made = {}
    async with factory() as db:
        for st, decision in (("open", None), ("fixed", None), ("not_affected", None),
                             ("not_affected", {"kind": "vendor_fix"}), ("accepted", None)):
            f = Finding(asset_id=a["id"], fingerprint=f"fp-st-{len(made)}", source="pkg", rule_id="CVE-2099-0001",
                        title="t", severity="high", status=st, decision=decision, location=f"deb:p{len(made)}@1")
            db.add(f)
            await db.flush()
            made[(st, decision is not None)] = f.id
        await db.commit()

    async def change(fid, status):
        return await admin.post(f"/api/findings/{fid}/status", json={"status": status, "note": "synthetic"})

    assert (await change(made[("open", False)], "open")).status_code == 409
    assert (await change(made[("fixed", False)], "open")).status_code == 409
    assert (await change(made[("not_affected", False)], "open")).status_code == 409
    assert (await change(made[("not_affected", False)], "accepted")).status_code == 409
    r = await change(made[("fixed", False)], "accepted")
    assert r.status_code == 200 and r.json()["status"] == "accepted"
    r = await change(made[("not_affected", True)], "open")
    assert r.status_code == 200 and r.json()["status"] == "open"
    r = await change(made[("accepted", False)], "open")
    assert r.status_code == 200 and r.json()["status"] == "open"
    r = await change(made[("open", False)], "false_positive")
    assert r.status_code == 200 and r.json()["status"] == "false_positive"


# ---------------------------------------------------------------- 12. очередь CI и загрузки в работе
async def test_ci_queue_limit_counts_uploads_in_progress(app, admin, factory):
    async with factory() as db:
        await db.execute(text("DELETE FROM ci_checks"))
        for i in range(2):
            db.add(CiCheck(project=f"p{i}", status="queued", requested_by=ADMIN_USER))
        await db.commit()
    gate = asyncio.Event()

    async def slow():
        yield b'{"bomFormat": "CycloneDX", "components": ['
        await gate.wait()
        yield b"]}"

    url = "/api/ci/sbom?project=shop-api"
    uploads = [asyncio.create_task(admin.post(url, content=slow())) for _ in range(3)]
    await asyncio.sleep(0.5)
    assert ci_api._uploading == {ADMIN_USER: 3}
    # 2 в очереди + 3 загружаются = MAX_QUEUED_USER: раньше пачка загрузок проходила проверку очереди разом
    r = await admin.post(url, content=b'{"bomFormat": "CycloneDX", "components": []}')
    assert r.status_code == 429 and r.json()["detail"] == "too_many_checks"
    gate.set()
    assert [x.status_code for x in await asyncio.gather(*uploads)] == [202, 202, 202]
    assert ci_api._uploading == {}
    async with factory() as db:
        await db.execute(text("DELETE FROM ci_checks"))
        await db.commit()


# ---------------------------------------------------------------- 13. matcher вставляет только сбор
async def test_matcher_inserts_only_finished_collect_jobs(app, admin, roles):  # noqa: F811 - фикстура
    a = await make_asset(admin, "host", "198.51.100.63")
    matcher = roles["matcher"]
    async with matcher() as db:  # как app/match/service.py: снимок пришел без задачи
        now = utcnow()
        job = Job(asset_id=a["id"], kind="collect", profile="passive", status="succeeded", requested_by="matcher",
                  started_at=now, finished_at=now, heartbeat_at=now, progress=100)
        db.add(job)
        await db.flush()
        assert job.id
        await db.commit()
    bad = [
        "kind, profile, status, requested_by) VALUES (:a, 'external', 'deep', 'queued', 'matcher')",
        "kind, profile, status, requested_by) VALUES (:a, 'discovery', 'standard', 'queued', 'matcher')",
        "kind, profile, status, requested_by, skip_window) VALUES (:a, 'collect', 'passive', 'succeeded', "
        "'matcher', true)",
        "kind, profile, status, requested_by) VALUES (:a, 'collect', 'passive', 'succeeded', 'admin')",
        "kind, profile, status, requested_by, targets) VALUES (:a, 'collect', 'passive', 'succeeded', 'matcher', "
        "'{\"ips\": [\"198.51.100.1\"]}')",
    ]
    for tail in bad:
        await denied(matcher, "INSERT INTO jobs (asset_id, " + tail, {"a": a["id"]})
    # бэкенд (владелец таблицы) политиками не ограничен
    r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "passive"})
    assert r.status_code == 201, r.text


# ---------------------------------------------------------------- 14. экранирование поиска
async def test_search_treats_like_wildcards_literally(admin, factory):
    await make_asset(admin, "host", "198.51.100.64", "db_main")
    await make_asset(admin, "host", "198.51.100.65", "dbxmain")
    names = [x["name"] for x in (await admin.get("/api/assets", params={"q": "db_main"})).json()]
    assert names == ["db_main"]
    assert (await admin.get("/api/assets", params={"q": "%"})).json() == []
    now = utcnow()
    async with factory() as db:
        for fp, msg in (("a" * 40, "disk 100% full"), ("b" * 40, "disk 1000 full")):
            db.add(PanelError(fp=fp, source="backend", message=msg, first_at=now, last_at=now))
        await db.commit()
    items = (await admin.get("/api/panel-errors", params={"q": "100%"})).json()["items"]
    assert [x["message"] for x in items] == ["disk 100% full"]


@pytest.fixture(autouse=True)
def _no_leftover_slots():
    yield
    ci_api._uploading.clear()
