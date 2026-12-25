from datetime import timedelta

from sqlalchemy import update

from app import jobs
from app.models import Finding
from app.sessions import utcnow

from .conftest import PW_VIEWER, add_rule, elevate, login, make_asset, make_client, scanner_client

REDIS = {"source": "service", "rule_id": "service.redis_noauth", "title": "Redis without authentication",
         "severity": "critical", "location": "10.20.30.121:6379", "evidence": "PING -> +PONG"}
HSTS = {"source": "http", "rule_id": "http.hsts_missing", "title": "HSTS header is missing", "severity": "low",
        "location": "https://10.20.30.121:8443"}
TLS1 = {"source": "testssl", "rule_id": "testssl.TLS1", "title": "TLS: TLS1 - offered", "severity": "low",
        "location": "10.20.30.121:8443", "cves": ["cve-2011-3389", "junk"],
        "references": ["javascript:alert(1)", "https://example.invalid/x"]}


async def _scan(app, admin, asset_id: int, items: list[dict], coverage: list[str]) -> dict:
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 201, r.text
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        assert spec["kind"] == "external" and spec["max_seconds"] == 90 * 60
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", json={
            "runner": "s1", "status": "succeeded",
            "result": {"profile": "standard", "findings": items, "coverage": coverage, "hosts": []},
        })
        assert r.json() == {"accepted": True}
    return (await admin.get(f"/api/jobs/{spec['id']}")).json()


async def _setup(admin):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    return await make_asset(admin, "host", "10.20.30.121", "server-2")


def _by_rule(rows):
    return {f["rule_id"]: f for f in rows}


async def test_ingest_dedup_fix_and_reopen(app, admin):
    a = await _setup(admin)
    job = await _scan(app, admin, a["id"], [REDIS, HSTS, TLS1, {**REDIS}], ["service", "http", "testssl"])
    assert job["result"]["findings_stats"]["new"] == 3
    assert "findings" not in job["result"]
    rows = _by_rule((await admin.get("/api/findings")).json())
    assert set(rows) == {"service.redis_noauth", "http.hsts_missing", "testssl.TLS1"}
    assert rows["service.redis_noauth"]["severity"] == "critical"  # сортировка: самое опасное первым
    assert (await admin.get("/api/findings")).json()[0]["rule_id"] == "service.redis_noauth"
    tls = (await admin.get(f"/api/findings/{rows['testssl.TLS1']['id']}")).json()
    assert tls["cves"] == ["CVE-2011-3389"] and tls["references"] == ["https://example.invalid/x"]
    assert tls["events"][0]["kind"] == "opened"
    asset = (await admin.get(f"/api/assets/{a['id']}")).json()
    assert asset["findings"] == {"critical": 1, "low": 2}

    # второй скан: HSTS исправлен, testssl не отработал - его находка остается открытой
    job = await _scan(app, admin, a["id"], [REDIS], ["service", "http"])
    assert job["result"]["findings_stats"] == {"new": 0, "updated": 1, "reopened": 0, "fixed": 1, "invalid": 0,
                                              "changed": 2}
    open_rows = _by_rule((await admin.get("/api/findings")).json())
    assert set(open_rows) == {"service.redis_noauth", "testssl.TLS1"}
    fixed = (await admin.get("/api/findings?status=fixed")).json()
    assert [f["rule_id"] for f in fixed] == ["http.hsts_missing"] and fixed[0]["fixed_at"]

    # третий скан: HSTS снова пропал - находка открывается заново, без дубля
    job = await _scan(app, admin, a["id"], [REDIS, HSTS], ["service", "http"])
    assert job["result"]["findings_stats"]["reopened"] == 1
    all_rows = (await admin.get("/api/findings?status=all")).json()
    assert len(all_rows) == 3
    hsts = (await admin.get(f"/api/findings/{rows['http.hsts_missing']['id']}")).json()
    assert [e["kind"] for e in hsts["events"]] == ["reopened", "fixed", "opened"]


async def test_human_decisions_survive_scans(app, admin, factory):
    a = await _setup(admin)
    await _scan(app, admin, a["id"], [REDIS, HSTS], ["service", "http"])
    rows = _by_rule((await admin.get("/api/findings")).json())
    rid, hid = rows["service.redis_noauth"]["id"], rows["http.hsts_missing"]["id"]

    # ложное срабатывание без причины - нет, принятый риск без причины - можно
    r = await admin.post(f"/api/findings/{hid}/status", json={"status": "false_positive"})
    assert r.status_code == 400 and r.json()["detail"] == "note_required"
    until = (utcnow() + timedelta(days=7)).isoformat()
    r = await admin.post(f"/api/findings/{rid}/status",
                         json={"status": "accepted", "note": "закрыт фаерволом снаружи", "accepted_until": until})
    assert r.json()["status"] == "accepted" and r.json()["status_by"] == "admin"
    r = await admin.post(f"/api/findings/{hid}/status",
                         json={"status": "false_positive", "note": "заголовок ставит CDN"})
    assert r.json()["status"] == "false_positive"
    past = (utcnow() - timedelta(days=1)).isoformat()
    assert (await admin.post(f"/api/findings/{rid}/status", json={"status": "accepted", "note": "x",
                                                                   "accepted_until": past})).status_code == 400

    # сканы не трогают решения людей: ни «найдено снова», ни «пропало»
    await _scan(app, admin, a["id"], [REDIS], ["service", "http"])
    assert (await admin.get(f"/api/findings/{rid}")).json()["status"] == "accepted"
    assert (await admin.get(f"/api/findings/{hid}")).json()["status"] == "false_positive"
    summary = (await admin.get("/api/findings/summary")).json()
    assert summary["accepted"] == 1 and summary["false_positive"] == 1 and summary["open"]["critical"] == 0

    # срок принятого риска истек - находка снова открыта
    async with factory() as db:
        await db.execute(update(Finding).where(Finding.id == rid).values(accepted_until=utcnow() - timedelta(hours=1)))
        await db.commit()
        assert (await jobs.maintenance(db))["accept_expired"] == 1
    d = (await admin.get(f"/api/findings/{rid}")).json()
    assert d["status"] == "open" and d["events"][0]["kind"] == "accept_expired"


async def test_invalid_items_are_skipped(app, admin):
    a = await _setup(admin)
    bad = [{**REDIS, "severity": "apocalyptic"}, {"source": "x"}, {**HSTS, "title": "x" * 1000}]
    job = await _scan(app, admin, a["id"], [*bad, REDIS], ["service"])
    assert job["result"]["findings_stats"]["invalid"] == 3 and job["result"]["findings_stats"]["new"] == 1


async def test_failed_scan_does_not_touch_findings(app, admin):
    a = await _setup(admin)
    await _scan(app, admin, a["id"], [REDIS], ["service"])
    await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "standard"})
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        await s.post(f"/internal/jobs/{spec['id']}/finish", json={
            "runner": "s1", "status": "failed", "error": "boom",
            "result": {"findings": [], "coverage": ["service"]}})
    assert len((await admin.get("/api/findings")).json()) == 1


async def test_filters_rbac_and_cascade(app, admin):
    a = await _setup(admin)
    await _scan(app, admin, a["id"], [REDIS, HSTS, TLS1], ["service", "http", "testssl"])
    assert len((await admin.get("/api/findings?severity=critical,high")).json()) == 1
    assert len((await admin.get("/api/findings?q=cve-2011")).json()) == 1
    assert len((await admin.get("/api/findings?q=server-2")).json()) == 3
    assert len((await admin.get("/api/findings?source=http")).json()) == 1
    assert (await admin.get("/api/findings?status=bogus")).status_code == 422

    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    fid = (await admin.get("/api/findings")).json()[0]["id"]
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.get("/api/findings")).status_code == 200
        r = await v.post(f"/api/findings/{fid}/status", json={"status": "false_positive", "note": "x"})
        assert r.status_code == 403

    await admin.delete(f"/api/assets/{a['id']}")
    assert (await admin.get("/api/findings?status=all")).json() == []


async def test_ubuntu_basis_lifecycle_and_human_decision(app, admin, factory):
    """Решение Ubuntu: not_affected с основанием, без повторных событий на том же основании,
    откат - снова open с причиной; решение человека основание не трогает."""
    from sqlalchemy import select

    from app import findings
    from app.models import FindingEvent, Job

    a = await make_asset(admin)
    basis = {"v": 1, "resolved": True, "kind": "fixed", "release": "26.04 LTS", "cve": "CVE-2099-0001",
             "note": "Fixed by Ubuntu 26.04 LTS: python3-x 1.0-1ubuntu0.2 installed, fixed since 1.0-1ubuntu0.1",
             "copies": [{"path": "/usr/lib/python3/dist-packages/x-1.0.dist-info/METADATA", "verdict": "fixed"}]}
    item = {"source": "pkg", "rule_id": "CVE-2099-0001", "title": "CVE-2099-0001 in x", "severity": "high",
            "location": "python:x@1.0", "priority": "P2", "package": "x", "package_version": "1.0",
            "fix_version": "1.1", "engines": ["grype"], "basis": basis}
    other = {**item, "rule_id": "CVE-2099-0002", "title": "CVE-2099-0002 in x", "basis": basis}

    async def run(items):
        async with factory() as db:
            job = Job(asset_id=a["id"], kind="collect", profile="passive", status="succeeded")
            db.add(job)
            await db.flush()
            stats = await findings.ingest(db, job, items, ["pkg"], sources=["pkg"])
            await db.commit()
        async with factory() as db:
            rows = {f.rule_id: f for f in (await db.scalars(select(Finding).where(Finding.asset_id == a["id"],
                                                                                  Finding.source == "pkg"))).all()}
            evs = {f.id: [(e.kind, e.username) for e in (await db.scalars(
                select(FindingEvent).where(FindingEvent.finding_id == f.id).order_by(FindingEvent.id))).all()]
                for f in rows.values()}
        return stats, rows, evs

    _, rows, evs = await run([item, other])
    f = rows["CVE-2099-0001"]
    assert (f.status, f.status_by, f.status_note) == ("not_affected", "Ubuntu", basis["note"])
    assert evs[f.id] == [("opened", ""), ("status:open->not_affected", "Ubuntu")]
    # человек принял риск по второй: скан с основанием Ubuntu его решение не меняет
    oid = rows["CVE-2099-0002"].id
    async with factory() as db:
        o = await db.get(Finding, oid)
        await findings.set_status(db, o, "accepted", "admin", "по плану", None)
        await db.commit()
    _, rows, evs2 = await run([item, other])
    assert evs2[f.id] == evs[f.id]
    assert rows["CVE-2099-0002"].status == "accepted" and rows["CVE-2099-0002"].basis == basis
    # откат: основание не подтверждено - находка открыта, причина в истории
    gone = {**basis, "resolved": False, "kind": "vulnerable",
            "note": "Ubuntu 26.04 LTS: /usr/lib/python3/dist-packages/x-1.0.dist-info/METADATA - fixed in 1.0-1u0.1"}
    stats, rows, evs3 = await run([{**item, "basis": gone}, {**other, "basis": gone}])
    assert stats["reopened"] == 1 and rows["CVE-2099-0001"].status == "open"
    assert evs3[f.id][-1] == ("status:not_affected->open", "Ubuntu")
    assert rows["CVE-2099-0002"].status == "accepted"


async def test_items_over_limit_are_not_fixed(app, admin, factory):
    """Регрессия: элементы сверх limit отбрасывались молча, и их открытые находки закрывались как «исправленные»
    (скан с 2000+ находок закрывал хвост, следующий открывал его заново - события и уведомления по кругу)."""
    from sqlalchemy import select

    from app import findings
    from app.models import Job

    a = await make_asset(admin, "host", "192.0.2.123", "limit-host")
    items = [{"source": "http", "rule_id": f"http.check_{i}", "title": f"Check {i}", "severity": "low",
              "location": f"https://192.0.2.123/{i}"} for i in range(4)]

    async def run(raw, limit):
        async with factory() as db:
            job = Job(asset_id=a["id"], kind="external", profile="standard", status="succeeded")
            db.add(job)
            await db.flush()
            stats = await findings.ingest(db, job, raw, ["http"], limit=limit)
            await db.commit()
        async with factory() as db:
            rows = (await db.scalars(select(Finding).where(Finding.asset_id == a["id"]))).all()
        return stats, {f.rule_id: f.status for f in rows}

    stats, rows = await run(items, 10)
    assert stats["new"] == 4 and set(rows.values()) == {"open"}
    # те же 4 находки, но запись - только первых двух: остальные найдены, их не закрывать
    stats, rows = await run(items, 2)
    assert stats["fixed"] == 0 and set(rows.values()) == {"open"}
    # то, чего в прогоне нет вовсе, закрывается как раньше
    stats, rows = await run([items[0], items[1], items[3]], 2)
    assert stats["fixed"] == 1 and rows["http.check_2"] == "fixed" and rows["http.check_3"] == "open"
