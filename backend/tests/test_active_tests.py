"""Активные проверки веб-приложения (DAST): включение на объекте, флаг active в задаче сканера, находки dast."""

from contextlib import asynccontextmanager

from sqlalchemy import update

from app import jobs, scope, targets
from app.models import Asset, Job
from app.sessions import utcnow

from .conftest import elevate, login, make_asset, make_client, scanner_client

PW_OPERATOR = "Operator-pass-000789"
SITE = "shop.example.invalid"


@asynccontextmanager
async def _operator(app, admin):
    await elevate(admin)
    r = await admin.post("/api/users", json={"username": "oper1", "role": "operator", "password": PW_OPERATOR})
    assert r.status_code == 201, r.text
    async with make_client(app) as c:
        assert (await login(c, "oper1", PW_OPERATOR)).status_code == 200
        yield c


async def _site(admin, fake_dns, **extra):
    fake_dns[SITE] = ["192.0.2.20"]
    return await make_asset(admin, "site", SITE, allow_internal=True, **extra)


async def _set(c, asset_id, enabled, elevated=True):
    if enabled and elevated:  # включение - с повторным паролем, выключение - без
        await elevate(c)
    return await c.post(f"/api/assets/{asset_id}/active-tests", json={"enabled": enabled})


async def _audit(admin, action):
    return (await admin.get("/api/audit", params={"action": action})).json()


async def test_admin_enables_on_approved_site(admin, fake_dns):
    a = await _site(admin, fake_dns)
    assert a["active_tests"] is False and a["active_tests_by"] == "" and a["active_tests_at"] is None
    r = await _set(admin, a["id"], True)
    assert r.status_code == 200, r.text
    assert r.json()["active_tests"] is True and r.json()["active_tests_by"] == "admin" and r.json()["active_tests_at"]
    assert (await admin.get(f"/api/assets/{a['id']}")).json()["active_tests"] is True
    # повтор того же состояния журнал не засоряет
    assert (await _set(admin, a["id"], True)).status_code == 200
    on = await _audit(admin, "asset_active_tests_on")
    assert len(on) == 1 and on[0]["target"] == f"site:https://{SITE}" and on[0]["detail"] == "approved"
    r = await _set(admin, a["id"], False)
    assert r.status_code == 200 and r.json()["active_tests"] is False and r.json()["active_tests_by"] == ""
    assert (await _set(admin, a["id"], False)).status_code == 200
    off = await _audit(admin, "asset_active_tests_off")
    assert len(off) == 1 and off[0]["detail"] == "enabled by admin"


async def test_operator_cannot_toggle(app, admin, fake_dns):
    a = await _site(admin, fake_dns)
    async with _operator(app, admin) as op:
        assert (await _set(op, a["id"], True, elevated=False)).status_code == 403
        assert (await _set(admin, a["id"], True)).status_code == 200
        assert (await _set(op, a["id"], False)).status_code == 403
    assert (await admin.get(f"/api/assets/{a['id']}")).json()["active_tests"] is True


async def test_denied_for_unapproved_network_and_system(app, admin, factory, fake_dns):
    async with _operator(app, admin) as op:
        fake_dns[SITE] = ["192.0.2.20"]
        r = await op.post("/api/assets", json={"name": "shop", "kind": "site", "target": SITE})
        a = r.json()
    assert a["scan_approved"] is False
    r = await _set(admin, a["id"], True)
    assert r.status_code == 409 and r.json()["detail"] == {"code": "active_tests_denied", "reason": "not_approved"}
    # подтвержденное владение - тоже право на активный скан
    async with factory() as db:
        await db.execute(update(Asset).where(Asset.id == a["id"]).values(verified_method="http", verified_at=utcnow()))
        await db.commit()
    r = await _set(admin, a["id"], True)
    assert r.status_code == 200 and r.json()["active_tests"] is True
    assert (await _audit(admin, "asset_active_tests_on"))[0]["detail"] == "verified http"

    net = await make_asset(admin, "network", "192.0.2.0/28", allow_internal=True)
    assert net["scan_approved"] is True
    r = await _set(admin, net["id"], True)
    assert r.status_code == 400
    assert r.json()["detail"] == {"code": "active_tests_denied", "reason": "kind_not_supported"}

    async with factory() as db:
        panel = Asset(name="panel", kind="site", target="https://panel.example.invalid", verify_token="t" * 32,
                      system="panel", scan_approved=True)
        db.add(panel)
        await db.commit()
        panel_id = panel.id
    r = await _set(admin, panel_id, True)
    assert r.status_code == 409 and r.json()["detail"] == "system_asset"
    assert (await _set(admin, 10**6, True)).status_code == 404


async def test_reset_on_revoke_and_target_change(admin, fake_dns):
    a = await _site(admin, fake_dns)
    assert (await _set(admin, a["id"], True)).status_code == 200
    r = await admin.delete(f"/api/assets/{a['id']}/scan-approval")
    assert r.status_code == 200 and r.json()["scan_approved"] is False
    out = r.json()
    assert out["active_tests"] is False and out["active_tests_by"] == "" and out["active_tests_at"] is None
    off = await _audit(admin, "asset_active_tests_off")
    assert len(off) == 1 and off[0]["detail"] == "approval revoked, enabled by admin"

    # новый адрес - включают заново (одобрение админа выдается под новый адрес, DAST - нет)
    assert (await admin.post(f"/api/assets/{a['id']}/scan-approval", json={"allow_internal": True})).status_code == 200
    assert (await _set(admin, a["id"], True)).status_code == 200
    fake_dns["shop2.example.invalid"] = ["192.0.2.21"]
    r = await admin.patch(f"/api/assets/{a['id']}", json={"target": "shop2.example.invalid", "allow_internal": True})
    assert r.status_code == 200 and r.json()["scan_approved"] is True and r.json()["active_tests"] is False
    off = await _audit(admin, "asset_active_tests_off")
    assert len(off) == 2 and off[0]["detail"] == "target changed, enabled by admin"


def _asset(**kw) -> Asset:
    base = {"name": "shop", "kind": "site", "target": f"https://{SITE}", "system": "", "scan_approved": True,
            "verified_at": None, "active_tests": True}
    return Asset(**{**base, **kw})


def test_spec_active_only_when_everything_allows():
    ok = _asset()
    assert jobs.active_tests(Job(kind="external", profile="standard"), ok) is True
    assert jobs.active_tests(Job(kind="external", profile="deep"), ok) is True
    # пассивный профиль, быстрая проверка и сбор - без активных проверок
    assert jobs.active_tests(Job(kind="external", profile="passive"), ok) is False
    assert jobs.active_tests(Job(kind="discovery", profile="standard"), ok) is False
    assert jobs.active_tests(Job(kind="collect", profile="standard"), ok) is False
    # не включены, не одобрен и владение не подтверждено, подсеть
    assert jobs.active_tests(Job(kind="external", profile="standard"), _asset(active_tests=False)) is False
    assert jobs.active_tests(Job(kind="external", profile="standard"), _asset(scan_approved=False)) is False
    assert jobs.active_tests(Job(kind="external", profile="standard"),
                             _asset(scan_approved=False, verified_method="http", verified_at=utcnow())) is True
    assert jobs.active_tests(Job(kind="external", profile="standard"),
                             _asset(kind="network", target="192.0.2.0/28")) is False
    job = Job(id=1, kind="external", profile="standard")
    spec = jobs._spec(job, ok, targets.parse_asset(ok), scope.Decision(True, ips=["192.0.2.20"]))
    assert spec["active"] is True and spec["targets"] == {"ips": ["192.0.2.20"]}
    passive = Job(id=2, kind="external", profile="passive")
    assert jobs._spec(passive, ok, targets.parse_asset(ok), scope.Decision(True))["active"] is False


def test_oast_config_and_spec(monkeypatch):
    # без переменных окружения - OAST выключен, ключа oast в задаче нет
    monkeypatch.delenv("KASKAN_OAST_SERVER", raising=False)
    monkeypatch.delenv("KASKAN_OAST_TOKEN", raising=False)
    assert jobs.oast_config() is None
    ok = _asset()
    active = Job(id=1, kind="external", profile="standard")
    dec = scope.Decision(True, ips=["192.0.2.20"])
    assert "oast" not in jobs._spec(active, ok, targets.parse_asset(ok), dec)
    # только один из адреса/токена - тоже выключен
    monkeypatch.setenv("KASKAN_OAST_SERVER", "https://oast.example.invalid")
    assert jobs.oast_config() is None
    # оба заданы - конфиг только для активного скана
    monkeypatch.setenv("KASKAN_OAST_TOKEN", "synthetic-oast-token-0001")
    assert jobs.oast_config() == {"server": "https://oast.example.invalid", "token": "synthetic-oast-token-0001"}
    spec = jobs._spec(active, ok, targets.parse_asset(ok), dec)
    assert spec["active"] is True and spec["oast"] == jobs.oast_config()
    # скан без активных проверок OAST не получает
    passive = Job(id=2, kind="external", profile="passive")
    assert "oast" not in jobs._spec(passive, ok, targets.parse_asset(ok), dec)
    off = _asset(active_tests=False)
    assert "oast" not in jobs._spec(active, off, targets.parse_asset(off), dec)


DAST = {"source": "dast", "rule_id": "nuclei.generic-sqli:error", "title": "SQL injection (error based)",
        "severity": "high", "location": f"https://{SITE}/item?id=1", "evidence": "id=1'"}


async def _external(app, admin, asset_id, coverage, items, active=None):
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 201, r.text
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        result = {"profile": "standard", "findings": items, "coverage": coverage, "hosts": []}
        if active is not None:
            result["active"] = active
        r = await s.post(f"/internal/jobs/{spec['id']}/finish",
                         json={"runner": "s1", "status": "succeeded", "result": result})
        assert r.json() == {"accepted": True}
    return spec, (await admin.get(f"/api/jobs/{spec['id']}")).json()


async def test_claim_and_dast_findings_closed_only_by_dast_coverage(app, admin, fake_dns):
    a = await _site(admin, fake_dns)
    spec, _ = await _external(app, admin, a["id"], ["http", "nuclei"], [])
    assert spec["active"] is False  # не включены
    assert (await _set(admin, a["id"], True)).status_code == 200
    summary = {"pages": 3, "urls": 2, "fuzzed": 2, "skipped": [], "error": ""}
    spec, job = await _external(app, admin, a["id"], ["http", "nuclei", "dast"], [DAST], summary)
    assert spec["active"] is True
    assert job["result"]["findings_stats"]["new"] == 1 and job["result"]["active"] == summary
    rows = [f for f in (await admin.get("/api/findings")).json() if f["source"] == "dast"]
    assert len(rows) == 1 and rows[0]["status"] == "open"

    # скан без активных проверок (dast нет в coverage) находку DAST не закрывает
    await _set(admin, a["id"], False)
    spec, job = await _external(app, admin, a["id"], ["http", "nuclei"], [])
    assert spec["active"] is False and job["result"]["findings_stats"]["fixed"] == 0
    assert "active" not in job["result"]
    rows = [f for f in (await admin.get("/api/findings")).json() if f["source"] == "dast"]
    assert len(rows) == 1 and rows[0]["status"] == "open"

    # полный проход DAST без находки - исправлена
    await _set(admin, a["id"], True)
    _, job = await _external(app, admin, a["id"], ["http", "nuclei", "dast"], [], summary)
    assert job["result"]["findings_stats"]["fixed"] == 1
