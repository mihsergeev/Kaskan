"""Кэш списка адресов из веб-архива (app/wayback_cache.py, /internal/jobs/{id}/wayback): хост - из задачи, только
идущий внешний скан своего сканера, срок 7 дней, тело - недоверенный ввод."""

from datetime import timedelta

from sqlalchemy import select, update

from app import wayback_cache
from app.models import WaybackCache
from app.sessions import utcnow

from .conftest import make_asset, scanner_client

SITE = "shop.example.invalid"
ROWS = [["20190303", "https", None, "/backup.sql", ""], ["20190304", "http", 8080, "/old.sql", "a=1"]]
BODY = {"max_rows": 5000, "total": 12, "truncated": False, "rows": ROWS}
RUNNER = {"x-kaskan-runner": "s1"}


async def _claim(admin, s, fake_dns, kind="site", target=SITE):
    fake_dns[SITE] = ["192.0.2.20"]
    a = await make_asset(admin, kind, target, allow_internal=True)
    r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 201, r.text
    spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
    assert spec["asset"]["id"] == a["id"]
    return spec


async def test_put_then_get_by_job_host(app, admin, factory, fake_dns):
    async with scanner_client(app) as s:
        spec = await _claim(admin, s, fake_dns)
        url = f"/internal/jobs/{spec['id']}/wayback"
        r = await s.get(url, headers=RUNNER)
        assert r.status_code == 204
        r = await s.put(url, json=BODY, headers=RUNNER)
        assert r.status_code == 200 and r.json() == {"stored": 2}
        r = await s.get(url, headers=RUNNER)
        assert r.status_code == 200
        got = r.json()
        assert {k: got[k] for k in BODY} == BODY and got["fetched_at"]
    async with factory() as db:
        # хост - из объекта задачи, сканер его не передает
        assert list(await db.scalars(select(WaybackCache.host))) == [SITE]


async def test_only_running_job_of_this_runner(app, admin, fake_dns):
    async with scanner_client(app) as s:
        spec = await _claim(admin, s, fake_dns)
        url = f"/internal/jobs/{spec['id']}/wayback"
        assert (await s.get(url, headers={"x-kaskan-runner": "s2"})).status_code == 409
        assert (await s.put(url, json=BODY, headers={"x-kaskan-runner": "s2"})).status_code == 409
        assert (await s.get(url)).status_code == 409
        assert (await s.get("/internal/jobs/999/wayback", headers=RUNNER)).status_code == 409
        r = await s.post(f"/internal/jobs/{spec['id']}/finish",
                         json={"runner": "s1", "status": "succeeded",
                               "result": {"profile": "standard", "findings": [], "coverage": [], "hosts": []}})
        assert r.json() == {"accepted": True}
        assert (await s.get(url, headers=RUNNER)).status_code == 409
        assert (await s.put(url, json=BODY, headers=RUNNER)).status_code == 409
    async with scanner_client(app) as s:
        s.headers.pop("authorization")
        assert (await s.get(url, headers=RUNNER)).status_code == 401


async def test_ip_asset_has_no_cache(app, admin, fake_dns):
    async with scanner_client(app) as s:
        spec = await _claim(admin, s, fake_dns, kind="host", target="192.0.2.10")
        r = await s.put(f"/internal/jobs/{spec['id']}/wayback", json=BODY, headers=RUNNER)
        assert r.status_code == 409


async def test_bad_body_rejected(app, admin, factory, fake_dns):
    bad = [
        {**BODY, "rows": [["20190303", "https", None, "/a b", ""]]},
        {**BODY, "rows": [["20190303", "ftp", None, "/x", ""]]},
        {**BODY, "rows": [["2019", "https", None, "/x", ""]]},
        {**BODY, "rows": [["20190303", "https", 0, "/x", ""]]},
        {**BODY, "rows": [["20190303", "https", True, "/x", ""]]},
        {**BODY, "rows": [["20190303", "https", None, "x", ""]]},
        {**BODY, "rows": [["20190303", "https", None, "/" + "a" * 600, ""]]},
        {**BODY, "rows": [["20190303", "https", None, "/x"]]},
        {**BODY, "rows": [ROWS[0]] * (wayback_cache.MAX_ROWS + 1)},
        {**BODY, "max_rows": 0},
        {**BODY, "max_rows": wayback_cache.MAX_ROWS + 1},
        {**BODY, "truncated": "no"},
        {k: v for k, v in BODY.items() if k != "total"},
        [],
    ]
    async with scanner_client(app) as s:
        spec = await _claim(admin, s, fake_dns)
        url = f"/internal/jobs/{spec['id']}/wayback"
        for body in bad:
            r = await s.put(url, json=body, headers=RUNNER)
            assert r.status_code == 400, body if len(str(body)) < 300 else len(body["rows"])
        r = await s.put(url, content=b"{not json", headers={**RUNNER, "content-type": "application/json"})
        assert r.status_code == 400
        r = await s.put(url, content=b"x" * (wayback_cache.MAX_BODY + 1), headers=RUNNER)
        assert r.status_code == 413
    async with factory() as db:
        assert list(await db.scalars(select(WaybackCache.host))) == []


async def test_stale_cache_not_served_and_purged(app, admin, factory, fake_dns):
    async with scanner_client(app) as s:
        spec = await _claim(admin, s, fake_dns)
        url = f"/internal/jobs/{spec['id']}/wayback"
        assert (await s.put(url, json=BODY, headers=RUNNER)).status_code == 200
        async with factory() as db:
            await db.execute(update(WaybackCache).values(fetched_at=utcnow() - timedelta(days=7, minutes=1)))
            db.add(WaybackCache(host="old.example.invalid", fetched_at=utcnow() - timedelta(days=8), max_rows=5000,
                                total=0, truncated=False, rows=[]))
            db.add(WaybackCache(host="new.example.invalid", fetched_at=utcnow() - timedelta(days=6), max_rows=5000,
                                total=0, truncated=False, rows=[]))
            await db.commit()
        assert (await s.get(url, headers=RUNNER)).status_code == 204
        # новая запись заменяет протухшую и убирает протухшие записи других хостов
        body = {**BODY, "rows": ROWS[:1], "truncated": True}
        assert (await s.put(url, json=body, headers=RUNNER)).status_code == 200
        got = (await s.get(url, headers=RUNNER)).json()
        assert got["rows"] == ROWS[:1] and got["truncated"] is True
    async with factory() as db:
        assert sorted(await db.scalars(select(WaybackCache.host))) == ["new.example.invalid", SITE]
