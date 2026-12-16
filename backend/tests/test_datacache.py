"""Короткий кэш сводок (app/datacache.py) и версия данных (миграция 0047).

Первая страница отчета (герой и «Что сделать» обзора) и сводка каталога CVE отдаются из кэша, пока
не изменились данные: новая находка, принятый риск, смена порога показа, снимок, оценка - и следующий
запрос считает заново, кто бы ни сделал изменение (бэкенд или matcher со своей ролью). Ответ из кэша
равен ответу без кэша и одинаков для всех ролей.

Данные синтетические: адреса 192.0.2.0/24, CVE-2099-*.
"""

import datetime as dt

from sqlalchemy import text

from app import datacache
from app.models import Finding
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client

PREVIEW = "/api/reports/preview?scope=all&lang=ru"


def _pkg(asset_id: int, n: int, priority: str = "P1", status: str = "open") -> Finding:
    rule = f"CVE-2099-{8100 + n}"
    return Finding(asset_id=asset_id, fingerprint=f"dc-{asset_id}-{n}", source="pkg", rule_id=rule,
                   title=f"{rule} in openssl", severity="high", priority=priority, status=status,
                   location="deb:openssl", package="openssl", package_version="1.0-1", fix_version="1.0-2",
                   cves=[rule], due_at=utcnow() + dt.timedelta(days=3))


async def _version(factory) -> int:
    async with factory() as db:
        return await datacache.version(db)


def _same(a: dict, b: dict) -> None:
    """Ответы совпадают, кроме момента расчета."""
    assert {**a, "generated_at": None} == {**b, "generated_at": None}


async def _seed(admin, factory) -> dict:
    a = await make_asset(admin, "host", "192.0.2.71", "srv-71")
    async with factory() as db:
        db.add_all([_pkg(a["id"], 1), _pkg(a["id"], 2, "P2"),
                    Finding(asset_id=a["id"], fingerprint="dc-scan", source="service", rule_id="service.redis_noauth",
                            title="Redis without a password", severity="critical", location="192.0.2.71:6379/tcp")])
        await db.commit()
    return a


async def test_version_grows_once_per_commit_and_only_after_it(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.70", "srv-70")
    v0 = await _version(factory)
    async with factory() as db:
        db.add_all([_pkg(a["id"], n) for n in range(1, 30)])
        await db.flush()
        # до фиксации версия прежняя: параллельное чтение не сохранит старое под новой версией
        assert await _version(factory) == v0
        await db.commit()
    assert await _version(factory) == v0 + 1
    # откат - версия не меняется
    async with factory() as db:
        db.add(_pkg(a["id"], 40))
        await db.flush()
        await db.rollback()
    assert await _version(factory) == v0 + 1
    # настройки, кроме порога показа, в сводки не входят
    async with factory() as db:
        await db.execute(text("INSERT INTO app_settings (key, value) VALUES ('test_unrelated', 'x')"))
        await db.commit()
    assert await _version(factory) == v0 + 1
    r = await admin.put("/api/show-settings", json={"level": "high", "kev": True})
    assert r.status_code == 200, r.text
    assert await _version(factory) > v0 + 1


async def test_preview_cache_equals_fresh_and_resets_on_changes(app, admin, factory):
    a = await _seed(admin, factory)
    first = (await admin.get(PREVIEW)).json()
    assert first["urgent"] == 2  # P1 и критичная находка скана
    hits = datacache.stats["hit"]
    again = (await admin.get(PREVIEW)).json()
    assert datacache.stats["hit"] == hits + 1 and again == first
    datacache.reset()
    _same((await admin.get(PREVIEW)).json(), first)

    # новая находка
    async with factory() as db:
        db.add(_pkg(a["id"], 3))
        await db.commit()
    p = (await admin.get(PREVIEW)).json()
    assert p["urgent"] == 3
    datacache.reset()
    _same((await admin.get(PREVIEW)).json(), p)

    # принятый риск
    fid = next(f["id"] for f in (await admin.get("/api/findings", params={"kind": "packages"})).json()
               if f["priority"] == "P1")
    r = await admin.post(f"/api/findings/{fid}/status", json={"status": "accepted", "note": "synthetic"})
    assert r.status_code == 200, r.text
    p = (await admin.get(PREVIEW)).json()
    assert p["urgent"] == 2 and p["accepted_total"] == 1

    # общий порог показа: «критичные» скрывают P2, а P1 и критичная находка остаются
    assert (await admin.get(PREVIEW)).json()["important"] == 1
    r = await admin.put("/api/show-settings", json={"level": "critical", "kev": True})
    assert r.status_code == 200, r.text
    p = (await admin.get(PREVIEW)).json()
    assert p["important"] == 0 and p["urgent"] == 2
    datacache.reset()
    _same((await admin.get(PREVIEW)).json(), p)

    # пауза объекта: скрыто все
    r = await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause", "reason": "synthetic"})
    assert r.status_code == 200, r.text
    p = (await admin.get(PREVIEW)).json()
    assert p["urgent"] == 0 and p["muted"][0]["level"] == "pause"


async def test_preview_cache_keys_and_ttl(app, admin, factory, monkeypatch):
    await _seed(admin, factory)
    ru = (await admin.get(PREVIEW)).json()
    en = (await admin.get("/api/reports/preview?scope=all&lang=en")).json()
    assert ru["verdict_text"] != en["verdict_text"]
    # срок жизни: то, что меняется само со временем, пересчитывается не позже TTL
    monkeypatch.setattr(datacache, "TTL", 0.0)
    misses = datacache.stats["miss"]
    await admin.get(PREVIEW)
    assert datacache.stats["miss"] == misses + 1


async def test_preview_same_for_all_roles(app, admin, factory):
    """Первая страница не зависит от того, кто спрашивает: администратор, наблюдатель и токен «Чтение»
    получают одно и то же, поэтому кэш общий."""
    await _seed(admin, factory)
    await elevate(admin)
    r = await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    assert r.status_code == 201, r.text
    tok = (await admin.post("/api/tokens", json={"name": "r", "scopes": ["read"], "expires_days": 1})).json()["token"]
    datacache.reset()
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        by_viewer = (await v.get(PREVIEW)).json()
    by_admin = (await admin.get(PREVIEW)).json()
    assert by_admin == by_viewer
    async with make_client(app) as t:
        by_token = (await t.get(PREVIEW, headers={"authorization": f"Bearer {tok}"})).json()
    assert by_token == by_admin
    # и без кэша у каждого то же самое
    datacache.reset()
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        _same((await v.get(PREVIEW)).json(), by_admin)


async def test_vuln_stats_in_use_follows_findings(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.72", "srv-72")
    assert (await admin.get("/api/vulns/stats")).json()["in_use"] == 0
    async with factory() as db:
        db.add(_pkg(a["id"], 5))
        await db.commit()
    assert (await admin.get("/api/vulns/stats")).json()["in_use"] == 1
