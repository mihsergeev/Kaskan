"""Сводка «Система»: факты для раздела настроек и счетчика на шестеренке."""

from app import system
from app.models import FeedState, NotifyChannel
from app.sessions import utcnow

from .conftest import scanner_client


async def test_status_shape(admin, factory):
    async with factory() as db:
        db.add(FeedState(name="kev", status="error", last_error="HTTP 502", last_run_at=utcnow()))
        db.add(NotifyChannel(name="ops", type="webhook", config={}, fail_count=3, last_error="HTTP 502"))
        db.add(NotifyChannel(name="off", type="webhook", config={}, enabled=False, fail_count=9))
        await db.commit()
    st = (await admin.get("/api/system/status")).json()
    assert st["version"] and st["database"]["migration"] and st["database"]["size"] > 0
    assert st["queue"]["queued"] == 0 and st["queue"]["paused"] is False
    kev = next(f for f in st["feeds"] if f["name"] == "kev")
    assert kev["status"] == "error" and kev["last_error"] == "HTTP 502" and kev["interval_minutes"] == 60
    # выключенный канал со сбоями не считается проблемой
    assert [c["name"] for c in st["notify"]["failing"]] == ["ops"]
    assert "config" not in str(st["notify"])
    assert set(st["backup"]) >= {"configured", "ok", "stale"}


async def test_scanner_seen(app, admin):
    system._reset_seen_throttle()
    assert (await admin.get("/api/system/status")).json()["queue"]["scanner_seen_at"] is None
    async with scanner_client(app) as s:
        r = await s.post("/internal/jobs/claim", json={"runner": "r1"})
        assert r.status_code == 204
    assert (await admin.get("/api/system/status")).json()["queue"]["scanner_seen_at"]

