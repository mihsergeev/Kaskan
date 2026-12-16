"""Предложение внешних проверок по расписанию после подключения агента (app/schedule_hint.py).

Данные синтетические, адреса документационные (192.0.2.0/24).
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app import jobs, schedule_hint
from app.models import Schedule
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client
from tests.test_collector import _agent, gz, make_report

URL = "/api/assets/{id}/schedules/recommended"
WINDOW = (60, 300)  # 01:00-05:00 UTC, окно по умолчанию


async def _report(app, token: str) -> None:
    async with make_client(app) as c:
        r = await c.post("/api/collector/report", content=gz(make_report()),
                         headers={"authorization": f"Bearer {token}"})
        assert r.status_code == 200, r.text


async def _server(app, admin, *, target: str = "192.0.2.10", internal: bool = True, report: bool = True) -> dict:
    """Сервер с агентом. internal - разрешена внутренняя сеть (192.0.2.0/24 для панели внутренняя),
    то есть стандартный профиль разрешен."""
    a = await make_asset(admin, target=target, allow_internal=internal)
    token = await _agent(app, admin, a["id"])
    if report:
        await _report(app, token)
    return a


def _minute(at: str) -> int:
    t = datetime.fromisoformat(at).astimezone(UTC)
    return t.hour * 60 + t.minute


# ---------------------------------------------------------------- время запуска
def test_spread_is_deterministic_and_inside_window():
    seen = set()
    for asset_id in range(1, 201):
        passive, standard = schedule_hint.slots(asset_id, WINDOW)
        assert (passive, standard) == schedule_hint.slots(asset_id, WINDOW)
        # пассивная - в первой половине окна, стандартная - во второй с тем же смещением
        assert 60 <= passive < 180 and 180 <= standard < 300 and standard - passive == 120
        seen.add(passive)
    # сотня серверов не стартует в одну минуту
    assert len(seen) > 60


def test_window_across_midnight():
    for asset_id in range(1, 50):
        passive, standard = schedule_hint.slots(asset_id, (22 * 60, 2 * 60))
        assert passive >= 22 * 60 or passive < 2 * 60
        assert standard >= 22 * 60 or standard < 2 * 60


def test_next_runs():
    wed = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)  # среда
    assert schedule_hint.next_daily(wed, 90) == datetime(2026, 11, 26, 1, 30, tzinfo=UTC)
    early = datetime(2026, 11, 25, 0, 30, tzinfo=UTC)
    assert schedule_hint.next_daily(early, 90) == datetime(2026, 11, 25, 1, 30, tzinfo=UTC)
    # ночь с субботы на воскресенье: после полуночи - воскресенье, вечер - суббота
    assert schedule_hint.next_weekend_night(wed, 200) == datetime(2026, 11, 29, 3, 20, tzinfo=UTC)
    assert schedule_hint.next_weekend_night(wed, 23 * 60) == datetime(2026, 11, 28, 23, 0, tzinfo=UTC)
    # воскресенье после окна - следующая неделя
    sun = datetime(2026, 11, 29, 6, 0, tzinfo=UTC)
    assert schedule_hint.next_weekend_night(sun, 200) == datetime(2026, 12, 6, 3, 20, tzinfo=UTC)
    # не впритык: первый запуск не раньше чем через несколько минут
    assert schedule_hint.next_daily(datetime(2026, 11, 25, 1, 28, tzinfo=UTC), 90).day == 26


def test_scheduler_keeps_phase():
    prev = datetime(2026, 11, 25, 2, 17, tzinfo=UTC)
    assert jobs.next_run(prev, 1440, prev + timedelta(seconds=14)) == prev + timedelta(days=1)
    # панель лежала трое суток: пропущенные не догоняются, время остается 02:17
    assert jobs.next_run(prev, 1440, prev + timedelta(days=3, hours=1)) == prev + timedelta(days=4)


# ---------------------------------------------------------------- когда предлагать
async def test_hint_after_first_agent_report(app, admin):
    a = await _server(app, admin, report=False)
    hint = (await admin.get(URL.format(id=a["id"]))).json()
    assert hint["show"] is False and hint["why"] == "no_agent"
    b = await _server(app, admin, target="192.0.2.11")
    # отчет другого сервера ничего не меняет
    assert (await admin.get(URL.format(id=a["id"]))).json()["why"] == "no_agent"
    hint = (await admin.get(URL.format(id=b["id"]))).json()
    assert hint["show"] is True and hint["active_allowed"] is True and hint["window"] == "01:00-05:00"
    items = {(i["kind"], i["profile"]): i for i in hint["items"]}
    assert set(items) == {("external", "passive"), ("external", "standard")}
    assert items["external", "passive"]["interval_minutes"] == 1440
    assert items["external", "standard"]["interval_minutes"] == 10080
    assert not any(i["exists"] for i in hint["items"])
    # сайт без агента - не предлагается
    site = await make_asset(admin, kind="site", target="https://example.invalid")
    assert (await admin.get(URL.format(id=site["id"]))).json()["why"] == "not_host"


async def test_apply_creates_night_schedules_once(app, admin, factory):
    a = await _server(app, admin)
    r = await admin.post(URL.format(id=a["id"]))
    assert r.status_code == 200, r.text
    created = {s["profile"]: s for s in r.json()}
    assert set(created) == {"passive", "standard"}
    assert all(s["kind"] == "external" and s["enabled"] and s["created_by"] == "admin" for s in created.values())
    passive, standard = schedule_hint.slots(a["id"], WINDOW)
    assert _minute(created["passive"]["next_run_at"]) == passive
    assert _minute(created["standard"]["next_run_at"]) == standard
    at = datetime.fromisoformat(created["standard"]["next_run_at"]).astimezone(UTC)
    assert at.weekday() == 6 and at > utcnow()
    assert created["passive"]["interval_minutes"] == 1440 and created["standard"]["interval_minutes"] == 10080

    # предложение пропало, повтор ничего не создает
    hint = (await admin.get(URL.format(id=a["id"]))).json()
    assert hint["show"] is False and hint["why"] == "has_schedules" and all(i["exists"] for i in hint["items"])
    assert (await admin.post(URL.format(id=a["id"]))).json() == []
    async with factory() as db:
        rows = (await db.scalars(select(Schedule).where(Schedule.asset_id == a["id"]))).all()
        assert len(rows) == 2
    audit = (await admin.get("/api/audit")).json()
    assert any(e["action"] == "schedule_recommended" and "standard" in e["detail"] for e in audit)


async def test_no_duplicate_of_existing_schedule(app, admin):
    a = await _server(app, admin)
    r = await admin.post("/api/schedules", json={"asset_id": a["id"], "kind": "external", "profile": "passive",
                                                 "interval_minutes": 720})
    assert r.status_code == 201
    # расписание внешних проверок уже есть - предложение не показывается
    assert (await admin.get(URL.format(id=a["id"]))).json()["why"] == "has_schedules"
    # а применить можно: добавится только недостающая стандартная
    created = (await admin.post(URL.format(id=a["id"]))).json()
    assert [(s["kind"], s["profile"]) for s in created] == [("external", "standard")]


async def test_discovery_schedule_also_counts(app, admin):
    a = await _server(app, admin)
    await admin.post("/api/schedules", json={"asset_id": a["id"], "kind": "discovery", "interval_minutes": 1440})
    assert (await admin.get(URL.format(id=a["id"]))).json()["show"] is False


async def test_only_passive_without_active_approval(app, admin):
    a = await _server(app, admin)
    await elevate(admin)
    assert (await admin.delete(f"/api/assets/{a['id']}/scan-approval")).json()["scan_approved"] is False
    hint = (await admin.get(URL.format(id=a["id"]))).json()
    assert hint["show"] is True and hint["active_allowed"] is False and hint["active_reason"]
    assert [(i["kind"], i["profile"]) for i in hint["items"]] == [("external", "passive")]
    created = (await admin.post(URL.format(id=a["id"]))).json()
    assert [s["profile"] for s in created] == ["passive"]
    audit = (await admin.get("/api/audit")).json()
    assert any(e["action"] == "schedule_recommended" and "standard skipped" in e["detail"] for e in audit)


async def test_internal_address_without_internal_approval_is_passive_only(app, admin):
    a = await _server(app, admin, internal=False)
    hint = (await admin.get(URL.format(id=a["id"]))).json()
    assert hint["active_allowed"] is False and hint["active_reason"] == "internal_not_allowed"
    assert [i["profile"] for i in hint["items"]] == ["passive"]


async def test_dismiss_is_remembered(app, admin):
    a = await _server(app, admin)
    r = await admin.post(URL.format(id=a["id"]) + "/dismiss")
    assert r.status_code == 200 and r.json()["show"] is False and r.json()["why"] == "dismissed"
    assert (await admin.get(URL.format(id=a["id"]))).json()["why"] == "dismissed"
    # повторный отказ не пишет журнал второй раз
    await admin.post(URL.format(id=a["id"]) + "/dismiss")
    audit = (await admin.get("/api/audit")).json()
    assert sum(e["action"] == "schedule_hint_dismiss" for e in audit) == 1


async def test_permissions(app, admin):
    a = await _server(app, admin)
    await elevate(admin)
    for role in ("viewer", "operator"):
        r = await admin.post("/api/users", json={"username": role, "role": role, "password": PW_VIEWER})
        assert r.status_code == 201, r.text
    async with make_client(app) as v:
        await login(v, "viewer", PW_VIEWER)
        assert (await v.get(URL.format(id=a["id"]))).status_code == 200
        assert (await v.post(URL.format(id=a["id"]))).status_code == 403
        assert (await v.post(URL.format(id=a["id"]) + "/dismiss")).status_code == 403
    async with make_client(app) as o:
        await login(o, "operator", PW_VIEWER)
        assert len((await o.post(URL.format(id=a["id"]))).json()) == 2
    assert (await admin.post(URL.format(id=999999))).status_code == 404
    assert (await admin.get(URL.format(id=999999))).status_code == 404
