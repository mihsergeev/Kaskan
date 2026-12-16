"""Состояние подключения сервера (app/collector/status.py) и оповещение agent_silent.

Время подставляется явно. Данные синтетические, адреса документационные (192.0.2.0/24).
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update

from app.collector import status
from app.models import Alert, HostConnection
from app.sessions import utcnow
from tests.conftest import make_asset, make_client
from tests.test_collector import _agent, _connection, gz, make_report

NOW = datetime(2026, 11, 25, 17, 40, tzinfo=UTC)
POLL = timedelta(minutes=5)


def _conn(**kw) -> HostConnection:
    base = {"mode": "agent", "status": "active", "interval_minutes": 720, "last_error": "",
            "installed_at": NOW - timedelta(days=3), "created_at": NOW - timedelta(days=3),
            "last_seen_at": NOW - timedelta(minutes=2), "last_report_at": NOW - timedelta(hours=1),
            "collect_started_at": NOW - timedelta(hours=1, minutes=1), "collect_requested_at": None,
            "enroll_expires_at": None}
    return HostConnection(**{**base, **kw})


def _code(c: HostConnection, now: datetime = NOW) -> str:
    return status.state(c, now, POLL).code


# ---------------------------------------------------------------- агент
def test_agent_online_and_late():
    st = status.state(_conn(), NOW, POLL)
    assert (st.code, st.tone) == ("online", "ok")
    assert st.since == NOW - timedelta(minutes=2) and st.next_poll_at == NOW + timedelta(minutes=3)
    # опроса нет дольше двух интервалов - «опрос задерживается», но еще не «молчит»
    assert _code(_conn(last_seen_at=NOW - timedelta(minutes=11))) == "late"
    assert status.state(_conn(last_seen_at=NOW - timedelta(minutes=11)), NOW, POLL).tone == "warn"


def test_agent_silent():
    st = status.state(_conn(last_seen_at=NOW - timedelta(hours=2)), NOW, POLL)
    assert (st.code, st.tone, st.since) == ("silent", "bad", NOW - timedelta(hours=2))
    # без опросов вообще - от установки
    assert _code(_conn(last_seen_at=None, installed_at=NOW - timedelta(hours=1))) == "silent"


def test_agent_collecting_then_no_report():
    # случай с прода: команда собирать получена в 17:29:40, отчета нет, опросов после нее нет
    started = datetime(2026, 11, 25, 17, 29, 40, tzinfo=UTC)
    report = datetime(2026, 11, 25, 17, 4, tzinfo=UTC)
    c = _conn(collect_started_at=started, last_seen_at=started, last_report_at=report)
    st = status.state(c, started + timedelta(minutes=1), POLL)
    assert (st.code, st.tone, st.since) == ("collecting", "ok", started)
    # большой сервер: сбор идет до предела самого агента (15 минут сбор и 5 отправка), агент
    # при этом не опрашивает - это еще не «нет отчета» и не «молчит»
    assert _code(c, started + timedelta(minutes=12)) == "collecting"
    assert _code(c, started + timedelta(minutes=19)) == "collecting"
    # предел агента прошел, а на связь он больше не выходит
    st = status.state(c, started + timedelta(minutes=21), POLL)
    assert (st.code, st.since) == ("silent", started)
    # агент опрашивает, но отчета так и нет (например, сбор убил OOM и служба перезапустилась)
    st = status.state(_conn(collect_started_at=NOW - timedelta(minutes=21), last_seen_at=NOW - timedelta(minutes=1)),
                      NOW, POLL)
    assert (st.code, st.tone) == ("no_report", "warn")
    # отчет пришел после команды - на связи
    assert _code(_conn(collect_started_at=NOW - timedelta(minutes=20), last_report_at=NOW - timedelta(minutes=19))) \
        == "online"


def test_agent_errors():
    assert _code(_conn(last_error="bad_report")) == "error"
    # отказ по адресу объясняет молчание: важнее «не выходит на связь»
    assert _code(_conn(last_error="ip_denied:192.0.2.77", last_seen_at=NOW - timedelta(hours=5))) == "error"
    # прочая старая ошибка не прячет молчание
    assert _code(_conn(last_error="bad_report", last_seen_at=NOW - timedelta(hours=5))) == "silent"
    # идущий сбор важнее прошлой ошибки
    assert _code(_conn(last_error="bad_report", collect_started_at=NOW - timedelta(minutes=1))) == "collecting"


def test_enroll_and_inactive():
    assert _code(_conn(status="pending", enroll_expires_at=NOW + timedelta(minutes=10))) == "pending"
    assert _code(_conn(status="pending", enroll_expires_at=NOW - timedelta(minutes=1))) == "not_installed"
    assert _code(_conn(status="pending", enroll_expires_at=None)) == "not_installed"
    assert status.state(_conn(status="revoked"), NOW, POLL).tone == "muted"
    assert _code(_conn(status="expired")) == "off"
    assert _code(_conn(mode="once", status="done")) == "done"


# ---------------------------------------------------------------- SSH
def test_ssh_states():
    ssh = {"mode": "ssh", "interval_minutes": 60, "collect_started_at": None}
    assert _code(_conn(**ssh, last_report_at=NOW - timedelta(minutes=50))) == "ok"
    assert _code(_conn(**ssh, last_report_at=NOW - timedelta(hours=3))) == "stale"
    assert _code(_conn(**ssh, last_error="ssh: timeout")) == "error"
    assert _code(_conn(**ssh, collect_requested_at=NOW - timedelta(minutes=1))) == "requested"
    # запрос, который закончился ошибкой, не висит вечным «запрошено»
    assert _code(_conn(**ssh, collect_requested_at=NOW - timedelta(minutes=1), last_error="ssh: timeout")) == "error"
    # агентских порогов у SSH нет: опросов он не делает
    assert _code(_conn(**ssh, last_seen_at=NOW - timedelta(days=2), last_report_at=NOW - timedelta(minutes=5))) == "ok"


def test_alert_threshold():
    assert status.alert_after(timedelta(minutes=5)) == timedelta(minutes=30)
    assert status.alert_after(timedelta(minutes=20)) == timedelta(hours=1)


def test_agent_interrupted():
    """Команду повторяли (collect_attempts >= 2), а отчета так и нет: «сбор прерван», а не вечное «нет отчета»."""
    kw = {"collect_started_at": NOW - timedelta(minutes=21), "last_seen_at": NOW - timedelta(minutes=1)}
    st = status.state(_conn(**kw, collect_attempts=2), NOW, POLL)
    assert (st.code, st.tone, st.since) == ("interrupted", "warn", NOW - timedelta(minutes=21))
    assert _code(_conn(**kw, collect_attempts=1)) == "no_report"
    # повтор только что выдан - агент честно собирает
    assert _code(_conn(**{**kw, "collect_started_at": NOW - timedelta(minutes=3)}, collect_attempts=3)) == "collecting"
    # отчет после команды - на связи, сколько бы раз ее ни повторяли
    assert _code(_conn(collect_started_at=NOW - timedelta(minutes=30), last_report_at=NOW - timedelta(minutes=25),
                       collect_attempts=3)) == "online"


# ---------------------------------------------------------------- API
async def test_collect_lease_new_process(app, admin, factory):
    """Регрессия (рабочая панель, 14.12.2026): служба агента перезапущена посреди сбора (самообновление), новый процесс
    команду не знает, а панель ждала отчет до повтора через 30 минут. Теперь агент, вышедший на связь новым
    процессом (uptime меньше, чем прошло с выдачи команды, или у старого агента - другая сборка), получает
    команду сразу, но не больше MAX_COLLECT_ATTEMPTS выдач подряд; дальше на карточке «сбор прерван»."""
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    hdr = {"authorization": f"Bearer {token}"}

    async def back(minutes: int) -> None:
        async with factory() as db:
            await db.execute(update(HostConnection).values(collect_started_at=utcnow() - timedelta(minutes=minutes)))
            await db.commit()

    async def attempts() -> int:
        async with factory() as db:
            return (await db.scalar(select(HostConnection.collect_attempts)))

    async with make_client(app) as c:
        async def poll(**body) -> bool:
            r = await c.post("/api/collector/agent/poll", json={"version": "0.12.0", **body}, headers=hdr)
            assert r.status_code == 200, r.text
            return r.json()["collect"]

        assert await poll(uptime=60) is True and await attempts() == 1
        await back(2)
        # тот же процесс (работает дольше, чем прошло с команды): ждем отчет, повтор не раньше 30 минут
        assert await poll(uptime=600) is False
        # новый процесс: команда сразу
        assert await poll(uptime=30) is True and await attempts() == 2
        await back(2)
        assert await poll(uptime=30) is True and await attempts() == 3
        await back(2)
        # попытки кончились: сразу больше не повторяем, только по аренде через 30 минут
        assert await poll(uptime=30) is False and await attempts() == 3
        # мусор в uptime - как старый агент без поля, опрос не ломается
        assert await poll(uptime=-5) is False
        await back(25)
        conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
        assert conn["state"] == "interrupted" and conn["state_tone"] == "warn"
        await back(31)
        assert await poll(uptime=3000) is True and await attempts() == 4
        # отчет закрывает эпизод: следующая команда считается заново
        assert (await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)).status_code == 200
        conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
        assert conn["state"] == "online"
        r = await admin.post(f"/api/connections/{conn['id']}/collect")
        assert r.status_code == 200, r.text
        assert await poll(uptime=3000) is True and await attempts() == 1


async def test_collect_lease_old_agent_new_build(app, admin, factory):
    """Старый агент uptime не шлет: новый процесс после самообновления виден по смене сборки."""
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    hdr = {"authorization": f"Bearer {token}"}
    old, new = "a" * 64, "b" * 64
    async with make_client(app) as c:
        async def poll(build: str) -> bool:
            r = await c.post("/api/collector/agent/poll", json={"version": "0.11.0", "build": build}, headers=hdr)
            assert r.status_code == 200, r.text
            return r.json()["collect"]

        assert await poll(old) is True
        assert await poll(old) is False
        # самообновление: та же версия, другая сборка - процесс новый, команду он не знает
        assert await poll(new) is True
        assert await poll(new) is False


async def test_connection_state_in_api(app, admin, factory):
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    hdr = {"authorization": f"Bearer {token}"}
    async with make_client(app) as c:
        assert (await c.post("/api/collector/agent/poll", json={}, headers=hdr)).json()["collect"] is True
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["state"] == "collecting" and conn["state_tone"] == "ok"
    assert conn["collect_started_at"] and conn["state_since"] == conn["collect_started_at"]
    assert conn["poll_seconds"] > 0 and conn["next_poll_at"] > conn["last_seen_at"]
    row = next(x for x in (await admin.get("/api/assets")).json() if x["id"] == a["id"])
    assert row["facts"]["collector_state"]["code"] == "collecting"
    assert row["facts"]["collector_state"]["connection_id"] == conn["id"]

    async with make_client(app) as c:
        assert (await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)).status_code == 200
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["state"] == "online"

    async with factory() as db:
        await db.execute(update(HostConnection).values(last_seen_at=utcnow() - timedelta(hours=2)))
        await db.commit()
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["state"] == "silent" and conn["state_tone"] == "bad"
    row = next(x for x in (await admin.get("/api/assets")).json() if x["id"] == a["id"])
    assert row["facts"]["collector_state"]["code"] == "silent"
    # ожидание установки
    pending = (await _connection(admin, (await make_asset(admin, target="192.0.2.11"))["id"], "agent"))["connection"]
    assert pending["state"] == "pending"


# ---------------------------------------------------------------- оповещение
async def _silent_alerts(factory) -> list[Alert]:
    async with factory() as db:
        return list((await db.scalars(select(Alert).where(Alert.kind == "agent_silent").order_by(Alert.id))).all())


async def _watch(factory, now: datetime) -> int:
    async with factory() as db:
        made = await status.watch(db, now, started_at=now - timedelta(days=1))
        await db.commit()
        return made


async def test_agent_silent_alert_once_per_episode(app, admin, factory):
    a = await make_asset(admin, name="srv-agent")
    token = await _agent(app, admin, a["id"])
    hdr = {"authorization": f"Bearer {token}"}
    async with make_client(app) as c:
        assert (await c.post("/api/collector/agent/poll", json={}, headers=hdr)).json()["collect"] is True
    now = utcnow()
    # получил команду и пропал: пока сбор может идти, события нет
    assert await _watch(factory, now + timedelta(minutes=20)) == 0
    assert await _watch(factory, now + timedelta(minutes=31)) == 1
    rows = await _silent_alerts(factory)
    assert len(rows) == 1 and rows[0].asset_id == a["id"] and rows[0].severity == "high" and not rows[0].muted
    assert rows[0].details["reason"] == "silent" and rows[0].details["collect_started_at"]
    text = rows[0].text_ru
    assert "агент не выходит на связь 31 мин" in text and "пропал после команды собирать" in text
    assert "systemctl status kaskan-agent" in text and rows[0].details["short"]["en"]["what"].startswith("Agent has")
    # тот же эпизод: повторов нет ни через час, ни через сутки
    assert await _watch(factory, now + timedelta(hours=1)) == 0
    assert await _watch(factory, now + timedelta(days=1)) == 0
    # вернулся и прислал отчет; потом снова пропал - новый эпизод, новое событие
    async with make_client(app) as c:
        assert (await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)).status_code == 200
    assert await _watch(factory, utcnow() + timedelta(minutes=10)) == 0
    assert await _watch(factory, utcnow() + timedelta(hours=2)) == 1
    assert len(await _silent_alerts(factory)) == 2


async def test_agent_no_report_alert(app, admin, factory):
    a = await make_asset(admin)
    await _agent(app, admin, a["id"])
    now = utcnow()
    # агент опрашивает исправно, но отчета после команды нет 40 минут
    async with factory() as db:
        await db.execute(update(HostConnection).values(last_seen_at=now, collect_started_at=now - timedelta(minutes=40),
                                                       last_report_at=now - timedelta(hours=3)))
        await db.commit()
    assert await _watch(factory, now) == 1
    rows = await _silent_alerts(factory)
    assert rows[0].details["reason"] == "no_report" and "не прислал отчет" in rows[0].text_ru
    # панель повторила команду - эпизод тот же (отчета нет с прежнего момента)
    async with factory() as db:
        await db.execute(update(HostConnection).values(collect_started_at=now - timedelta(minutes=35)))
        await db.commit()
    assert await _watch(factory, now + timedelta(minutes=10)) == 0


async def test_agent_silent_respects_pause_and_startup(app, admin, factory):
    a = await make_asset(admin)
    await _agent(app, admin, a["id"])
    async with factory() as db:
        await db.execute(update(HostConnection).values(last_seen_at=utcnow() - timedelta(hours=3)))
        await db.commit()
    # панель только что запустилась: агенты еще не успели ее опросить
    async with factory() as db:
        assert await status.watch(db, utcnow(), started_at=utcnow() - timedelta(minutes=5)) == 0
    # объект на паузе: событие в ленте с пометкой, в каналы не уходит
    assert (await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause"})).status_code == 200
    assert await _watch(factory, utcnow()) == 1
    assert (await _silent_alerts(factory))[0].muted is True


async def test_maintenance_runs_silent_check(app, admin, factory, monkeypatch):
    from app import jobs

    a = await make_asset(admin)
    await _agent(app, admin, a["id"])
    async with factory() as db:
        await db.execute(update(HostConnection).values(last_seen_at=utcnow() - timedelta(hours=3)))
        await db.commit()
    monkeypatch.setattr(status, "STARTED_AT", utcnow() - timedelta(days=1))
    async with factory() as db:
        done = await jobs.maintenance(db)
    assert done["agent_silent"] == 1
    async with factory() as db:
        assert (await jobs.maintenance(db))["agent_silent"] == 0
    # событие видно в ленте панели
    r = await admin.get("/api/alerts")
    assert any(x["kind"] == "agent_silent" for x in r.json())
