"""Сборка агента: последняя ли она и обновится ли агент сам (app/collector/agent_build.py).

Номер версии меняется только при релизе, исправления выходят пересборками той же версии.
Агент сообщает SHA-256 своего бинарника, архитектуру и дату выпуска; панель сравнивает их
с манифестом, который раздает. Старые агенты полей не шлют. Данные синтетические.
"""

import hashlib
from datetime import UTC, datetime

from sqlalchemy import select, update

from app.collector import agent_build
from app.collector import dist as dist_mod
from app.models import HostConnection
from tests.conftest import make_asset, make_client
from tests.test_collector import _agent, _connection, _enroll, _kv, signed_dist  # noqa: F401 - фикстура

SERVED = "a" * 64
OTHER = "b" * 64
DIST = dist_mod.Dist(ok=True, version="0.11.0", released="2026-11-27T08:00:00Z",
                     artifacts={"amd64": (SERVED, 100), "arm64": ("c" * 64, 100)})
EARLIER = datetime(2026, 11, 20, 8, tzinfo=UTC)
LATER = datetime(2026, 11, 28, 8, tzinfo=UTC)


def _eval(**kw) -> agent_build.AgentBuild:
    args = dict(mode="agent", status="active", version="0.11.0", build=SERVED, arch="amd64", released=None,
                auto_update=True, update_status="", d=DIST)
    args.update(kw)
    return agent_build.evaluate(**args)


def test_latest_build():
    ab = _eval()
    assert (ab.build, ab.state, ab.outdated, ab.available_build) == ("latest", "latest", False, "")
    # архитектура неизвестна (старая запись): сборка совпала по хэшу
    assert _eval(arch="").build == "latest"
    # агент новее панели: обновлять нечем
    assert _eval(version="0.12.0", build=OTHER).state == "latest"


def test_new_build_of_the_same_version():
    ab = _eval(build=OTHER, released=EARLIER)
    assert (ab.build, ab.state, ab.outdated) == ("build", "build", True)
    assert ab.available_version == "0.11.0" and ab.available_build == SERVED[:12]
    assert ab.available_released == "2026-11-27T08:00:00Z"
    # дату агент не знает (ставил установщик): агент сам возьмет сборку панели
    assert _eval(build=OTHER).build == "build"
    # сборка агента выпущена позже той, что раздает панель: не новее, агент ее не возьмет
    assert _eval(build=OTHER, released=LATER).build == "latest"
    # другая архитектура - своя сборка
    assert _eval(arch="arm64", build="c" * 64).build == "latest"
    assert _eval(arch="arm64", build=SERVED).build == "build"


def test_new_version():
    ab = _eval(version="0.10.2", build=OTHER)
    assert (ab.build, ab.state, ab.available_version) == ("version", "version", "0.11.0")
    # старый агент без поля сборки: версия все равно сравнивается
    assert _eval(version="0.10.2", build="").state == "version"


def test_old_agent_without_build():
    ab = _eval(build="", arch="")
    assert (ab.build, ab.state, ab.outdated) == ("unknown", "unknown", False)


def test_no_timer_and_disabled():
    # таймера нет (агент поставлен до самообновления): важнее сборки - сам не обновится никогда
    assert _eval(auto_update=None).state == "no_timer"
    assert _eval(auto_update=None, build=OTHER).state == "no_timer"
    assert _eval(auto_update=None, build=OTHER).outdated
    assert _eval(auto_update=False).state == "disabled"
    assert _eval(auto_update=False, version="0.10.0").state == "disabled"


def test_windows_no_self_update():
    """Агент Windows без самообновления (auto_update не сообщает) на последней сборке - «последняя», а не
    «переустановите» (рабочая панель, 14.12: значок «обновление» у только что поставленного агента)."""
    win = dist_mod.Dist(ok=True, version="0.11.0", released="2026-11-27T08:00:00Z", artifacts={"amd64": (SERVED, 100)})
    ab = _eval(auto_update=None, self_update=False, d=win)
    assert (ab.build, ab.state, ab.outdated) == ("latest", "latest", False)
    ab = _eval(auto_update=None, self_update=False, build=OTHER, d=win)
    assert (ab.build, ab.state, ab.outdated) == ("build", "manual", True)
    assert _eval(auto_update=None, self_update=False, version="0.10.0", d=win).state == "manual"
    conn = HostConnection(mode="agent", status="active", agent_version="0.11.0", agent_build=SERVED,
                          agent_arch="windows-amd64", agent_auto_update=None, agent_update_status="")
    assert agent_build.for_connection(conn, win).state == "latest"
    conn.agent_arch = "windows-amd64-legacy"
    legacy = dist_mod.Dist(ok=True, version="0.11.0", released="2026-11-27T08:00:00Z",
                           artifacts={"amd64-legacy": (SERVED, 100)})
    assert agent_build.for_connection(conn, legacy).state == "latest"
    # Linux без таймера - по-прежнему «переустановите»
    conn.agent_arch = "amd64"
    assert agent_build.for_connection(conn, DIST).state == "no_timer"


def test_windows_with_self_update_task():
    """Агент Windows с задачей самообновления сообщает auto_update: панель показывает то же, что для Linux
    («обновится сам», выключено владельцем, откат), а не «повторите команду установки»."""
    win = dist_mod.Dist(ok=True, version="0.11.0", released="2026-11-27T08:00:00Z", artifacts={"amd64": (SERVED, 100)})
    conn = HostConnection(mode="agent", status="active", agent_version="0.11.0", agent_build=OTHER,
                          agent_arch="windows-amd64", agent_auto_update=True, agent_update_status="")
    ab = agent_build.for_connection(conn, win)
    assert (ab.build, ab.state, ab.outdated) == ("build", "build", True)
    conn.agent_auto_update = False
    assert agent_build.for_connection(conn, win).state == "disabled"
    conn.agent_auto_update, conn.agent_update_status = True, "rolled_back"
    assert agent_build.for_connection(conn, win).state == "rolled_back"
    # последняя сборка - «последняя»
    conn.agent_build, conn.agent_update_status = SERVED, "ok"
    assert agent_build.for_connection(conn, win).state == "latest"
    # legacy-сборка (Server 2008 R2 - 2012 R2) - так же
    legacy = dist_mod.Dist(ok=True, version="0.11.0", released="2026-11-27T08:00:00Z",
                           artifacts={"amd64-legacy": (SERVED, 100)})
    conn.agent_arch, conn.agent_build = "windows-amd64-legacy", OTHER
    assert agent_build.for_connection(conn, legacy).state == "build"
    # старый агент Windows без задачи (auto_update не сообщает) - по-прежнему «повторите команду установки»
    conn.agent_auto_update = None
    assert agent_build.for_connection(conn, legacy).state == "manual"


def test_rolled_back():
    ab = _eval(build=OTHER, update_status="rolled_back")
    assert (ab.state, ab.outdated) == ("rolled_back", True)
    assert _eval(build="", update_status="rolled_back").state == "rolled_back"
    # откат был, но агент уже на последней сборке (поставили руками): откат не показываем
    assert _eval(update_status="rolled_back").state == "latest"


def test_not_applicable():
    assert _eval(mode="ssh") == agent_build.AgentBuild()
    assert _eval(status="revoked") == agent_build.AgentBuild()
    assert _eval(version="") == agent_build.AgentBuild()
    # панель не раздает подписанные сборки: сравнивать не с чем, но про таймер сказать можно
    off = dist_mod.Dist(ok=False, error="no_dist")
    assert _eval(d=off).build == "" and _eval(d=off).state == ""
    assert _eval(d=off, auto_update=None).state == "no_timer"


# ---------------------------------------------------------------- API
BINARY_SHA = hashlib.sha256(b"\x7fELF synthetic kaskan-agent").hexdigest()  # сборка из signed_dist


async def _poll(app, token, body):
    async with make_client(app) as c:
        r = await c.post("/api/collector/agent/poll", json=body, headers={"authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    # ответ панели по-прежнему без команд обновления
    assert set(r.json()) <= {"collect", "poll_seconds", "known_images"}
    return r.json()


async def _conn(admin, asset_id):
    return (await admin.get(f"/api/assets/{asset_id}/connections")).json()[0]


async def _facts(admin, asset_id):
    return next(x for x in (await admin.get("/api/assets")).json() if x["id"] == asset_id)["facts"]


async def test_poll_stores_build(app, admin, signed_dist):  # noqa: F811
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    await _poll(app, token, {"version": "0.5.0", "hostname": "web-1", "auto_update": True, "build": BINARY_SHA,
                             "arch": "amd64", "update": {"checked": "2026-11-27T09:00:00Z"}})
    conn = await _conn(admin, a["id"])
    assert conn["build"] == BINARY_SHA and conn["arch"] == "amd64"
    # дату агент не прислал: сборка та, что раздает панель, - дата из ее манифеста
    assert conn["build_released"].startswith("2026-11-23T10:00:00")
    assert conn["update_checked"].startswith("2026-11-27T09:00:00")
    assert (conn["build_state"], conn["agent_state"], conn["available_build"]) == ("latest", "latest", "")
    facts = await _facts(admin, a["id"])
    assert (facts["agent_update"], facts["agent_outdated"]) == ("latest", False)

    # пересборка той же версии: у агента другая, более ранняя
    await _poll(app, token, {"version": "0.5.0", "auto_update": True, "build": "d" * 64, "arch": "amd64",
                             "released": "2026-11-20T10:00:00Z"})
    conn = await _conn(admin, a["id"])
    assert (conn["build_state"], conn["agent_state"]) == ("build", "build")
    assert conn["available_build"] == BINARY_SHA[:12] and conn["available_released"] == "2026-11-23T10:00:00Z"
    assert conn["build_released"].startswith("2026-11-20T10:00:00") and conn["update_checked"] is None
    facts = await _facts(admin, a["id"])
    assert (facts["agent_update"], facts["agent_outdated"]) == ("build", True)


async def test_old_agent_and_junk(app, admin, factory, signed_dist):  # noqa: F811
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    # старый агент: ни сборки, ни таймера
    await _poll(app, token, {"version": "0.5.0", "hostname": "web-1"})
    conn = await _conn(admin, a["id"])
    assert (conn["build"], conn["arch"], conn["build_released"]) == ("", "", None)
    assert (conn["build_state"], conn["agent_state"]) == ("unknown", "no_timer")
    await _poll(app, token, {"version": "0.4.0"})
    conn = await _conn(admin, a["id"])
    assert (conn["build_state"], conn["agent_state"], conn["available_version"]) == ("version", "no_timer", "0.5.0")

    # мусор не ломает опрос и не попадает в базу
    await _poll(app, token, {"version": "0.5.0", "auto_update": False, "build": "<script>" + "a" * 56,
                             "arch": "mips", "released": "never", "update": {"checked": "2099-01-01"}})
    async with factory() as db:
        row = (await db.scalars(select(HostConnection).where(HostConnection.asset_id == a["id"]))).one()
        assert (row.agent_build, row.agent_arch, row.agent_released, row.agent_update_checked) == ("", "", None, None)
    assert (await _conn(admin, a["id"]))["agent_state"] == "disabled"
    # даты из будущего - не позже «сейчас»
    await _poll(app, token, {"version": "0.5.0", "auto_update": True, "build": "d" * 64,
                             "released": "2099-01-01T00:00:00Z", "update": {"checked": "2099-01-01T00:00:00Z"}})
    async with factory() as db:
        row = (await db.scalars(select(HostConnection).where(HostConnection.asset_id == a["id"]))).one()
        assert row.agent_released.year < 2099 and row.agent_update_checked.year < 2099


async def test_rolled_back_and_ssh(app, admin, factory, signed_dist):  # noqa: F811
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    await _poll(app, token, {"version": "0.5.0", "auto_update": True, "build": "d" * 64,
                             "update": {"status": "rolled_back", "version": "0.5.0", "from": "0.5.0",
                                        "at": "2026-11-25T11:00:00Z"}})
    assert (await _conn(admin, a["id"]))["agent_state"] == "rolled_back"
    assert (await _facts(admin, a["id"]))["agent_update"] == "rolled_back"
    # SSH-подключение: самообновления у него нет вовсе, состояние не считается
    async with factory() as db:
        await db.execute(update(HostConnection).values(mode="ssh"))
        await db.commit()
    conn = await _conn(admin, a["id"])
    assert (conn["build_state"], conn["agent_state"]) == ("", "")


async def test_reinstall_replaces_previous_agent(app, admin, signed_dist):  # noqa: F811
    """Переустановка агента на том же сервере (ради таймера самообновления) гасит прежнее
    подключение: установщик заменил конфиг, старый токен больше не нужен."""
    a = await make_asset(admin)
    other = await make_asset(admin, target="192.0.2.77")
    old = await _agent(app, admin, a["id"])
    keep = await _agent(app, admin, other["id"])
    created = await _connection(admin, a["id"], "agent")
    r = await _enroll(app, created["token"], "agent")
    assert r.status_code == 200, r.text
    new = _kv(r.text)["agent_token"]
    async with make_client(app) as c:
        r = await c.post("/api/collector/agent/poll", json={"version": "0.5.0"},
                         headers={"authorization": f"Bearer {old}"})
        assert r.status_code == 401
    await _poll(app, new, {"version": "0.5.0"})
    await _poll(app, keep, {"version": "0.5.0"})  # другой объект не задет
    conns = (await admin.get(f"/api/assets/{a['id']}/connections")).json()
    assert [c["status"] for c in conns] == ["active", "revoked"]


def test_store_build_windows_arch(monkeypatch):
    """Регрессия: _store_build хранил arch только Linux - у агента Windows сборка сверялась с linux-манифестом."""
    from app.api import collector as api

    win_sha, legacy_sha = "e" * 64, "f" * 64
    dists = {dist_mod.LINUX: DIST,
             dist_mod.WINDOWS: dist_mod.Dist(ok=True, version="0.11.0", released="2026-12-12T08:00:00Z",
                                             artifacts={"amd64": (win_sha, 100)}),
             dist_mod.WINDOWS_LEGACY: dist_mod.Dist(ok=True, version="0.11.0", released="2026-12-11T08:00:00Z",
                                                    artifacts={"amd64-legacy": (legacy_sha, 100)})}
    monkeypatch.setattr(api, "_dist", lambda platform=dist_mod.LINUX: dists[platform])
    now = datetime(2026, 12, 13, 8, tzinfo=UTC)
    for arch, sha, day in (("windows-amd64", win_sha, 12), ("windows-amd64-legacy", legacy_sha, 11),
                           ("amd64", SERVED, 27)):
        conn = HostConnection()
        api._store_build(conn, api.PollIn(arch=arch, build=sha), now)
        assert conn.agent_arch == arch and conn.agent_build == sha
        # дату агент не прислал: она из манифеста своей платформы
        assert conn.agent_released is not None and conn.agent_released.day == day, arch
    # сборка Linux у агента Windows - не «та, что раздает панель»
    conn = HostConnection()
    api._store_build(conn, api.PollIn(arch="windows-amd64", build=SERVED), now)
    assert conn.agent_arch == "windows-amd64" and conn.agent_released is None
