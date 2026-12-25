"""Узлы проверки: регистрация, опрос и результаты, граница токена узла, цели только из области
и только публичные, показ в «Что видно из интернета» и пометка «узел в списке».

Данные синтетические. Документационные адреса (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
панель считает не публичными; там, где узлу нужна «публичная» цель, тест считает публичной
сеть 192.0.2.0/24 (подмена scope.ip_class), остальное - как в коде.
"""

import ipaddress
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from app import exposure, scope
from app import probe as probe_mod
from app.models import AuditLog, HostSnapshot, Job, ProbeCheck, ProbeNode, ProbeResult
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client
from tests.test_collector import PANEL, _kv
from tests.test_exposure import REPORT, _by_port
from tests.test_exposure_firewall import FW_REPORT, FW_SCAN

TEST_PUBLIC = ipaddress.ip_network("192.0.2.0/24")
SNAP = {"listening": [
    {"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"},  # noqa: S104
    {"proto": "tcp", "address": "::", "port": 443, "process": "nginx"},
    {"proto": "tcp", "address": "0.0.0.0", "port": 5432, "process": "postgres"},  # noqa: S104
    {"proto": "tcp", "address": "127.0.0.1", "port": 6379, "process": "redis-server"},
    {"proto": "udp", "address": "0.0.0.0", "port": 51820, "process": ""},  # noqa: S104
]}


@pytest.fixture
def doc_public(monkeypatch):
    """192.0.2.0/24 - «публичная» сеть для допуска и узла; частные и служебные остаются запрещены."""
    real = scope.ip_class

    def fake(ip):
        return "public" if ip.version == 4 and ip in TEST_PUBLIC else real(ip)

    monkeypatch.setattr(scope, "ip_class", fake)


def _h(token: str) -> dict:
    return {"authorization": f"Bearer {token}"}


async def _node(admin, name="probe-de") -> dict:
    await elevate(admin)
    r = await admin.post("/api/probe-nodes", json={"name": name, "panel_url": PANEL})
    assert r.status_code == 201, r.text
    return r.json()


async def _enrolled(app, admin, name="probe-de") -> tuple[int, str]:
    created = await _node(admin, name)
    async with make_client(app) as c:
        r = await c.post("/api/probe/enroll", headers=_h(created["token"]),
                         json={"hostname": "probe-1", "arch": "amd64", "version": "0.5.0"})
    assert r.status_code == 200, r.text
    kv = _kv(r.text)
    assert kv["node_token"].startswith("kpn_") and kv["node"] == str(created["node"]["id"])
    return created["node"]["id"], kv["node_token"]


async def _snapshot(factory, asset_id: int, report: dict) -> None:
    async with factory() as db:
        db.add(HostSnapshot(asset_id=asset_id, mode="agent", collected_at=utcnow(), report=report))
        await db.commit()


async def _rewind(factory, node_id: int, seconds: int = 60) -> None:
    """Прошлый опрос - давно: следующий не упрется в MIN_POLL_GAP."""
    async with factory() as db:
        await db.execute(update(ProbeNode).where(ProbeNode.id == node_id)
                         .values(last_seen_at=utcnow() - timedelta(seconds=seconds)))
        await db.commit()


async def _poll(app, token: str) -> dict:
    async with make_client(app) as c:
        r = await c.post("/api/probe/poll", headers=_h(token), json={"version": "0.5.0", "hostname": "probe-1"})
    assert r.status_code == 200, r.text
    return r.json()


async def _report(app, token: str, body: dict):
    async with make_client(app) as c:
        return await c.post("/api/probe/report", headers=_h(token), json=body)


# ---------------------------------------------------------------- управление
async def test_node_create_permissions_and_command(app, admin):
    created = await _node(admin)
    assert created["token"].startswith("kpe_")
    assert created["command"].endswith('; rc=$?; rm -rf "$d"; [ "$rc" -eq 0 ]')
    assert f'| sudo sh "$d/kaskan-install.sh" probe --panel \'{PANEL}\'' in created["command"]
    assert " probe --panel " in created["verified_command"]
    node = created["node"]
    # на сервере могут стоять узлы нескольких панелей: удаляется только узел этой
    assert node["state"] == "pending"
    assert node["uninstall_command"] == (
        f"sudo sh /usr/local/libexec/kaskan/kaskan-install.sh uninstall probe --panel '{PANEL}'")
    with_url = (await admin.get("/api/probe-nodes", params={"panel_url": PANEL + "/"})).json()
    assert with_url["nodes"][0]["uninstall_command"] == node["uninstall_command"]
    # адрес панели неизвестен или чужой - команды нет: без --panel она удалила бы узлы всех панелей
    for bad in ("", "ftp://kaskan.example.invalid", "https://kaskan.example.invalid;rm -rf /"):
        nodes = (await admin.get("/api/probe-nodes", params={"panel_url": bad})).json()["nodes"]
        assert nodes[0]["uninstall_command"] == "", bad
    # токен показывается один раз: в списке его нет, в базе - только хэш
    listing = (await admin.get("/api/probe-nodes")).json()
    assert [n["name"] for n in listing["nodes"]] == ["probe-de"] and listing["interval_hours"] == 6
    assert created["token"] not in str(listing)
    async with app.state.session_factory() as db:
        row = await db.get(ProbeNode, node["id"])
        assert row.enroll_token_hash == probe_mod.token_hash(created["token"])
    # только админ, как управление подключениями агентов
    await elevate(admin)
    r = await admin.post("/api/users", json={"username": "viewer", "password": PW_VIEWER, "role": "viewer"})
    assert r.status_code == 201, r.text
    async with make_client(app) as c:
        await login(c, "viewer", PW_VIEWER)
        assert (await c.get("/api/probe-nodes")).status_code == 403
        assert (await c.post("/api/probe-nodes", json={"name": "x", "panel_url": PANEL})).status_code == 403
        assert (await c.delete(f"/api/probe-nodes/{node['id']}")).status_code == 403
    # настройка периодичности
    r = await admin.put("/api/probe-nodes/settings", json={"interval_hours": 12})
    assert r.status_code == 200 and r.json()["interval_hours"] == 12
    assert (await admin.put("/api/probe-nodes/settings", json={"interval_hours": 0})).status_code == 422
    assert (await admin.get("/api/probe-nodes")).json()["interval_hours"] == 12
    # новая команда для неустановленного узла: прежний токен больше не действует
    again = (await admin.post(f"/api/probe-nodes/{node['id']}/token", json={"panel_url": PANEL})).json()
    async with make_client(app) as c:
        assert (await c.post("/api/probe/enroll", headers=_h(created["token"]), json={})).status_code == 401
        assert (await c.post("/api/probe/enroll", headers=_h(again["token"]), json={})).status_code == 200
    assert (await admin.post(f"/api/probe-nodes/{node['id']}/token", json={"panel_url": PANEL})).status_code == 400


async def test_enroll_once_and_expired(app, admin, factory):
    created = await _node(admin)
    async with factory() as db:
        await db.execute(update(ProbeNode).values(enroll_expires_at=utcnow() - timedelta(minutes=1)))
        await db.commit()
    async with make_client(app) as c:
        assert (await c.post("/api/probe/enroll", headers=_h(created["token"]), json={})).status_code == 401
    node_id, token = await _enrolled(app, admin, "probe-2")
    listing = (await admin.get("/api/probe-nodes")).json()["nodes"]
    row = next(n for n in listing if n["id"] == node_id)
    assert row["state"] == "online" and row["hostname"] == "probe-1" and row["version"] == "0.5.0"
    async with factory() as db:
        assert (await db.scalar(select(AuditLog).where(AuditLog.action == "probe_enroll"))) is not None


async def test_node_token_opens_only_probe_paths(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.10")
    node_id, token = await _enrolled(app, admin)
    created = await _node(admin, "probe-other")
    async with make_client(app) as c:
        # токен узла - не сессия и не токен API: остальные пути закрыты
        for method, path in (("GET", "/api/assets"), ("GET", f"/api/assets/{a['id']}/exposure"),
                             ("GET", "/api/probe-nodes"), ("GET", "/api/auth/me")):
            assert (await c.request(method, path, headers=_h(token))).status_code == 401, path
        # и пути агента тоже
        assert (await c.post("/api/collector/agent/poll", headers=_h(token), json={})).status_code == 401
        assert (await c.post("/api/collector/report", headers=_h(token), content=b"x")).status_code == 401
        # токен установки узла не годится на опрос, токен узла - на регистрацию
        assert (await c.post("/api/probe/poll", headers=_h(created["token"]), json={})).status_code == 401
        assert (await c.post("/api/probe/enroll", headers=_h(token), json={})).status_code == 401
        assert (await c.post("/api/probe/poll", headers=_h("ksa_" + "x" * 40), json={})).status_code == 401
        # лимит размера тела
        big = {"version": "0.5.0", "hostname": "x" * 20000}
        assert (await c.post("/api/probe/poll", headers=_h(token), json=big)).status_code == 413
    # удаленный узел больше не пускают
    assert (await admin.delete(f"/api/probe-nodes/{node_id}")).status_code == 204
    async with make_client(app) as c:
        assert (await c.post("/api/probe/poll", headers=_h(token), json={})).status_code == 401


async def test_poll_task_report_cycle(app, admin, factory, doc_public):
    a = await make_asset(admin, "host", "192.0.2.10", "srv-10")
    other = await make_asset(admin, "host", "192.0.2.11", "srv-11")
    await _snapshot(factory, a["id"], SNAP)
    node_id, token = await _enrolled(app, admin)
    await _rewind(factory, node_id)
    ans = await _poll(app, token)
    task = ans["task"]
    # порты на всех интерфейсах, без loopback и UDP; сервер без снимка и скана - проверять нечего
    assert task["targets"] == [{"asset_id": a["id"], "ip": "192.0.2.10", "ports": [22, 443, 5432]}]
    assert task["timeout_ms"] > 0 and task["concurrency"] > 0 and task["budget_seconds"] > 0
    # частый опрос - без работы; задание не сдано - нового нет
    assert "task" not in await _poll(app, token)
    await _rewind(factory, node_id)
    assert "task" not in await _poll(app, token)
    # чужой номер задания - отказ
    r = await _report(app, token, {"task": "0000", "results": []})
    assert r.status_code == 409
    results = [
        {"asset_id": a["id"], "ip": "192.0.2.10", "port": 22, "state": "open", "ms": 12},
        {"asset_id": a["id"], "ip": "192.0.2.10", "port": 443, "state": "filtered", "ms": 3000},
        {"asset_id": a["id"], "ip": "192.0.2.10", "port": 5432, "state": "closed", "ms": 15},
        # не из задания: другой порт, другой адрес, другой сервер - отбрасываются
        {"asset_id": a["id"], "ip": "192.0.2.10", "port": 8080, "state": "open"},
        {"asset_id": a["id"], "ip": "192.0.2.99", "port": 22, "state": "open"},
        {"asset_id": other["id"], "ip": "192.0.2.11", "port": 22, "state": "open"},
    ]
    r = await _report(app, token, {"task": task["id"], "results": results})
    assert r.status_code == 200 and r.json() == {"accepted": 3}
    async with factory() as db:
        rows = (await db.scalars(select(ProbeResult).order_by(ProbeResult.port))).all()
        assert [(x.asset_id, x.port, x.state) for x in rows] == [
            (a["id"], 22, "open"), (a["id"], 443, "filtered"), (a["id"], 5432, "closed")]
        checked = {c.asset_id for c in (await db.scalars(select(ProbeCheck))).all()}
        assert checked == {a["id"], other["id"]}
        node = await db.get(ProbeNode, node_id)
        assert node.task is None and node.last_report_at is not None and node.last_error == ""
    # то же задание второй раз не принимается
    assert (await _report(app, token, {"task": task["id"], "results": []})).status_code == 409
    # проверено недавно - нового задания нет; новый снимок - сервер снова в работе
    await _rewind(factory, node_id)
    assert "task" not in await _poll(app, token)
    await _snapshot(factory, a["id"], {**SNAP, "listening": SNAP["listening"][:1]})
    await _rewind(factory, node_id)
    task2 = (await _poll(app, token))["task"]
    assert task2["targets"] == [{"asset_id": a["id"], "ip": "192.0.2.10", "ports": [22]}]
    # узел не успел: частичный результат заменяет прежние результаты сервера
    r = await _report(app, token, {"task": task2["id"], "results": []})
    assert r.json() == {"accepted": 0}
    async with factory() as db:
        assert (await db.scalars(select(ProbeResult))).all() == []
        assert (await db.get(ProbeNode, node_id)).last_error == "partial:0/1"
    # по интервалу - снова
    async with factory() as db:
        await db.execute(update(ProbeCheck).values(checked_at=utcnow() - timedelta(hours=7)))
        await db.commit()
    await _rewind(factory, node_id)
    assert (await _poll(app, token))["task"]["targets"][0]["asset_id"] == a["id"]


async def test_scan_ports_and_new_scan_trigger(app, admin, factory, doc_public):
    a = await make_asset(admin, "host", "192.0.2.12")
    node_id, token = await _enrolled(app, admin)
    async with factory() as db:
        db.add(Job(asset_id=a["id"], kind="external", profile="standard", status="succeeded",
                   finished_at=utcnow(), result={"summary": {"open_ports": 2}, "hosts": [
                       {"ip": "192.0.2.12", "open_ports": [{"port": 8443}, {"port": 3306}]}]}))
        await db.commit()
    await _rewind(factory, node_id)
    task = (await _poll(app, token))["task"]
    assert task["targets"][0]["ports"] == [3306, 8443]


async def test_private_and_out_of_scope_targets_not_issued(app, admin, factory):
    # без подмены: документационная сеть для панели не публичная
    assert not probe_mod.is_public("192.0.2.10") and not probe_mod.is_public("10.0.0.5")
    assert not probe_mod.is_public("100.64.0.1") and not probe_mod.is_public("127.0.0.1")
    assert not probe_mod.is_public("169.254.169.254") and not probe_mod.is_public("fd00::5")
    assert probe_mod.is_public("2a00:1450:4001::1")
    a = await make_asset(admin, "host", "192.0.2.10")
    internal = await make_asset(admin, "host", "10.0.0.5", allow_internal=True)
    for x in (a, internal):
        await _snapshot(factory, x["id"], SNAP)
    node_id, token = await _enrolled(app, admin)
    await _rewind(factory, node_id)
    assert "task" not in await _poll(app, token)
    async with factory() as db:
        # проверять нечего - отмечено, чтобы не перебирать эти серверы на каждом опросе
        assert {c.asset_id for c in (await db.scalars(select(ProbeCheck))).all()} == {a["id"], internal["id"]}


async def test_unapproved_asset_not_issued(app, admin, factory, doc_public):
    a = await make_asset(admin, "host", "192.0.2.13")
    await _snapshot(factory, a["id"], SNAP)
    await elevate(admin)
    r = await admin.delete(f"/api/assets/{a['id']}/scan-approval")
    assert r.status_code in (200, 204), r.text
    node_id, token = await _enrolled(app, admin)
    await _rewind(factory, node_id)
    assert "task" not in await _poll(app, token)


# ---------------------------------------------------------------- показ
def _pr(port: int, state: str, node_ip: str = "198.51.100.50", node: str = "probe-de",
        ip: str = "192.0.2.70") -> exposure.ProbeResult:
    return exposure.ProbeResult(node=node, node_ip=node_ip, ip=ip, port=port, state=state, at=utcnow(), ms=20)


def test_probe_overrides_firewall_and_scan():
    egress = exposure.parse_egress("198.51.100.7")
    probes = [
        # правила пускают всех, узел не достучался: закрыт снаружи сервера
        _pr(443, "filtered"),
        # узел сам в белом списке: его «открыт» не доказательство; другой узел не достучался
        _pr(2221, "open", node_ip="198.51.100.7", node="probe-in-list"),
        _pr(2221, "closed", node_ip="203.0.113.200", node="probe-out"),
        # правила - только список, а узел не из списка достучался: открыт
        _pr(6379, "open"),
        # фаервол не разобрать, узел достучался
        _pr(2053, "open"),
        _pr(8443, "error"),
    ]
    ports = _by_port(exposure.build(FW_SCAN, [], FW_REPORT, egress=egress, probes=probes))
    p443 = ports[443]
    assert (p443.probe, p443.probe_note, p443.reach, p443.verdict) == ("filtered", "upstream", "filtered", "closed")
    assert p443.probe_node == "probe-de" and p443.probe_ms == 20 and p443.scan_note == "likely"
    ssh = ports[2221]
    assert (ssh.probe, ssh.probe_node, ssh.reach, ssh.verdict) == ("closed", "probe-out", "allowlist", "limited")
    assert sorted((x["node"], x["allowed"]) for x in ssh.probes) == [("probe-in-list", True), ("probe-out", False)]
    redis = ports[6379]
    assert (redis.probe, redis.probe_note, redis.reach, redis.verdict) == ("open", "mismatch", "open", "danger")
    assert exposure.is_reachable(redis)
    assert (ports[2053].reach, ports[2053].probe) == ("open", "open")
    # ошибка узла - не результат: «Снаружи» как без узла (правила пускают, скан не достучался)
    assert (ports[8443].probe, ports[8443].reach, len(ports[8443].probes)) == ("", "filtered", 1)
    # UDP узел не проверяет
    assert ports[51820].probe == ""


def test_probe_only_node_in_list():
    ports = _by_port(exposure.build(FW_SCAN, [], FW_REPORT, probes=[_pr(2221, "open", node_ip="198.51.100.7")]))
    ssh = ports[2221]
    assert (ssh.probe, ssh.probe_allowed, ssh.reach, ssh.probe_note) == ("open", True, "allowlist", "")


def test_probe_without_firewall_data():
    scan = {"hosts": [{"ip": "192.0.2.70", "open_ports": [{"port": 6379}, {"port": 10050}]}],
            "scanned_ports": [6379, 10050, 2221]}
    probes = [_pr(6379, "filtered", ip="192.0.2.70"), _pr(10050, "open", ip="192.0.2.99"), _pr(2221, "open")]
    ports = _by_port(exposure.build(scan, [], REPORT, probes=probes))
    # скан панели видел открытым, узел - нет: похоже, панель в списке
    assert (ports[6379].reach, ports[6379].scan_note, ports[6379].verdict) == ("filtered", "likely", "closed")
    # результат по другому адресу к порту не относится
    assert ports[10050].probe == "" and ports[10050].reach == ""
    # скан не достучался, узел - да
    assert (ports[2221].outside, ports[2221].reach, ports[2221].verdict) == ("closed", "open", "expected")
    # без узлов - как раньше
    plain = _by_port(exposure.build(scan, [], REPORT))
    assert all(p.probe == "" and p.reach == "" for p in plain.values())


async def test_exposure_api_with_node(app, admin, factory, doc_public):
    a = await make_asset(admin, "host", "192.0.2.73", "srv-73")
    await _snapshot(factory, a["id"], FW_REPORT)
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert body["nodes"] == 0 and body["probe_at"] is None
    assert all(p["probe"] == "" and p["probes"] == [] for p in body["ports"])
    node_id, token = await _enrolled(app, admin)
    async with factory() as db:
        # узел ходит с адреса из белого списка 2221
        await db.execute(update(ProbeNode).values(remote_ip="198.51.100.7"))
        await db.commit()
    # результаты - как их сохранил бы прием отчета (опрос записал бы адрес клиента ASGI)
    async with factory() as db:
        for port, state in ((443, "filtered"), (2221, "open")):
            db.add(ProbeResult(node_id=node_id, asset_id=a["id"], ip="192.0.2.73", port=port, state=state,
                               rtt_ms=30, checked_at=utcnow()))
        await db.commit()
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert body["nodes"] == 1 and body["probe_at"] is not None
    p443 = next(p for p in body["ports"] if p["port"] == 443)
    assert (p443["probe"], p443["probe_node"], p443["probe_note"], p443["reach"], p443["verdict"]) == (
        "filtered", "probe-de", "upstream", "filtered", "closed")
    ssh = next(p for p in body["ports"] if p["port"] == 2221)
    assert (ssh["probe"], ssh["probe_allowed"], ssh["reach"]) == ("open", True, "allowlist")
    assert body["reachable"] == 3  # 443 закрыт снаружи сервера
    # удаление узла убирает его результаты
    assert (await admin.delete(f"/api/probe-nodes/{node_id}")).status_code == 204
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert body["nodes"] == 0 and all(p["probe"] == "" for p in body["ports"])
    async with factory() as db:
        assert (await db.scalars(select(ProbeResult))).all() == []
