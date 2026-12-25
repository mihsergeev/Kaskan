"""Бейджи «что на объекте» в списке объектов: из уже собранных данных и без N+1.

Адреса и имена синтетические (192.0.2.0/24, example.invalid).
"""

import datetime as dt

from sqlalchemy import event

from app.models import Asset, ClusterAccess, HostConnection, HostSnapshot, Job, SurfaceName
from app.sessions import utcnow

from .conftest import make_asset


def _tls(ip: str, port: int, not_after: str) -> dict:
    return {"ip": ip, "open_ports": [{"port": port, "service": "https", "http": {"tls": {"not_after": not_after}}}]}


async def _fill(admin, factory, n: int) -> dict[str, dict]:
    """По одному объекту каждого вида с данными и n серверов без данных."""
    host = await make_asset(admin, "host", "192.0.2.21", "srv-21")
    site = await make_asset(admin, "site", "shop.example.invalid")
    net = await make_asset(admin, "network", "192.0.2.0/28", "lab-net")
    cluster = await make_asset(admin, "cluster", "k8s.example.invalid:6443", "lab-k8s")
    for i in range(n):
        await make_asset(admin, "host", f"192.0.2.{100 + i}", f"bare-{i}")
    now = utcnow()
    async with factory() as db:
        db.add_all([
            HostConnection(asset_id=host["id"], mode="ssh", status="active"),
            HostConnection(asset_id=host["id"], mode="agent", status="revoked"),
            # старый снимок с другим числом контейнеров: берется последний
            HostSnapshot(asset_id=host["id"], mode="ssh", collected_at=now - dt.timedelta(days=2),
                         report={"docker": {"present": True, "containers": [{"name": "old"}]}}),
            HostSnapshot(asset_id=host["id"], mode="ssh", collected_at=now,
                         report={"docker": {"present": True, "containers": [{"name": f"c{i}"} for i in range(7)]}}),
            Job(asset_id=host["id"], kind="external", profile="standard", status="succeeded", finished_at=now,
                result={"hosts": [_tls("192.0.2.21", 443, "2099-02-14T00:00:00+00:00")]}),
            # у сайта два порта с сертификатами: показывается тот, что истекает раньше
            Job(asset_id=site["id"], kind="discovery", profile="standard", status="succeeded", finished_at=now,
                result={"hosts": [_tls("192.0.2.30", 443, "2099-05-01T00:00:00+00:00"),
                                  _tls("192.0.2.30", 8443, "2099-03-01T00:00:00+00:00")]}),
            # более новый пассивный скан адресов не трогает и прошлый срок не стирает
            Job(asset_id=site["id"], kind="external", profile="passive", status="succeeded", finished_at=now,
                result={"hosts": [], "subdomains": []}),
            SurfaceName(asset_id=site["id"], name="shop.example.invalid"),
            SurfaceName(asset_id=site["id"], name="www.shop.example.invalid"),
            # неудачный скан подсети не считается
            Job(asset_id=net["id"], kind="discovery", profile="standard", status="succeeded",
                result={"hosts": [{"ip": "192.0.2.1", "open_ports": []}], "summary": {"hosts_up": 12}}),
            Job(asset_id=net["id"], kind="discovery", profile="standard", status="failed",
                result={"hosts": [{"ip": "192.0.2.1", "open_ports": []}], "summary": {"hosts_up": 99}}),
            Job(asset_id=cluster["id"], kind="k8s", profile="standard", status="succeeded",
                result={"counts": {"pods": 42, "nodes": 3}}),
            ClusterAccess(asset_id=cluster["id"], token="synthetic.cluster.token", ca_pem=""),
        ])
        await db.commit()
    return {"host": host, "site": site, "net": net, "cluster": cluster}


async def test_list_facts(app, admin, factory):
    made = await _fill(admin, factory, 1)
    rows = {a["id"]: a["facts"] for a in (await admin.get("/api/assets")).json()}
    host, site = rows[made["host"]["id"]], rows[made["site"]["id"]]
    assert host["collector"] == ["ssh"] and host["containers"] == 7
    assert host["tls_not_after"].startswith("2099-02-14")
    assert site["tls_not_after"].startswith("2099-03-01") and site["cert_names"] == 2
    assert site["containers"] is None and site["collector"] == []
    assert rows[made["net"]["id"]]["hosts_up"] == 12
    cluster = rows[made["cluster"]["id"]]
    assert cluster["pods"] == 42 and cluster["collector"] == ["api"]
    bare = next(a for a in (await admin.get("/api/assets?q=bare")).json())
    assert bare["facts"] == {"collector": [], "collector_state": None, "agent": "none", "agent_update": "",
                             "agent_outdated": False, "containers": None,
                             "tls_not_after": None,
                             "cert_names": None, "hosts_up": None, "pods": None,
                             "country": "", "os_id": "", "os_name": "", "kernel": "", "open_ports": None,
                             "domain_expires_at": None, "cert_names_new": None, "sec_headers": None,
                             "nodes": None, "web": [], "runs_on": [], "sites": [], "match_issue": None}
    # состояние сбора - по действующему подключению (отозванный агент не в счет)
    assert host["collector_state"]["mode"] == "ssh" and host["collector_state"]["code"] == "ok"
    # карточка объекта отдает то же
    one = (await admin.get(f"/api/assets/{made['host']['id']}")).json()
    assert one["facts"]["containers"] == 7


async def test_agent_fact(app, admin, factory):
    """Признак «нет агента» для призыва «Подключить агент»: только серверы, кроме объекта самой панели."""
    names = ["ag-none", "ag-active", "ag-pending", "ag-expired", "ag-ssh", "ag-revoked", "ag-panel"]
    made = {n: await make_asset(admin, "host", f"192.0.2.{40 + i}", n) for i, n in enumerate(names)}
    site = await make_asset(admin, "site", "agent.example.invalid")
    now = utcnow()
    soon, past = now + dt.timedelta(hours=1), now - dt.timedelta(hours=1)
    async with factory() as db:
        db.add_all([
            HostConnection(asset_id=made["ag-active"]["id"], mode="agent", status="active"),
            HostConnection(asset_id=made["ag-active"]["id"], mode="ssh", status="active"),
            HostConnection(asset_id=made["ag-pending"]["id"], mode="agent", status="pending", enroll_expires_at=soon),
            # токен истек: агент так и не пришел, призыв снова нужен
            HostConnection(asset_id=made["ag-expired"]["id"], mode="agent", status="pending", enroll_expires_at=past),
            # SSH есть, агента нет; ожидающая SSH-установка агентом не считается
            HostConnection(asset_id=made["ag-ssh"]["id"], mode="ssh", status="active"),
            HostConnection(asset_id=made["ag-ssh"]["id"], mode="ssh", status="pending", enroll_expires_at=soon),
            HostConnection(asset_id=made["ag-revoked"]["id"], mode="agent", status="revoked"),
            HostConnection(asset_id=made["ag-panel"]["id"], mode="agent", status="pending", enroll_expires_at=soon),
        ])
        (await db.get(Asset, made["ag-panel"]["id"])).system = "panel"
        await db.commit()
    rows = {a["name"]: a["facts"] for a in (await admin.get("/api/assets?q=ag-")).json()}
    assert {n: rows[n]["agent"] for n in names} == {
        "ag-none": "none", "ag-active": "active", "ag-pending": "pending", "ag-expired": "none",
        "ag-ssh": "none", "ag-revoked": "none", "ag-panel": "",
    }
    # ожидающая установка не попадает в способы сбора и состояние
    assert rows["ag-pending"]["collector"] == [] and rows["ag-pending"]["collector_state"] is None
    assert rows["ag-ssh"]["collector"] == ["ssh"]
    one = (await admin.get(f"/api/assets/{site['id']}")).json()
    assert one["facts"]["agent"] == ""


async def test_list_facts_query_count_is_constant(app, admin, factory):
    """Число запросов списка не растет с числом объектов."""
    await _fill(admin, factory, 12)
    statements: list[str] = []

    def listen(conn, cursor, statement, params, context, executemany):
        if statement.lstrip().upper().startswith(("SELECT", "WITH")):
            statements.append(statement)

    sync_engine = factory.kw["bind"].sync_engine
    event.listen(sync_engine, "before_cursor_execute", listen)
    try:
        few = await admin.get("/api/assets?q=srv-21")
        n_few = len(statements)
        statements.clear()
        many = await admin.get("/api/assets")
        n_many = len(statements)
    finally:
        event.remove(sync_engine, "before_cursor_execute", listen)
    assert few.status_code == 200 and many.status_code == 200
    assert len(many.json()) == 16 and len(few.json()) == 1
    # в выборке из одного сервера нет сайтов и кластеров, поэтому их запросы пропускаются
    # (имена из журналов сертификатов, срок домена, доступ к кластеру)
    assert n_many <= n_few + 3, (n_few, n_many)


async def test_latest_snapshot_is_the_last_received(app, admin, factory):
    """Регрессия: факты брались из снимка с наибольшим collected_at - время сбора присылает агент: с отстающими
    часами (или после их перевода назад) в списке оставался прежний снимок."""
    host = await make_asset(admin, "host", "192.0.2.22", "srv-22")
    now = utcnow()
    async with factory() as db:
        db.add(HostSnapshot(asset_id=host["id"], mode="agent", collected_at=now,
                            report={"host": {"os": {"pretty_name": "Ubuntu 24.04 LTS"}},
                                    "docker": {"containers": [{}] * 3}}))
        await db.flush()
        # следующий отчет: часы сервера перевели на сутки назад
        db.add(HostSnapshot(asset_id=host["id"], mode="agent", collected_at=now - dt.timedelta(days=1),
                            report={"host": {"os": {"pretty_name": "Ubuntu 26.04 LTS"}},
                                    "docker": {"containers": [{}]}}))
        await db.commit()
    facts = (await admin.get(f"/api/assets/{host['id']}")).json()["facts"]
    assert facts["os_name"] == "Ubuntu 26.04 LTS" and facts["containers"] == 1
