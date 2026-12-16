"""Вкладки объектов по типу и связь сайт - сервер (app/site_links.py, новые факты app/asset_facts.py).

- сайт связан с сервером по общему публичному адресу: DNS скана сайта и цель, адрес агента,
  адреса служб из снимка; «через caddy на 443» - по веб-порту из снимка;
- частные адреса не связываются, несколько серверов с одним IP (NAT) - все, сайт без сервера - без связи;
- новые факты списка (ядро, порты, заголовки, срок домена, новые имена, узлы) и счетчики групп по типу;
- список не читает host_snapshots.report и jobs.result;
- миграция 0048 пересчитывает факты последних снимков и задач.

Адреса синтетические: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 здесь считаются публичными
(подмена site_links._public, как в test_geoip), 10.0.0.0/8 - частные; имена в example.invalid.
"""

import datetime as dt
import importlib.util
import ipaddress
import re
from pathlib import Path

import pytest
from sqlalchemy import event, select, update

from app import asset_facts, job_facts, site_links, snapshot_facts
from app.models import DomainStatus, HostConnection, HostSnapshot, Job, SurfaceName
from app.sessions import utcnow

from .conftest import make_asset

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
MIGRATION = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "0048_asset_tabs_facts.py"
HEAVY = re.compile(r"host_snapshots\.(report|sbom)\b|jobs\.result\b")
_real_public = site_links._public


def _doc_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in DOC_NETS if net.version == addr.version) or _real_public(ip)


@pytest.fixture(autouse=True)
def doc_public(monkeypatch):
    monkeypatch.setattr(site_links, "_public", _doc_public)


def _https(ip: str, not_after: str, headers: dict | None = None) -> dict:
    return {"ip": ip, "open_ports": [
        {"port": 80, "service": "http", "http": {"status": 308, "headers": {"location": "https://x/"}}},
        {"port": 443, "service": "https", "http": {"status": 200, "tls": {"not_after": not_after},
                                                    "headers": headers or {}}}]}


def _agent_report(web_image: str = "caddy:2.10-alpine") -> dict:
    return {
        "host": {"os": {"id": "ubuntu", "pretty_name": "Ubuntu 24.04 LTS"}, "kernel": {"release": "6.8.0-90-generic"}},
        "docker": {"present": True, "containers": [
            {"name": "web-caddy-1", "image": f"docker.io/library/{web_image}", "compose_project": "web",
             "ports": [{"host_ip": "0.0.0.0", "host_port": 443, "container_port": 443, "proto": "tcp"},  # noqa: S104
                       {"host_ip": "0.0.0.0", "host_port": 80, "container_port": 80, "proto": "tcp"}]},  # noqa: S104
            {"name": "db", "image": "postgres:18", "ports": []}]},
        "listening": [
            {"address": "0.0.0.0", "port": 443, "proto": "tcp", "process": "docker-proxy"},  # noqa: S104
            {"address": "0.0.0.0", "port": 80, "proto": "tcp", "process": "docker-proxy"},  # noqa: S104
            {"address": "0.0.0.0", "port": 22, "proto": "tcp", "process": "sshd"},  # noqa: S104
            {"address": "127.0.0.1", "port": 8080, "proto": "tcp", "process": "app"},
        ],
    }


async def _setup(admin, factory) -> dict[str, dict]:
    """Серверы и сайты, похожие на прод: два сайта на dock1 через caddy, сайты на чужом хостинге и в частной сети."""
    a = {
        "dock1": await make_asset(admin, "host", "192.0.2.195", "dock1"),
        # имя вместо IP: адрес известен только от агента
        "consumer": await make_asset(admin, "host", "consumer.example.invalid", "consumer"),
        # два сервера за одним NAT-адресом
        "nat-a": await make_asset(admin, "host", "10.0.0.11", "nat-a"),
        "nat-b": await make_asset(admin, "host", "10.0.0.12", "nat-b"),
        "private": await make_asset(admin, "host", "10.0.0.5", "private"),
        "bakery": await make_asset(admin, "site", "https://bakery.example.invalid", "bakery"),
        "clinic": await make_asset(admin, "site", "clinic.example.invalid", "clinic"),
        "shop": await make_asset(admin, "site", "shop.example.invalid", "shop"),
        "nat-site": await make_asset(admin, "site", "nat.example.invalid", "nat-site"),
        "intranet": await make_asset(admin, "site", "intranet.example.invalid", "intranet"),
        "hosted": await make_asset(admin, "site", "hosted.example.invalid", "hosted"),
    }
    i = {k: v["id"] for k, v in a.items()}
    now = utcnow()
    async with factory() as db:
        db.add_all([
            HostSnapshot(asset_id=i["dock1"], mode="agent", collected_at=now, report=_agent_report()),
            HostConnection(asset_id=i["dock1"], mode="agent", status="active", remote_ip="192.0.2.195"),
            HostConnection(asset_id=i["consumer"], mode="agent", status="active", remote_ip="198.51.100.36"),
            # отозванное подключение не дает адреса
            HostConnection(asset_id=i["private"], mode="agent", status="revoked", remote_ip="203.0.113.9"),
            HostConnection(asset_id=i["nat-a"], mode="agent", status="active", remote_ip="203.0.113.50"),
            HostConnection(asset_id=i["nat-b"], mode="agent", status="active", remote_ip="203.0.113.50"),
            # сайт: стандартный скан с хостами и заголовками; позже пассивный только с DNS
            Job(asset_id=i["bakery"], kind="discovery", profile="standard", status="succeeded", finished_at=now,
                result={"hosts": [_https("192.0.2.195", "2027-01-18T00:00:00+00:00",
                                         {"strict-transport-security": "max-age=1", "x-frame-options": "DENY"})]}),
            Job(asset_id=i["bakery"], kind="external", profile="passive", status="succeeded", finished_at=now,
                result={"hosts": [], "dns": {"A": ["192.0.2.195"]}}),
            # второй сайт известен только по DNS пассивного скана
            Job(asset_id=i["clinic"], kind="external", profile="passive", status="succeeded", finished_at=now,
                result={"hosts": [], "dns": {"A": ["192.0.2.195"], "MX": ["10 mx.example.invalid."]}}),
            Job(asset_id=i["shop"], kind="external", profile="passive", status="succeeded", finished_at=now,
                result={"hosts": [], "dns": {"A": ["198.51.100.36"], "AAAA": ["2001:db8::36"]}}),
            Job(asset_id=i["nat-site"], kind="external", profile="passive", status="succeeded", finished_at=now,
                result={"hosts": [], "dns": {"A": ["203.0.113.50"]}}),
            # частный адрес совпадает с целью сервера, но это ничего не значит
            Job(asset_id=i["intranet"], kind="discovery", profile="standard", status="succeeded", finished_at=now,
                result={"hosts": [{"ip": "10.0.0.5", "open_ports": [{"port": 443, "service": "https"}]}]}),
            # чужой хостинг: адрес не совпадает ни с одним сервером
            Job(asset_id=i["hosted"], kind="external", profile="passive", status="succeeded", finished_at=now,
                result={"hosts": [], "dns": {"A": ["198.51.100.250"]}}),
        ])
        await db.commit()
    return a


async def test_site_links(app, admin, factory):
    a = await _setup(admin, factory)
    rows = {r["name"]: r for r in (await admin.get("/api/assets")).json()}

    def runs_on(name: str) -> list[tuple[str, str, int | None]]:
        return [(x["name"], x["via"], x["port"]) for x in rows[name]["facts"]["runs_on"]]

    # публичный IP из скана сайта = цель и адрес агента сервера; веб-порт держит caddy
    assert runs_on("bakery") == [("dock1", "caddy", 443)]
    assert runs_on("clinic") == [("dock1", "caddy", 443)]
    sites = rows["dock1"]["facts"]["sites"]
    assert [(s["name"], s["via"], s["port"]) for s in sites] == [("bakery", "caddy", 443), ("clinic", "caddy", 443)]
    # у ссылки на сайт - срок TLS последнего скана сайта с хостами
    assert sites[0]["tls_not_after"].startswith("2027-01-18") and sites[1]["tls_not_after"] is None
    assert sites[0]["id"] == a["bakery"]["id"] and sites[0]["target"] == a["bakery"]["target"]
    # адрес агента, веб-службы в снимке нет: связь без «через»
    assert runs_on("shop") == [("consumer", "", None)]
    # один NAT-адрес у двух серверов: показываются оба
    assert runs_on("nat-site") == [("nat-a", "", None), ("nat-b", "", None)]
    # частные адреса и чужой хостинг - без связи
    assert runs_on("intranet") == [] and rows["private"]["facts"]["sites"] == []
    assert runs_on("hosted") == []
    assert rows["consumer"]["facts"]["sites"][0]["name"] == "shop"
    # у сервера нет runs_on, у сайта нет sites
    assert rows["dock1"]["facts"]["runs_on"] == [] and rows["bakery"]["facts"]["sites"] == []
    # карточка сайта отдает ту же связь, хотя серверов в ответе нет
    one = (await admin.get(f"/api/assets/{a['bakery']['id']}")).json()
    assert [x["name"] for x in one["facts"]["runs_on"]] == ["dock1"]
    # поиск только по сайту: связь все равно известна
    found = (await admin.get("/api/assets?kind=site&q=clinic")).json()
    assert [x["name"] for x in found[0]["facts"]["runs_on"]] == ["dock1"]


async def test_dns_changes_link(app, admin, factory):
    """Решает самый свежий скан сайта с адресами: сайт переехал - связь за ним."""
    a = await _setup(admin, factory)
    async with factory() as db:
        db.add(Job(asset_id=a["bakery"]["id"], kind="external", profile="passive", status="succeeded",
                   finished_at=utcnow(), result={"hosts": [], "dns": {"A": ["198.51.100.36"]}}))
        await db.commit()
    one = (await admin.get(f"/api/assets/{a['bakery']['id']}")).json()
    assert [x["name"] for x in one["facts"]["runs_on"]] == ["consumer"]


def test_match_and_pick_web():
    hosts = {1: {"192.0.2.1", "10.0.0.1"}, 2: {"192.0.2.1"}, 3: {"10.0.0.2"}}
    assert site_links.match({10: {"192.0.2.1"}, 11: {"10.0.0.1"}, 12: {"10.0.0.2"}, 13: set()}, hosts) == {10: [1, 2]}
    web = [{"port": 80, "name": "nginx"}, {"port": 443, "name": "caddy"}, {"port": 8443, "name": ""}]
    assert site_links.pick_web(web, None) == ("caddy", 443)
    assert site_links.pick_web(web, 80) == ("nginx", 80)
    # порт сайта без названия службы: следующий по порядку
    assert site_links.pick_web(web, 8443) == ("caddy", 443)
    assert site_links.pick_web([], None) == ("", None)


def test_facts_from_untrusted_input():
    s = snapshot_facts.summarize("agent", _agent_report("ghcr.io/org/traefik:v3@sha256:00"))
    assert s["web"] == [{"port": 80, "name": "traefik", "origin": "docker"},
                        {"port": 443, "name": "traefik", "origin": "docker"}]
    proc = snapshot_facts.summarize("ssh", {"listening": [
        {"address": "192.0.2.5", "port": 443, "proto": "tcp", "process": "nginx"},
        {"address": "127.0.0.1", "port": 80, "proto": "tcp", "process": "nginx"},
        {"address": "0.0.0.0", "port": 8080, "proto": "udp", "process": "x"},  # noqa: S104
        {"address": "0.0.0.0", "port": "443", "process": "bad"}, None]})  # noqa: S104
    assert proc["web"] == [{"port": 443, "name": "nginx", "origin": "process"}]
    jf = job_facts.summarize("external", {
        "hosts": [{"ip": "192.0.2.7", "open_ports": [{"port": 22}, {"port": 443, "http": {
            "tls": {"not_after": "2027-01-01T00:00:00+00:00"},
            "headers": {"content-security-policy": "default-src 'self'", "server": "caddy"}}},
            {"port": "x"}, {"port": True}]}, "junk"],
        "dns": {"A": ["192.0.2.7", "not-an-ip", 5], "AAAA": "2001:db8::7"},
        "counts": {"nodes": True}})
    assert jf["ips"] == ["192.0.2.7"] and jf["ports"] == [22, 443] and jf["open_ports"] == 2
    assert jf["headers"] == ["content-security-policy"] and jf["nodes"] is None
    # веб-ответа нет - заголовков «нет данных», а не «ни одного»
    assert job_facts.summarize("discovery", {"hosts": [{"ip": "192.0.2.8", "open_ports": [{"port": 22}]}]})[
        "headers"] is None


async def test_tab_facts_and_group_counts(app, admin, factory, monkeypatch):
    # домены .invalid зарезервированы и RDAP не проверяются: здесь считаем example.invalid обычным доменом
    monkeypatch.setattr(asset_facts, "registrable_domain",
                        lambda host: "example.invalid" if host.endswith(".example.invalid") else None)
    a = await _setup(admin, factory)
    group = (await admin.post("/api/groups", json={"name": "prod"})).json()
    for name in ("dock1", "bakery", "clinic"):
        await admin.patch(f"/api/assets/{a[name]['id']}", json={"group_id": group["id"]})
    cluster = await make_asset(admin, "cluster", "k8s.example.invalid:6443", "k8s")
    now = utcnow()
    async with factory() as db:
        db.add_all([
            Job(asset_id=a["dock1"]["id"], kind="external", profile="standard", status="succeeded", finished_at=now,
                result={"hosts": [{"ip": "192.0.2.195", "open_ports": [{"port": 22}, {"port": 443}, {"port": 80}]}]}),
            Job(asset_id=cluster["id"], kind="k8s", profile="standard", status="succeeded", finished_at=now,
                result={"counts": {"pods": 12, "nodes": 3}}),
            DomainStatus(domain="example.invalid", expires_at=now + dt.timedelta(days=200)),
            # первая проверка дала два имени, через неделю появилось третье
            SurfaceName(asset_id=a["bakery"]["id"], name="bakery.example.invalid",
                        first_seen_at=now - dt.timedelta(days=60)),
            SurfaceName(asset_id=a["bakery"]["id"], name="www.bakery.example.invalid",
                        first_seen_at=now - dt.timedelta(days=60)),
            SurfaceName(asset_id=a["bakery"]["id"], name="api.bakery.example.invalid",
                        first_seen_at=now - dt.timedelta(days=2)),
            # у второго сайта все имена с первой проверки: новых нет
            SurfaceName(asset_id=a["clinic"]["id"], name="clinic.example.invalid", first_seen_at=now),
        ])
        await db.commit()
    rows = {r["name"]: r["facts"] for r in (await admin.get("/api/assets")).json()}
    srv = rows["dock1"]
    assert srv["kernel"] == "6.8.0-90-generic" and srv["open_ports"] == [22, 80, 443]
    assert [(w["port"], w["name"], w["origin"]) for w in srv["web"]] == [(80, "caddy", "docker"),
                                                                         (443, "caddy", "docker")]
    bakery, clinic = rows["bakery"], rows["clinic"]
    assert bakery["sec_headers"] == ["strict-transport-security", "x-frame-options"]
    assert bakery["cert_names"] == 3 and bakery["cert_names_new"] == 1
    assert clinic["cert_names"] == 1 and clinic["cert_names_new"] == 0
    assert bakery["domain_expires_at"] is not None and clinic["domain_expires_at"] == bakery["domain_expires_at"]
    # пассивный скан без хостов: заголовков нет
    assert clinic["sec_headers"] is None and clinic["open_ports"] is None
    assert rows["k8s"]["nodes"] == 3 and rows["k8s"]["pods"] == 12
    groups = {g["name"]: g for g in (await admin.get("/api/groups")).json()}
    assert groups["prod"]["kind_counts"] == {"host": 1, "site": 2} and groups["prod"]["asset_count"] == 3


async def test_list_skips_heavy_columns(app, admin, factory):
    await _setup(admin, factory)
    statements: list[str] = []

    def listen(conn, cursor, statement, params, context, executemany):
        statements.append(statement)

    sync_engine = factory.kw["bind"].sync_engine
    event.listen(sync_engine, "before_cursor_execute", listen)
    try:
        rows = await admin.get("/api/assets")
        one = await admin.get(f"/api/assets/{rows.json()[0]['id']}")
    finally:
        event.remove(sync_engine, "before_cursor_execute", listen)
    assert rows.status_code == 200 and one.status_code == 200
    reads = [s for s in statements if "host_snapshots" in s or "jobs" in s]
    assert reads
    for s in reads:
        assert not HEAVY.search(s), s


async def test_backfill_0048(app, admin, factory):
    a = await _setup(admin, factory)
    # как до миграции: факты задач без адресов DNS, снимки без web
    async with factory() as db:
        await db.execute(update(Job).values(facts={"hosts": 0, "not_after": [], "first_ip": None}))
        await db.execute(update(HostSnapshot).values(summary={"addresses": []}))
        await db.commit()
    before = {r["name"]: r["facts"] for r in (await admin.get("/api/assets")).json()}
    assert before["clinic"]["runs_on"] == [] and before["dock1"]["web"] == []
    spec = importlib.util.spec_from_file_location("migration_0048", MIGRATION)
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    async with factory.kw["bind"].begin() as conn:
        n_snaps, n_jobs = await conn.run_sync(mig.backfill)
    assert n_snaps == 1 and n_jobs == 7
    after = {r["name"]: r["facts"] for r in (await admin.get("/api/assets")).json()}
    assert [x["name"] for x in after["clinic"]["runs_on"]] == ["dock1"]
    assert after["dock1"]["sites"][0]["via"] == "caddy"
    async with factory() as db:
        job = await db.scalar(select(Job).where(Job.asset_id == a["shop"]["id"]))
        assert job.facts["ips"] == ["198.51.100.36", "2001:db8::36"]
