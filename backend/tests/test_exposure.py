"""«Что видно из интернета»: службы сервера с контейнерами и сокетами systemd, справочник,
оценка, скан снаружи по каждому порту и отметка «Нужен снаружи».

Адреса синтетические (192.0.2.0/24, 10.20.30.0/24), отчеты - урезанные снимки коллектора.
"""

from sqlalchemy import select

from app import exposure
from app.models import Asset, AuditLog, HostSnapshot, Job
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, add_rule, login, make_asset, make_client, scanner_client
from tests.test_tasks import PW_OPERATOR, _users


def _l(port: int, process: str, address: str = "0.0.0.0", proto: str = "tcp") -> dict:  # noqa: S104
    return {"proto": proto, "address": address, "port": port, "process": process}


def _c(name: str, image: str, *ports: tuple[int, int], host_ip: str = "0.0.0.0") -> dict:  # noqa: S104
    return {"name": name, "image": image, "compose_project": "edge",
            "ports": [{"host_ip": host_ip, "host_port": h, "container_port": c, "proto": "tcp"} for h, c in ports]}


# как у сервера на проде: все через docker-proxy, SSH на сокете systemd, агент Zabbix
REPORT = {
    "listening": [
        _l(443, "docker-proxy"), _l(443, "docker-proxy", "::"), _l(2053, "docker-proxy"), _l(3128, "docker-proxy"),
        _l(8443, "docker-proxy"), _l(49100, "docker-proxy"), _l(2221, "systemd"), _l(10050, "zabbix_agent2"),
        _l(6379, "redis-server"), _l(5432, "postgres", "127.0.0.1"), _l(18000, "docker-proxy", "127.0.0.1"),
        _l(51820, "", proto="udp"),
    ],
    "ssh": {"present": True, "config": {"port": "2221"}},
    "services": ["ssh.service", "zabbix-agent2.service"],
    "docker": {"present": True, "containers": [
        _c("caddy", "caddy:2.10.2", (443, 443), (8443, 8443)),
        _c("squid", "ubuntu/squid:6.10", (3128, 3128)),
        _c("db", "registry.example.invalid/lib/postgres:17@sha256:abc", (49100, 5432)),
        _c("local", "nginx:1.29", (18000, 80), host_ip="127.0.0.1"),
    ]},
}


def _by_port(ports: list[exposure.Port]) -> dict[int, exposure.Port]:
    return {p.port: p for p in ports}


def test_docker_proxy_and_systemd_are_named():
    ports = _by_port(exposure.build(None, [], REPORT))
    # слушают на всех интерфейсах: loopback-порты (5432, 18000) снаружи не видны и в список не идут
    assert sorted(ports) == [443, 2053, 2221, 3128, 6379, 8443, 10050, 49100, 51820]
    caddy = ports[8443]
    assert (caddy.origin, caddy.container, caddy.image, caddy.name, caddy.kind) == (
        "docker", "caddy", "caddy:2.10.2", "Caddy", "web")
    assert caddy.compose == "edge" and caddy.container_port == 8443 and caddy.verdict == "expected"
    # порт опубликован, а контейнера в снимке нет: «контейнер Docker» без имени и службы
    unknown = ports[2053]
    assert (unknown.origin, unknown.container, unknown.kind, unknown.verdict) == ("docker", "", "", "unusual")
    # база в контейнере на чужом порту узнается по образу и порту внутри контейнера
    db = ports[49100]
    assert (db.container, db.container_port, db.name, db.kind, db.verdict) == ("db", 5432, "PostgreSQL", "db", "danger")
    # SSH на нестандартном порту через сокет-активацию: порт из sshd -T, юнит ssh.socket
    ssh = ports[2221]
    assert (ssh.origin, ssh.unit, ssh.name, ssh.kind) == ("systemd", "ssh.socket", "SSH", "ssh")
    assert ssh.verdict == "expected"
    assert (ports[3128].name, ports[3128].kind, ports[3128].verdict) == ("Squid", "proxy", "unusual")
    zabbix = ports[10050]
    assert (zabbix.origin, zabbix.process, zabbix.name, zabbix.kind) == ("process", "zabbix_agent2", "Zabbix agent",
                                                                        "monitoring")
    assert zabbix.verdict == "unusual" and ports[6379].verdict == "danger" and ports[6379].name == "Redis"
    assert ports[51820].proto == "udp" and ports[51820].kind == "vpn" and ports[51820].verdict == "expected"
    assert all(p.outside == "" for p in ports.values())


def test_catalog_and_risk():
    info = exposure.HostInfo()

    def one(port: int, process: str = "", image: str = "", service: str = "") -> exposure.Port:
        p = exposure.Port(ip="", port=port, process=process, image=image, service=service)
        if image:
            info.published[("tcp", port)] = {"name": "x", "image": image, "container_port": port, "compose": ""}
        exposure.describe(p, info)
        info.published.clear()
        p.verdict = exposure._verdict(p)
        return p

    # опасно снаружи: базы, Docker API, kubelet, панели мониторинга, удаленный рабочий стол
    for port in (2375, 2376, 3306, 5432, 6379, 9200, 10250, 11211, 27017, 3389, 15672):
        assert one(port).verdict == "danger", port
    assert one(9090, "prometheus").kind == "admin" and one(3000, image="grafana/grafana:12").verdict == "danger"
    assert one(8081, image="postgres-exporter").kind == "monitoring"  # экспортер, не база
    assert one(8080, image="phpmyadmin:5").kind == "admin"
    # ожидаемо: веб на своих портах, SSH на любом, почта, DNS
    for port in (80, 443, 8080, 8443, 22, 25, 53, 993):
        assert one(port).verdict == "expected", port
    assert one(2222, service="ssh").verdict == "expected"
    # веб на чужом порту и неизвестное - проверить
    assert one(48080, "nginx").verdict == "unusual" and one(48080).verdict == "unusual"
    assert one(9100).name == "node_exporter" and one(9100).verdict == "unusual"
    assert exposure.image_base("ghcr.io/org/app:1.2@sha256:0") == "app"


def test_scan_shows_what_is_really_open():
    scan = {"hosts": [{"ip": "192.0.2.70", "open_ports": [
        {"port": 443, "service": "https", "http": {"server": "Caddy"}}, {"port": 8443, "service": "https"},
        {"port": 6379, "service": "redis"}, {"port": 9090, "service": "http"}]}],
        "summary": {"hosts_up": 1, "open_ports": 4}, "scanned_ports": [443, 3128, 6379, 8443, 9090, 10050]}
    ports = _by_port(exposure.build(scan, [], REPORT))
    assert ports[443].outside == "open" and ports[443].ip == "192.0.2.70" and ports[443].product == "Caddy"
    # проверяли и не достучались - закрыто фаерволом, пометка уже не «проверить»
    assert ports[3128].outside == "closed" and ports[3128].verdict == "closed"
    assert ports[10050].outside == "closed"
    # скан этот порт не проверял, UDP сканом не проверяется
    assert ports[2053].outside == "unscanned" and ports[51820].outside == "unscanned"
    assert ports[6379].outside == "open" and ports[6379].verdict == "danger"
    # порт открыт снаружи, но среди служб сервера его нет: строка из скана, служба по справочнику
    assert ports[9090].outside == "open" and ports[9090].origin == "" and ports[9090].verdict == "danger"


def test_listen_ports_for_scanner():
    assert exposure.listen_ports(REPORT) == [443, 2053, 2221, 3128, 6379, 8443, 10050, 49100]
    assert exposure.listen_ports(None) == []


async def test_exposure_api_marks_and_rights(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.71", "srv-71")
    async with factory() as db:
        # публичный адрес на интерфейсе: службы на всех интерфейсах видны снаружи (app/exposure.py, place)
        db.add(HostSnapshot(asset_id=a["id"], mode="agent", collected_at=utcnow(),
                            report={**REPORT, "host": {"addresses": ["192.0.2.71"]}}))
        await db.commit()
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert body["source"] == "host" and body["host"] is True
    assert body["extra"] == 2  # Redis и PostgreSQL в контейнере
    row = next(p for p in body["ports"] if p["port"] == 49100)
    assert row["container"] == "db" and row["kind"] == "db" and row["verdict"] == "danger" and not row["wanted"]

    await _users(admin)
    url = f"/api/assets/{a['id']}/exposure/expected"
    mark = {"proto": "tcp", "port": 49100, "expected": True}
    async with make_client(app) as anon:
        assert (await anon.put(url, json=mark)).status_code == 401
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.put(url, json=mark)).status_code == 403
    async with make_client(app) as op:
        await login(op, "oper", PW_OPERATOR)
        assert (await op.put(url, json={**mark, "port": 0})).status_code == 422
        r = await op.put(url, json=mark)
        assert r.status_code == 200, r.text
        row = next(p for p in r.json()["ports"] if p["port"] == 49100)
        assert row["wanted"] is True and row["verdict"] == "expected" and r.json()["extra"] == 1
        # повтор ничего не меняет и в журнал не пишется
        assert (await op.put(url, json=mark)).status_code == 200
        await op.put(url, json={"proto": "tcp", "port": 2053, "expected": True})
    async with factory() as db:
        asset = await db.get(Asset, a["id"])
        assert asset.expected_ports == ["tcp/2053", "tcp/49100"]
        log = (await db.scalars(select(AuditLog).where(AuditLog.action == "asset_port_expected")
                                .order_by(AuditLog.id))).all()
        assert [(x.username, x.detail) for x in log] == [("oper", "tcp/49100"), ("oper", "tcp/2053")]
    r = await admin.put(url, json={**mark, "expected": False})
    assert r.status_code == 200
    assert next(p for p in r.json()["ports"] if p["port"] == 49100)["verdict"] == "danger"
    async with factory() as db:
        assert (await db.get(Asset, a["id"])).expected_ports == ["tcp/2053"]
        assert await db.scalar(select(AuditLog.detail).where(AuditLog.action == "asset_port_unexpected")) == "tcp/49100"
    assert (await admin.put("/api/assets/999999/exposure/expected", json=mark)).status_code == 404


async def test_system_asset_cannot_be_marked(admin, factory):
    a = await make_asset(admin, "host", "192.0.2.72", "panel-72")
    async with factory() as db:
        (await db.get(Asset, a["id"])).system = "panel"
        await db.commit()
    r = await admin.put(f"/api/assets/{a['id']}/exposure/expected", json={"port": 443, "expected": True})
    assert r.status_code == 409 and r.json()["detail"] == "system_asset"


async def test_external_scan_gets_server_ports(app, admin, factory):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.140", "srv-140")
    async with factory() as db:
        db.add(HostSnapshot(asset_id=a["id"], mode="agent", collected_at=utcnow(), report=REPORT))
        await db.commit()
    for kind, want in (("external", exposure.listen_ports(REPORT)), ("discovery", None)):
        r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": kind, "profile": "standard"})
        assert r.status_code == 201, r.text
        async with scanner_client(app) as s:
            spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
            assert spec["kind"] == kind and spec["asset"].get("listen_ports") == want
            await s.post(f"/internal/jobs/{spec['id']}/finish", json={"runner": "s1", "status": "succeeded",
                                                                         "result": {"hosts": []}})
    async with factory() as db:
        assert await db.scalar(select(Job.id).where(Job.asset_id == a["id"], Job.status == "running")) is None


DEEP = {"profile": "deep", "coverage": ["dns", "service"], "scanned_ports": [[1, 41200]],
        "summary": {"hosts_up": 1, "open_ports": 2},
        "hosts": [{"ip": "192.0.2.73", "open_ports": [
            {"port": 80, "service": "http", "http": {"status": 301}},
            {"port": 443, "service": "https", "alpn": "h2", "http": {"status": 200}, "cdn": "cloudflare",
             "svc": {"product": "nginx", "name": "nginx", "version": "", "confidence": "medium",
                     "evidence": "long URI -> 414: nginx error page without footer", "how": "error_pages"}}]}]}


def test_scan_summary_and_report_line():
    from datetime import UTC, datetime

    from app.reports import html

    s = exposure.scan_summary("external", "deep", DEEP)
    assert (s["checked"], s["complete"], s["open"], s["more"]) == (41200, False, 2, 0)
    assert s["services"][1] == {"ip": "192.0.2.73", "port": 443, "service": "https", "product": "nginx",
                                "version": "", "version_hidden": True, "cdn": "Cloudflare"}
    assert exposure.scan_summary("external", "deep", {**DEEP, "coverage": ["ports"]})["complete"] is True
    assert exposure.scan_summary("discovery", "standard", {"hosts": []})["checked"] is None
    at = datetime(2026, 12, 1, 21, 35, tzinfo=UTC)
    full = {**s, "checked": 65535, "complete": True}
    assert html.scan_line(full, at, html.TEXT["ru"], "ru") == (
        "Глубокий скан 01.12.2026 21:35: проверено 65 535 портов, открыто 2 "
        "(80 http, 443 https · nginx, версия скрыта · Cloudflare (CDN))")
    assert html.scan_line(s, at, html.TEXT["en"], "en") == (
        "Deep scan 01.12.2026 21:35: 41,200 ports checked (not all: the scan ran out of time), 2 open "
        "(80 http, 443 https · nginx, version hidden · Cloudflare (CDN))")
    assert html.scan_line(None, at, html.TEXT["ru"], "ru") == ""
    ports = _by_port(exposure.build(DEEP, [], None))
    assert ports[443].version_hidden and ports[443].cdn == "Cloudflare" and not ports[80].version_hidden


async def test_exposure_api_scan_summary(app, admin, factory):
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", "192.0.2.73", "srv-73")
    assert (await admin.get(f"/api/assets/{a['id']}/exposure")).json()["scan"] is None
    r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "deep"})
    assert r.status_code == 201, r.text
    assert (await admin.post(f"/api/jobs/{r.json()['id']}/run-now")).status_code == 200  # не ждать окна
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", json={
            "runner": "s1", "status": "succeeded", "result": {**DEEP, "findings": []}})
        assert r.json() == {"accepted": True}
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    scan = body["scan"]
    assert (scan["kind"], scan["profile"], scan["checked"], scan["complete"], scan["open"]) == \
        ("external", "deep", 41200, False, 2)
    assert scan["at"] is not None and scan["services"][1]["version_hidden"] is True
    row = next(p for p in body["ports"] if p["port"] == 443)
    assert row["version_hidden"] is True and row["cdn"] == "Cloudflare" and row["product"] == "nginx"
