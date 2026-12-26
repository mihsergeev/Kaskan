"""Скрытая версия службы и сайты за CDN (рабочая панель, 13.12.2026).

1. nginx 1.31.9 скрыл версию (server_tokens off): подтвержденные svc.<CVE> не уходят в «исправлено», а
   остаются открытыми по последней известной версии; «вероятно затронут» не выдается по CVE, исправленным в
   известной версии или раньше; без известной версии likely сверяется с копиями продукта на сервере сайта.
2. Сайт за Cloudflare: адреса набора меняются от скана к скану, находки TLS и служб на адресе CDN не
   закрываются и не открываются заново, а живут на имени сайта (app/cdn_place.py).
"""

import gzip
import json
from datetime import timedelta

from sqlalchemy import select

from app import cdn_place, site_links
from app import findings as findings_mod
from app.findings import fingerprint
from app.match import services
from app.match.osv_engine import Match
from app.models import Finding, FindingEvent, HostPackage, HostSnapshot, ImageSbom, Job, Vuln
from app.sessions import utcnow

from .conftest import make_asset, scanner_client

# как в базе рабочей панели: исправлено в 1.31.10 (настоящая для 1.31.9) и свежие критичные, исправленные раньше
REAL = "CVE-2099-7001"  # 1.31.0 .. <1.31.10
OLD_1 = "CVE-2099-7002"  # 1.31.0 .. <1.31.9, CVSS 9.2
OLD_2 = "CVE-2099-7003"  # 1.31.0 .. <1.31.7, CVSS 9.8
GRYPE_CVE = "CVE-2099-7004"  # Grype по CPE nginx 1.31.9


def _vulns(now) -> list[Vuln]:
    def nginx(cve: str, ranges: list[str], cvss: float, days: int) -> Vuln:
        return Vuln(id=cve, title=f"nginx {cve}", severity="critical" if cvss >= 9 else "medium", cvss_score=cvss,
                    published=now - timedelta(days=days), state="PUBLISHED",
                    affected=[{"vendor": "F5", "product": "NGINX Open Source", "versions": ranges},
                              {"vendor": "F5", "product": "NGINX Plus", "versions": ["R33 .. <*"]}])

    return [nginx(REAL, ["1.31.0 .. <1.31.10", "1.30.0 .. <1.30.8", "1.9.5 .. <*"], 6.5, 20),
            nginx(OLD_1, ["1.31.0 .. <1.31.9", "1.30.0 .. <1.30.7", "0.5.33 .. <*"], 9.2, 25),
            nginx(OLD_2, ["1.31.0 .. <1.31.7", "1.30.0 .. <1.30.6"], 9.8, 60),
            Vuln(id=GRYPE_CVE, title="nginx core", severity="medium", cvss_score=5.9,
                 published=now - timedelta(days=200), state="PUBLISHED", affected=[])]


def _svc(version: str, cdn: str = "") -> dict:
    banner = f"server: nginx/{version}" if version else "server: nginx"
    item = {"port": 443, "service": "https", "scheme": "https", "alpn": "h2",
            "svc": {"product": "nginx", "name": "nginx", "version": version, "confidence": "high",
                    "how": "header:server", "evidence": banner}}
    if cdn:
        item["cdn"] = cdn
    return item


async def _scan(app, factory, asset_id: int, hosts: list[dict], findings: list[dict] | None = None,
                coverage: tuple[str, ...] = ("ports", "service", "http", "testssl"), extra: dict | None = None) -> int:
    """Внешний скан, который сканер взял и сдал (задача прямо в базе: DNS сайта в тесте не резолвится)."""
    async with factory() as db:
        job = Job(asset_id=asset_id, kind="external", profile="standard", status="running", runner="s1",
                  started_at=utcnow(), heartbeat_at=utcnow(), targets={"ips": [h["ip"] for h in hosts]})
        db.add(job)
        await db.commit()
        job_id = job.id
    async with scanner_client(app) as s:
        r = await s.post(f"/internal/jobs/{job_id}/finish", json={
            "runner": "s1", "status": "succeeded",
            "result": {"profile": "standard", "findings": findings or [], "coverage": list(coverage),
                       "scanned_ports": [[1, 1024]], "summary": {}, "hosts": hosts, **(extra or {})}})
        assert r.json() == {"accepted": True}
    return job_id


def _grype_for_nginx(seen: list):
    async def fake(doc: bytes):
        comps = json.loads(doc)["components"]
        seen.append(sorted({c["version"] for c in comps}))
        return [Match(engine="grype", vuln_id=GRYPE_CVE, pkg_key="", name="nginx", version=c["version"],
                      type="UnknownPackage", fix="1.31.10", severity="medium", cvss=5.9)
                for c in comps if c["name"] == "nginx" and c["version"] == "1.31.9"][:1]
    return fake


async def _svc_rows(factory, asset_id: int) -> dict[tuple[str, str], Finding]:
    async with factory() as db:
        return {(f.rule_id, f.location): f for f in (await db.scalars(
            select(Finding).where(Finding.asset_id == asset_id, Finding.source == "svc"))).all()}


async def test_hidden_version_keeps_known_cves_open(app, admin, factory, monkeypatch):
    """nginx 1.31.9 -> server: nginx -> снова скрыта -> 1.31.11. Настоящие CVE не закрываются, пока версия
    скрыта, ложных likely (исправлено до 1.31.9) нет; видна новая версия - закрываются как исправленные."""
    now = utcnow()
    async with factory() as db:
        db.add_all(_vulns(now))
        await db.commit()
    a = await make_asset(admin, "site", "https://partners.example.invalid", "partners")
    ip = "192.0.2.61"
    grype_seen: list = []
    monkeypatch.setattr(services, "run_grype", _grype_for_nginx(grype_seen))

    await _scan(app, factory, a["id"], [{"ip": ip, "open_ports": [_svc("1.31.9")]}])
    assert await services.tick(factory) == 1
    rows = await _svc_rows(factory, a["id"])
    loc = f"{ip}:443"
    assert set(rows) == {(f"svc.{REAL}", loc), (f"svc.{GRYPE_CVE}", loc)}

    # версию спрятали: те же находки открыты, Grype получил последнюю известную версию, likely нет
    hidden_job = await _scan(app, factory, a["id"], [{"ip": ip, "open_ports": [_svc("")]}])
    assert await services.tick(factory) == 1
    assert grype_seen[-1] == ["1.31.9"]
    rows = await _svc_rows(factory, a["id"])
    assert set(rows) == {(f"svc.{REAL}", loc), (f"svc.{GRYPE_CVE}", loc)}
    real = rows[(f"svc.{REAL}", loc)]
    assert real.status == "open" and real.needs_review and real.fix_version == "1.31.10"
    assert real.title == f"{REAL} in nginx 1.31.9 (version hidden)"
    seen_day = now.date().isoformat()
    assert f"no longer visible from outside; nginx 1.31.9 was last seen on {seen_day}" in real.evidence
    assert "detected by server: nginx" in real.evidence
    async with factory() as db:
        job = await db.get(Job, hidden_job)
        known = job.result["svc_match"]["known"]
        assert [{k: v for k, v in x.items() if k != "at"} for x in known] == [
            {"ip": ip, "product": "nginx", "version": "1.31.9", "seen": seen_day}]
        assert known[0]["at"].startswith(seen_day)
        assert job.result["svc_match"]["fixed"] == 0
        assert not (await db.scalars(select(FindingEvent).where(FindingEvent.kind == "fixed"))).all()

    # и в следующем скане версия скрыта: вывод переносится, адрес сменился - продукт тот же
    await _scan(app, factory, a["id"], [{"ip": "192.0.2.62", "open_ports": [_svc("")]}])
    assert await services.tick(factory) == 1
    rows = await _svc_rows(factory, a["id"])
    assert rows[(f"svc.{REAL}", "192.0.2.62:443")].status == "open"
    assert f"last seen on {seen_day}" in rows[(f"svc.{REAL}", "192.0.2.62:443")].evidence
    assert not [k for k in rows if k[0].startswith("svc.likely.")]

    # обновили и версия снова видна: закрываются
    await _scan(app, factory, a["id"], [{"ip": "192.0.2.62", "open_ports": [_svc("1.31.11")]}])
    assert await services.tick(factory) == 1
    rows = await _svc_rows(factory, a["id"])
    assert {k: f.status for k, f in rows.items()} == {
        (f"svc.{REAL}", loc): "fixed", (f"svc.{GRYPE_CVE}", loc): "fixed",
        (f"svc.{REAL}", "192.0.2.62:443"): "fixed", (f"svc.{GRYPE_CVE}", "192.0.2.62:443"): "fixed"}


async def test_service_gone_closes_inferred_findings(app, admin, factory, monkeypatch):
    now = utcnow()
    async with factory() as db:
        db.add_all(_vulns(now))
        await db.commit()
    a = await make_asset(admin, "site", "https://gone.example.invalid", "gone")
    monkeypatch.setattr(services, "run_grype", _grype_for_nginx([]))
    for port in (_svc("1.31.9"), _svc("")):
        await _scan(app, factory, a["id"], [{"ip": "192.0.2.63", "open_ports": [port]}])
        assert await services.tick(factory) == 1
    assert {f.status for f in (await _svc_rows(factory, a["id"])).values()} == {"open"}
    await _scan(app, factory, a["id"], [{"ip": "192.0.2.63", "open_ports": []}])
    assert await services.tick(factory) == 1
    assert {f.status for f in (await _svc_rows(factory, a["id"])).values()} == {"fixed"}


def test_inferred_version_only_for_same_place_or_single_version():
    """Разные версии продукта на других адресах - вывода нет, а тот же адрес - есть."""
    res = {"hosts": [{"ip": "192.0.2.1", "open_ports": [_svc("1.31.9")]},
                     {"ip": "192.0.2.2", "open_ports": [_svc("1.30.1")]}]}
    entries = services._known_entries(res, "2026-12-11")
    assert ("192.0.2.1", "nginx", "1.31.9", "2026-12-11", "", "") in entries
    carried = {"svc_match": {"known": [{"ip": "192.0.2.3", "product": "nginx", "version": "1.31.9", "seen": "x"},
                                       {"ip": "192.0.2.4", "product": "nginx", "version": "1.2 <b>", "seen": "y"},
                                       {"ip": "192.0.2.5", "product": "notincatalog", "version": "1.0"}]}}
    assert services._known_entries(carried, "2026-12-12") == [("192.0.2.3", "nginx", "1.31.9", "x", "", "")]
    # сборка дистрибутива переносится вместе с версией (иначе скрытая сборка Ubuntu стала бы подтвержденной P1)
    ubuntu = {"svc_match": {"known": [{"ip": "192.0.2.6", "product": "nginx", "version": "1.24.0", "seen": "z",
                                       "distro": "ubuntu", "at": "2026-12-14T13:52:17+00:00"}]}}
    assert services._known_entries(ubuntu, "") == [
        ("192.0.2.6", "nginx", "1.24.0", "z", "ubuntu", "2026-12-14T13:52:17+00:00")]


def test_likely_filtered_by_versions_on_the_server():
    now = utcnow()
    vulns = _vulns(now)
    hidden = services.inventory({"hosts": [{"ip": "192.0.2.70", "open_ports": [_svc("")]}]})
    # агента нет - как раньше: обе свежие критичные «вероятно»
    assert set(services.match(hidden, [], vulns, now)[0]) == {f"?{OLD_1}", f"?{OLD_2}"}
    # на сервере сайта nginx 1.31.9 (пакет и образ): обе исправлены раньше - не выдаются
    agent = {"nginx": [("1.31.9", "package nginx 1.31.9-1~trixie on srv"), ("1.31.9", "image nginx:1.31.9 on srv")]}
    assert services.match(hidden, [], vulns, now, agent) == {}
    # копия 1.31.8 в диапазоне только первой (<1.31.9): она и выдается, с пояснением; версия копии неизвестна - обе
    agent["nginx"].append(("1.31.8", "image nginx:1.31.8-alpine on srv"))
    hits = services.match(hidden, [], vulns, now, agent)[0]
    assert set(hits) == {f"?{OLD_1}"}
    assert "image nginx:1.31.8-alpine on srv" in hits[f"?{OLD_1}"].note
    f = services.finding(hidden[0], hits[f"?{OLD_1}"], services._vuln(vulns[1]), "medium", likely=True)
    assert "on the server of the site: image nginx:1.31.8-alpine on srv - in the affected range" in f["evidence"]
    unknown = {"nginx": [("1.31.9", "a"), ("", "image nginx@sha256:00 on srv")]}
    assert set(services.match(hidden, [], vulns, now, unknown)[0]) == {f"?{OLD_1}", f"?{OLD_2}"}


def test_upstream_versions_and_image_names():
    assert services.upstream("1.31.9-1~trixie") == "1.31.9"
    assert services.upstream("1:9.2p1-2+deb12u3") == "9.2p1"
    assert services.upstream("1.31.6-alpine") == "1.31.6"
    assert services.upstream("v2.4.62") == "2.4.62"
    assert services.upstream("latest") == "" and services.upstream("alpine") == ""
    assert services._image_repo("nginx:1.31.9@sha256:08f3") == ("nginx", "1.31.9")
    assert services._image_repo("registry.example.invalid:5000/lib/nginx:1.31.6-alpine") == ("nginx", "1.31.6-alpine")
    assert services._image_repo("nginx@sha256:90b6") == ("nginx", "")
    assert services._image_repo("registry.example.invalid:5000/mesh/web") == ("web", "")


async def test_agent_versions_from_packages_images_and_sbom(app, admin, factory, monkeypatch):
    site = await make_asset(admin, "site", "https://agent.example.invalid", "agent-site")
    host = await make_asset(admin, "host", "192.0.2.80", "agent-host")
    other = await make_asset(admin, "site", "https://alone.example.invalid", "alone-site")
    now = utcnow()
    sbom = gzip.compress(json.dumps({"components": [{"name": "libc6", "version": "2.41-12"},
                                                    {"name": "nginx", "version": "1.31.8-1~trixie"}]}).encode())
    async with factory() as db:
        old = HostSnapshot(asset_id=host["id"], mode="agent", collected_at=now - timedelta(days=1), report={})
        snap = HostSnapshot(asset_id=host["id"], mode="agent", collected_at=now, report={})
        db.add_all([old, snap])
        await db.flush()
        db.add_all([
            HostPackage(asset_id=host["id"], snapshot_id=old.id, origin="os", type="deb", name="nginx",
                        version="1.20.0-1"),
            HostPackage(asset_id=host["id"], snapshot_id=snap.id, origin="os", type="deb", name="nginx",
                        version="1.31.9-1~trixie"),
            HostPackage(asset_id=host["id"], snapshot_id=snap.id, origin="sbom", type="go-module", name="nginx",
                        version="0.1.0"),
            ImageSbom(asset_id=host["id"], snapshot_id=snap.id, image_id="sha256:1", image="nginx:1.31.9@sha256:aa",
                      containers=["web"]),
            ImageSbom(asset_id=host["id"], snapshot_id=snap.id, image_id="sha256:2", image="nginx@sha256:bb",
                      containers=["link"], sbom=sbom),
            ImageSbom(asset_id=host["id"], snapshot_id=snap.id, image_id="sha256:3", image="redis:8.10.2",
                      containers=["cache"]),
        ])
        await db.commit()

    async def fake_load(db):
        return site_links.Links(by_site={site["id"]: [site_links.Link(site["id"], host["id"])]},
                                names={host["id"]: ("agent-host", "192.0.2.80")})

    monkeypatch.setattr(site_links, "load", fake_load)
    from app.models import Asset
    async with factory() as db:
        got = await services.agent_versions(db, await db.get(Asset, site["id"]), {"nginx"})
        assert sorted(got["nginx"]) == [
            ("1.31.8", "image nginx@sha256:bb (nginx 1.31.8) on agent-host"),
            ("1.31.9", "image nginx:1.31.9@sha256:aa on agent-host"),
            ("1.31.9", "package nginx 1.31.9-1~trixie on agent-host")]
        assert await services.agent_versions(db, await db.get(Asset, other["id"]), {"nginx"}) == {}
        assert await services.agent_versions(db, await db.get(Asset, host["id"]), {"nginx"}) == {}



async def test_agent_versions_last_received_snapshot(app, admin, factory, monkeypatch):
    """Регрессия: последний снимок брался по collected_at, свежесть - тоже по нему. Время сбора присылает агент:
    с отстающими на неделю часами свежий снимок считался старым, а прежний снимок - последним."""
    site = await make_asset(admin, "site", "https://lag.example.invalid", "lag-site")
    host = await make_asset(admin, "host", "192.0.2.81", "lag-host")
    now = utcnow()
    async with factory() as db:
        old = HostSnapshot(asset_id=host["id"], mode="agent", collected_at=now - timedelta(days=1), report={},
                           received_at=now - timedelta(days=1))
        db.add(old)
        await db.flush()
        lag = HostSnapshot(asset_id=host["id"], mode="agent", collected_at=now - timedelta(days=9), report={})
        db.add(lag)
        await db.flush()
        db.add_all([HostPackage(asset_id=host["id"], snapshot_id=old.id, origin="os", type="deb", name="nginx",
                                version="1.20.0-1"),
                    HostPackage(asset_id=host["id"], snapshot_id=lag.id, origin="os", type="deb", name="nginx",
                                version="1.31.9-1~trixie")])
        await db.commit()

    async def fake_load(db):
        return site_links.Links(by_site={site["id"]: [site_links.Link(site["id"], host["id"])]},
                                names={host["id"]: ("lag-host", "192.0.2.81")})

    monkeypatch.setattr(site_links, "load", fake_load)
    from app.models import Asset
    async with factory() as db:
        got = await services.agent_versions(db, await db.get(Asset, site["id"]), {"nginx"})
        assert got == {"nginx": [("1.31.9", "package nginx 1.31.9-1~trixie on lag-host")]}


# ---------------------------------------------------------------- сайт за CDN

def _tls(ip: str, rule: str = "testssl.TLS1") -> dict:
    return {"source": "testssl", "rule_id": rule, "title": f"TLS: {rule}", "severity": "low",
            "location": f"{ip}:443", "evidence": "offered"}


def test_cdn_place_helpers():
    ports = cdn_place.cdn_ports({"hosts": [
        {"ip": "192.0.2.90", "open_ports": [{"port": 443, "cdn": "cloudflare"}, {"port": 80}]},
        {"ip": "2001:db8::5", "open_ports": [{"port": 8443, "cdn": "cloudflare"}]},
        {"ip": "not-an-ip", "open_ports": [{"port": 443, "cdn": "x"}]}]})
    assert ports == {("192.0.2.90", 443), ("2001:db8::5", 8443)}
    items = [_tls("192.0.2.90"), {**_tls("192.0.2.90"), "location": "192.0.2.90:80"},
             {**_tls("x"), "location": "[2001:db8::5]:8443"}, {"location": "https://site.example.invalid:443"}]
    assert cdn_place.relocate(items, ports, "site.example.invalid") == 2
    assert [i["location"] for i in items] == ["site.example.invalid:443", "192.0.2.90:80",
                                              "site.example.invalid:8443", "https://site.example.invalid:443"]
    moved = cdn_place.mover(ports, "site.example.invalid")
    assert moved("198.51.100.7:443") == "site.example.invalid:443"  # другой адрес того же набора
    assert moved("198.51.100.7:80") is None and moved("site.example.invalid:443") is None
    assert cdn_place.mover(ports, "") is None and cdn_place.mover(set(), "site.example.invalid") is None


async def test_cdn_address_change_does_not_close_tls_findings(app, admin, factory):
    """Cloudflare отдал другие адреса: находки TLS остаются той же строкой на имени сайта (не fixed + new).
    Старые находки на адресах CDN (до исправления) переезжают, вторая копия закрывается с пояснением."""
    a = await make_asset(admin, "site", "https://admin.example.invalid", "behind-cf")
    name = "admin.example.invalid:443"
    # до исправления находки лежали на адресах CDN: имитируем строки прошлых сканов
    async with factory() as db:
        for ip in ("198.51.100.1", "198.51.100.2"):
            db.add(Finding(asset_id=a["id"], fingerprint=fingerprint("testssl", "testssl.TLS1", f"{ip}:443"),
                           source="testssl", rule_id="testssl.TLS1", title="TLS: testssl.TLS1", severity="low",
                           location=f"{ip}:443", status="open"))
        await db.commit()

    def hosts(*ips):
        return [{"ip": ip, "open_ports": [{"port": 443, "scheme": "https", "cdn": "cloudflare"}]} for ip in ips]

    await _scan(app, factory, a["id"], hosts("198.51.100.3", "198.51.100.4"),
                [_tls("198.51.100.3"), _tls("198.51.100.4")])
    async with factory() as db:
        rows = (await db.scalars(select(Finding).where(Finding.asset_id == a["id"]).order_by(Finding.id))).all()
        assert [(f.location, f.status) for f in rows] == [(name, "open"), ("198.51.100.2:443", "fixed")]
        kept = rows[0]
        events = {e.kind: e.note for e in (await db.scalars(select(FindingEvent).where(
            FindingEvent.finding_id.in_([f.id for f in rows])))).all()}
        assert events["moved"] == f"198.51.100.1:443 -> {name}"
        assert events["fixed"] == f"merged: the same finding is now at {name}"
        first_seen = kept.first_seen_at

    # следующий скан - снова другие адреса набора: та же строка, ничего не закрылось и не открылось
    job = await _scan(app, factory, a["id"], hosts("198.51.100.5"), [_tls("198.51.100.5")])
    async with factory() as db:
        rows = (await db.scalars(select(Finding).where(Finding.asset_id == a["id"],
                                                       Finding.status == "open"))).all()
        assert [(f.id, f.location, f.first_seen_at) for f in rows] == [(kept.id, name, first_seen)]
        stats = (await db.get(Job, job)).result["findings_stats"]
        assert (stats["new"], stats["fixed"], stats["updated"]) == (0, 0, 1)

    # сервер (не сайт) - место по адресу, как раньше
    srv = await make_asset(admin, "host", "192.0.2.95", "plain-host")
    await _scan(app, factory, srv["id"], [{"ip": "192.0.2.95", "open_ports": [{"port": 443, "cdn": "cloudflare"}]}],
                [_tls("192.0.2.95")])
    async with factory() as db:
        assert (await db.scalar(select(Finding.location).where(Finding.asset_id == srv["id"]))) == "192.0.2.95:443"


def _nuclei(ip: str, path: str = "/.env", rule: str = "nuclei.generic-env") -> dict:
    return {"source": "nuclei", "rule_id": rule, "title": "Exposed .env", "severity": "high",
            "location": f"https://{ip}:443{path}", "evidence": "APP_KEY"}


def test_cdn_place_urls_and_unchecked():
    ports = {("198.51.100.3", 443), ("2001:db8::5", 8443)}
    host = "site.example.invalid"
    items = [_nuclei("198.51.100.3"), {**_nuclei("x"), "location": "https://[2001:db8::5]:8443/a?q"},
             {**_nuclei("x"), "location": "http://198.51.100.3:80/x"}, {**_nuclei("x"), "location": "https://198.51.100.3"}]
    assert cdn_place.relocate(items, ports, host) == 3
    assert [i["location"] for i in items] == [f"https://{host}:443/.env", f"https://{host}:8443/a?q",
                                              "http://198.51.100.3:80/x", f"https://{host}:443"]
    moved = cdn_place.mover(ports, host)
    assert moved("https://198.51.100.1:443/.env") == f"https://{host}:443/.env"
    assert moved("https://198.51.100.1:4430/.env") is None and moved(f"https://{host}:443/.env") is None
    held = (("nuclei", "https://198.51.100.3:443", ("nuclei.git-config",)),)
    every, by = cdn_place.unchecked_places(("198.51.100.3:443", "http://198.51.100.9:"), held, ports, host)
    assert every == ("198.51.100.3:443", "http://198.51.100.9:", f"{host}:443")
    assert by == (("nuclei", "https://198.51.100.3:443", ("nuclei.git-config",)),
                  ("nuclei", f"https://{host}:443", ("nuclei.git-config",)))
    assert cdn_place.unchecked_places(("a",), (), set(), host) == (("a",), ())


async def test_cdn_address_change_does_not_close_nuclei_findings(app, admin, factory):
    """Находки nuclei у сайта за CDN лежали на адресе цели (https://<anycast>:443/.env) и закрывались как исправленные
    при каждой смене адреса. Теперь место - имя сайта; старая строка переезжает. Шаблон, упавший на новом адресе CDN,
    держит свою находку и на имени сайта."""
    a = await make_asset(admin, "site", "https://admin.example.invalid", "behind-cf-nuclei")
    name = "https://admin.example.invalid:443"
    async with factory() as db:
        old = _nuclei("198.51.100.1")
        db.add(Finding(asset_id=a["id"], fingerprint=fingerprint("nuclei", old["rule_id"], old["location"]),
                       source="nuclei", rule_id=old["rule_id"], title=old["title"], severity="high",
                       location=old["location"], status="open"))
        await db.commit()

    def hosts(*ips):
        return [{"ip": ip, "open_ports": [{"port": 443, "scheme": "https", "cdn": "cloudflare"}]} for ip in ips]

    git = _nuclei("198.51.100.3", "/.git/config", "nuclei.git-config:config")
    await _scan(app, factory, a["id"], hosts("198.51.100.3"), [_nuclei("198.51.100.3"), git],
                coverage=("ports", "service", "http", "nuclei"))
    async with factory() as db:
        rows = (await db.scalars(select(Finding).where(Finding.asset_id == a["id"]).order_by(Finding.id))).all()
        assert [(f.location, f.status) for f in rows] == [(f"{name}/.env", "open"), (f"{name}/.git/config", "open")]
    # другой адрес набора, git-config упал там по сети: его находка на имени не закрывается, .env - та же строка
    await _scan(app, factory, a["id"], hosts("198.51.100.4"), [_nuclei("198.51.100.4")],
                coverage=("ports", "service", "http", "nuclei"),
                extra={"unchecked_by": {"all": [], "sources": [
                    {"source": "nuclei", "place": "https://198.51.100.4:443", "rules": ["nuclei.git-config"]}]}})
    async with factory() as db:
        rows = (await db.scalars(select(Finding).where(Finding.asset_id == a["id"]).order_by(Finding.id))).all()
        assert [(f.location, f.status) for f in rows] == [(f"{name}/.env", "open"), (f"{name}/.git/config", "open")]
    # следующий скан без сбоя и без находки - закрывается как обычно
    await _scan(app, factory, a["id"], hosts("198.51.100.5"), [_nuclei("198.51.100.5")],
                coverage=("ports", "service", "http", "nuclei"))
    async with factory() as db:
        status = await db.scalar(select(Finding.status).where(Finding.location == f"{name}/.git/config"))
        assert status == "fixed"


def test_location_port_and_port_scope():
    assert findings_mod.location_port("192.0.2.9:6379") == ("192.0.2.9", 6379)
    assert findings_mod.location_port("[2001:DB8::1]:443") == ("2001:db8::1", 443)
    assert findings_mod.location_port("https://Site.example.invalid/.env") == ("site.example.invalid", 443)
    assert findings_mod.location_port("http://192.0.2.9:8080/x?q") == ("192.0.2.9", 8080)
    assert findings_mod.location_port("example.invalid") is None and findings_mod.location_port("_dmarc.x") is None
    result = {"scanned_ports": [[1, 1024], 8080], "scanned_by_ip": {"192.0.2.9": [[1, 65535]], "bad": "x"}}
    unscanned = findings_mod.port_scope(result, ["192.0.2.9", "192.0.2.10"], ["site.example.invalid"])
    assert not unscanned("192.0.2.9:31337")  # этот адрес проверен целиком
    assert unscanned("192.0.2.10:31337") and not unscanned("192.0.2.10:8080")
    assert not unscanned("https://site.example.invalid:31337/")  # имя - порт проверен хоть на одном адресе
    assert not unscanned("https://mta-sts.example.invalid:8443/x")  # чужой хост к скану портов не относится
    assert not unscanned("example.invalid")
    assert findings_mod.port_scope({"profile": "passive"}, [], []) is None


async def test_standard_scan_after_deep_keeps_high_port_findings(app, admin, factory):
    """Глубокий скан нашел службу на порту 31337, следующий стандартный этот порт не проверял: ее находки не
    закрываются как исправленные (раньше закрывались и открывались снова на следующем глубоком)."""
    a = await make_asset(admin, "host", "192.0.2.96", "deep-then-standard")
    svc = {"source": "service", "rule_id": "service.redis_noauth", "title": "Redis without password",
           "severity": "high", "location": "192.0.2.96:31337"}
    async with factory() as db:
        db.add(Finding(asset_id=a["id"], fingerprint=fingerprint("service", svc["rule_id"], svc["location"]),
                       source="service", rule_id=svc["rule_id"], title=svc["title"], severity="high",
                       location=svc["location"], status="open"))
        await db.commit()
    await _scan(app, factory, a["id"], [{"ip": "192.0.2.96", "open_ports": []}], [])
    async with factory() as db:
        assert await db.scalar(select(Finding.status).where(Finding.asset_id == a["id"])) == "open"
    # порт проверен (глубокий скан) и службы нет - закрывается
    await _scan(app, factory, a["id"], [{"ip": "192.0.2.96", "open_ports": []}], [],
                extra={"scanned_ports": [[1, 65535]]})
    async with factory() as db:
        assert await db.scalar(select(Finding.status).where(Finding.asset_id == a["id"])) == "fixed"


async def test_cdn_site_service_findings_follow_name(app, admin, factory, monkeypatch):
    """svc у сайта за CDN: место - имя сайта, смена адреса набора не закрывает находку; скрытая версия
    на новом адресе берется из прошлого скана по продукту."""
    now = utcnow()
    async with factory() as db:
        db.add_all(_vulns(now))
        await db.commit()
    a = await make_asset(admin, "site", "https://web3.example.invalid", "web3")
    monkeypatch.setattr(services, "run_grype", _grype_for_nginx([]))
    name = "web3.example.invalid:443"
    await _scan(app, factory, a["id"], [{"ip": ip, "open_ports": [_svc("1.31.9", "cloudflare")]}
                                        for ip in ("198.51.100.1", "198.51.100.2")])
    assert await services.tick(factory) == 1
    assert set(await _svc_rows(factory, a["id"])) == {(f"svc.{REAL}", name), (f"svc.{GRYPE_CVE}", name)}
    await _scan(app, factory, a["id"], [{"ip": ip, "open_ports": [_svc("", "cloudflare")]}
                                        for ip in ("198.51.100.3", "198.51.100.4")])
    assert await services.tick(factory) == 1
    rows = await _svc_rows(factory, a["id"])
    assert {k: f.status for k, f in rows.items()} == {(f"svc.{REAL}", name): "open",
                                                       (f"svc.{GRYPE_CVE}", name): "open"}
