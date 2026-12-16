"""Службы внешнего скана против CVE (app/match/services.py): диапазоны CNA, CPE, очередь matcher,
KEV -> P1, скрытая версия -> «вероятно затронут» на разбор, закрытие после обновления."""

from datetime import timedelta

import pytest
from sqlalchemy import select, update

from app import guides
from app.feeds import store
from app.match import engines, services
from app.match.osv_engine import Match
from app.models import Finding, Job, Vuln
from app.sessions import utcnow

from .conftest import add_rule, make_asset, scanner_client

NGINX_F5 = ["1.31.0 .. <1.31.9", "1.30.0 .. <1.30.7", "1.9.5 .. <*"]
PUPPET_CORE = ["8.0.0 .. <8.22.3", "9.0.0 .. <9.1.4", "8.22.3 (unaffected)", "9.1.4 (unaffected)"]


@pytest.mark.parametrize(("entries", "version", "expect"), [
    (NGINX_F5, "1.18.0", (True, "1.30.7")),  # старая ветка без исправления
    (NGINX_F5, "1.30.6", (True, "1.30.7")),
    (NGINX_F5, "1.30.7", (False, "")),  # исправление своей ветки стоит
    (NGINX_F5, "1.31.9", (False, "")),
    (NGINX_F5, "1.32.0", (False, "")),  # новее всех исправлений
    (NGINX_F5, "1.9.4", (False, "")),
    (PUPPET_CORE, "8.10.0", (True, "8.22.3")),
    (PUPPET_CORE, "8.22.3", (False, "")),
    (PUPPET_CORE, "7.30.0", (False, "")),
    (["1.0.0 .. <=1.2.0"], "1.2.0", (True, "")),
    (["1.0.0 .. <=1.2.0"], "1.2.1", (False, "")),
    (["2.4.41"], "2.4.41", (True, "")),
    (["2.4.41"], "2.4.42", (False, "")),
    (["R33 .. <*", "37.0.0 .. <37.0.8.1"], "1.18.0", (False, "")),  # NGINX Plus - не наша нумерация
    (["0 .. <0.0.20rc4"], "1.18.0", (False, "")),
])
def test_cna_ranges(entries, version, expect):
    assert services.cna_hit(entries, version) == expect


def test_cpe_and_sbom():
    assert services.cpe("openbsd", "openssh", "8.2p1") == "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"
    assert services.cpe("proftpd", "proftpd", "1.3.5e") == "cpe:2.3:a:proftpd:proftpd:1.3.5:e:*:*:*:*:*:*"
    assert services.cpe("f5", "nginx", "1.18.0") == "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
    svcs = [services.Service("192.0.2.1", "nginx", "1.18.0", "nginx", ports=[80]),
            services.Service("192.0.2.1", "nginx", "1.18.0", "nginx", ports=[8080]),
            services.Service("192.0.2.1", "nginx", "", "nginx", ports=[443]),
            services.Service("192.0.2.1", "unknownthing", "1.0.0", "x", ports=[9999])]
    import json
    doc = json.loads(services.sbom(svcs))
    # один продукт с версией - компонент на каждую пару CPE каталога; без версии и вне каталога - нет
    assert [(c["name"], c["version"], c["cpe"].split(":")[3]) for c in doc["components"]] == \
        [("nginx", "1.18.0", "f5"), ("nginx", "1.18.0", "nginx")]
    assert services.sbom(svcs[2:]) is None


def _gm(cve: str, constraint: str, fix: list[str]) -> dict:
    return {"vulnerability": {"id": cve, "severity": "High", "fix": {"versions": fix, "state": "fixed"}},
            "artifact": {"name": "redis", "version": "7.2.17", "type": "UnknownPackage"},
            "matchDetails": [{"type": "cpe-match", "found": {"versionConstraint": constraint}}]}


def test_grype_all_versions_matches_are_dropped():
    doc = {"matches": [
        _gm("CVE-2022-0543", "none (unknown)", []),  # Lua в пакете Debian: «все версии» по CPE
        _gm("CVE-2099-2001", ">= 2.0 (unknown)", []),
        _gm("CVE-2025-46686", "<= 8.0.3 (unknown)", []),
        _gm("CVE-2099-2002", "< 6.2.20||>= 7, < 7.2.18 (unknown)", ["6.2.20", "7.2.18"]),
        _gm("CVE-2099-2003", "< 6.2.7||= 7.0-rc1 (unknown)", []),
    ]}
    got = {m.vuln_id: m.fix for m in services.parse_grype(doc)}
    assert got == {"CVE-2025-46686": "", "CVE-2099-2002": "7.2.18", "CVE-2099-2003": ""}


def test_inventory_validates_scanner_data():
    result = {"hosts": [{"ip": "192.0.2.1", "open_ports": [
        {"port": 80, "svc": {"product": "nginx", "version": "1.18.0", "name": "nginx"}},
        {"port": 81, "svc": {"product": "nginx", "version": "1.18.0", "name": "nginx"}},
        {"port": 82, "svc": {"product": "Nginx;DROP", "version": "1"}},
        {"port": 83, "svc": {"product": "php", "version": "7.4.3 <script>"}},
        {"port": "x", "svc": {"product": "nginx"}},
        {"port": 84},
    ]}]}
    inv = services.inventory(result)
    assert [(s.product, s.version, s.ports) for s in inv] == [("nginx", "1.18.0", [80, 81]), ("php", "", [83])]
    assert inv[0].location == "192.0.2.1:80"


def test_puppet_version_is_puppet_core_not_puppet_server():
    """X-Puppet-Version - версия Puppet (Puppet.version), а не puppetserver: сверяется с CVE Puppet,
    Puppet Core и puppet-agent (CPE puppet:puppet, puppet:puppet_agent), но не Puppet Server и не
    Puppet Enterprise. Старый инвентарь (puppetserver с версией из заголовка) читается так же."""
    now = utcnow()
    header = {"product": "puppet", "name": "Puppet Server, Puppet", "version": "8.10.0", "confidence": "high",
              "how": "header:x-puppet-version", "evidence": "x-puppet-version: 8.10.0"}
    result = {"hosts": [
        {"ip": "192.0.2.20", "open_ports": [{"port": 8140, "service": "https", "scheme": "https", "svc": header}]},
        # скан до версии правил 2: та же версия из заголовка, но под именем puppetserver
        {"ip": "192.0.2.21", "open_ports": [{"port": 8140, "service": "https", "scheme": "https", "svc": {
            **header, "product": "puppetserver", "name": "Puppet Server", "version": "6.9.1"}}]},
        # только сертификат Puppet CA: Puppet Server без версии
        {"ip": "192.0.2.22", "open_ports": [{"port": 8140, "service": "https", "scheme": "https", "svc": {
            "product": "puppetserver", "name": "Puppet Server", "version": "", "confidence": "medium",
            "how": "tls", "evidence": "certificate issuer: Puppet CA: puppet.example.invalid"}}]},
    ]}
    inv = services.inventory(result)
    assert [(s.ip, s.product, s.version, f"{s.name} {s.version}".strip()) for s in inv] == [
        ("192.0.2.20", "puppet", "8.10.0", "Puppet Server, Puppet 8.10.0"),
        ("192.0.2.21", "puppet", "6.9.1", "Puppet Server, Puppet 6.9.1"),
        ("192.0.2.22", "puppetserver", "", "Puppet Server")]
    import json
    cpes = [c["cpe"] for c in json.loads(services.sbom(inv))["components"]]
    assert [c.split(":")[3:6] for c in cpes] == [["puppet", "puppet", "8.10.0"], ["puppet", "puppet_agent", "8.10.0"],
                                                 ["puppet", "puppet", "6.9.1"], ["puppet", "puppet_agent", "6.9.1"]]
    assert cpes[0] == "cpe:2.3:a:puppet:puppet:8.10.0:*:*:*:*:*:*:*"
    assert not any("puppet_server" in c for c in cpes)

    def cve(n: int, product: str, versions: list[str], **kw) -> Vuln:
        return Vuln(id=f"CVE-2099-30{n:02}", title=f"{product} bug", severity="critical", cvss_score=9.8,
                    published=now - timedelta(days=10), state="PUBLISHED",
                    affected=[{"vendor": "Perforce", "product": product, "versions": versions}], **kw)

    core = cve(1, "Puppet Core", PUPPET_CORE)
    agent = cve(2, "puppet-agent", ["0.0.0 .. <8.11.0"])
    enterprise = cve(3, "Puppet Enterprise", ["2023.8.0 .. <2023.8.13", "2025.0.0 .. <2025.12.1",
                                              "2023.8.13 (unaffected)"], kev=True)
    # CVE Puppet Server с диапазоном, в который номер Puppet попал бы, - не по версии Puppet
    server = cve(4, "Puppet Server", ["8.0.0 .. <8.22.3"], kev=True)
    grype = _grype(("puppet", "8.10.0", "CVE-2099-3005", "8.22.2"))
    hits = services.match(inv, grype, [core, agent, enterprise, server], now)
    assert {i: sorted(h) for i, h in hits.items()} == {
        0: ["CVE-2099-3001", "CVE-2099-3002", "CVE-2099-3005"],  # Puppet Core, puppet-agent (CNA), Grype
        1: ["CVE-2099-3002"],  # старый инвентарь: 6.9.1 - версия Puppet, Puppet Server 8.x тут ни при чем
        # версия Puppet Server скрыта: свежая KEV Puppet Server - «вероятно затронут» (на разбор)
        2: ["?CVE-2099-3004"]}
    f = services.finding(inv[0], hits[0]["CVE-2099-3001"], services._vuln(core), "medium")
    assert (f["package"], f["package_version"], f["fix_version"]) == ("Puppet Server, Puppet", "8.10.0", "8.22.3")
    assert f["title"] == "CVE-2099-3001 in Puppet Server, Puppet 8.10.0"
    assert f["remediation"] == "Upgrade Puppet (the puppet-agent package Puppet Server runs on) to 8.22.3 or later."
    assert f["evidence"].startswith("Puppet Server, Puppet 8.10.0 on 192.0.2.20 port 8140; "
                                    "detected by x-puppet-version")
    assert services.cna_hit(PUPPET_CORE, "6.9.1") == (False, "")


def test_rule_keys_and_texts():
    assert guides.rule_key("svc.CVE-2099-0001") == "svc.update"
    assert guides.rule_key("svc.likely.CVE-2099-0001") == "svc.likely"
    assert guides.rule_key("exposure.mgmt_service.puppetserver") == "exposure.mgmt_service"
    assert guides.rule_key("http.version_disclosure.x-puppet-version") == "http.version_disclosure.server"
    for key in ("svc.update", "svc.likely", "exposure.mgmt_service", "http.csp_missing", "http.csp_report_only",
                "tls.no_tls13", "tls.cert_internal_names"):
        assert guides.text(key, "ru") and guides.text(key, "en")
    assert guides.text("tls.cert_expiring", "ru")[0] == "Сертификат TLS скоро истечет"


def test_hidden_nginx_by_error_pages_is_likely_affected_with_http2():
    """nginx без Server, узнан по страницам ошибок (medium), HTTP/2 в ALPN, свежая критичная CVE про HTTP/2:
    «вероятно затронут» с пометкой про HTTP/2. По одному ETag (low) - нет."""
    now = utcnow()
    svc = {"product": "nginx", "name": "nginx", "version": "", "how": "error_pages",
           "evidence": "long URI -> 414: nginx error page without footer; no Host -> 400: nginx error page "
                       "without footer"}
    result = {"hosts": [{"ip": "192.0.2.10", "open_ports": [
        {"port": 80, "service": "http", "scheme": "http", "svc": {**svc, "confidence": "medium"}},
        {"port": 443, "service": "https", "scheme": "https", "alpn": "h2", "svc": {**svc, "confidence": "medium"}},
    ]}, {"ip": "192.0.2.11", "open_ports": [
        # один ETag - low, а на втором порту того же адреса - medium: у службы лучшая уверенность
        {"port": 8443, "service": "https", "scheme": "https",
         "svc": {**svc, "confidence": "low", "how": "etag", "evidence": 'etag "6afdce95-5fd" (nginx format)'}},
    ]}, {"ip": "192.0.2.12", "open_ports": [
        {"port": 443, "service": "https", "scheme": "https",
         "svc": {**svc, "confidence": "low", "how": "etag", "evidence": 'etag "6afdce95-5fd" (nginx format)'}},
    ]}]}
    result["hosts"][1]["open_ports"].append({"port": 9443, "service": "https", "scheme": "https",
                                             "svc": {**svc, "confidence": "medium"}})
    inv = services.inventory(result)
    assert [(s.ip, s.confidence, s.ports, s.tls, s.h2) for s in inv] == [
        ("192.0.2.10", "medium", [80, 443], True, True), ("192.0.2.11", "medium", [8443, 9443], True, False),
        ("192.0.2.12", "low", [443], True, False)]
    h2 = Vuln(id="CVE-2099-1101", title="NGINX HTTP/2 vulnerability", severity="critical", cvss_score=9.2,
              description="When NGINX is configured to use HTTP/2, undisclosed requests can execute code.",
              published=now - timedelta(days=5), kev=False, state="PUBLISHED",
              affected=[{"vendor": "F5", "product": "NGINX Open Source", "versions": NGINX_F5}])
    plain = Vuln(id="CVE-2099-1102", title="NGINX resolver bug", severity="critical", cvss_score=9.8,
                 description="Off-by-one in the resolver.", published=now - timedelta(days=5), state="PUBLISHED",
                 affected=[{"vendor": "F5", "product": "NGINX Open Source", "versions": NGINX_F5}])
    hits = services.match(inv, [], [h2, plain], now)
    assert set(hits) == {0, 1} and set(hits[0]) == {"?CVE-2099-1101", "?CVE-2099-1102"}
    f = services.finding(inv[0], hits[0]["?CVE-2099-1101"], services._vuln(h2), "medium", likely=True)
    assert f["rule_id"] == "svc.likely.CVE-2099-1101" and f["needs_review"] and f["location"] == "192.0.2.10:80"
    assert "version hidden" in f["title"] and "nginx error page without footer" in f["evidence"]
    assert "the CVE needs HTTP/2: the server offers HTTP/2 (ALPN h2)" in f["evidence"]
    f = services.finding(inv[0], hits[0]["?CVE-2099-1102"], services._vuln(plain), "medium", likely=True)
    assert "HTTP/2" not in f["evidence"]
    # TLS без h2 - так и сказано
    no_h2 = services.Service(ip="192.0.2.11", product="nginx", version="", name="nginx", confidence="medium",
                             ports=[443], tls=True)
    assert "not offered over TLS" in services.http2_note(no_h2, services._vuln(h2))
    behind = services.inventory({"hosts": [{"ip": "192.0.2.13", "open_ports": [
        {"port": 443, "scheme": "https", "alpn": "h2", "cdn": "cloudflare", "svc": {**svc, "confidence": "medium"}}]}]})
    assert "behind a CDN (cloudflare)" in services.http2_note(behind[0], services._vuln(h2))


def _port(port: int, product: str, version: str, **extra) -> dict:
    return {"port": port, "service": "http",
            "svc": {"product": product, "name": product, "version": version, "confidence": "high",
                    "evidence": f"server: {product}/{version}", **extra}}


async def _external(app, admin, asset_id: int, ports: list[dict], ip: str = "10.20.30.121") -> int:
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 201, r.text
    return await _finish(app, ports, ip)


async def _finish(app, ports: list[dict], ip: str = "10.20.30.121") -> int:
    """Сканер берет внешний скан из очереди и сдает результат со службами."""
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", json={
            "runner": "s1", "status": "succeeded",
            "result": {"profile": "standard", "findings": [], "coverage": ["ports", "service", "http"],
                       "scanned_ports": [[1, 1024], 8080, 8140], "summary": {"open_ports": len(ports)},
                       "hosts": [{"ip": ip, "open_ports": ports}]},
        })
        assert r.json() == {"accepted": True}
    return spec["id"]


def _grype(*pairs: tuple[str, str, str, str]) -> list[Match]:
    return [Match(engine="grype", vuln_id=cve, pkg_key=f"UnknownPackage:{name}@{ver}", name=name, version=ver,
                  type="UnknownPackage", fix=fix, severity="high", cvss=7.5)
            for name, ver, cve, fix in pairs]


async def test_service_cves_end_to_end(app, admin, factory, monkeypatch):
    now = utcnow()
    async with factory() as db:
        db.add_all([
            # свежая CVE nginx по записи CNA (NVD еще не разобрал, Grype ее не знает)
            Vuln(id="CVE-2099-1001", title="nginx HTTP/2 RCE", severity="critical", cvss_score=9.2,
                 published=now - timedelta(days=13),
                 affected=[{"vendor": "F5", "product": "NGINX Open Source", "versions": NGINX_F5},
                           {"vendor": "F5", "product": "NGINX Plus", "versions": ["R33 .. <*"]}]),
            # KEV по Puppet Core
            Vuln(id="CVE-2099-1002", title="Puppet deserialization", severity="high", cvss_score=8.8, kev=True,
                 published=now - timedelta(days=28),
                 affected=[{"vendor": "Perforce", "product": "Puppet Core", "versions": PUPPET_CORE}]),
            # Puppet Enterprise - своя нумерация (2023.8.x), Puppet Server - не версия из X-Puppet-Version
            Vuln(id="CVE-2099-1006", title="PE bug", severity="critical", cvss_score=9.9, kev=True,
                 published=now - timedelta(days=20),
                 affected=[{"vendor": "Perforce", "product": "Puppet Enterprise",
                            "versions": ["2023.8.0 .. <2023.8.13", "2023.8.13 (unaffected)"]},
                           {"vendor": "Perforce", "product": "Puppet Server", "versions": ["8.0.0 .. <8.22.3"]}]),
            Vuln(id="CVE-2099-1003", title="old nginx bug", severity="medium", cvss_score=5.3,
                 published=now - timedelta(days=900), affected=[]),
            # старая критичная CVE: для скрытой версии слишком старая
            Vuln(id="CVE-2099-1004", title="old critical", severity="critical", cvss_score=9.8,
                 published=now - timedelta(days=400),
                 affected=[{"vendor": "F5", "product": "NGINX Open Source", "versions": ["1.0.0 .. <*"]}]),
        ])
        await db.commit()
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.121", "server-2")
    calls = []

    async def fake_grype(doc: bytes):
        calls.append(doc)
        return _grype(("nginx", "1.18.0", "CVE-2099-1003", "1.20.1"), ("openssh", "8.2p1", "CVE-2099-1005", "9.0"))

    monkeypatch.setattr(services, "run_grype", fake_grype)
    job_id = await _external(app, admin, a["id"], [
        _port(8080, "nginx", "1.18.0"),
        _port(443, "nginx", ""),
        {**_port(8140, "puppet", "8.10.0"), "service": "https"},
        {**_port(22, "openssh", "8.2p1", distro="ubuntu"), "service": "ssh"},
        _port(9999, "nginx", "", confidence="low"),
    ])
    async with factory() as db:
        assert (await db.get(Job, job_id)).svc_match == "queued"
    assert await services.tick(factory) == 1
    assert len(calls) == 1
    async with factory() as db:
        job = await db.get(Job, job_id)
        assert job.svc_match == "done"
        assert job.result["svc_match"]["engines"] == ["cna", "grype"]
        rows = {(f.rule_id, f.location): f for f in (await db.scalars(
            select(Finding).where(Finding.source == "svc"))).all()}
    assert set(rows) == {
        ("svc.CVE-2099-1003", "10.20.30.121:8080"),  # Grype по CPE
        ("svc.CVE-2099-1001", "10.20.30.121:8080"),  # CNA: 1.18 - ветка без исправления
        ("svc.likely.CVE-2099-1001", "10.20.30.121:443"),  # версия скрыта, свежая критичная
        ("svc.CVE-2099-1002", "10.20.30.121:8140"),  # KEV
        ("svc.CVE-2099-1005", "10.20.30.121:22"),
    }
    grype_hit = rows[("svc.CVE-2099-1003", "10.20.30.121:8080")]
    assert grype_hit.fix_version == "1.20.1" and not grype_hit.needs_review and grype_hit.engines == ["grype"]
    assert grype_hit.package == "nginx" and grype_hit.package_version == "1.18.0" and grype_hit.exposed
    cna = rows[("svc.CVE-2099-1001", "10.20.30.121:8080")]
    assert cna.needs_review and cna.fix_version == "1.30.7" and cna.severity == "critical"
    likely = rows[("svc.likely.CVE-2099-1001", "10.20.30.121:443")]
    assert likely.needs_review and likely.severity == "medium" and likely.priority == "P3"
    assert "version hidden" in likely.title
    kev = rows[("svc.CVE-2099-1002", "10.20.30.121:8140")]
    assert kev.priority == "P1" and kev.severity == "critical" and kev.due_at is not None
    assert "KEV" in kev.evidence and kev.fix_version == "8.22.3"
    ssh = rows[("svc.CVE-2099-1005", "10.20.30.121:22")]
    assert ssh.needs_review and "backported" in ssh.evidence

    # обновили nginx до версии с исправлением: прежние совпадения на 8080 закрываются
    monkeypatch.setattr(services, "run_grype", lambda doc: _async([]))
    job_id = await _external(app, admin, a["id"], [
        _port(8080, "nginx", "1.30.7"),
        {**_port(8140, "puppet", "8.10.0"), "service": "https"},
    ])
    assert await services.tick(factory) == 1
    async with factory() as db:
        status = {(f.rule_id, f.location): f.status for f in (await db.scalars(
            select(Finding).where(Finding.source == "svc"))).all()}
    assert status[("svc.CVE-2099-1003", "10.20.30.121:8080")] == "fixed"
    assert status[("svc.CVE-2099-1001", "10.20.30.121:8080")] == "fixed"
    assert status[("svc.CVE-2099-1002", "10.20.30.121:8140")] == "open"

    # Grype упал: покрытия нет, открытые находки не закрываются
    async def broken(doc):
        from app.match.engines import EngineError
        raise EngineError("no grype db")

    monkeypatch.setattr(services, "run_grype", broken)
    job_id = await _external(app, admin, a["id"], [_port(8080, "nginx", "1.18.0")])
    await services.tick(factory)
    async with factory() as db:
        job = await db.get(Job, job_id)
        assert job.svc_match == "failed" and job.result["svc_match"]["error"] == "no grype db"
        kev = await db.scalar(select(Finding).where(Finding.rule_id == "svc.CVE-2099-1002"))
        assert kev.status == "open"


async def _async(value):
    return value


async def test_scan_without_service_coverage_is_not_queued(app, admin, factory):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.121", "server-2")
    r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "passive"})
    assert r.status_code == 201, r.text
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        await s.post(f"/internal/jobs/{spec['id']}/finish", json={
            "runner": "s1", "status": "succeeded",
            "result": {"profile": "passive", "findings": [], "coverage": ["dns"], "hosts": []}})
    async with factory() as db:
        assert (await db.get(Job, spec["id"])).svc_match == ""
    assert await services.tick(factory) == 0


# ---------------------------------------------------------------- ретро-сопоставление и повтор зависших

NGINX_OLD = "CVE-2099-2001"


async def _svc_findings(factory) -> dict[str, Finding]:
    async with factory() as db:
        return {f.rule_id: f for f in (await db.scalars(select(Finding).where(Finding.source == "svc"))).all()}


async def _matched_nginx(app, admin, factory, monkeypatch, ip: str) -> tuple[int, int, list]:
    """Объект в 192.0.2.0/24 с nginx 1.18.0 на 8080, скан сопоставлен: Grype нашел старую CVE не из KEV."""
    async with factory() as db:
        db.add(Vuln(id=NGINX_OLD, title="nginx bug", severity="high", cvss_score=7.5,
                    published=utcnow() - timedelta(days=400), affected=[]))
        await db.commit()
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", ip, "srv-svc")
    calls: list = []

    async def fake_grype(doc: bytes):
        calls.append(doc)
        return _grype(("nginx", "1.18.0", NGINX_OLD, "1.20.1"))

    monkeypatch.setattr(services, "run_grype", fake_grype)
    job_id = await _external(app, admin, a["id"], [_port(8080, "nginx", "1.18.0")], ip=ip)
    assert await services.tick(factory) == 1
    return a["id"], job_id, calls


async def _kev(factory, cve: str) -> None:
    """feeds: CVE вошла в каталог KEV (меняет vulns_generation)."""
    async with factory() as db:
        await store.set_kev(db, [{"id": cve, "kev_added": utcnow(), "kev_due": None, "kev_ransomware": False,
                                  "kev_name": "nginx"}])
        await db.commit()


async def test_retro_match_after_kev_and_cna_without_new_scan(app, admin, factory, monkeypatch):
    """CVE из прошлого скана вошла в KEV - находка P1 без нового скана и без перезапуска Grype; свежая
    запись CNA - новая находка; новая база Grype - Grype перезапускается. Метка та же - повтора нет."""
    _, job_id, calls = await _matched_nginx(app, admin, factory, monkeypatch, "192.0.2.21")
    before = (await _svc_findings(factory))[f"svc.{NGINX_OLD}"]
    assert before.priority != "P1" and before.status == "open"
    state: dict = {}
    assert await services.tick(factory, state) == 0  # метка не менялась
    assert state["idle"][0].startswith("rules=")

    await _kev(factory, NGINX_OLD)
    assert await services.tick(factory, state) == 1
    assert len(calls) == 1  # база Grype та же: результат из кэша
    f = (await _svc_findings(factory))[f"svc.{NGINX_OLD}"]
    assert f.id == before.id and f.priority == "P1" and f.severity == "critical" and f.status == "open"
    assert "KEV" in f.evidence
    async with factory() as db:
        job = await db.get(Job, job_id)
        assert job.svc_match == "done" and job.svc_attempts == 0
        assert job.result["svc_match"]["retro"] and job.result["svc_match"]["grype_cached"]
        assert "vulns=" in job.svc_inputs and job.svc_cache["matches"][0]["vuln_id"] == NGINX_OLD
    assert await services.tick(factory, state) == 0

    # свежая CVE nginx по записи CNA (NVD еще не разобрал): feeds меняет cve_generation
    async with factory() as db:
        db.add(Vuln(id="CVE-2099-2002", title="nginx fresh", severity="critical", cvss_score=9.1,
                    published=utcnow() - timedelta(days=3),
                    affected=[{"vendor": "F5", "product": "NGINX Open Source", "versions": NGINX_F5}]))
        await store.bump_generation(db, store.CVE_GENERATION)
        await db.commit()
    assert await services.tick(factory) == 1
    assert len(calls) == 1
    rows = await _svc_findings(factory)
    assert rows["svc.CVE-2099-2002"].needs_review and rows[f"svc.{NGINX_OLD}"].status == "open"

    # новая база Grype: Grype идет заново
    monkeypatch.setattr(engines, "db_version", lambda engine: "v6-2099-01-01" if engine == "grype" else "")
    assert await services.tick(factory) == 1
    assert len(calls) == 2
    async with factory() as db:
        job = await db.get(Job, job_id)
        assert not job.result["svc_match"]["grype_cached"] and job.svc_cache["db"] == "v6-2099-01-01"
    assert await services.tick(factory) == 0


async def test_retro_skips_asset_with_scan_in_queue(app, admin, factory, monkeypatch):
    """Новый внешний скан объекта уже в очереди: старый инвентарь не пересопоставляется, находки придут
    со сканом. Пересопоставляется только последний скан объекта."""
    asset_id, job_id, calls = await _matched_nginx(app, admin, factory, monkeypatch, "192.0.2.22")
    async with factory() as db:
        inputs = (await db.get(Job, job_id)).svc_inputs
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 201, r.text
    await _kev(factory, NGINX_OLD)
    assert await services.tick(factory) == 0
    async with factory() as db:
        job = await db.get(Job, job_id)
        assert job.svc_match == "done" and job.svc_inputs == inputs
    assert (await _svc_findings(factory))[f"svc.{NGINX_OLD}"].priority != "P1"

    # скан пришел: сопоставляется он, прежний скан больше не берется
    new_id = await _finish(app, [_port(8080, "nginx", "1.18.0")], "192.0.2.22")
    assert await services.tick(factory) == 1
    assert await services.tick(factory) == 0
    assert len(calls) == 2
    async with factory() as db:
        assert (await db.get(Job, job_id)).svc_inputs == inputs
        assert not (await db.get(Job, new_id)).result["svc_match"]["retro"]
    assert (await _svc_findings(factory))[f"svc.{NGINX_OLD}"].priority == "P1"


async def test_stuck_service_match_is_retried_then_failed(app, admin, factory, monkeypatch):
    """matcher упал посреди сопоставления: задача в running дольше STUCK_AFTER снова в очереди, после
    MAX_ATTEMPTS попыток - failed с причиной, а находки остаются как были. Свежая running не трогается."""
    _, job_id, calls = await _matched_nginx(app, admin, factory, monkeypatch, "192.0.2.23")
    long_ago = utcnow() - services.STUCK_AFTER - timedelta(minutes=1)

    async def set_job(**values) -> None:
        async with factory() as db:
            await db.execute(update(Job).where(Job.id == job_id).values(**values))
            await db.commit()

    # взята только что - работает, не трогаем
    await set_job(svc_match="running", svc_at=utcnow(), svc_attempts=1)
    assert await services.tick(factory) == 0
    async with factory() as db:
        assert (await db.get(Job, job_id)).svc_match == "running"

    # висит дольше STUCK_AFTER: в очередь, и в том же проходе сопоставляется (вторая попытка)
    await set_job(svc_at=long_ago)
    assert await services.tick(factory) == 1
    assert len(calls) == 1  # Grype из кэша
    async with factory() as db:
        job = await db.get(Job, job_id)
        assert job.svc_match == "done" and job.svc_attempts == 0 and not job.result["svc_match"]["error"]

    # попытки кончились: failed с причиной, находки не закрыты, ретро при той же метке не берет
    await set_job(svc_match="running", svc_at=long_ago, svc_attempts=services.MAX_ATTEMPTS)
    assert await services.tick(factory) == 0
    async with factory() as db:
        job = await db.get(Job, job_id)
        assert job.svc_match == "failed"
        assert job.result["svc_match"]["error"] == f"matching did not finish in {services.MAX_ATTEMPTS} attempts"
    assert (await _svc_findings(factory))[f"svc.{NGINX_OLD}"].status == "open"
    assert await services.tick(factory) == 0

    # задача взята до миграции 0061 (времени нет): matcher перезапустили - снова в очередь
    await set_job(svc_match="running", svc_at=None, svc_attempts=0)
    assert await services.tick(factory) == 1


async def test_late_attempt_does_not_overwrite(app, admin, factory, monkeypatch):
    """Попытку вернули в очередь и взяли снова, а старая все-таки дошла до записи: она не пишет."""
    _, job_id, _ = await _matched_nginx(app, admin, factory, monkeypatch, "192.0.2.24")
    async with factory() as db:
        await db.execute(update(Job).where(Job.id == job_id).values(svc_match="queued"))
        await db.commit()
        inp = await services.inputs(db)
    first = await services._take(factory, inp, retro=False)
    async with factory() as db:
        await db.execute(update(Job).where(Job.id == job_id).values(svc_attempts=Job.svc_attempts + 1))
        await db.commit()
    assert await services._match(factory, first, inp) is False
    async with factory() as db:
        assert (await db.get(Job, job_id)).svc_match == "running"


def test_cve_generation_alone_retro_at_most_every_cve_retro_min():
    """Смена одной cve_generation (дельта CVE List раз в полчаса) не запускает ретро чаще CVE_RETRO_MIN;
    смена KEV/EPSS или базы Grype - сразу."""
    import datetime as _dt

    from app.match import services as sm

    t0 = _dt.datetime(2026, 12, 2, tzinfo=_dt.UTC)
    state: dict = {}
    a = sm.Inputs("g1", "rules=1/0.11.0;grype=g1;vulns=v1;cve=c1")
    assert sm._hold_cve(state, a, t0).text == a.text
    b = sm.Inputs("g1", "rules=1/0.11.0;grype=g1;vulns=v1;cve=c2")
    assert sm._hold_cve(state, b, t0 + _dt.timedelta(minutes=30)).text == a.text  # держим c1
    # KEV сменилась: метка другая сразу (cve пока прежняя)
    c = sm.Inputs("g1", "rules=1/0.11.0;grype=g1;vulns=v2;cve=c2")
    assert sm._hold_cve(state, c, t0 + _dt.timedelta(hours=1)).text == "rules=1/0.11.0;grype=g1;vulns=v2;cve=c1"
    # прошло CVE_RETRO_MIN - берем новую cve
    assert sm._hold_cve(state, c, t0 + sm.CVE_RETRO_MIN).text == c.text
    # без state (тесты, разовые вызовы) - как есть
    assert sm._hold_cve(None, b, t0).text == b.text
