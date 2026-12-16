"""Технологии веб-портов внешнего скана (hosts[].open_ports[].tech: CPE шаблона nuclei или плагин WordPress) против
CVE (app/match/services.py): инвентарь и SBOM по CPE, подтверждение плагина ссылкой CVE, находки tech.<CVE>,
задача tech.update со строкой на продукт, неполный проход не закрывает находки, обновление закрывает.
Адреса синтетические (192.0.2.0/24, example.invalid)."""

import json
import sqlite3
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import guides
from app import tasks as tk
from app.match import engines, services
from app.match.osv_engine import Match
from app.models import Finding, Job, Vuln
from app.sessions import utcnow

from .conftest import add_rule, make_asset, scanner_client

IP = "192.0.2.32"


@pytest.fixture(autouse=True)
def _no_grype_db(tmp_path, monkeypatch):
    """Кандидаты CPE плагинов из базы Grype - только там, где тест кладет свою базу."""
    monkeypatch.setattr(engines, "db_dir", lambda engine: tmp_path / "no-db" / engine)
    monkeypatch.setattr(engines, "db_version", lambda engine: str(tmp_path))
    services._wp_vendor_cache.clear()


def test_wordpress_plugin_products_of_the_vendor_from_grype_db(tmp_path, monkeypatch):
    db = tmp_path / "grype" / "6"
    db.mkdir(parents=True)
    con = sqlite3.connect(db / "vulnerability.db")
    con.execute("CREATE TABLE cpes (id integer PRIMARY KEY, part text, vendor text, product text, "
                "target_software text)")
    con.executemany("INSERT INTO cpes (part, vendor, product, target_software) VALUES ('a', ?, ?, ?)", [
        ("elementor", "website_builder", "wordpress"), ("elementor", "elementor_pro", "wordpress"),
        ("elementor", "website_builder", "wordpress"), ("elementor", "desktop_app", ""),
        ("elementor", "x, y & z", "wordpress"), ("other", "elementor", "wordpress"),
        ("wpbakery", "page_builder", "wordpress"), ("elementor", "page_builder", "wordpress")])
    con.commit()
    con.close()
    monkeypatch.setattr(engines, "db_dir", lambda engine: tmp_path / engine)
    assert services.wp_vendor_products("elementor") == [
        ("elementor", "elementor_pro"), ("elementor", "page_builder"), ("elementor", "website_builder")]
    t = services.Tech("192.0.2.10", "wp:elementor", "WordPress plugin elementor", "3.1.0",
                      title="Elementor Website Builder – More Than Just a Page Builder Detection")
    # кандидаты из базы - со своим производителем: page_builder WPBakery не совпадет
    assert [":".join(c.split(":")[3:5]) for c in services.tech_cpes(t)] == [
        "*:elementor", "*:elementor_website_builder", "elementor:elementor_pro", "elementor:page_builder",
        "elementor:website_builder"]
    # не та схема базы - без кандидатов из нее и без ошибки
    (db / "vulnerability.db").unlink()
    sqlite3.connect(db / "vulnerability.db").close()
    services._wp_vendor_cache.clear()
    assert services.wp_vendor_products("elementor") == []
WP = {"name": "WordPress Detect", "template": "wordpress-detect", "cpe": "wordpress:wordpress", "part": "a",
      "version": "5.8"}
CF7 = {"name": "Contact Form 7 Detection", "template": "wordpress-contact-form-7", "wp": "plugin",
       "slug": "contact-form-7", "version": "5.3.1"}


def _grype(name: str, version: str, vuln: str, fix: str, severity: str = "medium", cvss: float | None = 6.1,
           advisory: str = "") -> Match:
    return Match(engine="grype", vuln_id=vuln, pkg_key=f"{name}@{version}", name=name, version=version, type="",
                 fix=fix, severity=severity, cvss=cvss, advisory=advisory)


def test_tech_inventory_validates_and_skips_services():
    result = {"hosts": [{"ip": "192.0.2.10", "open_ports": [
        {"port": 443, "tech": [
            WP, CF7,
            {"name": "Apache Tomcat Detect", "cpe": "apache:tomcat", "version": "9.0.31"},  # уже служба tomcat
            {"name": "Joomla Detection", "cpe": "joomla:joomla\\!", "version": "3.9.0"},
            {"name": "FortiOS", "cpe": "fortinet:fortios", "part": "o", "version": "7.2.4"},
            {"name": "x", "cpe": "evil vendor:x", "version": "1.0"},  # не CPE
            {"name": "x", "cpe": "a:b", "version": "1.0 <script>"},  # не версия
            {"name": "x", "cpe": "a:b"},  # без версии - в CVE не идет
            {"name": "x", "wp": "plugin", "slug": "../etc", "version": "1.0"},  # не slug
            "garbage",
        ]},
        {"port": 80, "tech": [WP]},
        {"port": 8080, "tech": "not a list"},
    ]}]}
    svc = [services.Service("192.0.2.10", "tomcat", "9.0.31", "Apache Tomcat", ports=[8443])]
    techs = services.tech_inventory(result, svc)
    # порядок - по адресу и меньшему порту
    assert [(t.key, t.name, t.version, t.ports, t.part) for t in techs] == [
        ("wordpress:wordpress", "WordPress", "5.8", [443, 80], "a"),
        ("fortinet:fortios", "FortiOS", "7.2.4", [443], "o"),
        ("joomla:joomla\\!", "Joomla", "3.9.0", [443], "a"),
        ("wp:contact-form-7", "WordPress plugin contact-form-7", "5.3.1", [443], "a"),
    ]
    assert techs[0].location == "192.0.2.10:80"
    doc = json.loads(services.sbom([], [], techs))
    assert [(c["name"], c["cpe"]) for c in doc["components"]] == [
        ("tech:fortinet:fortios", "cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*"),
        ("tech:joomla:joomla\\!", "cpe:2.3:a:joomla:joomla\\!:3.9.0:*:*:*:*:*:*:*"),
        ("tech:wordpress:wordpress", "cpe:2.3:a:wordpress:wordpress:5.8:*:*:*:*:*:*:*"),
        # плагин: производитель неизвестен, продукт в NVD - с «_» (и как есть), target_sw wordpress
        ("tech:wp:contact-form-7", "cpe:2.3:a:*:contact_form_7:5.3.1:*:*:*:*:wordpress:*:*"),
        ("tech:wp:contact-form-7", "cpe:2.3:a:*:contact-form-7:5.3.1:*:*:*:*:wordpress:*:*"),
    ]
    assert services.tech_name("Jira - Detect", "atlassian:jira") == "Jira"
    assert services.tech_name("Apache Tomcat Version Detection", "apache:tomcat") == "Apache Tomcat"
    assert services.tech_name("Detect", "drupal:drupal") == "drupal"
    # продукт плагина в NVD по названию из шаблона: третий кандидат CPE
    assert services.wp_product("Elementor Website Builder – More Than Just a Page Builder Detection") == \
        "elementor_website_builder"
    assert services.wp_product("Advanced Custom Fields (ACF®) Detection") == "advanced_custom_fields"
    assert services.wp_product("Divi Form Builder - Detect") == "divi_form_builder"
    elementor = services.Tech("192.0.2.10", "wp:elementor", "WordPress plugin elementor", "3.1.0",
                              title="Elementor Website Builder – More Than Just a Page Builder Detection")
    assert [c.split(":")[4] for c in services.tech_cpes(elementor)] == ["elementor", "elementor_website_builder"]


def _raw(name: str, vuln: str, urls: list[str], related: list[str] | tuple = ()) -> dict:
    return {"vulnerability": {"id": vuln, "severity": "Medium", "urls": urls,
                              "fix": {"versions": ["5.3.2"], "state": "fixed"}},
            "relatedVulnerabilities": [{"id": vuln, "urls": list(related)}],
            "artifact": {"name": name, "version": "5.3.1", "type": ""},
            "matchDetails": [{"found": {"versionConstraint": "< 5.3.2 (unknown)"}}]}


def test_wordpress_plugin_confirmed_by_advisory_link():
    doc = {"matches": [
        _raw("tech:wp:contact-form-7", "CVE-2099-5001",
             ["https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/contact-form-7/x"]),
        _raw("tech:wp:contact-form-7", "CVE-2099-5002", ["https://wpscan.com/vulnerability/1234"],
             ["https://plugins.trac.wordpress.org/changeset/1/contact-form-7/trunk"]),
        # одноименный плагин другого автора: ссылка на другой slug (префикс не считается)
        _raw("tech:wp:contact-form-7", "CVE-2099-5003",
             ["https://wordpress.org/plugins/contact-form-7-datepicker/"]),
        _raw("tech:wp:accordion", "CVE-2099-5005", [
            "https://patchstack.com/database/Wordpress/Plugin/accordions/vulnerability/x?_s_id=cve",
            "https://www.wordfence.com/threat-intel/vulnerabilities/id/6b6b6bc9?source=cve"]),
        # по ссылкам не понять (WPScan по номеру, сайт производителя) - ""; репозиторий плагина на GitHub - свой
        _raw("tech:wp:contact-form-7", "CVE-2099-5006", ["https://wpscan.com/vulnerability/8bdcdb5a/"]),
        _raw("tech:wp:woocommerce", "CVE-2099-5007", [
            "https://github.com/woocommerce/woocommerce/security/advisories/GHSA-7vx5-x39w-q24g",
            "https://woocommerce.com/posts/critical-vulnerability-detected-july-2021/"]),
        _raw("tech:wordpress:wordpress", "CVE-2099-5004", []),
    ]}
    got = {m.vuln_id: m.advisory for m in services.parse_grype(doc)}
    assert got == {"CVE-2099-5001": "slug", "CVE-2099-5002": "slug", "CVE-2099-5003": "other",
                   "CVE-2099-5005": "other", "CVE-2099-5006": "", "CVE-2099-5007": "slug", "CVE-2099-5004": ""}


def test_match_tech_and_findings():
    techs = services.tech_inventory({"hosts": [{"ip": "192.0.2.10", "open_ports": [
        {"port": 443, "tech": [WP, CF7]}]}]})
    grype = [_grype("tech:wordpress:wordpress", "5.8", "CVE-2099-5004", "5.8.3"),
             # два CPE плагина - одна CVE дважды: подтверждена хоть одним
             _grype("tech:wp:contact-form-7", "5.3.1", "CVE-2099-5001", "5.3.2"),
             _grype("tech:wp:contact-form-7", "5.3.1", "CVE-2099-5001", "5.3.2", advisory="slug"),
             _grype("tech:wp:contact-form-7", "5.3.1", "CVE-2099-5003", "", severity="critical", cvss=9.8),
             # ссылки только на чужой плагин - не наша CVE
             _grype("tech:wp:contact-form-7", "5.3.1", "CVE-2099-5008", "6.0", advisory="other")]
    # службы не видят компонентов tech:, даже при том же продукте и версии
    assert services.match([services.Service("192.0.2.10", "wordpress", "5.8", "x", ports=[443])], grype, [],
                          utcnow()) == {}
    hits = services.match_tech(techs, grype)
    assert {techs[i].key: sorted(h) for i, h in hits.items()} == {
        "wordpress:wordpress": ["CVE-2099-5004"], "wp:contact-form-7": ["CVE-2099-5001", "CVE-2099-5003"]}

    core = services.tech_finding(techs[0], hits[0]["CVE-2099-5004"], {}, "medium")
    assert (core["source"], core["rule_id"], core["location"], core["package"], core["package_version"],
            core["fix_version"], core["title"]) == (
        "svc", "tech.CVE-2099-5004", "192.0.2.10:443", "WordPress", "5.8", "5.8.3", "CVE-2099-5004 in WordPress 5.8")
    assert core["remediation"] == "Upgrade WordPress to 5.8.3 or later." and not core["needs_review"]
    assert "detected by the nuclei template wordpress-detect" in core["evidence"]

    ok = services.tech_finding(techs[1], hits[1]["CVE-2099-5001"], {"kev": True, "severity": "high"}, "medium")
    assert ok["priority"] == "P1" and ok["severity"] == "critical" and not ok["needs_review"]
    assert ok["remediation"] == "Upgrade the contact-form-7 plugin to 5.3.2 or later (wp plugin update contact-form-7)."
    assert "readme.txt" in ok["evidence"]
    # без подтверждения ссылкой: на разбор, не выше P2 даже при KEV
    unsure = services.tech_finding(techs[1], hits[1]["CVE-2099-5003"], {"kev": True, "severity": "critical"},
                                   "high")
    assert unsure["needs_review"] and unsure["priority"] == "P2" and "plugin name only" in unsure["evidence"]
    assert unsure["remediation"].startswith("Upgrade the contact-form-7 plugin to a fixed version")


def test_tech_task_texts_and_code():
    assert guides.rule_key("tech.CVE-2099-5001") == "tech.update"
    ru, en = guides.text("tech.update", "ru"), guides.text("tech.update", "en")
    assert ru and en and guides.why("tech.update", "ru") and guides.why("tech.update", "en")
    assert ru[1].endswith("резервную копию сайта.")  # текст не обрезан
    code = guides.tech_code(["WordPress plugin contact-form-7", "WordPress", "WordPress plugin x; rm -rf /",
                             "WordPress plugin akismet"])
    assert "wp plugin update contact-form-7 akismet" in code and "rm -rf" not in code
    assert guides.tech_code([]) == guides.TECH_CODE

    def row(n, rule, package, version, fix):
        return Finding(asset_id=1, fingerprint=f"tc-{n}", source="svc", rule_id=rule, title=f"{rule} title",
                       severity="high", status="open", location="192.0.2.32:443", evidence="", package=package,
                       package_version=version, fix_version=fix, cvss=7.5, cves=[rule.removeprefix("tech.")])

    rows = [row(1, "tech.CVE-2099-5001", "WordPress plugin contact-form-7", "5.3.1", "5.3.2"),
            row(2, "tech.CVE-2099-5002", "WordPress plugin contact-form-7", "5.3.1", "5.4"),
            row(3, "tech.CVE-2099-5004", "WordPress", "5.8", "5.8.3")]
    groups = tk.rule_groups(1, rows, utcnow())
    assert [g.key for g in groups] == ["tech.update"] and tk.category(groups[0]) == "packages"
    ev = {e.name: e for e in groups[0].evidence}
    assert (ev["WordPress plugin contact-form-7"].kind, ev["WordPress plugin contact-form-7"].fix,
            ev["WordPress plugin contact-form-7"].total) == ("service", "5.4", 2)
    d = tk.describe(groups[0], "ru")
    assert d["title"] == "CMS, плагины WordPress и веб-приложения с уязвимой версией"
    assert "wp plugin update contact-form-7" in d["code"]


# ---------------------------------------------------------------- matcher: от скана до находок
async def _scan(app, admin, asset_id: int, ports: list[dict], complete: bool = True) -> int:
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 201, r.text
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", json={
            "runner": "s1", "status": "succeeded",
            "result": {"profile": "standard", "findings": [],
                       "coverage": ["ports", "service", "http", *(["nuclei_tech"] if complete else [])],
                       "scanned_ports": [443], "summary": {"open_ports": len(ports)},
                       "tech": {"targets": 1, "complete": complete},
                       "hosts": [{"ip": IP, "open_ports": ports}]}})
        assert r.json() == {"accepted": True}
    return spec["id"]


def _web(tech: list[dict]) -> dict:
    return {"port": 443, "service": "https", "scheme": "https", "http": {"status": 200}, "tech": tech}


async def _tech(factory) -> dict[str, Finding]:
    async with factory() as db:
        return {f.rule_id: f for f in (await db.scalars(select(Finding).where(Finding.source == "svc"))).all()}


async def test_tech_findings_end_to_end(app, admin, factory, monkeypatch):
    async with factory() as db:
        db.add(Vuln(id="CVE-2099-5001", title="Contact Form 7 unrestricted file upload", severity="critical",
                    cvss_score=9.8, published=utcnow() - timedelta(days=900), affected=[]))
        await db.commit()
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", IP, "wp-32")
    docs: list[dict] = []

    async def fake_grype(doc: bytes):
        d = json.loads(doc)
        docs.append(d)
        out = []
        for c in d["components"]:
            if c["name"] == "tech:wp:contact-form-7" and c["version"] == "5.3.1" and "contact_form_7" in c["cpe"]:
                out.append(_grype(c["name"], c["version"], "CVE-2099-5001", "5.3.2", advisory="slug"))
            if c["name"] == "tech:wordpress:wordpress" and c["version"] == "5.8":
                out.append(_grype(c["name"], c["version"], "CVE-2099-5004", "5.8.3"))
        return out

    monkeypatch.setattr(services, "run_grype", fake_grype)
    job_id = await _scan(app, admin, a["id"], [_web([WP, CF7])])
    assert await services.tick(factory) == 1
    rows = await _tech(factory)
    assert set(rows) == {"tech.CVE-2099-5001", "tech.CVE-2099-5004"}
    f = rows["tech.CVE-2099-5001"]
    assert (f.location, f.package, f.package_version, f.fix_version, f.status, f.severity) == (
        "192.0.2.32:443", "WordPress plugin contact-form-7", "5.3.1", "5.3.2", "open", "critical")
    async with factory() as db:
        job = await db.get(Job, job_id)
        assert job.svc_match == "done" and job.result["svc_match"]["techs"] == 2
        assert {m["advisory"] for m in job.svc_cache["matches"]} == {"slug", ""}

    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    t = {x["key"]: x for x in r.json()["tasks"]}["tech.update"]
    assert sorted((e["name"], e["value"], e["fix"]) for e in t["evidence"]) == [
        ("WordPress", "5.8", "5.8.3"), ("WordPress plugin contact-form-7", "5.3.1", "5.3.2")]
    assert "wp plugin update contact-form-7" in t["code"]

    # проход по технологиям не успел: технологий нет, но прошлые находки не закрываются
    await _scan(app, admin, a["id"], [_web([])], complete=False)
    assert await services.tick(factory) == 1
    assert {r.status for r in (await _tech(factory)).values()} == {"open"}

    # плагин и ядро обновили, проход полный: находки закрываются
    await _scan(app, admin, a["id"], [_web([{**WP, "version": "6.4.2"}, {**CF7, "version": "5.9"}])])
    assert await services.tick(factory) == 1
    assert {r.rule_id: r.status for r in (await _tech(factory)).values()} == {
        "tech.CVE-2099-5001": "fixed", "tech.CVE-2099-5004": "fixed"}
