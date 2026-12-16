"""Фронтенд-библиотеки внешнего скана (hosts[].open_ports[].libs) против уязвимостей npm (app/match/services.py):
инвентарь и SBOM с purl, находки weblib.<CVE>, закрытие после обновления, упавший Grype ничего не закрывает,
ретро-сопоставление по KEV видит библиотеки; задача weblib.update - строка на библиотеку с CVE, исправлением и
файлом. Адреса синтетические (192.0.2.0/24, example.invalid)."""

import json
from datetime import timedelta

from sqlalchemy import select

from app import guides
from app import tasks as tk
from app.feeds import store
from app.match import services
from app.match.engines import EngineError
from app.match.osv_engine import Match
from app.models import Finding, Job, Vuln
from app.sessions import utcnow

from .conftest import add_rule, make_asset, scanner_client

IP = "192.0.2.31"


def _lib(name: str, version: str, url: str, how: str = "filename") -> dict:
    return {"name": name, "version": version, "url": url, "how": how}


def _npm(name: str, version: str, vuln: str, fix: str, severity: str = "medium", cvss: float | None = 6.1) -> Match:
    return Match(engine="grype", vuln_id=vuln, pkg_key=f"npm:{name}@{version}", name=name, version=version, type="npm",
                 fix=fix, severity=severity, cvss=cvss)


def test_lib_inventory_validates_scanner_data_and_sbom_has_purls():
    result = {"hosts": [{"ip": "192.0.2.10", "open_ports": [
        {"port": 443, "scheme": "https", "libs": [
            _lib("jquery", "3.4.1", "https://example.invalid/js/jquery-3.4.1.min.js"),
            _lib("bootstrap", "3.3.7", "https://example.invalid/wp/bootstrap.min.js", "query"),
            _lib("Jquery;drop", "1.0.0", "https://example.invalid/x.js"),  # не имя npm
            _lib("lodash", "4.17.15 <script>", "https://example.invalid/l.js"),  # не версия
            _lib("@scope/pkg", "1.0.0", "https://example.invalid/s.js"),  # scope в purl не собираем
            _lib("vue", "2.6.10", "javascript:alert(1)", "evil"),  # адрес и how не принимаются
            "garbage",
        ]},
        {"port": 80, "libs": [_lib("jquery", "3.4.1", "http://example.invalid/js/jquery-3.4.1.min.js"),
                              _lib("bootstrap", "3.3.7", "http://example.invalid/vendor.js", "banner")]},
        {"port": 8080, "libs": "not a list"},
    ]}]}
    libs = services.lib_inventory(result)
    got = [(x.name, x.version, x.how, x.ports, x.urls) for x in libs]
    assert got == [
        ("bootstrap", "3.3.7", "banner", [443, 80],  # на другом порту версия видна по баннеру - не на разбор
         ["https://example.invalid/wp/bootstrap.min.js", "http://example.invalid/vendor.js"]),
        ("jquery", "3.4.1", "filename", [443, 80],
         ["https://example.invalid/js/jquery-3.4.1.min.js", "http://example.invalid/js/jquery-3.4.1.min.js"]),
        ("vue", "2.6.10", "", [443], []),
    ]
    assert libs[1].location == "192.0.2.10:80"
    svc = [services.Service("192.0.2.10", "nginx", "1.18.0", "nginx", ports=[443])]
    doc = json.loads(services.sbom(svc, libs))
    assert [c.get("purl") or c["cpe"].split(":")[3] for c in doc["components"]] == [
        "f5", "nginx", "pkg:npm/bootstrap@3.3.7", "pkg:npm/jquery@3.4.1", "pkg:npm/vue@2.6.10"]
    assert services.sbom([], libs) is not None and services.sbom(svc) == services.sbom(svc, [])


def test_npm_matches_go_to_libs_not_services():
    now = utcnow()
    svcs = [services.Service("192.0.2.10", "jquery", "3.4.1", "jquery", ports=[80])]  # совпадение имени со службой
    libs = services.lib_inventory({"hosts": [{"ip": "192.0.2.10", "open_ports": [
        {"port": 80, "libs": [_lib("jquery", "3.4.1", "http://example.invalid/j.js"),
                              _lib("lodash", "4.17.15", "http://example.invalid/l.js", "query")]}]}]})
    grype = [_npm("jquery", "3.4.1", "CVE-2099-4001", "3.5.0"), _npm("lodash", "4.17.15", "GHSA-aaaa-bbbb-cccc", "")]
    assert services.match(svcs, grype, [], now) == {}
    hits = services.match_libs(libs, grype)
    assert {i: sorted(h) for i, h in hits.items()} == {0: ["CVE-2099-4001"], 1: ["GHSA-aaaa-bbbb-cccc"]}

    f = services.lib_finding(libs[0], hits[0]["CVE-2099-4001"], {}, "medium")
    assert (f["source"], f["rule_id"], f["location"], f["package"], f["package_version"], f["fix_version"]) == (
        "svc", "weblib.CVE-2099-4001", "192.0.2.10:80", "jquery", "3.4.1", "3.5.0")
    assert f["evidence"].startswith("JavaScript library jquery 3.4.1 on 192.0.2.10 port 80; "
                                    "file http://example.invalid/j.js; detected by file name or CDN path; "
                                    "fixed in 3.5.0")
    assert not f["needs_review"] and f["cves"] == ["CVE-2099-4001"] and f["exposed"]
    assert f["remediation"] == "Upgrade jquery to 3.5.0 or later (package.json or the CDN link) and rebuild the site."
    # GHSA без CVE: ссылка на advisory, версия из параметра адреса - на разбор
    g = services.lib_finding(libs[1], hits[1]["GHSA-aaaa-bbbb-cccc"], {}, "medium")
    assert g["rule_id"] == "weblib.GHSA-aaaa-bbbb-cccc" and g["cves"] == [] and g["needs_review"]
    assert g["references"] == ["https://github.com/advisories/GHSA-aaaa-bbbb-cccc"]
    # KEV: P1 и critical, как у служб
    k = services.lib_finding(libs[0], hits[0]["CVE-2099-4001"], {"kev": True, "severity": "medium",
                                                                 "cvss_score": 6.1}, "medium")
    assert k["priority"] == "P1" and k["severity"] == "critical" and "KEV" in k["evidence"]


def test_rule_key_texts_and_code():
    assert guides.rule_key("weblib.CVE-2099-4001") == "weblib.update"
    assert guides.rule_key("weblib.GHSA-aaaa-bbbb-cccc") == "weblib.update"
    ru, en = guides.text("weblib.update", "ru"), guides.text("weblib.update", "en")
    assert ru and en and guides.why("weblib.update", "ru") and guides.why("weblib.update", "en")
    assert ru[1].endswith("(строки ниже).")  # текст не обрезан до двоеточия
    code = guides.weblib_code([("jquery", "3.5.0"), ("bootstrap", ""), ("x; rm -rf /", "1.0.0"),
                               ("lodash", "4.17.21 && curl")])
    assert "npm install jquery@3.5.0 bootstrap@latest lodash@latest" in code
    assert "npm ls jquery bootstrap lodash" in code
    assert "rm -rf" not in code and "curl" not in code
    assert guides.weblib_code([]) == guides.WEBLIB_CODE


def test_task_evidence_one_line_per_library():
    def row(n, rule, sev, fix, cvss, evidence=""):
        return Finding(asset_id=1, fingerprint=f"wl-{n}", source="svc", rule_id=rule, title=f"{rule} title",
                       severity=sev, status="open", location="192.0.2.31:443", evidence=evidence, package="jquery",
                       package_version="3.4.1", fix_version=fix, cvss=cvss, cves=[])

    rows = [row(1, "weblib.CVE-2099-4001", "medium", "3.5.0", 6.1,
                "JavaScript library jquery 3.4.1 on 192.0.2.31 port 443; file https://example.invalid/js/jquery.js; "
                "detected by banner in the file; fixed in 3.5.0"),
            row(2, "weblib.CVE-2099-4002", "high", "3.4.0", 7.5)]
    groups = tk.rule_groups(1, rows, utcnow())
    assert [g.key for g in groups] == ["weblib.update"] and tk.category(groups[0]) == "packages"
    ev = groups[0].evidence
    assert len(ev) == 1
    e = ev[0]
    assert (e.kind, e.where, e.name, e.value, e.fix, e.total, e.cves, e.text) == (
        "lib", "192.0.2.31:443", "jquery", "3.4.1", "3.5.0", 2, ["CVE-2099-4002", "CVE-2099-4001"],
        "https://example.invalid/js/jquery.js")
    what, act = tk.evidence_parts(e, "ru")
    assert what == ("jquery 3.4.1 · CVE (2): CVE-2099-4002, CVE-2099-4001 · исправлено в 3.5.0 · "
                    "файл https://example.invalid/js/jquery.js")
    assert act == "обновите jquery с 3.4.1 до 3.5.0 или новее"
    assert tk.evidence_parts(e, "en")[1] == "upgrade jquery from 3.4.1 to 3.5.0 or later"
    d = tk.describe(groups[0], "ru")
    assert d["title"] == "Устаревшие JS-библиотеки сайта с уязвимостями" and "npm install jquery@3.5.0" in d["code"]


# ---------------------------------------------------------------- matcher: от скана до находок и задачи
async def _scan(app, admin, asset_id: int, ports: list[dict]) -> int:
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 201, r.text
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", json={
            "runner": "s1", "status": "succeeded",
            "result": {"profile": "standard", "findings": [], "coverage": ["ports", "service", "http"],
                       "scanned_ports": [80, 443], "summary": {"open_ports": len(ports)},
                       "hosts": [{"ip": IP, "open_ports": ports}]}})
        assert r.json() == {"accepted": True}
    return spec["id"]


def _web(port: int, libs: list[dict]) -> dict:
    return {"port": port, "service": "https" if port == 443 else "http", "scheme": "https" if port == 443 else "http",
            "http": {"status": 200}, "libs": libs}


JQ = _lib("jquery", "3.4.1", "https://example.invalid/js/jquery-3.4.1.min.js")


async def _weblib(factory) -> dict[str, Finding]:
    async with factory() as db:
        return {f.rule_id: f for f in (await db.scalars(select(Finding).where(Finding.source == "svc"))).all()}


async def test_weblib_findings_end_to_end_and_retro(app, admin, factory, monkeypatch):
    async with factory() as db:
        db.add(Vuln(id="CVE-2099-4001", title="jQuery XSS in htmlPrefilter", severity="medium", cvss_score=6.1,
                    published=utcnow() - timedelta(days=900), affected=[]))
        await db.commit()
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", IP, "web-31")
    docs: list[dict] = []

    async def fake_grype(doc: bytes):
        docs.append(json.loads(doc))
        return [_npm("jquery", "3.4.1", "CVE-2099-4001", "3.5.0"),
                _npm("jquery", "3.4.1", "GHSA-aaaa-bbbb-cccc", "3.5.0", severity="high", cvss=7.5)]

    monkeypatch.setattr(services, "run_grype", fake_grype)
    plain = {**JQ, "url": JQ["url"].replace("https:", "http:")}
    job_id = await _scan(app, admin, a["id"], [_web(443, [JQ]), _web(80, [plain])])
    assert await services.tick(factory) == 1
    assert [c["purl"] for c in docs[0]["components"]] == ["pkg:npm/jquery@3.4.1"]
    rows = await _weblib(factory)
    assert set(rows) == {"weblib.CVE-2099-4001", "weblib.GHSA-aaaa-bbbb-cccc"}
    f = rows["weblib.CVE-2099-4001"]
    assert (f.location, f.package, f.package_version, f.fix_version, f.status) == (
        "192.0.2.31:80", "jquery", "3.4.1", "3.5.0", "open")
    assert f.description == "jQuery XSS in htmlPrefilter" and f.priority != "P1"
    async with factory() as db:
        job = await db.get(Job, job_id)
        assert job.svc_match == "done" and job.result["svc_match"]["libs"] == 1
        assert job.svc_cache["matches"][0]["type"] == "npm"

    # вкладка «Задачи»: одна задача на библиотеку с CVE, исправлением и файлом, пример - для нее
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    by = {t["key"]: t for t in r.json()["tasks"]}
    t = by["weblib.update"]
    assert [(e["kind"], e["name"], e["value"], e["fix"], e["total"]) for e in t["evidence"]] == [
        ("lib", "jquery", "3.4.1", "3.5.0", 2)]
    assert "npm install jquery@3.5.0" in t["code"] and t["why"]
    svc_task = next(x for x in r.json()["fix_tasks"] if x["key"] == "svc:weblib.update")
    assert svc_task["items"] == ["jquery 3.4.1 · 192.0.2.31:80"]

    # CVE вошла в KEV: ретро без нового скана и без перезапуска Grype - P1 и critical
    async with factory() as db:
        await store.set_kev(db, [{"id": "CVE-2099-4001", "kev_added": utcnow(), "kev_due": None,
                                  "kev_ransomware": False, "kev_name": "jQuery"}])
        await db.commit()
    assert await services.tick(factory) == 1
    assert len(docs) == 1  # Grype из кэша: библиотеки и база те же
    f2 = (await _weblib(factory))["weblib.CVE-2099-4001"]
    assert f2.id == f.id and f2.priority == "P1" and f2.severity == "critical"

    # Grype упал: покрытия нет, находки по библиотекам не закрываются
    async def broken(doc):
        raise EngineError("no grype db")

    monkeypatch.setattr(services, "run_grype", broken)
    await _scan(app, admin, a["id"], [_web(443, [JQ])])
    await services.tick(factory)
    assert {r.status for r in (await _weblib(factory)).values()} == {"open"}

    # библиотеку обновили: прежние находки закрываются
    monkeypatch.setattr(services, "run_grype", fake_grype)
    await _scan(app, admin, a["id"], [_web(443, [_lib("jquery", "3.7.1", "https://example.invalid/js/jquery.js")])])
    assert await services.tick(factory) == 1
    assert {r.rule_id: r.status for r in (await _weblib(factory)).values()} == {
        "weblib.CVE-2099-4001": "fixed", "weblib.GHSA-aaaa-bbbb-cccc": "fixed"}
