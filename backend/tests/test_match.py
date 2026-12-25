"""Этап 5: сравнение версий, диапазоны OSV, движки, приоритеты, сервис matcher.

Данные синтетические, адреса документационные.
"""

import asyncio
import gzip
import json
import re
from datetime import timedelta

import pytest
from sqlalchemy import event, func, select, text
from sqlalchemy.orm import undefer

from app.feeds import osv_scope, parse, store
from app.match import engines, merge, osv_engine, ranges, service, versions
from app.models import Finding, HostMatch, HostSnapshot
from app.sessions import utcnow
from tests.conftest import make_asset
from tests.test_collector import make_report


# ---------------------------------------------------------------- версии
@pytest.mark.parametrize(("a", "b", "want"), [
    ("1:8.4p1-5+deb11u1", "1:8.4p1-5+deb11u2", -1),
    ("2.39-0ubuntu8.3", "2.39-0ubuntu8.10", -1),
    ("1.0~rc1", "1.0", -1),
    ("1.0", "1.0-0", 0),
    ("1:1.0", "2.0", 1),
    ("3.5.5-1ubuntu3.7", "3.5.5-1ubuntu3.7", 0),
    ("1.2.3+dfsg-1", "1.2.3-1", 1),
    ("7.0.0-43", "7.0.0-28", 1),
])
def test_dpkg_compare(a, b, want):
    assert versions.dpkg_compare(a, b) == want
    assert versions.dpkg_compare(b, a) == -want


@pytest.mark.parametrize(("a", "b", "want"), [
    ("1.2.3-r0", "1.2.3-r1", -1),
    ("1.2.3_rc1", "1.2.3", -1),
    ("1.2.10", "1.2.9", 1),
    ("1.36.1-r29", "1.36.1-r30", -1),
    ("1.2.3_p1", "1.2.3", 1),
    ("3.0.7a", "3.0.7", 1),
])
def test_apk_compare(a, b, want):
    assert versions.apk_compare(a, b) == want


def test_semver_and_pep440():
    assert versions.semver_compare("1.2.3-beta.1", "1.2.3") == -1
    assert versions.semver_compare("v1.10.0", "v1.9.9") == 1
    assert versions.semver_compare("1.2.3-alpha.10", "1.2.3-alpha.9") == 1
    assert versions.pep440_compare("2.0rc1", "2.0") == -1
    assert versions.pep440_compare("2.25.1", "2.31.0") == -1
    assert versions.comparator_for("Ubuntu:26.04:LTS") is versions.dpkg_compare


# ---------------------------------------------------------------- диапазоны
def test_osv_ranges():
    doc = ranges.intervals_from_osv({"ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.3"}, {"introduced": "3.0"},
                                         {"last_affected": "3.1"}]},
        {"type": "GIT", "events": [{"introduced": "abc"}, {"fixed": "def"}]},
    ], "versions": ["1.5"]})
    cmp = versions.pep440_compare
    assert "v" not in doc  # при диапазонах список версий не хранится
    assert not ranges.is_affected("1.9", doc, cmp)
    # только GIT-диапазоны: остается явный список версий
    listed = ranges.intervals_from_osv({"ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}],
                                        "versions": ["1.5"]})
    assert ranges.is_affected("1.5", listed, cmp) and not ranges.is_affected("1.6", listed, cmp)
    assert ranges.is_affected("2.1", doc, cmp)
    assert not ranges.is_affected("2.3", doc, cmp)
    assert ranges.is_affected("3.1", doc, cmp)
    assert not ranges.is_affected("3.2", doc, cmp)
    assert ranges.first_fix_above("2.1", doc, cmp) == "2.3"
    unfixed = ranges.intervals_from_osv({"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]})
    assert ranges.is_affected("999", unfixed, versions.dpkg_compare)
    assert ranges.first_fix_above("1", unfixed, versions.dpkg_compare) == ""
    assert ranges.intervals_from_osv({"ranges": [{"type": "GIT", "events": []}]}) is None


def test_ubuntu_variants_skipped():
    doc = {"id": "UBUNTU-CVE-2099-1", "affected": [
        {"package": {"name": "openssl", "ecosystem": e},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1"}]}]}
        for e in ("Ubuntu:26.04:LTS", "Ubuntu:25.10", "Ubuntu:Pro:24.04:LTS", "Ubuntu:Pro:FIPS:20.04:LTS")]}
    assert [r["ecosystem"] for r in parse.parse_osv(doc, "Ubuntu")["affected_rows"]] == ["Ubuntu:26.04:LTS",
                                                                                        "Ubuntu:25.10"]


def test_parse_osv_rows():
    doc = {"id": "PYSEC-2099-1", "aliases": ["CVE-2099-0001"], "affected": [
        {"package": {"name": "Requests_Toolbelt", "ecosystem": "PyPI"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]}
    row = parse.parse_osv(doc, "PyPI")
    assert row["affected_rows"] == [{"ecosystem": "PyPI", "package": "requests-toolbelt",
                                     "ranges": {"r": [{"i": "0", "f": "1.0.1"}]}}]
    assert parse.parse_osv({**doc, "withdrawn": "2099-01-01T00:00:00Z"}, "PyPI")["affected_rows"] == []


# ---------------------------------------------------------------- движки
GRYPE = {"matches": [
    {"vulnerability": {"id": "CVE-2099-1001", "severity": "High", "fix": {"versions": ["1:8.4p1-5+deb11u2"],
                                                                         "state": "fixed"},
                       "cvss": [{"metrics": {"baseScore": 8.1}}]},
     "artifact": {"name": "openssh-server", "version": "1:8.4p1-5+deb11u1", "type": "deb",
                  "upstreams": [{"name": "openssh"}]}},
    {"vulnerability": {"id": "GHSA-xxxx-yyyy-zzzz", "severity": "Medium", "fix": {"versions": ["2.31.0"]}},
     "relatedVulnerabilities": [{"id": "CVE-2099-2002"}],
     "artifact": {"name": "requests", "version": "2.25.1", "type": "python"}},
]}
TRIVY = {"Results": [
    {"Class": "os-pkgs", "Type": "debian", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2099-1001", "PkgName": "openssh-server", "InstalledVersion": "1:8.4p1-5+deb11u1",
         "FixedVersion": "1:8.4p1-5+deb11u2", "Severity": "HIGH", "Status": "fixed"},
        {"VulnerabilityID": "CVE-2099-3003", "PkgName": "libc6", "InstalledVersion": "2.31-13+deb11u5",
         "Severity": "LOW", "Status": "affected"}]},
    {"Class": "lang-pkgs", "Type": "python-pkg", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2099-2002", "PkgName": "requests", "InstalledVersion": "2.25.1",
         "FixedVersion": "2.31.0, 3.0.0", "Severity": "MEDIUM"}]},
]}


def test_parse_engines_and_merge():
    g = engines.parse_grype(GRYPE)
    assert g[0].pkg_key == "deb:openssh" and g[0].fix == "1:8.4p1-5+deb11u2" and g[0].cvss == 8.1
    assert g[1].vuln_id == "CVE-2099-2002" and g[1].pkg_key == "python:requests@2.25.1"
    t = engines.parse_trivy(TRIVY, {"openssh-server": "openssh", "libc6": "glibc"})
    assert {m.pkg_key for m in t} == {"deb:openssh", "deb:glibc", "python:requests@2.25.1"}
    assert next(m for m in t if m.type == "python").fix == "2.31.0"
    osv = [osv_engine.Match(engine="osv", vuln_id="CVE-2099-1001", pkg_key="deb:openssh", name="openssh",
                            version="1:8.4p1-5+deb11u1", type="deb", fix="1:8.4p1-5+deb11u2", fix_state="fixed")]
    merged = {(m.pkg_key, m.vuln_id): m for m in merge.merge({"osv": osv, "grype": g, "trivy": t},
                                                             {"osv", "grype", "trivy"})}
    ssh = merged[("deb:openssh", "CVE-2099-1001")]
    assert ssh.engines == ["osv", "grype", "trivy"] and not ssh.needs_review and ssh.severity == "high"
    libc = merged[("deb:glibc", "CVE-2099-3003")]
    assert libc.engines == ["trivy"] and libc.needs_review and not libc.fix


@pytest.mark.parametrize(("kw", "want"), [
    ({"kev": True}, "P1"),
    ({"exploit": True, "exposed": True}, "P1"),
    ({"cvss": 9.8, "epss": 0.5}, "P1"),
    ({"cvss": 7.5, "exploit": True}, "P2"),
    ({"epss": 0.2}, "P2"),
    ({"cvss": 5.0, "severity": "medium"}, "P3"),
    ({"cvss": 5.0, "severity": "medium", "has_fix": False}, "P4"),
    ({"severity": "low"}, "P4"),
    ({"severity": "high", "criticality": "critical"}, "P2"),
    ({"kev": True, "criticality": "low"}, "P1"),
    ({"epss": 0.2, "criticality": "low"}, "P3"),
])
def test_priority(kw, want):
    args = {"kev": False, "exploit": False, "exposed": False, "cvss": None, "epss": None, "severity": "high",
            "has_fix": True, "criticality": "medium", **kw}
    assert merge.priority(**args) == want


def test_pick_fix():
    # исправления для нескольких веток: берется ближайшее выше установленной
    assert engines.pick_fix(["1.25.8", "1.26.1"], "1.26.0", "go-module") == "1.26.1"
    assert engines.pick_fix(["go1.25.8"], "1.26.0", "go-module") == ""
    assert engines.pick_fix(["2.0-1", "1.5-2"], "1.5-1", "deb") == "1.5-2"


def test_exposure():
    report = {"listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "systemd"},  # noqa: S104
                            {"proto": "tcp", "address": "127.0.0.1", "port": 6379, "process": "redis-server"}]}
    procs, ports = merge.exposed_names(report)
    assert merge.is_exposed("openssh", procs, ports)  # порт 22 при сокет-активации systemd
    assert not merge.is_exposed("redis", procs, ports)  # слушает только localhost
    assert not merge.is_exposed("glibc", procs, ports)
    assert not merge.is_exposed("systemd", procs, ports)  # держит сокет ssh, но сам не открыт


# ---------------------------------------------------------------- сервис целиком
def _osv_doc(adv_id, cve, eco, pkg, fixed=None, introduced="0"):
    events = [{"introduced": introduced}] + ([{"fixed": fixed}] if fixed else [])
    return {"id": adv_id, "aliases": [cve], "modified": "2099-01-01T00:00:00Z",
            "affected": [{"package": {"name": pkg, "ecosystem": eco},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


async def _load_osv(factory, docs):
    async with factory() as db:
        await store.upsert_osv(db, [parse.parse_osv(d, d["affected"][0]["package"]["ecosystem"].split(":")[0])
                                    for d in docs])
        await db.commit()


async def test_matcher_end_to_end(app, admin, factory, monkeypatch):
    calls = []

    async def fake_external(sbom, binary_to_source):
        calls.append(binary_to_source)
        assert json.loads(gzip.decompress(sbom))["bomFormat"] == "CycloneDX"
        return {"grype": engines.parse_grype(GRYPE), "trivy": engines.parse_trivy(TRIVY, binary_to_source)}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(engines, "db_version", lambda engine: f"{engine}-db-1")
    from app.models import Vuln

    async with factory() as db:
        db.add(Vuln(id="CVE-2099-1001", severity="high", cvss_score=8.1, kev=True, title="Synthetic OpenSSH flaw",
                    sources=["test"]))
        await db.commit()
    await _load_osv(factory, [
        _osv_doc("DEBIAN-CVE-2099-1001", "CVE-2099-1001", "Debian:11", "openssh", fixed="1:8.4p1-5+deb11u2"),
        _osv_doc("DEBIAN-CVE-2099-0999", "CVE-2099-0999", "Debian:11", "openssh", fixed="1:8.4p1-5"),  # уже исправлено
        _osv_doc("PYSEC-2099-2", "CVE-2099-2002", "PyPI", "requests", fixed="2.31.0", introduced="2.0"),
    ])
    a = await make_asset(admin)
    r = await admin.post(f"/api/assets/{a['id']}/report", content=gzip.compress(json.dumps(make_report()).encode()))
    assert r.status_code == 200, r.text
    assert await service.tick(factory) == 1
    assert len(calls) == 1 and calls[0]["openssh-server"] == "openssh"

    rows = (await admin.get("/api/findings?source=pkg&sort=priority")).json()
    by = {(f["location"], f["rule_id"]): f for f in rows}
    ssh = by[("deb:openssh", "CVE-2099-1001")]
    # KEV -> P1, срок 48 часов, исправление от дистрибутива
    assert ssh["priority"] == "P1" and ssh["fix_version"] == "1:8.4p1-5+deb11u2"
    assert ssh["engines"] == ["osv", "grype", "trivy"] and not ssh["needs_review"] and ssh["exposed"]
    assert ssh["due_at"] and ssh["severity"] == "high"
    assert ("deb:openssh", "CVE-2099-0999") not in by
    assert by[("python:requests@2.25.1", "CVE-2099-2002")]["fix_version"] == "2.31.0"
    # нашел один Trivy, но это P4 без исправления («Ждем исправления»): проверять нечего, не на разборе
    glibc = by[("deb:glibc", "CVE-2099-3003")]
    assert glibc["engines"] == ["trivy"] and glibc["priority"] == "P4" and not glibc["needs_review"]
    assert rows[0]["rule_id"] == "CVE-2099-1001"  # сначала P1
    # находки конфигурации от коллектора на месте: matcher их не трогает
    assert any(f["source"] == "host" for f in (await admin.get("/api/findings")).json())

    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert up["match"]["engines"] == {"osv": 2, "grype": 2, "trivy": 3} and not up["match"]["pending"]
    first = up["items"][0]
    assert first["package"] == "openssh" and first["priority"] == "P1" and first["kev"] == 1
    assert first["target"] == "1:8.4p1-5+deb11u2" and first["binaries"] == ["openssh-server"]
    assert first["command"] == "sudo apt-get install --only-upgrade openssh-server"
    assert up["commands"]["deb"].endswith("openssh-server")
    py = next(i for i in up["items"] if i["type"] == "python")
    assert py["command"] == "" and py["locations"] == ["/usr/lib/python3/dist-packages/x"]

    # уязвимости пакетов считаются отдельно от находок сканов и коллектора
    summ = (await admin.get("/api/findings/summary")).json()
    non_pkg = [f for f in (await admin.get("/api/findings?exclude_source=pkg")).json()]
    assert sum(summ["open"].values()) == len(non_pkg)
    # единственная находка одного движка - glibc P4 без исправления: на разборе не считается
    assert summ["packages"]["P1"] == 1 and summ["packages_review"] == 0 and summ["packages_overdue"] == 0
    listed = next(x for x in (await admin.get("/api/assets")).json() if x["id"] == a["id"])
    assert listed["packages"]["P1"] == 1 and sum(listed["findings"].values()) == len(non_pkg)

    # нового нет - второй проход ничего не делает
    assert await service.tick(factory) == 0

    # ретро-сопоставление: в базу пришла новая CVE - сервер виден без нового сбора,
    # Grype и Trivy не перезапускаются
    await _load_osv(factory, [_osv_doc("DEBIAN-CVE-2099-4004", "CVE-2099-4004", "Debian:11", "glibc")])
    assert await service.tick(factory) == 1 and len(calls) == 1
    new = (await admin.get("/api/findings?source=pkg&q=CVE-2099-4004")).json()
    assert len(new) == 1 and new[0]["priority"] == "P4" and new[0]["fix_version"] == ""

    # пакет обновили: после нового снимка находка закрывается сама
    fixed = make_report()
    fixed["packages"][0]["version"] = fixed["packages"][0]["source_version"] = "1:8.4p1-5+deb11u2"

    async def fake_fixed(sbom, binary_to_source):
        calls.append(binary_to_source)
        g = {"matches": [m for m in GRYPE["matches"] if m["artifact"]["type"] != "deb"]}
        t = {"Results": [{**res, "Vulnerabilities": [v for v in res["Vulnerabilities"]
                                                     if v["PkgName"] != "openssh-server"]} for res in TRIVY["Results"]]}
        return {"grype": engines.parse_grype(g), "trivy": engines.parse_trivy(t, binary_to_source)}, {}

    monkeypatch.setattr(service, "_run_external", fake_fixed)
    await admin.post(f"/api/assets/{a['id']}/report", content=gzip.compress(json.dumps(fixed).encode()))
    assert await service.tick(factory) == 1
    closed = [f for f in (await admin.get("/api/findings?status=fixed&source=pkg")).json()
              if f["rule_id"] == "CVE-2099-1001"]
    assert len(closed) == 1


async def test_failed_engine_does_not_close(app, admin, factory, monkeypatch):
    async def fake_ok(sbom, b2s):
        return {"grype": engines.parse_grype(GRYPE), "trivy": []}, {}

    async def fake_broken(sbom, b2s):
        return {}, {"grype": "timeout", "trivy": "no trivy db"}

    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    monkeypatch.setattr(service, "_run_external", fake_ok)
    a = await make_asset(admin)
    await admin.post(f"/api/assets/{a['id']}/report", content=gzip.compress(json.dumps(make_report()).encode()))
    await service.tick(factory)
    assert len((await admin.get("/api/findings?source=pkg")).json()) == 2
    monkeypatch.setattr(service, "_run_external", fake_broken)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v2")  # базы обновились - перезапуск движков
    await service.tick(factory)
    # движки упали - найденное ими раньше остается открытым
    assert len((await admin.get("/api/findings?source=pkg")).json()) == 2
    async with factory() as db:
        hm = (await db.scalars(select(HostMatch))).one()
        assert "timeout" in hm.error


async def _pkg_state(factory) -> dict[str, tuple]:
    async with factory() as db:
        return {f.rule_id: (f.status, f.priority, f.exposed)
                for f in (await db.scalars(select(Finding).where(Finding.source == "pkg"))).all()}


async def test_cap_keeps_most_urgent_and_closes_only_what_is_gone(app, admin, factory, monkeypatch):
    """Находок больше MAX_PKG_FINDINGS: остаются самые срочные (а не первые по порядку движков), отброшенные не
    закрываются - они не исправлены. Раньше P1 из Trivy (последний движок) отбрасывалась и закрывалась как
    исправленная, а потом предел выключал закрытие целиком: у сервера сверх предела не закрывалось ничего,
    даже исправленное (рабочая панель, 11.12). Теперь исчезнувшая находка закрывается, а предел виден в /updates."""
    from app import findings
    from app.models import Vuln

    async with factory() as db:
        db.add(Vuln(id="CVE-2099-3003", severity="high", kev=True, title="Synthetic KEV flaw", sources=["test"]))
        await db.commit()
    extra = [osv_engine.Match(engine="grype", vuln_id="CVE-2099-3004", pkg_key="deb:zlib@1.0", name="zlib",
                              version="1.0", type="deb", fix="1.1", fix_state="fixed", severity="low")]

    async def fake(sbom, b2s):
        return {"grype": engines.parse_grype(GRYPE) + extra, "trivy": engines.parse_trivy(TRIVY, b2s)}, {}

    monkeypatch.setattr(service, "_run_external", fake)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    a = await make_asset(admin)
    await _post_report(admin, a["id"], make_report())
    assert await service.tick(factory) == 1
    # glibc: KEV без исправления - P1 («ограничьте доступ»), только Trivy; openssh: CVSS 8.1, sshd открыт - P2
    want = {"CVE-2099-3003": ("open", "P1", False), "CVE-2099-1001": ("open", "P2", True),
            "CVE-2099-2002": ("open", "P3", False), "CVE-2099-3004": ("open", "P4", False)}
    assert await _pkg_state(factory) == want
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()["match"]
    assert (up["dropped"], up["image_dropped"]) == (0, 0) and up["limit"] == service.MAX_PKG_FINDINGS

    # zlib обновили (CVE-2099-3004 больше нет), а находок все равно больше предела: P3 отброшена и остается
    # открытой, исчезнувшая закрывается
    extra.clear()
    monkeypatch.setattr(service, "MAX_PKG_FINDINGS", 2)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v2")  # перезапуск движков
    assert await service.tick(factory) == 1
    assert await _pkg_state(factory) == {**want, "CVE-2099-3004": ("fixed", "P4", False)}
    async with factory() as db:
        hm = (await db.scalars(select(HostMatch).where(HostMatch.asset_id == a["id"]))).one()
        assert hm.stats["dropped"] == 1 and hm.stats["limit"] == 2 and hm.stats["findings"]["fixed"] == 1
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()["match"]
    assert (up["dropped"], up["limit"], up["image_dropped"]) == (1, 2, 0)

    kept, over = service._cap([{"source": "pkg", "priority": p, "severity": "high", "rule_id": r, "location": "deb:x"}
                               for p, r in (("P4", "a"), ("P2", "b"), ("P1", "c"))], 2)
    assert [it["rule_id"] for it in kept] == ["c", "b"] and over == {findings.fingerprint("pkg", "a", "deb:x")}


async def test_language_library_named_like_a_service_is_not_exposed(app, admin, factory, monkeypatch):
    """Библиотека python redis при redis-server на всех интерфейсах - клиент службы, а не служба: ее CVE не
    «открыта наружу» (раньше CVSS 7.5 давал ей P2 вместо P3). Пакет ОС redis и бинарник redis - открыты."""
    def m(key, name, ptype, cve):
        return osv_engine.Match(engine="grype", vuln_id=cve, pkg_key=key, name=name, version="4.0.0", type=ptype,
                                fix="9.9.9", fix_state="fixed", severity="high", cvss=7.5)

    async def fake(sbom, b2s):
        return {"grype": [m("python:redis@4.0.0", "redis", "python", "CVE-2099-6001"),
                          m("npm:mysql@4.0.0", "mysql", "npm", "CVE-2099-6004"),
                          m("deb:redis", "redis", "deb", "CVE-2099-6002"),
                          m("binary:redis@4.0.0", "redis", "binary", "CVE-2099-6003")], "trivy": []}, {}

    monkeypatch.setattr(service, "_run_external", fake)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    a = await make_asset(admin)
    report = make_report()
    report["listening"] += [{"proto": "tcp", "address": "0.0.0.0", "port": 6379, "process": "redis-server"},  # noqa: S104
                            {"proto": "tcp", "address": "::", "port": 3306, "process": "mysqld"}]
    await _post_report(admin, a["id"], report)
    assert await service.tick(factory) == 1
    got = await _pkg_state(factory)
    assert got["CVE-2099-6001"] == ("open", "P3", False) and got["CVE-2099-6004"] == ("open", "P3", False)
    assert got["CVE-2099-6002"] == ("open", "P2", True) and got["CVE-2099-6003"] == ("open", "P2", True)


async def _osv_scope(factory, loaded: list[str]) -> None:
    """Состояние источника OSV: какие выпуски ОС загружены целиком (см. feeds/osv_scope.py)."""
    async with factory() as db:
        await osv_scope.Scope(bases=["Debian"], loaded={e: utcnow().isoformat() for e in loaded},
                              needed={}).save(db)
        await store.bump_generation(db, store.OSV_GENERATION)
        await db.commit()


async def test_osv_release_still_loading_is_reported(app, admin, factory, monkeypatch):
    """Сервер перешел на выпуск ОС, которого еще нет в базе OSV: matcher говорит об этом прямо
    и не закрывает находки пакетов ОС, языковые экосистемы проверяются как раньше."""
    async def fake_external(sbom, b2s):
        return {"grype": [], "trivy": []}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    await _load_osv(factory, [
        _osv_doc("DEBIAN-CVE-2099-1001", "CVE-2099-1001", "Debian:11", "openssh", fixed="1:8.4p1-5+deb11u2"),
        _osv_doc("PYSEC-2099-2", "CVE-2099-2002", "PyPI", "requests", fixed="2.31.0", introduced="2.0"),
    ])
    await _osv_scope(factory, ["Debian:11"])
    a = await make_asset(admin)
    await admin.post(f"/api/assets/{a['id']}/report", content=gzip.compress(json.dumps(make_report()).encode()))
    assert await service.tick(factory) == 1

    async def open_rules() -> set[str]:
        return {f["rule_id"] for f in (await admin.get("/api/findings?source=pkg")).json() if f["status"] == "open"}

    assert await open_rules() == {"CVE-2099-1001", "CVE-2099-2002"}

    upgraded = make_report()
    upgraded["host"]["os"]["version_id"] = "12"
    await admin.post(f"/api/assets/{a['id']}/report", content=gzip.compress(json.dumps(upgraded).encode()))
    assert await service.tick(factory) == 1
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert "Debian:12 is still loading" in up["match"]["errors"]["osv"]
    assert up["match"]["engines"]["osv"] == 1  # requests из PyPI найден
    # OSV пакеты ОС не проверил - находка Debian не «исправлена»
    assert await open_rules() == {"CVE-2099-1001", "CVE-2099-2002"}
    async with factory() as db:
        assert "still loading" in (await db.scalars(select(HostMatch))).one().error

    # источник догрузил Debian:12 и сменил поколение: сервер пересопоставляется без ошибки
    await _load_osv(factory, [
        _osv_doc("DSA-2099-1", "CVE-2099-1001", "Debian:12", "openssh", fixed="1:9.2p1-2+deb12u9"),
    ])
    await _osv_scope(factory, ["Debian:11", "Debian:12"])
    assert await service.tick(factory) == 1
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert up["match"]["errors"] == {} and up["match"]["engines"]["osv"] == 2
    assert await open_rules() == {"CVE-2099-1001", "CVE-2099-2002"}


async def test_due_dates(app, admin, factory):
    from app import findings
    from app.models import Job

    a = await make_asset(admin)
    async with factory() as db:
        job = Job(asset_id=a["id"], kind="collect", profile="passive", status="succeeded")
        db.add(job)
        await db.flush()
        item = {"source": "pkg", "rule_id": "CVE-2099-5005", "title": "x", "severity": "high",
                "location": "deb:x", "priority": "P3"}
        await findings.ingest(db, job, [item], ["pkg"], sources=["pkg"])
        await db.commit()
        f = (await db.scalars(select(Finding))).one()
        assert f.due_at - f.first_seen_at == timedelta(days=30)
        # CVE попала в KEV: приоритет вырос, срок пересчитан от первого обнаружения
        await findings.ingest(db, job, [{**item, "priority": "P1"}], ["pkg"], sources=["pkg"])
        await db.commit()
        await db.refresh(f)
        assert f.priority == "P1" and f.due_at - f.first_seen_at == timedelta(hours=48)
        assert f.due_at > utcnow() - timedelta(minutes=1)


# ---------------------------------------------------------------- транзакции и кэш matcher
# Пока работают Grype и Trivy, ни у одного соединения базы нет открытой транзакции:
# долгая транзакция держит горизонт VACUUM, и мертвые строки не убираются во всей базе.
IN_TX = text(
    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()"
    " AND backend_type = 'client backend'"
    " AND (xact_start IS NOT NULL OR backend_xid IS NOT NULL OR backend_xmin IS NOT NULL)")
LOCK_HOLDER = text(
    "SELECT a.state, a.xact_start FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid"
    " WHERE l.locktype = 'advisory' AND l.classid = :k AND l.objid = :a AND l.objsubid = 2 AND l.granted")


async def _db_state(factory, asset_id: int | None = None) -> dict:
    async with factory() as db:
        state = {"in_tx": await db.scalar(IN_TX)}
        if asset_id is not None:
            state["lock"] = [tuple(r) for r in (await db.execute(
                LOCK_HOLDER, {"k": service.LOCK_ID, "a": asset_id})).all()]
        await db.rollback()
    return state


async def _post_report(admin, asset_id: int, report: dict) -> None:
    r = await admin.post(f"/api/assets/{asset_id}/report", content=gzip.compress(json.dumps(report).encode()))
    assert r.status_code == 200, r.text


async def test_engines_run_without_open_transaction(app, admin, factory, monkeypatch):
    seen = []
    a = await make_asset(admin)

    async def fake_external(sbom, binary_to_source):
        seen.append(await _db_state(factory, a["id"]))
        # второй экземпляр matcher занятый сервер пропускает
        seen.append({"nested_tick": await service.tick(factory)})
        return {"grype": engines.parse_grype(GRYPE), "trivy": engines.parse_trivy(TRIVY, binary_to_source)}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    await _post_report(admin, a["id"], make_report())
    assert await service.tick(factory) == 1
    state, nested = seen[0], seen[1]
    assert state["in_tx"] == 0
    # замок на сервер держит соединение, которое простаивает вне транзакции
    assert state["lock"] == [("idle", None)]
    assert nested == {"nested_tick": 0}
    assert (await _db_state(factory, a["id"]))["lock"] == []  # после прохода замок снят
    assert len((await admin.get("/api/findings?source=pkg")).json()) == 3


async def test_ci_engines_run_without_open_transaction(app, factory, monkeypatch):
    from app.match import ci
    from app.models import CiCheck

    seen = []

    async def fake_external(sbom, b2s):
        assert sbom == b"x"
        seen.append((await _db_state(factory))["in_tx"])
        return {"grype": engines.parse_grype(GRYPE), "trivy": []}, {}

    monkeypatch.setattr(ci, "_run_external", fake_external)
    async with factory() as db:
        db.add(CiCheck(project="shop", fail_on="P2", status="queued", format="cyclonedx", sbom=b"x"))
        await db.commit()
    assert await ci.tick(factory) == 1
    assert seen == [0]
    async with factory() as db:
        c = (await db.scalars(select(CiCheck))).one()
        assert c.status == "done" and c.result["total"] == 2 and c.finished_at is not None
        assert c.sbom is None  # SBOM после проверки не хранится: он нужен только движкам
        await db.delete(c)  # ci_checks между тестами не очищается
        await db.commit()


async def test_new_snapshot_during_match_is_not_overwritten(app, admin, factory, monkeypatch):
    a = await make_asset(admin)
    calls = []
    fixed = make_report()
    fixed["packages"][0]["version"] = fixed["packages"][0]["source_version"] = "1:8.4p1-5+deb11u2"

    async def fake_external(sbom, binary_to_source):
        calls.append(1)
        if len(calls) == 1:
            await _post_report(admin, a["id"], fixed)  # пока работали движки, пришел новый снимок
        return {"grype": engines.parse_grype(GRYPE), "trivy": []}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    await _post_report(admin, a["id"], make_report())
    # результат по старому снимку не записан
    assert await service.tick(factory) == 0
    async with factory() as db:
        assert (await db.scalars(select(HostMatch))).all() == []
        assert (await db.scalars(select(Finding).where(Finding.source == "pkg"))).all() == []
    # следующий проход сопоставляет новый снимок
    assert await service.tick(factory) == 1 and len(calls) == 2
    async with factory() as db:
        latest = await db.scalar(select(func.max(HostSnapshot.id)).where(HostSnapshot.asset_id == a["id"]))
        assert (await db.scalars(select(HostMatch))).one().snapshot_id == latest
    assert len((await admin.get("/api/findings?source=pkg")).json()) == 2


async def test_match_written_meanwhile_is_not_overwritten(app, admin, factory, monkeypatch):
    """host_match изменился, пока работали движки: старый результат отбрасывается."""
    a = await make_asset(admin)

    async def fake_ok(sbom, binary_to_source):
        return {"grype": engines.parse_grype(GRYPE), "trivy": []}, {}

    async def fake_slow(sbom, binary_to_source):
        async with factory() as db:
            await db.execute(text("UPDATE host_match SET matched_at = now(), error = 'newer'"))
            await db.commit()
        return {"grype": [], "trivy": []}, {}

    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    monkeypatch.setattr(service, "_run_external", fake_ok)
    await _post_report(admin, a["id"], make_report())
    assert await service.tick(factory) == 1
    monkeypatch.setattr(service, "_run_external", fake_slow)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v2")
    assert await service.tick(factory) == 0
    async with factory() as db:
        hm = (await db.scalars(select(HostMatch))).one()
        assert hm.error == "newer" and hm.grype_db == "v1"
    assert len((await admin.get("/api/findings?source=pkg")).json()) == 2


async def test_cache_written_only_when_engines_rerun(app, admin, factory, monkeypatch):
    calls = []

    async def fake_external(sbom, binary_to_source):
        calls.append(1)
        return {"grype": engines.parse_grype(GRYPE), "trivy": engines.parse_trivy(TRIVY, binary_to_source)}, {}

    async def stored(db):
        return (await db.scalars(select(HostMatch).options(undefer(HostMatch.cache)))).one()

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    a = await make_asset(admin)
    await _post_report(admin, a["id"], make_report())

    writes: list[str] = []

    def listen(conn, cursor, statement, params, context, executemany):
        if statement.lstrip().upper().startswith("INSERT INTO HOST_MATCH"):
            writes.append(statement)

    def writes_cache(i: int) -> bool:
        return re.search(r"\bcache\b", writes[i]) is not None

    sync_engine = factory.kw["bind"].sync_engine
    event.listen(sync_engine, "before_cursor_execute", listen)
    try:
        assert await service.tick(factory) == 1
        assert len(writes) == 1 and writes_cache(0)
        async with factory() as db:
            hm = await stored(db)
            # stats маленький, кэш в своей колонке
            assert "cache" not in hm.stats and "images" not in hm.stats and hm.stats["engines"]["grype"] == 2
            cache = hm.cache
            assert set(cache) == {"host", "images", "fmt"} and len(cache["host"]["trivy"]) == 3
        before = sorted((f["location"], f["rule_id"]) for f in (await admin.get("/api/findings?source=pkg")).json())

        # ретро-сопоставление по OSV: движки не перезапускаются, колонка кэша не пишется
        async with factory() as db:
            await store.bump_generation(db, store.OSV_GENERATION)
            await db.commit()
        assert await service.tick(factory) == 1 and len(calls) == 1
        assert len(writes) == 2 and not writes_cache(1)
        async with factory() as db:
            assert (await stored(db)).cache == cache
        after = sorted((f["location"], f["rule_id"]) for f in (await admin.get("/api/findings?source=pkg")).json())
        assert after == before

        # кэш старого вида в stats (строку записал прежний matcher): читается без перезапуска
        # движков и переносится в колонку
        async with factory() as db:
            await db.execute(text(
                "UPDATE host_match SET stats = stats || jsonb_build_object('cache', cache->'host',"
                " 'images', cache->'images'), cache = NULL"))
            await store.bump_generation(db, store.OSV_GENERATION)
            await db.commit()
        assert await service.tick(factory) == 1 and len(calls) == 1
        assert len(writes) == 3 and writes_cache(2)
        async with factory() as db:
            hm = await stored(db)
            assert hm.cache == cache and "cache" not in hm.stats and "images" not in hm.stats

        # базы Grype и Trivy обновились: движки перезапускаются, кэш переписывается
        monkeypatch.setattr(engines, "db_version", lambda engine: "v2")
        assert await service.tick(factory) == 1 and len(calls) == 2
        assert len(writes) == 4 and writes_cache(3)
    finally:
        event.remove(sync_engine, "before_cursor_execute", listen)


async def test_migration_moves_cache_out_of_stats(app, admin, factory):
    """0024 переносит кэш из stats в колонку без пересборки, откат возвращает как было."""
    from tests.test_retention import _alembic, _head

    old_stats = {"engines": {"osv": 1}, "cache": {"grype": [{"vuln_id": "CVE-2099-1"}], "trivy": []},
                 "images": {"sha256:1": {"grype": [], "trivy": []}}}
    ids = [(await make_asset(admin, target=f"192.0.2.{20 + i}"))["id"] for i in range(2)]
    insert_old = text(
        "INSERT INTO host_match (asset_id, snapshot_id, osv_generation, trivy_db, grype_db, duration_ms, stats, error)"
        " VALUES (:a, 1, '', '', '', 0, CAST(:st AS jsonb), '')")
    await asyncio.to_thread(_alembic, "downgrade", "0021")
    try:
        async with factory() as db:
            await db.execute(insert_old, {"a": ids[0], "st": json.dumps(old_stats)})
            await db.execute(insert_old, {"a": ids[1], "st": json.dumps({"engines": {}})})
            await db.commit()
    finally:
        await asyncio.to_thread(_alembic, "upgrade", "head")
        await factory.kw["bind"].dispose()  # у соединений пула могли остаться планы старой схемы
    async with factory() as db:
        assert await db.scalar(text("SELECT version_num FROM alembic_version")) == _head()
        rows = [tuple(r) for r in (await db.execute(
            text("SELECT stats, cache FROM host_match ORDER BY asset_id"))).all()]
    assert rows[0] == ({"engines": {"osv": 1}}, {"host": old_stats["cache"], "images": old_stats["images"]})
    assert rows[1] == ({"engines": {}}, None)
    await asyncio.to_thread(_alembic, "downgrade", "0021")
    try:
        async with factory() as db:
            back = await db.scalar(text("SELECT stats FROM host_match WHERE asset_id = :a"), {"a": ids[0]})
    finally:
        await asyncio.to_thread(_alembic, "upgrade", "head")
        await factory.kw["bind"].dispose()
    assert back == old_stats
