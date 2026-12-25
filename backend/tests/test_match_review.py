"""Регрессии ревью сопоставления (15.12.2026): вердикт CNA в три значения, открытая ветка без исправления,
единая классификация сборок, обрезка находок служб без закрытия, сбой взятия задачи matcher, свежесть агента,
записи CNA программ Windows, Exchange по самому новому SU, ручное open поверх авто-«не затронуто», имена пакетов
от агента в командах. Данные синтетические, адреса документационные."""

from datetime import timedelta

import pytest
from sqlalchemy import select, update

from app import findings
from app import tasks as tk
from app.feeds import parse
from app.match import merge, msproducts, ranges, service, services, thirdparty, winapps
from app.match.msproducts import Fix, Item
from app.match.osv_engine import Match
from app.match.services import AFFECTED, NOT_AFFECTED, UNKNOWN, CnaList
from app.match.versions import DISTRO, THIRD_PARTY, build_origin
from app.models import Finding, HostSnapshot, Job, Vuln
from app.sessions import utcnow

from .conftest import add_rule, make_asset
from .test_service_match import _external, _kev, _port
from .test_svc_agent_version import KEV_CVE, _rows, _scan, _setup, _snapshot, _svc

APACHE = ["2.4.0 .. <2.4.60", "2.5.0 .. <*"]
# F5 (CVE JSON 5): «1.5.13 .. <*» с changes at 1.26.2 / 1.27.1 unaffected, defaultStatus unknown
F5_CHANGES = CnaList(["1.5.13 .. <*", "1.27.1 (fixed)", "1.26.2 (fixed)"], default="unknown")
PHP = CnaList(["8.1.* .. <8.1.29", "8.2.* .. <8.2.20", "8.3.* .. <8.3.8"], default="affected")


@pytest.mark.parametrize(("cna", "version", "expect"), [
    # открытая ветка выше всех исправлений - новая ветка без исправления, а не «новее всех исправлений»
    (APACHE, "2.5.1", (AFFECTED, "")),
    (APACHE, "2.4.59", (AFFECTED, "2.4.60")),
    (APACHE, "2.4.60", (NOT_AFFECTED, "")),
    (APACHE, "2.3.9", (NOT_AFFECTED, "")),
    # «(unknown)» - не знаем, а не «не затронута»
    (["1.0.0 .. <2.0.0 (unknown)", "3.0.0 .. <3.0.5"], "1.5.0", (UNKNOWN, "")),
    (["1.0.0 .. <2.0.0 (unknown)", "3.0.0 .. <3.0.5"], "3.0.1", (AFFECTED, "3.0.5")),
    # список обрезан при загрузке: вне оставшихся строк - не знаем
    (CnaList(["1.0.0 .. <1.2.0"], truncated=True), "1.5.0", (UNKNOWN, "")),
    (CnaList(["1.0.0 .. <1.2.0"], truncated=True), "1.1.0", (AFFECTED, "1.2.0")),
    # одни «не затронута»: о других версиях запись молчит
    (["8.22.3 (unaffected)"], "8.10.0", (UNKNOWN, "")),
    (["8.22.3 (unaffected)"], "8.22.3", (NOT_AFFECTED, "")),
    # непонятная строка рядом с понятными: «не затронута» понижается до «не знаем»
    (["1.0.0 .. <1.2.0", "all versions"], "1.3.0", (UNKNOWN, "")),
    # F5 с changes и defaultStatus unknown
    (F5_CHANGES, "1.26.1", (AFFECTED, "1.26.2")),
    (F5_CHANGES, "1.26.2", (NOT_AFFECTED, "")),
    (F5_CHANGES, "1.25.5", (AFFECTED, "1.26.2")),
    (F5_CHANGES, "1.28.0", (NOT_AFFECTED, "")),
    (F5_CHANGES, "1.4.0", (UNKNOWN, "")),
    # PHP: defaultStatus affected - ветка без исправления затронута, ветка с исправлением - по нему
    (PHP, "8.1.28", (AFFECTED, "8.1.29")),
    (PHP, "8.1.29", (NOT_AFFECTED, "")),
    (PHP, "7.4.33", (AFFECTED, "8.1.29")),
    (PHP, "8.4.0", (NOT_AFFECTED, "")),
    # defaultStatus unknown без открытой ветки: выше исправления - не затронута, ниже диапазона - не знаем
    (CnaList(["1.0.0 .. <1.2.0"], default="unknown"), "1.3.0", (NOT_AFFECTED, "")),
    (CnaList(["1.0.0 .. <1.2.0"], default="unknown"), "0.9.0", (UNKNOWN, "")),
])
def test_cna_verdict(cna, version, expect):
    assert services.cna_verdict(cna, version) == expect


def test_cna_known_needs_affected_lines():
    assert services.cna_known(["1.0.0 .. <1.2.0"]) and services.cna_known(["1.26.2 (fixed)"])
    assert not services.cna_known(["8.22.3 (unaffected)"])
    assert not services.cna_known([">= 2.6, < 7.4.3"])  # Redis: текст вместо версий
    assert not services.cna_known(["1.0.0 .. <2.0.0 (unknown)"])


def test_parse_cve_record_keeps_default_changes_and_truncated():
    many = [{"version": f"1.{i}.0", "lessThan": f"1.{i}.5", "status": "affected"}
            for i in range(parse.CNA_MAX_VERSIONS + 1)]
    doc = {"cveMetadata": {"cveId": "CVE-2099-7001", "state": "PUBLISHED"},
           "containers": {"cna": {"descriptions": [{"lang": "en", "value": "x"}], "affected": [
               {"vendor": "F5", "product": "NGINX Open Source", "defaultStatus": "unknown",
                "versions": [{"version": "1.5.13", "lessThan": "*", "status": "affected", "versionType": "semver",
                              "changes": [{"at": "1.27.1", "status": "unaffected"},
                                          {"at": "1.26.2", "status": "unaffected"}]}]},
               {"vendor": "Example", "product": "kernel", "versions": many}]}}}
    rec = parse.parse_cve_record(doc)
    f5, kernel = rec["affected"]
    assert f5["versions"] == ["1.5.13 .. <*", "1.27.1 (fixed)", "1.26.2 (fixed)"] and f5["default"] == "unknown"
    assert "truncated" not in f5
    assert kernel["truncated"] is True and len(kernel["versions"]) == parse.CNA_MAX_VERSIONS
    lists = services.cna_products(rec["affected"], {"nginx open source", "nginx"})
    assert lists and lists[0].default == "unknown" and not lists[0].truncated


@pytest.mark.parametrize(("version", "kind", "distro"), [
    # архив дистрибутива
    ("1.24.0-2ubuntu7.21", DISTRO, "Ubuntu"), ("1:9.6p1-3ubuntu13.20", DISTRO, "Ubuntu"),
    ("1.2-3~ubuntu24.04.1", DISTRO, "Ubuntu"), ("2:21.0.0-0ubuntu1~cloud0", DISTRO, "Ubuntu"),
    ("1.22.1-9+deb12u3", DISTRO, "Debian"), ("1.2-3~deb12u1", DISTRO, "Debian"), ("1.2-3~bpo12+1", DISTRO, "Debian"),
    ("1.20.1-14.el9_2.1", DISTRO, "RHEL"),
    # сторонние сборки (nginx.org; MySQL APT, Remi, PGDG, MariaDB.org, Sury, PPA, Docker)
    ("1.30.9-1~noble", THIRD_PARTY, ""), ("8.0.40-1ubuntu22.04", THIRD_PARTY, ""),
    ("8.3.14-1.el9.remi", THIRD_PARTY, ""), ("16.6-1.pgdg24.04+1", THIRD_PARTY, ""),
    ("1:11.4.4+maria~ubu2404", THIRD_PARTY, ""), ("8.3.14-1+ubuntu24.04.1+deb.sury.org+1", THIRD_PARTY, ""),
    ("2.10.1-4ubuntu1.5~ppa1", THIRD_PARTY, ""), ("5:27.3.1-1~ubuntu.24.04~noble", THIRD_PARTY, ""),
    ("1.26.2-1.el9.ngx", THIRD_PARTY, ""),
    # без признаков
    ("1.30-1", "", ""), ("2.4", "", ""),
])
def test_build_origin(version, kind, distro):
    assert build_origin(version) == (kind, distro)
    assert services.distro_build(version) == distro


def _m(version: str) -> merge.Merged:
    return merge.Merged(vuln_id="CVE-2099-7002", pkg_key="deb:nginx", name="nginx", version=version, type="deb",
                        fix="", fix_state="affected", engines=["grype"])


def test_third_party_judge_unknown_is_not_not_affected():
    """Запись апстрима только «не затронута» о другой версии или обрезана: не «не затронута», а third_party."""
    only_unaffected = [{"vendor": "F5", "product": "NGINX Open Source", "versions": ["1.30.9 (unaffected)"]}]
    assert thirdparty.judge(_m("1.30.7-1~noble"), only_unaffected).kind == "unknown"
    cut = [{"vendor": "F5", "product": "NGINX Open Source", "versions": ["1.29.0 .. <1.29.5"], "truncated": True}]
    d = thirdparty.judge(_m("1.30.9-1~noble"), cut)
    assert d.kind == "unknown"
    affected = [{"vendor": "F5", "product": "NGINX Open Source", "versions": ["1.30.0 .. <1.30.10"],
                 "truncated": True}]
    assert (thirdparty.judge(_m("1.30.9-1~noble"), affected).kind, thirdparty.judge(
        _m("1.30.9-1~noble"), affected).fix) == ("affected", "1.30.10")


def test_likely_not_dropped_by_unparsed_cna():
    """«Вероятно затронут» (версия скрыта, копия на сервере сайта) пропадает, только если понятная запись CNA
    говорит о копии «не затронута»: неразобранные строки (Redis: текст вместо версий) находку не убирают."""
    s = services.Service("192.0.2.40", "nginx", "", "nginx", ports=[80], confidence="high")
    now = utcnow()
    copies = {"nginx": [("1.30.9", "package nginx 1.30.9-1~noble on srv")]}

    def vuln(versions: list[str]) -> Vuln:
        return Vuln(id="CVE-2099-7003", title="nginx", severity="critical", cvss_score=9.8, kev=False,
                    published=now - timedelta(days=3),
                    affected=[{"vendor": "F5", "product": "NGINX Open Source", "versions": versions}])

    assert "?CVE-2099-7003" in services.match([s], [], [vuln([">= 1.0, < 2.0"])], now, copies).get(0, {})
    assert "?CVE-2099-7003" in services.match([s], [], [vuln(["1.30.0 .. <1.31.0"])], now, copies).get(0, {})
    assert "?CVE-2099-7003" not in services.match([s], [], [vuln(["1.0.0 .. <1.20.0"])], now, copies).get(0, {})


# ---------------------------------------------------------------- matcher служб
NGINX_A, NGINX_B = "CVE-2099-7101", "CVE-2099-7102"


async def test_service_cap_keeps_dropped_findings_open(app, admin, factory, monkeypatch):
    """Находки сверх MAX_PER_SERVICE не записываются, но и не закрываются: раньше они уходили в fixed и
    открывались снова при сдвиге границы (KEV, EPSS)."""
    async with factory() as db:
        for cve in (NGINX_A, NGINX_B):
            db.add(Vuln(id=cve, title="nginx", severity="high", cvss_score=7.5, affected=[],
                        published=utcnow() - timedelta(days=400)))
        await db.commit()

    async def fake_grype(doc: bytes):
        return [Match(engine="grype", vuln_id=c, pkg_key="UnknownPackage:nginx@1.18.0", name="nginx",
                      version="1.18.0", type="UnknownPackage", fix="1.20.1", severity="high", cvss=7.5)
                for c in (NGINX_A, NGINX_B)]

    monkeypatch.setattr(services, "run_grype", fake_grype)
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", "192.0.2.41", "svc-cap")
    job_id = await _external(app, admin, a["id"], [_port(8080, "nginx", "1.18.0")], ip="192.0.2.41")
    assert await services.tick(factory) == 1

    async def svc():
        async with factory() as db:
            return {f.rule_id: f for f in (await db.scalars(select(Finding).where(
                Finding.asset_id == a["id"], Finding.source == "svc"))).all()}

    assert {k: f.status for k, f in (await svc()).items()} == {f"svc.{NGINX_A}": "open", f"svc.{NGINX_B}": "open"}
    monkeypatch.setattr(services, "MAX_PER_SERVICE", 1)
    await _kev(factory, NGINX_B)  # B - P1 и остается, A - сверх предела
    assert await services.tick(factory) == 1
    rows = await svc()
    assert rows[f"svc.{NGINX_B}"].priority == "P1"
    assert rows[f"svc.{NGINX_A}"].status == "open"
    async with factory() as db:
        assert (await db.get(Job, job_id)).result["svc_match"]["dropped"] == 1


async def test_failed_take_marks_job_failed_and_queue_moves(app, admin, factory, monkeypatch):
    """Исключение при чтении инвентаря (infer_hidden, agent_resolve): задача failed с причиной, а не queued
    навсегда; следующая задача очереди сопоставляется."""
    async def fake_grype(doc: bytes):
        return []

    monkeypatch.setattr(services, "run_grype", fake_grype)
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", "192.0.2.42", "svc-take-a")
    b = await make_asset(admin, "host", "192.0.2.43", "svc-take-b")
    bad = await _external(app, admin, a["id"], [_port(8080, "nginx", "1.18.0")], ip="192.0.2.42")
    good = await _external(app, admin, b["id"], [_port(8080, "nginx", "1.18.0")], ip="192.0.2.43")
    real = services.infer_hidden

    async def broken(db, job, svcs):
        if job.id == bad:
            raise RuntimeError("boom")
        return await real(db, job, svcs)

    monkeypatch.setattr(services, "infer_hidden", broken)
    assert await services.tick(factory) == 1
    async with factory() as db:
        j = await db.get(Job, bad)
        assert j.svc_match == "failed" and j.svc_attempts == 0
        assert j.result["svc_match"]["error"] == "RuntimeError while reading the inventory"
        assert (await db.get(Job, good)).svc_match == "done"
    assert await services.tick(factory) == 0  # та же метка базы: failed не берется снова


async def test_stale_or_k8s_agent_snapshot_is_not_used(app, admin, factory, monkeypatch):
    """Снимок агента старше AGENT_FRESH или снимок кластера (k8s) версию скрытой службы не подтверждают."""
    a = await _setup(app, admin, factory, monkeypatch, "stale-agent")
    await _scan(app, factory, a["id"], [_svc("1.24.0")])
    await services.tick(factory)
    snap = await _snapshot(factory, a["id"], [("os", "deb", "nginx", "1.30.9-1~noble")])
    async with factory() as db:
        # свежесть - по времени приема (received_at), а не по часам агента
        old = utcnow() - services.AGENT_FRESH - timedelta(days=1)
        await db.execute(update(HostSnapshot).where(HostSnapshot.id == snap).values(collected_at=old, received_at=old))
        await db.commit()
    await _scan(app, factory, a["id"], [_svc("")])
    assert await services.tick(factory) == 1
    kev = (await _rows(factory, a["id"]))[f"svc.{KEV_CVE}"]
    assert kev.status == "open" and kev.package_version == "1.24.0"
    assert "is older than 7 days" in kev.evidence

    snap = await _snapshot(factory, a["id"], [("os", "deb", "nginx", "1.30.9-1~noble")])
    async with factory() as db:
        await db.execute(update(HostSnapshot).where(HostSnapshot.id == snap).values(mode="k8s"))
        await db.commit()
    await _scan(app, factory, a["id"], [_svc("")])
    assert await services.tick(factory) == 1
    kev = (await _rows(factory, a["id"]))[f"svc.{KEV_CVE}"]
    assert kev.status == "open" and kev.package_version == "1.24.0"


# ---------------------------------------------------------------- программы Windows
def _cna(cve: str, versions, default: str = "", truncated: bool = False) -> winapps.CnaEntry:
    return winapps.CnaEntry(cve=cve, product="vmware_tools", vendor_name="VMware", product_name="Tools",
                            versions=tuple(versions), platforms=("Windows",), description="VMware Tools issue.",
                            default=default, truncated=truncated)


def test_winapps_cna_default_affected_and_truncated():
    assert winapps.cna_hit(["12.0.0 .. <12.5.1"], "11.2.5", default="affected") == (True, "12.5.1")
    assert winapps.cna_hit(["12.0.0 .. <12.5.1"], "11.2.5") == (False, "")
    progs = [winapps.identify("VMware Tools", "12.5.4.24937393", "Broadcom Inc.", "x64")]
    found, _notes, unsure = winapps.cna_decide(progs, [_cna("CVE-2099-7201", ["12.0.0 .. <12.5.1"],
                                                            truncated=True)], {}, set())
    assert found == [] and unsure == {progs[0].key}


async def test_windows_cna_without_grype_db_is_engine_error(monkeypatch):
    """Базы Grype нет: записи CNA не проверены - ошибка движка cna, находки программ не закрываются."""
    from .test_windows import _win_input

    async def no_grype(progs):
        return []

    monkeypatch.setattr(winapps, "match", no_grype)
    monkeypatch.setattr(winapps, "_grype_db", lambda: None)
    inp = _win_input({}, {"packages": "p1", "rules": service.rules_version()}, None)
    inp.win_programs = [winapps.identify("VMware Tools", "11.2.5.17337674", "VMware, Inc.", "x64")]
    inp.win_cna = [_cna("CVE-2099-7202", ["0 .. <12.0.0"])]
    await service._compute_windows(inp, False)
    assert "cna" in inp.errors and service.WINDOWS_PLACES[service.WIN_CNA] == "windows-program:"
    assert inp.win_cna_found == []


def test_exchange_reissued_cve_needs_the_newest_su():
    """CVE переиздана с новым SU: сервер на старом SU затронут, исправление - самое новое."""
    ex = "Microsoft Exchange Server 2019 Cumulative Update 15"
    fixes = [Fix("CVE-2099-7301", ex.lower(), "KB1000001", ["15.02.1748.055"], 8.0, "important"),
             Fix("CVE-2099-7301", ex.lower(), "KB1000002", ["15.02.1748.060"], 8.0, "important")]
    it = Item("exchange", "msapp:exchange", "Exchange Server 2019 CU15", "15.2.1748.57")
    out, kbs, note = msproducts.decide_exchange(it, fixes)
    assert not note and [m.vuln_id for m in out] == ["CVE-2099-7301"]
    assert out[0].fix.startswith("15.02.1748.060") and kbs[("msapp:exchange", "CVE-2099-7301")] == "KB1000002"
    it = Item("exchange", "msapp:exchange", "Exchange Server 2019 CU15", "15.2.1748.60")
    assert msproducts.decide_exchange(it, fixes)[0] == []


# ---------------------------------------------------------------- разное
def test_osv_ranges_mark_truncation():
    events = [{"introduced": f"1.{i}"} if i % 2 == 0 else {"fixed": f"1.{i}"} for i in range(ranges.MAX_RANGES * 2 + 2)]
    doc = ranges.intervals_from_osv({"ranges": [{"type": "ECOSYSTEM", "events": events}]})
    assert len(doc["r"]) == ranges.MAX_RANGES and doc["t"] is True
    assert "t" not in ranges.intervals_from_osv({"ranges": [{"type": "ECOSYSTEM", "events": events[:4]}]})


def test_version_key_follows_dpkg():
    assert tk.version_key("1.2~rc1") < tk.version_key("1.2")
    assert tk.version_key("1:1.0") > tk.version_key("2.0")
    assert tk.version_key("7.0.0-43.43") > tk.version_key("7.0.0-9.9")
    assert max(["1.2", "1.3~rc1", "1.2.1"], key=tk.version_key) == "1.3~rc1"


def test_agent_package_names_in_commands_are_quoted():
    """Имена пакетов от агента - недоверенный ввод: в команду только безопасные имена и в кавычках shell."""
    assert tk._shell_names(["nginx", "libssl3t64", "x;rm -rf /", "$(id)", "a b", "python3.12-minimal"]) == \
        "nginx libssl3t64 python3.12-minimal"
    g = tk.Group(asset_id=1, key="os", kind="os", level=1, os_type="deb", names=["nginx", "x;reboot"])
    assert tk._command(g) == "apt-get update && apt-get install --only-upgrade nginx"
    g = tk.Group(asset_id=1, key="os", kind="os", level=1, os_type="deb", names=["`reboot`"])
    assert tk._command(g) == ""
    g = tk.Group(asset_id=1, key="img", kind="image", level=1, image="nginx:1.27;reboot")
    assert "docker pull" not in tk._command(g)
    g = tk.Group(asset_id=1, key="img", kind="image", level=1, image="registry.example.invalid/app:1.2")
    assert "docker pull registry.example.invalid/app:1.2" in tk._command(g)


async def test_human_open_survives_auto_not_affected(app, admin, factory):
    """Человек вернул open поверх «не затронуто» Ubuntu: следующий прогон с тем же основанием его не перетирает."""
    from app.models import Job as JobModel

    a = await make_asset(admin)
    basis = {"v": 1, "resolved": True, "kind": "fixed", "release": "26.04 LTS", "cve": "CVE-2099-7401",
             "note": "Fixed by Ubuntu 26.04 LTS: x 1.0-1ubuntu0.2 installed, fixed since 1.0-1ubuntu0.1"}
    item = {"source": "pkg", "rule_id": "CVE-2099-7401", "title": "CVE-2099-7401 in x", "severity": "high",
            "location": "deb:x@1.0", "priority": "P2", "package": "x", "package_version": "1.0",
            "fix_version": "1.1", "engines": ["grype"], "basis": basis}

    async def run():
        async with factory() as db:
            job = JobModel(asset_id=a["id"], kind="collect", profile="passive", status="succeeded")
            db.add(job)
            await db.flush()
            await findings.ingest(db, job, [item], ["pkg"], sources=["pkg"])
            await db.commit()
        async with factory() as db:
            return await db.scalar(select(Finding).where(Finding.asset_id == a["id"], Finding.source == "pkg"))

    f = await run()
    assert f.status == "not_affected"
    async with factory() as db:
        await findings.set_status(db, await db.get(Finding, f.id), "open", "admin", "check on the server", None)
        await db.commit()
    f = await run()
    assert f.status == "open" and f.status_by == "admin"
    assert findings.human_open("open", "admin") and not findings.human_open("open", "Ubuntu")

