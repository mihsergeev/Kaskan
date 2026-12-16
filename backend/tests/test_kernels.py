"""Пакеты старых ядер: работающее ядро, остатки после обновления, установленное новее.

Данные синтетические, адреса документационные.
"""

import copy
import gzip
import json
from types import SimpleNamespace

from app import tasks as tk
from app.match import engines, kernels, merge, osv_engine, service, versions
from app.models import Vuln
from tests.conftest import make_asset
from tests.test_collector import make_report
from tests.test_match import _load_osv, _osv_doc

ECO = "Ubuntu:26.04:LTS"
OLD = "6.8.0-100.100"
RUN = "7.0.0-44.44"


def _deb(name: str, version: str, source: str = "linux") -> dict:
    return {"name": name, "version": version, "arch": "amd64", "type": "deb", "source": source,
            "source_version": version}


def _pkg(**kw) -> SimpleNamespace:
    return SimpleNamespace(**{"type": "deb", "source": "", "version": "", "source_version": "", **kw})


def _ubuntu(release: str, pkgs: list[dict], installed: list[str] | None = None) -> dict:
    rep = make_report()
    host = copy.deepcopy(rep["host"])
    host["os"] = {"id": "ubuntu", "version_id": "26.04", "pretty_name": "Ubuntu 26.04 LTS"}
    host["kernel"] = {"release": release}
    if installed is not None:
        host["kernel"]["installed"] = installed
    rep["host"] = host
    rep["packages"] = pkgs
    return rep


# ---------------------------------------------------------------- разбор сборок
def test_classify_ubuntu_upgrade_leftovers():
    pkgs = [_pkg(name="linux-modules-6.8.0-100-generic", source="linux", version=OLD, source_version=OLD),
            _pkg(name="linux-modules-extra-6.8.0-100-generic", source="linux", version=OLD, source_version=OLD),
            _pkg(name="linux-image-7.0.0-44-generic", source="linux-signed", version=RUN, source_version=RUN),
            _pkg(name="linux-modules-7.0.0-44-generic", source="linux", version=RUN, source_version=RUN),
            _pkg(name="linux-libc-dev", source="linux", version=RUN, source_version=RUN),
            _pkg(name="linux-generic", source="linux-meta", version="7.0.0.44.44"),
            _pkg(name="openssh-server", source="openssh", version="1:9.9p1-1")]
    s = kernels.classify({"host": {"kernel": {"release": "7.0.0-44-generic"}}}, pkgs)
    assert s is not None
    assert s.old == {("deb:linux", OLD)}
    assert s.old_builds == ["6.8.0-100"]
    assert s.old_names == ["linux-modules-6.8.0-100-generic", "linux-modules-extra-6.8.0-100-generic"]
    assert s.running == {"linux-image-7.0.0-44-generic", "linux-modules-7.0.0-44-generic"} and not s.newer


def test_classify_debian_rpm_and_unknown():
    deb = [_pkg(name="linux-image-6.1.0-25-amd64", source="linux-signed-amd64", version="6.1.106-3"),
           _pkg(name="linux-image-6.1.0-28-amd64", source="linux-signed-amd64", version="6.1.119-1"),
           _pkg(name="linux-headers-6.1.0-28-common", source="linux", version="6.1.119-1"),
           _pkg(name="linux-kbuild-6.1", source="linux", version="6.1.119-1")]
    s = kernels.classify({"host": {"kernel": {"release": "6.1.0-28-amd64"}}}, deb)
    assert s.old == {("deb:linux-signed-amd64", "6.1.106-3")} and s.old_builds == ["6.1.0-25"]
    # RHEL: работающее ядро должно найтись среди пакетов, у Grype место пакета rpm - с версией
    rpm = [_pkg(type="rpm", name="kernel-core", version="5.14.0-362.8.1.el9_3", source="kernel-5.14.0-362.8.1.el9_3"),
           _pkg(type="rpm", name="kernel-core", version="5.14.0-427.13.1.el9_4",
                source="kernel-5.14.0-427.13.1.el9_4"),
           _pkg(type="rpm", name="kernel-headers", version="5.14.0-427.13.1.el9_4")]
    s = kernels.classify({"host": {"kernel": {"release": "5.14.0-427.13.1.el9_4.x86_64"}}}, rpm)
    assert ("rpm:kernel-core@5.14.0-362.8.1.el9_3", "5.14.0-362.8.1.el9_3") in s.old
    assert s.old_builds == ["5.14.0-362.8.1.el9_3"]
    # без uname, со своим ядром без пакетов (WSL) и у SUSE - прежнее поведение
    assert kernels.classify({}, deb) is None
    assert kernels.classify({"host": {"kernel": {"release": "5.15.153.1-microsoft-standard-WSL2"}}}, deb) is None
    suse = [_pkg(type="rpm", name="kernel-default", version="5.14.21-150500.55.39.1")]
    assert kernels.classify({"host": {"kernel": {"release": "5.14.21-150500.55.39-default"}}}, suse) is None


def test_old_kernel_finding_is_p4():
    old = {("deb:linux", OLD)}
    ms = [osv_engine.Match(engine="grype", vuln_id="CVE-2099-7001", pkg_key="deb:linux", name="linux", version=OLD,
                           type="deb", fix="7.0.0-10.10"),
          osv_engine.Match(engine="grype", vuln_id="CVE-2099-7001", pkg_key="deb:linux", name="linux", version=RUN,
                           type="deb")]
    kernels.rekey(ms, old)
    kernels.rekey(ms, old)  # повторно (кэш движков) - без второй пометки
    assert [m.pkg_key for m in ms] == ["deb:linux#old-kernels", "deb:linux"]
    merged = {m.pkg_key: m for m in merge.merge({"grype": ms}, {"grype"})}
    f = merge.finding(merged["deb:linux#old-kernels"], {"kev": True, "severity": "critical", "cvss_score": 9.8},
                      exposed=False, criticality="critical", display="linux")
    assert f["priority"] == "P4" and f["severity"] == "critical"
    assert "not running" in f["evidence"] and "apt-get autoremove --purge" in f["remediation"]
    run = merge.finding(merged["deb:linux"], {"kev": True}, exposed=False, criticality="medium", display="linux")
    assert run["priority"] == "P1"


def test_old_kernel_task_text():
    g = tk.Group(asset_id=1, key="pkg:oldkernel", kind="oldkernel", level=3, priority="P4", cves=8037, os_type="deb",
                 names=["linux-modules-6.8.0-100-generic"], old_kernels=["6.8.0-100"])
    ru, en = tk.describe(g, "ru"), tk.describe(g, "en")
    assert ru["title"] == "Удалить старые ядра: 6.8.0-100" and en["title"] == "Remove old kernels: 6.8.0-100"
    assert "8037 CVE" in ru["why"] and "8037 CVEs" in en["why"]
    assert ru["code"] == "apt-get purge linux-modules-6.8.0-100-generic\napt-get autoremove --purge"
    # сводный отчет без снимка: числом CVE; RHEL - dnf
    g.old_kernels, g.os_type = [], "rpm"
    assert tk.describe(g, "ru")["title"] == "Удалить старые ядра: 8037 CVE"
    assert tk.describe(g, "en")["code"] == "dnf remove --oldinstallonly"


# ---------------------------------------------------------------- сервис целиком
def _grype(pkgs: list[tuple[str, str]], cves: list[tuple[str, str]]) -> dict:
    """Grype находит CVE ядра у каждого бинарного пакета: (имя, версия) x (CVE, исправление)."""
    return {"matches": [
        {"vulnerability": {"id": cve, "severity": "High", "fix": {"versions": [fix], "state": "fixed"}},
         "artifact": {"name": name, "version": ver, "type": "deb", "upstreams": [{"name": "linux"}]}}
        for name, ver in pkgs for cve, fix in cves if versions.dpkg_compare(ver, fix) < 0]}


async def _run(admin, factory, monkeypatch, report: dict, grype: dict, target: str = "192.0.2.10") -> dict:
    async def fake_external(sbom, binary_to_source):
        return {"grype": engines.parse_grype(grype), "trivy": []}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(engines, "db_version", lambda engine: f"{engine}-db-1")
    a = await make_asset(admin, target=target)
    r = await admin.post(f"/api/assets/{a['id']}/report", content=gzip.compress(json.dumps(report).encode()))
    assert r.status_code == 200, r.text
    assert await service.tick(factory) == 1
    return a


async def _kev(factory, *ids):
    async with factory() as db:
        for i in ids:
            db.add(Vuln(id=i, severity="high", cvss_score=8.1, kev=True, title="Synthetic kernel flaw",
                        sources=["test"]))
        await db.commit()


async def test_upgrade_leftovers_are_low_priority(app, admin, factory, monkeypatch):
    """24.04 -> 26.04: работает 7.0.0-44, на диске остались модули 6.8.0-100 - задача удаления, без P1."""
    await _kev(factory, "CVE-2099-7101")
    await _load_osv(factory, [_osv_doc("UBUNTU-CVE-2099-7101", "CVE-2099-7101", ECO, "linux", fixed="7.0.0-10.10"),
                              _osv_doc("UBUNTU-CVE-2099-7102", "CVE-2099-7102", ECO, "linux", fixed="7.0.0-20.20")])
    pkgs = [_deb("linux-modules-6.8.0-100-generic", OLD), _deb("linux-modules-extra-6.8.0-100-generic", OLD),
            _deb("linux-image-7.0.0-44-generic", RUN, "linux-signed"), _deb("linux-modules-7.0.0-44-generic", RUN)]
    grype = _grype([(p["name"], p["version"]) for p in pkgs],
                   [("CVE-2099-7101", "7.0.0-10.10"), ("CVE-2099-7102", "7.0.0-20.20")])
    a = await _run(admin, factory, monkeypatch,
                   _ubuntu("7.0.0-44-generic", pkgs, ["6.8.0-100-generic", "7.0.0-44-generic"]), grype)

    rows = (await admin.get(f"/api/findings?source=pkg&asset_id={a['id']}")).json()
    assert {(f["location"], f["rule_id"]) for f in rows} == {("deb:linux#old-kernels", "CVE-2099-7101"),
                                                            ("deb:linux#old-kernels", "CVE-2099-7102")}
    # KEV в старом ядре - все равно P4: не работает, срока нет
    assert {f["priority"] for f in rows} == {"P4"} and all(f["due_at"] is None for f in rows)
    assert all(f["engines"] == ["osv", "grype"] for f in rows)

    out = (await admin.get(f"/api/assets/{a['id']}/tasks?lang=ru")).json()
    pkg_tasks = [t for t in out["tasks"] if t["kind"] != "rule"]
    assert [t["kind"] for t in pkg_tasks] == ["oldkernel"]
    old = pkg_tasks[0]
    assert old["title"] == "Удалить старые ядра: 6.8.0-100" and old["priority"] == "P4" and old["level"] == 3
    assert old["code"] == ("apt-get purge linux-modules-6.8.0-100-generic linux-modules-extra-6.8.0-100-generic\n"
                           "apt-get autoremove --purge")
    assert old["items"][0]["fix"] == "" and len(old["finding_ids"]) == 2
    # счетчики «Срочно» и P1 пакетов старые ядра не раздувают
    assert out["stats"]["packages_p1"] == 0 and out["stats"]["packages_p2"] == 0
    summ = (await admin.get(f"/api/findings/summary?asset_id={a['id']}")).json()
    assert summ["packages"].get("P1", 0) == 0 and summ["packages"]["P4"] == 2
    assert not any(t["key"] == "host.reboot_required" for t in out["tasks"])

    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    [item] = up["items"]
    assert item["old_kernels"] == ["6.8.0-100"] and item["priority"] == "P4" and not item["restart"]
    assert item["command"] == ("sudo apt-get purge linux-modules-6.8.0-100-generic "
                               "linux-modules-extra-6.8.0-100-generic && sudo apt-get autoremove --purge")
    assert "deb" not in up["commands"]


async def test_running_old_kernel_keeps_p1_with_running_version(app, admin, factory, monkeypatch):
    """Работает 6.8.0-149, остатки 6.8.0-100, исправление в 6.8.0-150: P1, «Было» - работающее ядро."""
    run, fixed = "6.8.0-149.149", "6.8.0-150.150"
    await _kev(factory, "CVE-2099-7201")
    await _load_osv(factory, [_osv_doc("UBUNTU-CVE-2099-7201", "CVE-2099-7201", ECO, "linux", fixed=fixed),
                              _osv_doc("UBUNTU-CVE-2099-7202", "CVE-2099-7202", ECO, "linux", fixed="6.8.0-120.120")])
    # остатки первыми: раньше «Было» бралось из первого найденного пакета
    pkgs = [_deb("linux-modules-6.8.0-100-generic", OLD), _deb("linux-modules-6.8.0-149-generic", run),
            _deb("linux-image-6.8.0-149-generic", run, "linux-signed")]
    grype = _grype([(p["name"], p["version"]) for p in pkgs],
                   [("CVE-2099-7201", fixed), ("CVE-2099-7202", "6.8.0-120.120")])
    a = await _run(admin, factory, monkeypatch, _ubuntu("6.8.0-149-generic", pkgs, ["6.8.0-100-generic",
                                                                                    "6.8.0-149-generic"]), grype)
    rows = (await admin.get(f"/api/findings?source=pkg&asset_id={a['id']}")).json()
    by = {(f["location"], f["rule_id"]): f for f in rows}
    cur = by[("deb:linux", "CVE-2099-7201")]
    assert cur["priority"] == "P1" and cur["package_version"] == run and cur["fix_version"] == fixed
    # исправлено в работающем - у него находки нет, у остатков - P4
    assert ("deb:linux", "CVE-2099-7202") not in by
    assert by[("deb:linux#old-kernels", "CVE-2099-7202")]["priority"] == "P4"
    assert by[("deb:linux#old-kernels", "CVE-2099-7201")]["priority"] == "P4"

    out = (await admin.get(f"/api/assets/{a['id']}/tasks?lang=ru")).json()
    kernel = next(t for t in out["tasks"] if t["kind"] == "kernel")
    assert kernel["priority"] == "P1" and kernel["cves"] == 1
    assert kernel["title"] == "Обновить ядро Linux и перезагрузить: 1 CVE"
    assert [(i["package"], i["version"], i["fix"]) for i in kernel["items"]] == [("linux", run, fixed)]
    assert out["stats"]["packages_p1"] == 1
    summ = (await admin.get(f"/api/findings/summary?asset_id={a['id']}")).json()
    assert summ["packages"]["P1"] == 1 and summ["packages"]["P4"] == 2
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    k = next(i for i in up["items"] if not i["old_kernels"])
    assert k["installed"] == run and k["target"] == fixed and k["command"].startswith("sudo apt-get install")


async def test_newer_kernel_installed_needs_reboot(app, admin, factory, monkeypatch):
    """Ядро с исправлением установлено, но сервер не перезагружен: P1 остается, команда - перезагрузка."""
    run, new = "6.8.0-149.149", "6.8.0-150.150"
    await _kev(factory, "CVE-2099-7301")
    await _load_osv(factory, [_osv_doc("UBUNTU-CVE-2099-7301", "CVE-2099-7301", ECO, "linux", fixed=new)])
    pkgs = [_deb("linux-modules-6.8.0-150-generic", new), _deb("linux-modules-6.8.0-149-generic", run)]
    grype = _grype([(p["name"], p["version"]) for p in pkgs], [("CVE-2099-7301", new)])
    a = await _run(admin, factory, monkeypatch,
                   _ubuntu("6.8.0-149-generic", pkgs, ["6.8.0-149-generic", "6.8.0-150-generic"]), grype)
    rows = (await admin.get(f"/api/findings?source=pkg&asset_id={a['id']}")).json()
    assert [(f["location"], f["package_version"], f["priority"]) for f in rows] == [("deb:linux", run, "P1")]
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    [k] = up["items"]
    assert k["installed"] == run and k["command"].startswith("sudo reboot") and k["restart"]
    # «Перезагрузить в новое ядро» - уже есть у сборщика, не дублируется
    out = (await admin.get(f"/api/assets/{a['id']}/tasks?lang=ru")).json()
    assert [t["kind"] for t in out["tasks"]].count("oldkernel") == 0
    assert any(t["key"] == "host.reboot_required" for t in out["tasks"])


async def test_report_without_installed_and_without_release(app, admin, factory, monkeypatch):
    """Старый сборщик без kernel.installed - разбор по uname; без uname - прежнее поведение."""
    await _load_osv(factory, [_osv_doc("UBUNTU-CVE-2099-7401", "CVE-2099-7401", ECO, "linux", fixed="7.0.0-10.10")])
    pkgs = [_deb("linux-modules-6.8.0-100-generic", OLD), _deb("linux-modules-7.0.0-44-generic", RUN)]
    grype = _grype([(p["name"], p["version"]) for p in pkgs], [("CVE-2099-7401", "7.0.0-10.10")])
    a = await _run(admin, factory, monkeypatch, _ubuntu("7.0.0-44-generic", pkgs), grype)
    rows = (await admin.get(f"/api/findings?source=pkg&asset_id={a['id']}")).json()
    assert [(f["location"], f["priority"]) for f in rows] == [("deb:linux#old-kernels", "P4")]

    b = await _run(admin, factory, monkeypatch, _ubuntu("", pkgs), grype, target="192.0.2.11")
    rows = (await admin.get(f"/api/findings?source=pkg&asset_id={b['id']}")).json()
    assert [(f["location"], f["package_version"]) for f in rows] == [("deb:linux", OLD)]
