"""Пакеты rpm (RHEL, Rocky, Alma...): одно место находки у Grype и Trivy и сравнение версий по rpmvercmp.

Раньше Grype давал место rpm:<бинарный пакет>@<версия>, а Trivy помечал любые os-pkgs не из Alpine как deb с местом
deb:<SrcName>: одна CVE пакета Rocky становилась двумя находками «нашел один движок из двух», а исправление Trivy
выбиралось сравнением dpkg. Версии rpm сравнивались «натурально», и fix с эпохой 0:2.34-125.el9_5.1 против
установленной 2.34-100.el9 терялся. Данные синтетические.
"""

import pytest

from app.match import engines, kernels, merge, versions
from app.match.osv_engine import Pkg

# Rocky 9: glibc и glibc-common из одного SRPM, openssl-libs из openssl (эпоха 1)
GRYPE_ROCKY = {"matches": [
    {"vulnerability": {"id": "CVE-2099-9101", "severity": "High",
                       "fix": {"versions": ["0:2.34-125.el9_5.1"], "state": "fixed"}},
     "artifact": {"name": "glibc", "version": "2.34-100.el9", "type": "rpm"}},
    {"vulnerability": {"id": "CVE-2099-9101", "severity": "High",
                       "fix": {"versions": ["0:2.34-125.el9_5.1"], "state": "fixed"}},
     "artifact": {"name": "glibc-common", "version": "2.34-100.el9", "type": "rpm", "upstreams": [{"name": "glibc"}]}},
    {"vulnerability": {"id": "CVE-2099-9102", "severity": "Medium",
                       "fix": {"versions": ["1:3.0.7-28.el9_4"], "state": "fixed"}},
     "artifact": {"name": "openssl-libs", "version": "1:3.0.7-27.el9", "type": "rpm",
                  "upstreams": [{"name": "openssl"}]}},
]}
TRIVY_ROCKY = {"Results": [
    {"Class": "os-pkgs", "Type": "rocky", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2099-9101", "PkgName": "glibc", "SrcName": "glibc", "InstalledVersion": "2.34-100.el9",
         "FixedVersion": "2.34-125.el9_5.1", "Severity": "HIGH", "Status": "fixed"},
        {"VulnerabilityID": "CVE-2099-9101", "PkgName": "glibc-common", "SrcName": "glibc",
         "InstalledVersion": "2.34-100.el9", "FixedVersion": "2.34-125.el9_5.1", "Severity": "HIGH", "Status": "fixed"},
        {"VulnerabilityID": "CVE-2099-9102", "PkgName": "openssl-libs", "SrcName": "openssl",
         "InstalledVersion": "1:3.0.7-27.el9", "FixedVersion": "1:3.0.7-28.el9_4", "Severity": "MEDIUM",
         "Status": "fixed"}]},
]}
# так агент пишет source пакета rpm: SOURCERPM без .src.rpm, с версией
SOURCES = {"glibc": "glibc-2.34-100.el9", "glibc-common": "glibc-2.34-100.el9", "openssl-libs": "openssl-3.0.7-27.el9"}


@pytest.mark.parametrize("binary_to_source", [None, SOURCES])
def test_rocky_grype_and_trivy_merge_into_one_finding(binary_to_source):
    g = engines.parse_grype(GRYPE_ROCKY)
    t = engines.parse_trivy(TRIVY_ROCKY, binary_to_source)
    assert {m.pkg_key for m in g} == {m.pkg_key for m in t} == {"rpm:glibc", "rpm:openssl"}
    assert {m.type for m in g + t} == {"rpm"}
    # исправление выше установленной и с эпохой 0 (rpmvercmp), а не потерянное «натуральным» сравнением
    assert {m.fix for m in g if m.vuln_id == "CVE-2099-9101"} == {"0:2.34-125.el9_5.1"}
    assert {m.fix for m in t if m.vuln_id == "CVE-2099-9101"} == {"2.34-125.el9_5.1"}
    merged = {(m.pkg_key, m.vuln_id): m for m in merge.merge({"grype": g, "trivy": t}, {"grype", "trivy"})}
    assert set(merged) == {("rpm:glibc", "CVE-2099-9101"), ("rpm:openssl", "CVE-2099-9102")}
    glibc = merged[("rpm:glibc", "CVE-2099-9101")]
    assert glibc.engines == ["grype", "trivy"] and not glibc.needs_review and glibc.name == "glibc"
    ssl = merged[("rpm:openssl", "CVE-2099-9102")]
    assert ssl.engines == ["grype", "trivy"] and not ssl.needs_review and ssl.fix == "1:3.0.7-28.el9_4"


@pytest.mark.parametrize(("rtype", "ptype"), [
    ("redhat", "rpm"), ("rocky", "rpm"), ("alma", "rpm"), ("centos", "rpm"), ("oracle", "rpm"), ("amazon", "rpm"),
    ("fedora", "rpm"), ("suse linux enterprise server", "rpm"), ("opensuse.leap", "rpm"), ("photon", "rpm"),
    ("cbl-mariner", "rpm"), ("azurelinux", "rpm"),
    ("debian", "deb"), ("ubuntu", "deb"), ("alpine", "apk"), ("wolfi", "apk"), ("chainguard", "apk"),
])
def test_trivy_os_family(rtype, ptype):
    assert engines.trivy_os_type(rtype) == ptype


def test_old_rpm_kernels_under_srpm_place():
    """Место пакета ядра rpm - имя SRPM без версии (как у Grype и Trivy), старое ядро отличается версией."""
    rpm = [Pkg(type="rpm", name="kernel-core", version="5.14.0-362.8.1.el9_3", source="kernel-5.14.0-362.8.1.el9_3"),
           Pkg(type="rpm", name="kernel-core", version="5.14.0-427.13.1.el9_4", source="kernel-5.14.0-427.13.1.el9_4")]
    s = kernels.classify({"host": {"kernel": {"release": "5.14.0-427.13.1.el9_4.x86_64"}}}, rpm)
    assert s.old == {("rpm:kernel", "5.14.0-362.8.1.el9_3")} and s.running == {"kernel-core"}
    # 5.14.0-503 новее 5.14.0-427 и по rpmvercmp (раньше «натуральное» сравнение тоже справлялось), а 10 > 9
    rpm.append(Pkg(type="rpm", name="kernel-core", version="5.14.0-1000.el9", source="kernel-5.14.0-1000.el9"))
    s = kernels.classify({"host": {"kernel": {"release": "5.14.0-427.13.1.el9_4.x86_64"}}}, rpm)
    assert ("rpm:kernel", "5.14.0-1000.el9") in s.newer


@pytest.mark.parametrize(("a", "b", "want"), [
    ("0:2.34-125.el9_5.1", "2.34-100.el9", 1),
    ("2.34-100.el9", "2.34-100.el9", 0),
    ("1:1.0-1", "2.0-1", 1),  # эпоха важнее версии
    ("0:1.0-1", "1.0-1", 0),  # нет эпохи - 0
    ("1.0~rc1-1", "1.0-1", -1),  # тильда - раньше релиза
    ("1.0^git1-1", "1.0-1", 1),  # каретка - после
    ("1.0^git1-1", "1.0.1-1", -1),
    ("1.10-1", "1.9-1", 1),
    ("1.01-1", "1.1-1", 0),  # ведущие нули
    ("1.0a-1", "1.0-1", 1),
    ("1.0-1", "1.0.0-1", -1),
    ("2a-1", "2.0-1", -1),  # буквенный сегмент младше числового
    ("5.14.0-427.13.1.el9_4", "5.14.0-503.11.1.el9_5", -1),
    ("3.0.7", "3.0.7-27.el9", 0),  # release только у одной - не сравнивается
])
def test_rpm_compare(a, b, want):
    assert versions.rpm_compare(a, b) == want
    assert versions.rpm_compare(b, a) == -want


def test_pick_fix_uses_rpmvercmp():
    assert engines.pick_fix(["0:2.34-125.el9_5.1"], "2.34-100.el9", "rpm") == "0:2.34-125.el9_5.1"
    assert engines.pick_fix(["2.34-90.el9", "2.34-125.el9_5.1", "2.34-110.el9"], "2.34-100.el9", "rpm") \
        == "2.34-110.el9"
