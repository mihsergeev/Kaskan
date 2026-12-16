"""Пакеты ОС от поставщика продукта (app/match/vendor.py): nginx из nginx.org сверяется по версии апстрима.

Регрессия 11.12 (рабочая панель): у образа nginx:1.31.9 пакет nginx 1.31.9-1~trixie, Debian выпустил бэкпорт
«< 1.26.3-3+deb13u12», и Grype с Trivy сочли пакет исправленным - находка CVE-2026-132779 закрылась, хотя
апстрим исправил ее в 1.31.10. Данные синтетические.
"""

import gzip
import json

import pytest

from app.match import engines, merge, service, services, vendor

NGINX_ORG = "NGINX Packaging <nginx-packaging@f5.com>"
SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "library", "publisher": NGINX_ORG, "name": "nginx", "version": "1.31.9-1~trixie",
     "purl": "pkg:deb/debian/nginx@1.31.9-1~trixie?arch=amd64&distro=debian-13.7",
     "properties": [{"name": "syft:package:type", "value": "deb"}]},
    {"type": "library", "publisher": NGINX_ORG, "name": "nginx-module-njs", "version": "1.31.9+1.0.2-1~trixie",
     "properties": [{"name": "syft:package:type", "value": "deb"}]},
    # пакеты дистрибутива: их решает трекер ОС
    {"type": "library", "publisher": "Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>",
     "name": "openssl", "version": "3.5.7-1~deb13u3", "properties": [{"name": "syft:package:type", "value": "deb"}]},
    {"type": "library", "publisher": "Debian Nginx Maintainers <pkg-nginx-maintainers@alioth-lists.debian.net>",
     "name": "nginx", "version": "1.26.3-3+deb13u12", "properties": [{"name": "syft:package:type", "value": "deb"}]},
]}
APK = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "library", "publisher": NGINX_ORG, "name": "nginx", "version": "1.31.6-r1",
     "purl": "pkg:apk/alpine/nginx@1.31.6-r1?arch=x86_64&upstream=nginx&distro=alpine-3.22.2"},
]}


def _cpe_match(cve: str, version: str, constraint: str, fixes: list[str]) -> dict:
    return {"vulnerability": {"id": cve, "severity": "Medium", "fix": {"versions": fixes, "state": "fixed"}},
            "artifact": {"name": "nginx", "version": version, "type": "UnknownPackage"},
            "matchDetails": [{"type": "cpe-match", "found": {"versionConstraint": constraint}}]}


@pytest.mark.parametrize(("version", "ptype", "expect"), [
    ("1.31.9-1~trixie", "deb", "1.31.9"),
    ("1:1.27.0-1~noble", "deb", "1.27.0"),
    ("1.31.6-r1", "apk", "1.31.6"),
    ("1.31.9+1.0.2-1~trixie", "deb", ""),
    ("garbage", "deb", ""),
])
def test_upstream_version(version, ptype, expect):
    assert vendor.upstream_version(version, ptype) == expect


def test_builds_only_vendor_packages():
    got = [(b.pkg_key, b.version, b.product, b.upstream) for b in vendor.builds(SBOM)]
    assert got == [("deb:nginx", "1.31.9-1~trixie", "nginx", "1.31.9")]
    got = [(b.pkg_key, b.version, b.upstream) for b in vendor.builds(APK)]
    assert got == [("apk:nginx", "1.31.6-r1", "1.31.6")]
    assert vendor.builds({"components": [None, {"name": "nginx"}]}) == []


async def test_vendor_package_matched_by_upstream_version(monkeypatch):
    sent: list[dict] = []

    async def tracker_says_fixed(path):  # трекер Debian: 1.31.9-1~trixie выше бэкпорта - совпадений нет
        return []

    async def trivy(path, binary_to_source):
        return []

    async def cpe_grype(doc: bytes):
        sent.append(json.loads(doc))
        return services.parse_grype({"matches": [
            _cpe_match("CVE-2026-132779", "1.31.9", ">= 1.30.0, < 1.30.8 || >= 1.31.0, < 1.31.10 || = 1.21.4 (unknown)",
                       ["1.30.8", "1.31.10"]),
            _cpe_match("CVE-2099-0001", "1.31.9", "none (unknown)", []),  # «все версии» - не берем
        ]})

    monkeypatch.setattr(engines, "run_grype", tracker_says_fixed)
    monkeypatch.setattr(engines, "run_trivy", trivy)
    monkeypatch.setattr(services, "run_grype", cpe_grype)
    results, errors = await service._run_external(gzip.compress(json.dumps(SBOM).encode()), {})
    assert errors == {}
    assert {c["cpe"] for c in sent[0]["components"]} == {"cpe:2.3:a:f5:nginx:1.31.9:*:*:*:*:*:*:*",
                                                          "cpe:2.3:a:nginx:nginx:1.31.9:*:*:*:*:*:*:*"}
    found = {(m.vuln_id, m.pkg_key, m.version, m.fix) for m in results["grype"]}
    assert found == {("CVE-2026-132779", "deb:nginx", "1.31.9-1~trixie", "1.31.10")}

    merged = merge.merge(results, {"grype", "trivy"})
    assert [(m.vuln_id, m.pkg_key, m.fix, m.engines) for m in merged] == \
        [("CVE-2026-132779", "deb:nginx", "1.31.10", ["grype"])]
    f = merge.finding(merged[0], None, exposed=True, criticality="normal", display="nginx (nginx:1.31.9)")
    assert f["fix_version"] == "1.31.10" and f["package_version"] == "1.31.9-1~trixie"
    assert f["remediation"].startswith("Upgrade nginx (nginx:1.31.9) to 1.31.10")


async def test_no_vendor_packages_no_extra_run(monkeypatch):
    async def grype(path):
        return []

    async def trivy(path, binary_to_source):
        return []

    async def never(doc: bytes):
        raise AssertionError("no vendor packages - no extra Grype run")

    monkeypatch.setattr(engines, "run_grype", grype)
    monkeypatch.setattr(engines, "run_trivy", trivy)
    monkeypatch.setattr(services, "run_grype", never)
    debian_only = {**SBOM, "components": SBOM["components"][2:]}
    results, errors = await service._run_external(gzip.compress(json.dumps(debian_only).encode()), {})
    assert results == {"grype": [], "trivy": []} and errors == {}


async def test_vendor_run_failure_is_grype_failure(monkeypatch):
    """Сбой проверки по апстриму - сбой Grype: прогон не закрывает находки (service._write)."""
    async def grype(path):
        return []

    async def trivy(path, binary_to_source):
        return []

    async def broken(doc: bytes):
        raise engines.EngineError("timeout")

    monkeypatch.setattr(engines, "run_grype", grype)
    monkeypatch.setattr(engines, "run_trivy", trivy)
    monkeypatch.setattr(services, "run_grype", broken)
    _results, errors = await service._run_external(gzip.compress(json.dumps(SBOM).encode()), {})
    assert errors == {"grype": "timeout"}
