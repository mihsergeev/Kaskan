"""Версия главного модуля Go-бинарника в SBOM образа (kaskan_scanner/sbomfix.py).

SBOM синтетический, в том виде, как Trivy пишет бинарник Go без версии главного модуля."""

import copy
import json

from kaskan_scanner import sbomfix

NUCLEI = "pkg:golang/github.com/projectdiscovery/nuclei/v3"
BROTLI = "pkg:golang/github.com/andybalholm/brotli@v1.2.0"
SBOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "components": [
        {"bom-ref": "app-nuclei", "type": "application", "name": "opt/bin/nuclei",
         "properties": [{"name": "aquasecurity:trivy:Type", "value": "gobinary"}]},
        {"bom-ref": NUCLEI, "type": "library", "name": "github.com/projectdiscovery/nuclei/v3", "purl": NUCLEI},
        {"bom-ref": BROTLI, "type": "library", "name": "github.com/andybalholm/brotli", "version": "v1.2.0",
         "purl": BROTLI},
        # чужой бинарник без версии главного модуля: инструмента нет в манифесте - не трогаем
        {"bom-ref": "app-other", "type": "application", "name": "usr/local/bin/other"},
        {"bom-ref": "pkg:golang/example.invalid/other", "type": "library", "name": "example.invalid/other",
         "purl": "pkg:golang/example.invalid/other"},
    ],
    "dependencies": [
        {"ref": "app-nuclei", "dependsOn": [NUCLEI]},
        {"ref": NUCLEI, "dependsOn": [BROTLI]},
        {"ref": "app-other", "dependsOn": ["pkg:golang/example.invalid/other"]},
    ],
}


def test_main_module_gets_pinned_version():
    doc = copy.deepcopy(SBOM)
    versions = sbomfix.read_versions("nuclei=3.11.1\ntemplates=10.5.2\ntestssl=3.2.5\n")
    assert sbomfix.fix(doc, versions) == ["github.com/projectdiscovery/nuclei/v3@v3.11.1"]
    comps = {c["name"]: c for c in doc["components"]}
    main = comps["github.com/projectdiscovery/nuclei/v3"]
    assert main["version"] == "v3.11.1" and main["purl"] == NUCLEI + "@v3.11.1" and main["bom-ref"] == main["purl"]
    # граф зависимостей ссылается на новый bom-ref
    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert deps["app-nuclei"] == [NUCLEI + "@v3.11.1"] and deps[NUCLEI + "@v3.11.1"] == [BROTLI]
    # зависимость с версией и бинарник вне манифеста не тронуты
    assert comps["github.com/andybalholm/brotli"]["version"] == "v1.2.0"
    assert "version" not in comps["example.invalid/other"]
    # повторный прогон ничего не меняет
    assert sbomfix.fix(doc, versions) == []


def test_wrong_major_is_left_alone():
    doc = copy.deepcopy(SBOM)
    assert sbomfix.fix(doc, {"nuclei": "2.9.15"}) == []
    assert "version" not in next(c for c in doc["components"] if c["bom-ref"] == NUCLEI)


def test_cli(tmp_path):
    sbom = tmp_path / "sbom.json"
    versions = tmp_path / "tool-versions"
    sbom.write_text(json.dumps(SBOM), encoding="utf-8")
    versions.write_text("nuclei=v3.11.1\n", encoding="utf-8")
    assert sbomfix.main([str(sbom), str(versions)]) == 0
    doc = json.loads(sbom.read_text(encoding="utf-8"))
    assert any(c.get("purl") == NUCLEI + "@v3.11.1" for c in doc["components"])
    assert sbomfix.main([str(sbom)]) == 2
