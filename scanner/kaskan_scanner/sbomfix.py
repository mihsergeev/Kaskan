"""Версия главного модуля Go-бинарников в SBOM образа сканера (запускается при сборке).

Nuclei собран без версии главного модуля в buildinfo: Trivy пишет модуль
github.com/projectdiscovery/nuclei/v3 без версии, и Grype с Trivy считают его уязвимым ко всем
CVE Nuclei. Версия инструмента закреплена в Dockerfile (ARG, /opt/tool-versions) - ее и
проставляем: только главному модулю бинарника /opt/bin/<инструмент> с пустой версией.

Главный модуль - прямая зависимость компонента-приложения бинарника (граф dependencies в
CycloneDX от Trivy) с пустой версией. Если major-версия в пути модуля (/v3) не совпадает с
версией инструмента, модуль не трогается: лучше честное «без версии», чем чужая версия.

    python -m kaskan_scanner.sbomfix SBOM.cdx.json /opt/tool-versions
"""

import json
import re
import sys
from pathlib import PurePosixPath

BIN_DIR = "opt/bin"


def read_versions(text: str) -> dict[str, str]:
    """Строки имя=версия (/opt/tool-versions)."""
    out = {}
    for line in text.splitlines():
        name, sep, version = line.strip().partition("=")
        if sep and name and version:
            out[name.strip()] = version.strip()
    return out


def _major_ok(path: str, version: str) -> bool:
    m = re.search(r"/v(\d+)$", path)
    major = version.removeprefix("v").split(".", 1)[0]
    if m:
        return m.group(1) == major
    return major in ("0", "1")  # путь без /vN - только версии 0.x и 1.x


def fix(doc: dict, versions: dict[str, str]) -> list[str]:
    """Проставляет версии на месте. Возвращает измененные модули (path@version)."""
    comps = [c for c in doc.get("components") or [] if isinstance(c, dict)]
    by_ref = {c.get("bom-ref"): c for c in comps if c.get("bom-ref")}
    deps = {d.get("ref"): d for d in doc.get("dependencies") or [] if isinstance(d, dict)}
    renamed: dict[str, str] = {}
    changed = []
    for app in comps:
        if app.get("type") != "application":
            continue
        path = PurePosixPath(str(app.get("name") or "").lstrip("/"))
        if str(path.parent) != BIN_DIR or path.name not in versions:
            continue
        version = "v" + versions[path.name].removeprefix("v")
        for ref in (deps.get(app.get("bom-ref")) or {}).get("dependsOn") or []:
            mod = by_ref.get(ref)
            purl = str((mod or {}).get("purl") or "")
            if mod is None or mod.get("version") or not purl.startswith("pkg:golang/") or "@" in purl:
                continue
            name = str(mod.get("name") or "")
            if not name or not _major_ok(name, version):
                continue
            mod["version"] = version
            mod["purl"] = f"{purl}@{version}"
            if ref == purl:  # bom-ref от Trivy - тот же purl: меняем и его, и ссылки в графе
                new_ref = mod["purl"]
                if new_ref not in by_ref:
                    mod["bom-ref"] = new_ref
                    renamed[ref] = new_ref
            changed.append(f"{name}@{version}")
    if renamed:
        for d in doc.get("dependencies") or []:
            if not isinstance(d, dict):
                continue
            if d.get("ref") in renamed:
                d["ref"] = renamed[d["ref"]]
            if isinstance(d.get("dependsOn"), list):
                d["dependsOn"] = [renamed.get(r, r) for r in d["dependsOn"]]
    return changed


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1].strip(), file=sys.stderr)
        return 2
    sbom_path, versions_path = argv
    with open(sbom_path, encoding="utf-8") as f:
        doc = json.load(f)
    with open(versions_path, encoding="utf-8") as f:
        versions = read_versions(f.read())
    changed = fix(doc, versions)
    with open(sbom_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, separators=(",", ":"))
    print("sbomfix: " + (", ".join(changed) if changed else "nothing to fix"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
