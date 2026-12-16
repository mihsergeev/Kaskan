"""VEX для компонентов самой панели: «не затронуто» с обоснованием, а не скрытая находка.

Файл OpenVEX (security/vex/kaskan.openvex.json) лежит в репозитории и запекается в образ
бэкенда. Применяется после сопоставления и только к находкам объекта панели (app/selfcheck):
находка остается в базе со статусом not_affected, обоснованием и событием в истории, но не
попадает в задачи, счетчики и оповещения. Пропадет заявление из файла - находка снова открыта.

Почему не --vex у Trivy и Grype: движки по-разному сопоставляют продукты VEX с SBOM, а
отброшенное движком совпадение не оставляет следа. Здесь одно правило на оба движка.

Сопоставление заявления с находкой:
- vulnerability.name или одно из aliases равно id уязвимости находки;
- status = not_affected, есть justification или impact_statement (требование OpenVEX);
- продукт pkg:oci/<образ> - компонент панели (OCI ниже); subcomponents - purl пакетов в нем,
  без subcomponents заявление касается всего образа. Продукт - purl пакета: этот пакет в любом
  компоненте панели;
- purl без версии подходит к любой версии пакета, с версией - только к ней;
- пакет ОС (deb, apk): находка может быть по исходному пакету (openssh), а в образе стоят
  бинарные (openssh-client). Не затронуто, только если заявления покрывают все бинарные пакеты
  этого исходного в образе: заявление про клиент не закрывает находку, если в образе есть и сервер.
"""

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

log = logging.getLogger("kaskan.selfcheck")

PATH = Path(__file__).resolve().parents[2] / "security" / "vex" / "kaskan.openvex.json"
MAX_FILE = 1024 * 1024
# компонент панели (app/selfcheck SPECS) -> имя образа в compose.yml (ghcr.io/mihsergeev/<имя>)
OCI = {"backend": "kaskan-backend", "frontend": "kaskan-frontend", "frontend-npm": "kaskan-frontend",
       "scanner": "kaskan-scanner", "db": "kaskan-postgres"}
# тип purl -> тип пакета находки (app/match/engines.py)
PURL_TYPES = {"deb": "deb", "apk": "apk", "golang": "go-module", "pypi": "python", "npm": "npm",
              "maven": "java-archive", "cargo": "rust-crate", "gem": "gem", "composer": "php-composer"}
OS_TYPES = ("deb", "apk")
JUSTIFICATIONS = {"component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}


@dataclass(frozen=True)
class Purl:
    type: str
    name: str  # полное имя в терминах находки: namespace/name для Go, @scope/name для npm
    version: str = ""


def parse_purl(s: str) -> Purl | None:
    """pkg:type/namespace/name@version?qualifiers#subpath. Эпоха deb из qualifiers идет в версию."""
    if not isinstance(s, str) or not s.startswith("pkg:"):
        return None
    rest = s[4:].split("#", 1)[0]
    rest, _, query = rest.partition("?")
    quals = dict(q.split("=", 1) for q in query.split("&") if "=" in q) if query else {}
    ptype, _, path = rest.partition("/")
    path = path.strip("/")
    version = ""
    if "@" in path.rsplit("/", 1)[-1]:
        path, _, version = path.rpartition("@")
    if not ptype or not path:
        return None
    parts = [unquote(p) for p in path.split("/")]
    ptype = ptype.lower()
    version = unquote(version)
    if ptype in ("deb", "apk", "pypi"):
        name = parts[-1]  # namespace - дистрибутив (debian, alpine), имя пакета - последнее
    else:
        name = "/".join(parts)
    if ptype == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    if ptype == "deb" and version and quals.get("epoch") and ":" not in version:
        version = f"{unquote(quals['epoch'])}:{version}"
    return Purl(PURL_TYPES.get(ptype, ptype), name, version)


def _norm(ptype: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ptype == "python" else name


def _same_version(want: str, have: str, ptype: str) -> bool:
    if not want:
        return True
    if ptype == "go-module":
        return want.removeprefix("v") == have.removeprefix("v")
    return want == have


@dataclass
class Statement:
    vulns: set[str]
    note: str
    oci: str = ""  # образ, к которому относится заявление ("" - любой компонент панели)
    packages: list[Purl] = field(default_factory=list)  # пусто - весь образ


@dataclass
class Vex:
    statements: list[Statement] = field(default_factory=list)
    error: str = ""

    @property
    def ids(self) -> set[str]:
        return {v for st in self.statements for v in st.vulns}


def parse(doc: object) -> Vex:
    """Документ OpenVEX -> заявления not_affected. Неполные заявления пропускаются."""
    if not isinstance(doc, dict) or not isinstance(doc.get("statements"), list):
        return Vex(error="bad_vex")
    out = Vex()
    for st in doc["statements"]:
        if not isinstance(st, dict) or st.get("status") != "not_affected":
            continue
        v = st.get("vulnerability") or {}
        if isinstance(v, str):
            v = {"name": v}
        vulns = {str(x).upper() for x in [v.get("name"), *(v.get("aliases") or [])] if isinstance(x, str) and x}
        justification = str(st.get("justification") or "")
        impact = str(st.get("impact_statement") or "").strip()
        if not vulns or (justification not in JUSTIFICATIONS and not impact):
            continue  # OpenVEX: not_affected без обоснования недействителен
        note = "VEX: not affected" + (f" ({justification})" if justification in JUSTIFICATIONS else "")
        note = (note + (f". {impact}" if impact else "."))[:1000]
        for prod in st.get("products") or []:
            if not isinstance(prod, dict):
                continue
            pid = str(prod.get("@id") or "")
            subs = [p for s in prod.get("subcomponents") or [] if isinstance(s, dict)
                    and (p := parse_purl(str(s.get("@id") or ""))) is not None]
            if pid.startswith("pkg:oci/"):
                oci = unquote(pid[8:].split("?", 1)[0].split("@", 1)[0].split("#", 1)[0]).rsplit("/", 1)[-1]
                if oci and (subs or not prod.get("subcomponents")):
                    out.statements.append(Statement(vulns, note, oci, subs))
            elif (p := parse_purl(pid)) is not None:
                out.statements.append(Statement(vulns, note, "", [p]))
    return out


_cache: dict[tuple[str, float], Vex] = {}


def load(path: Path | None = None) -> Vex:
    """Файл VEX панели. Нет файла - нет заявлений; битый файл - тоже, с ошибкой в журнале."""
    p = path or PATH
    try:
        st = p.stat()
    except OSError:
        return Vex()
    key = (str(p), st.st_mtime)
    if key in _cache:
        return _cache[key]
    try:
        if st.st_size > MAX_FILE:
            raise ValueError("too large")
        vex = parse(json.loads(p.read_bytes()))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        vex = Vex(error=f"bad_vex: {type(exc).__name__}")
    if vex.error:
        log.warning("selfcheck: VEX file %s ignored: %s", p, vex.error)
    _cache.clear()
    _cache[key] = vex
    return vex


def os_index(sbom: dict | None) -> dict[tuple[str, str], set[tuple[str, str]]]:
    """Пакеты ОС образа: (тип, имя бинарного или исходного) -> {(бинарный, версия)}.

    Trivy пишет исходный пакет в свойство aquasecurity:trivy:SrcName, Syft - syft:package:sourceName
    (или в purl как upstream)."""
    out: dict[tuple[str, str], set[tuple[str, str]]] = {}
    if not isinstance(sbom, dict):
        return out
    for c in sbom.get("components") or []:
        if not isinstance(c, dict):
            continue
        p = parse_purl(str(c.get("purl") or ""))
        if p is None or p.type not in OS_TYPES:
            continue
        name, version = p.name, str(c.get("version") or p.version)
        entry = (name, version)
        out.setdefault((p.type, name), set()).add(entry)
        props = {str(x.get("name")): str(x.get("value") or "")
                 for x in c.get("properties") or [] if isinstance(x, dict)}
        src = props.get("aquasecurity:trivy:SrcName") or props.get("syft:package:sourceName") or ""
        if not src and "upstream=" in str(c.get("purl") or ""):
            src = unquote(str(c["purl"]).split("upstream=", 1)[1].split("&", 1)[0]).split("@", 1)[0]
        if src and src != name:
            out.setdefault((p.type, src), set()).add(entry)
    return out


def _covers(st: Statement, ptype: str, name: str, version: str) -> bool:
    if not st.packages:
        return True
    return any(p.type == ptype and _norm(ptype, p.name) == _norm(ptype, name)
               and _same_version(p.version, version, ptype) for p in st.packages)


def verdict(vex: Vex, component: str, vuln_ids: list[str], ptype: str, name: str, version: str,
            index: dict[tuple[str, str], set[tuple[str, str]]] | None = None) -> str:
    """Обоснование not_affected для находки компонента панели или "" - находка открыта.

    vuln_ids - id находки и ее синонимы, index - os_index SBOM образа (для пакетов ОС)."""
    ids = {v.upper() for v in vuln_ids if v}
    oci = OCI.get(component, "")
    applicable = [st for st in vex.statements if st.vulns & ids and (not st.oci or (oci and st.oci == oci))]
    if not applicable:
        return ""
    if ptype in OS_TYPES:
        # все бинарные пакеты этого имени (исходного или бинарного) в образе должны быть покрыты
        binaries = (index or {}).get((ptype, name)) or {(name, version)}
        notes = []
        for b_name, b_version in sorted(binaries):
            st = next((s for s in applicable if _covers(s, ptype, b_name, b_version)), None)
            if st is None:
                return ""
            notes.append(st.note)
        return notes[0]
    st = next((s for s in applicable if _covers(s, ptype, name, version)), None)
    return st.note if st else ""
