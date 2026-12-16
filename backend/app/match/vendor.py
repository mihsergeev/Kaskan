"""Пакеты ОС от поставщика продукта, а не от дистрибутива: по ним решает версия апстрима, а не трекер ОС.

Официальный образ nginx:1.31.9 ставит nginx из репозитория nginx.org: пакет deb «nginx» версии
1.31.9-1~trixie. Grype и Trivy сверяют его с трекером Debian, а там свой nginx 1.26.3 и бэкпорт
исправления «< 1.26.3-3+deb13u12». По правилам dpkg 1.31.9-1~trixie выше, и движки молча считают
пакет исправленным, хотя апстрим исправил CVE только в 1.31.10. Так на рабочей панели (11.12) находка
CVE-2026-132779 образа закрылась, а та же версия по баннеру службы осталась уязвимой.

Такие пакеты узнаются по сборщику (поле publisher компонента SBOM, у dpkg и apk это Maintainer)
и дополнительно сопоставляются как службы (app/match/services.py): компонент с CPE продукта и
версией апстрима, Grype ищет по диапазонам NVD (namespace nvd:cpe). Совпадение пишется как
совпадение Grype для того же пакета (deb:nginx), с версией исправления апстрима.

Сопоставление по трекеру дистрибутива не выключается: его совпадения сливаются с этими (merge).
Записи CNA (свежие CVE без CPE NVD) здесь не используются: для них нужна база панели, а шаг движков
работает без нее (service._compute).
"""

import asyncio
import json
import re
import urllib.parse
from dataclasses import dataclass

from app.match import engines, services
from app.match.osv_engine import Match

# метка в publisher -> {имя пакета: продукт CATALOG сопоставления служб}
VENDORS: dict[str, dict[str, str]] = {
    # nginx.org: репозитории для Debian, Ubuntu, Alpine (Maintainer «NGINX Packaging <nginx-packaging@f5.com>»)
    "nginx-packaging@": {"nginx": "nginx"},
}
_MARKERS = tuple(m.encode() for m in VENDORS)
_UPSTREAM = re.compile(r"^\d+(?:\.\d+)+$")


@dataclass
class Build:
    pkg_key: str
    name: str
    version: str
    type: str
    product: str
    upstream: str


def upstream_version(version: str, ptype: str) -> str:
    """Версия апстрима из версии пакета: 1:1.31.9-1~trixie -> 1.31.9, 1.31.6-r1 -> 1.31.6; иначе ""."""
    v = re.sub(r"^\d+:", "", version.strip())
    if ptype == "apk":
        v = re.sub(r"-r\d+$", "", v)
    elif "-" in v:
        v = v.rsplit("-", 1)[0]
    return v if _UPSTREAM.match(v) else ""


def _props(c: dict) -> dict[str, str]:
    return {str(p.get("name")): str(p.get("value")) for p in c.get("properties") or [] if isinstance(p, dict)}


def _ptype(c: dict, props: dict[str, str]) -> str:
    t = props.get("syft:package:type", "")
    if not t:
        purl = str(c.get("purl") or "")
        t = purl[4:].split("/", 1)[0] if purl.startswith("pkg:") else ""
    return t


def _source(c: dict, props: dict[str, str], name: str) -> str:
    """Исходный пакет, как его называет Grype (artifact.upstreams): purl ?upstream= или syft:metadata:source."""
    purl = str(c.get("purl") or "")
    query = urllib.parse.parse_qs(purl.split("?", 1)[1].split("#", 1)[0]) if "?" in purl else {}
    up = (query.get("upstream") or [""])[0] or props.get("syft:metadata:source", "")
    return up.split("@", 1)[0].split(" ", 1)[0].strip() or name


def builds(doc: dict) -> list[Build]:
    """Пакеты deb и apk из SBOM CycloneDX, собранные поставщиком продукта (VENDORS)."""
    out: list[Build] = []
    seen: set[tuple[str, str]] = set()
    for c in (doc or {}).get("components") or []:
        if not isinstance(c, dict):
            continue
        publisher = str(c.get("publisher") or "").lower()
        products = next((p for marker, p in VENDORS.items() if marker in publisher), None)
        name = str(c.get("name") or "")
        if products is None or name not in products:
            continue
        props = _props(c)
        ptype = _ptype(c, props)
        version = str(c.get("version") or "")
        if ptype not in ("deb", "apk") or not (upstream := upstream_version(version, ptype)):
            continue
        key = f"{ptype}:{_source(c, props, name)}"
        if (key, version) in seen:
            continue
        seen.add((key, version))
        out.append(Build(pkg_key=key, name=key.split(":", 1)[1], version=version, type=ptype,
                         product=products[name], upstream=upstream))
    return out


def to_matches(found: list[Match], bs: list[Build]) -> list[Match]:
    """Совпадения Grype по компонентам служб -> совпадения пакетов, из которых они взяты."""
    by_component: dict[tuple[str, str], list[Build]] = {}
    for b in bs:
        by_component.setdefault((b.product, b.upstream), []).append(b)
    out: list[Match] = []
    for m in found:
        for b in by_component.get((m.name, m.version), []):
            out.append(Match(engine="grype", vuln_id=m.vuln_id, pkg_key=b.pkg_key, name=b.name, version=b.version,
                             type=b.type, fix=m.fix, fix_state="fixed" if m.fix else m.fix_state,
                             severity=m.severity, cvss=m.cvss, aliases=list(m.aliases)))
    return out


def _load(path: str) -> list[Build]:
    """Пакеты поставщика из SBOM в файле. Без метки сборщика в файле SBOM не разбирается."""
    with open(path, "rb") as fh:
        raw = fh.read()
    if not any(m in raw.lower() for m in _MARKERS):
        return []
    return builds(json.loads(raw))


def builds_in(raw: bytes, doc: dict) -> list[Build]:
    """Как _load, но по уже разобранному SBOM (raw - его байты): Grype заранее (service.prefetch)."""
    return builds(doc) if any(m in raw.lower() for m in _MARKERS) else []


def grype_doc(bs: list[Build]) -> bytes | None:
    """SBOM для Grype: компонент на (продукт, версия апстрима) пакетов поставщика."""
    svcs = [services.Service(ip="", product=p, version=v, name=p) for p, v in sorted({(b.product, b.upstream)
                                                                                         for b in bs})]
    return services.sbom(svcs)


async def match(path: str) -> list[Match]:
    """Совпадения Grype по версии апстрима для пакетов поставщика из SBOM в файле path.
    Чтение и разбор - в потоке: SBOM сервера в несжатом виде - десятки мегабайт."""
    bs = await asyncio.to_thread(_load, path)
    if not bs:
        return []
    doc = grype_doc(bs)
    if doc is None:
        return []
    try:
        found = await services.run_grype(doc)
    except ValueError as exc:
        raise engines.EngineError(f"vendor packages: {exc}"[:300]) from None
    return to_matches(found, bs)


async def match_many(paths: dict[int, str]) -> dict[int, list[Match] | Exception]:
    """match по SBOM нескольких образов: Grype - один запуск на всех (services.run_grype_many), а не по
    запуску на образ с nginx из nginx.org. По ключу - совпадения или исключение (ошибка этого образа)."""
    out: dict[int, list[Match] | Exception] = {}
    found_builds: dict[int, list[Build]] = {}
    docs: dict[int, bytes] = {}
    for key, path in paths.items():
        try:
            bs = await asyncio.to_thread(_load, path)
        except (ValueError, OSError) as exc:
            out[key] = exc
            continue
        doc = grype_doc(bs) if bs else None
        if doc is None:
            out[key] = []
        else:
            docs[key], found_builds[key] = doc, bs
    for key, res in (await services.run_grype_many(docs) if docs else {}).items():
        if isinstance(res, ValueError):
            out[key] = engines.EngineError(f"vendor packages: {res}"[:300])
        elif isinstance(res, Exception):
            out[key] = res
        else:
            out[key] = to_matches(res, found_builds[key])
    return out
