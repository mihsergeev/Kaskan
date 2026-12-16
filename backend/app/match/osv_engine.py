"""Свое сопоставление: пакеты сервера против osv_affected.

Пакеты ОС сопоставляются по исходному пакету (бюллетени Debian и Ubuntu
описаны по нему) и его версии, пакеты языков - по имени в экосистеме.
Это самый быстрый движок: им же делается ретро-сопоставление, когда в базу
приходит новый бюллетень.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.match import names, ranges, versions
from app.match.kernels import OLD_MARK
from app.models import OsvAdvisory, OsvAffected


@dataclass
class Pkg:
    type: str
    name: str
    version: str
    source: str = ""
    source_version: str = ""
    location: str = ""
    # пакет старого, неработающего ядра (kernels.prepare): находки - в отдельном месте
    old_kernel: bool = False

    @property
    def os_package(self) -> bool:
        return self.type in names.OS_TYPES

    @property
    def match_name(self) -> str:
        return self.source or self.name if self.os_package else self.name

    @property
    def match_version(self) -> str:
        return self.source_version or self.version if self.os_package else self.version

    @property
    def key(self) -> str:
        """Место находки: у пакетов ОС - исходный пакет без версии (обновление до
        еще уязвимой версии не плодит новую находку), у языков - с версией."""
        if self.os_package:
            key = f"{self.type}:{self.match_name}"
            return key + OLD_MARK if self.old_kernel else key
        return f"{self.type}:{self.name}@{self.version}"


@dataclass
class Match:
    engine: str
    vuln_id: str
    pkg_key: str
    name: str
    version: str
    type: str
    fix: str = ""
    fix_state: str = ""
    severity: str = ""
    cvss: float | None = None
    aliases: list[str] = field(default_factory=list)
    advisory: str = ""


def vuln_id_of(primary: str, aliases: list[str]) -> str:
    """CVE, если он есть среди идентификаторов, иначе исходный id."""
    if primary.upper().startswith("CVE-"):
        return primary.upper()
    cves = sorted(a.upper() for a in aliases if a.upper().startswith("CVE-"))
    return cves[0] if cves else primary


def lookups(os_id: str, os_version: str, pkgs: list[Pkg]) -> dict[tuple[str, str], list[tuple[Pkg, str]]]:
    """(экосистема, имя) -> пакеты сервера и их версия для сравнения."""
    out: dict[tuple[str, str], list[tuple[Pkg, str]]] = defaultdict(list)
    os_ecos = names.os_ecosystems(os_id, os_version)
    for p in pkgs:
        if p.os_package:
            for eco in os_ecos:
                out[(eco, p.match_name)].append((p, p.match_version))
        elif p.type in names.LANG_ECOSYSTEMS:
            eco = names.LANG_ECOSYSTEMS[p.type]
            ver = names.lang_version(p.type, p.version)
            if ver and not ver.startswith("("):
                out[(eco, names.normalize_name(eco, p.name))].append((p, ver))
    return out


def _memo(compare):
    """Сравнение версий с кэшем на один прогон: у пакетов ядра одни и те же пары
    (установленная версия, версия исправления) встречаются в тысячах бюллетеней."""
    seen: dict[tuple[str, str], int] = {}

    def cmp(a: str, b: str) -> int:
        key = (a, b)
        r = seen.get(key)
        if r is None:
            r = seen[key] = compare(a, b)
        return r

    return cmp


async def match(db: AsyncSession, os_id: str, os_version: str, pkgs: list[Pkg]) -> list[Match]:
    wanted = lookups(os_id, os_version, pkgs)
    if not wanted:
        return []
    keys = list(wanted)
    found: dict[tuple[str, str], Match] = {}
    # бюллетень -> CVE-синонимы (None - отозван); общий на все пачки
    aliases: dict[str, list[str] | None] = {}
    compares: dict[str, object] = {}
    # пачками по 1000 пакетов: диапазоны одной пачки разбираются и отпускаются, а не копятся
    # для всего сервера (у ядра Ubuntu - тысячи бюллетеней на каждый исходный пакет)
    for i in range(0, len(keys), 1000):
        part = keys[i:i + 1000]
        rows = (await db.execute(
            select(OsvAffected.advisory_id, OsvAffected.ecosystem, OsvAffected.package, OsvAffected.ranges)
            .where(tuple_(OsvAffected.ecosystem, OsvAffected.package).in_(part))
        )).all()
        missing = list({r[0] for r in rows if r[0] not in aliases})
        for j in range(0, len(missing), 2000):
            for adv_id, al, withdrawn in (await db.execute(
                select(OsvAdvisory.id, OsvAdvisory.aliases, OsvAdvisory.withdrawn)
                .where(OsvAdvisory.id.in_(missing[j:j + 2000]))
            )).all():
                aliases[adv_id] = list(al or []) if withdrawn is None else None
        _match_rows(rows, wanted, aliases, compares, found)
    return list(found.values())


def _match_rows(rows, wanted, aliases, compares, found) -> None:
    for adv_id, eco, pkg_name, doc in rows:
        if aliases.get(adv_id) is None:
            continue
        base = eco.split(":", 1)[0]
        compare = compares.get(base)
        if compare is None:
            compare = compares[base] = _memo(versions.comparator_for(eco))
        for p, ver in wanted[(eco, pkg_name)]:
            try:
                hit = ranges.is_affected(ver, doc, compare)
            except (ValueError, TypeError):
                continue
            if not hit:
                continue
            vid = vuln_id_of(adv_id, aliases[adv_id])
            fix = ranges.first_fix_above(ver, doc, compare)
            key = (p.key, vid)
            prev = found.get(key)
            if prev is None or (fix and not prev.fix):
                found[key] = Match(engine="osv", vuln_id=vid, pkg_key=p.key, name=p.match_name, version=ver,
                                   type=p.type, fix=fix, fix_state="fixed" if fix else "not-fixed",
                                   aliases=aliases[adv_id], advisory=adv_id)
