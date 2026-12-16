"""Пакеты ОС сторонней сборки: решение дистрибутива «исправления нет» о них ничего не говорит.

Рабочая панель, 15.12: на Ubuntu 24.04 стоит nginx 1.30.9-1~noble из репозитория nginx.org. Grype сверяет пакет deb
«nginx» с трекером Ubuntu, а там свой nginx 1.24.0 и решение «затронуто, исправления нет» (not-fixed). Семь
находок висели P4 в «Ждем исправления», хотя по записям CNA (F5) все семь CVE исправлены апстримом в
1.30.8/1.30.9 и сборка nginx.org не затронута.

Решение дистрибутива без исправления (affected, wont_fix, deferred, eol) - о его собственном пакете. У пакета
deb или rpm, ревизия которого явно не из архива дистрибутива (versions.build_origin: ~noble, .ngx, sury.org, ppa,
Remi, PGDG, MariaDB.org, MySQL APT), находка без исправления сверяется с апстримом: записи CNA (vulns.affected) по
версии апстрима пакета, как у служб (services.cna_verdict):
- апстрим не затронут - находка «не затронута» (status not_affected, status_by CNA) с объяснением;
- затронут, есть исправление - версия исправления апстрима (задача «обновить»), в уликах - откуда она;
- затронут без исправления - находка ждет исправления, как раньше, в уликах - что это по апстриму;
- записи апстрима нет (пакет не из CATALOG служб, у CVE нет записи CNA о продукте, строки версий не
  разобрать) или она не говорит о версии ни «затронута», ни «не затронута» (строка «(unknown)», список
  versions обрезан, defaultStatus unknown) - находка остается открытой со статусом third_party: «сторонняя
  сборка, решение дистрибутива не применимо», свой раздел блока «Ждем исправления», без «ждем исправления».
Находка с исправлением от дистрибутива не трогается: есть что ставить. Сборка дистрибутива и сборка без
признаков (ревизия «1», «2build1» - Ubuntu берет пакеты из Debian как есть) - тоже: решение дистрибутива о ней.
Решение считается заново при каждом сопоставлении: новые записи CNA меняют его со следующим прогоном.
"""

import re
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.match import kernels, merge, services, vendor
from app.match.versions import third_party_build
from app.models import Vuln

USER = "CNA"  # status_by находки, которую закрыла запись апстрима
STATE = merge.THIRD_PARTY  # статус поставщика: сторонняя сборка, решение дистрибутива не применимо
TYPES = ("deb", "rpm")
NOT_AFFECTED, AFFECTED, UNKNOWN = "not_affected", "affected", "unknown"

# исходный пакет -> продукт CATALOG служб (services.py): у продукта там имена в записях CNA
_ALIASES = {"apache2": "apache_httpd", "httpd": "apache_httpd", "proftpd-dfsg": "proftpd", "exim4": "exim",
            "docker-ce": "docker", "puppetserver": "puppetserver", "puppet-agent": "puppet"}


def product(source: str) -> str:
    """Продукт CATALOG по имени исходного пакета: nginx, apache2 -> apache_httpd, php8.3 -> php; "" - не знаем."""
    name = source.lower()
    for n in (name, re.sub(r"-?\d+(?:\.\d+)*$", "", name)):
        p = _ALIASES.get(n) or (n if n in services.CATALOG and services.CATALOG[n].get("cna") else "")
        if p:
            return p
    return ""


@dataclass
class Decision:
    kind: str  # not_affected | affected | unknown
    note: str
    fix: str = ""


def candidate(m: merge.Merged) -> bool:
    """Находка пакета ОС сторонней сборки без исправления от дистрибутива."""
    return (m.type in TYPES and not m.fix and not merge.is_kernel(m) and not kernels.is_old(m.pkg_key)
            and third_party_build(m.version))


def judge(m: merge.Merged, affected: list | None) -> Decision:
    """Решение по записи CNA для версии апстрима пакета. affected - vulns.affected этой CVE (None - записи нет)."""
    src = m.pkg_key.split(":", 1)[1]
    up = vendor.upstream_version(m.version, m.type)
    head = f"third-party build {m.name} {m.version}, not from the distribution archive"
    unknown = Decision(UNKNOWN, f"{head}: the distribution's 'no fix' is about its own {src} package and does not "
                                "apply; no upstream record for this version")
    prod = product(src)
    if not prod or not up or not affected:
        return unknown
    # записи без понятных строк о затронутых версиях (только «(unaffected)», R33 .. <*) не в счет
    lists = [e for e in services.cna_products(affected, services.CATALOG[prod]["cna"])
             if services.cna_known(e.versions)]
    if not lists:
        return unknown
    verdicts = [services.cna_verdict(e, up) for e in lists]
    if not any(v == services.AFFECTED for v, _fix in verdicts):
        if any(v == services.UNKNOWN for v, _fix in verdicts):
            # строка «(unknown)», обрезанный список, defaultStatus unknown: «не затронута» не доказано
            return Decision(UNKNOWN, f"{head}: the distribution's 'no fix' is about its own {src} package and does "
                                     f"not apply; the CNA record does not say whether upstream {src} {up} is affected")
        return Decision(NOT_AFFECTED, f"{head}: per the CNA record upstream {src} {up} is not affected; the "
                                      f"distribution's 'no fix' is about its own {src} package")
    fix = next((f for v, f in verdicts if v == services.AFFECTED and f), "")
    if fix:
        return Decision(AFFECTED, f"{head}: per the CNA record upstream {src} {up} is affected, fixed in {fix}", fix)
    return Decision(AFFECTED, f"{head}: per the CNA record upstream {src} {up} is affected, no upstream fix yet")


async def decide(db: AsyncSession, merged: list[merge.Merged]) -> dict[tuple[str, str, str], Decision]:
    """(место, версия, CVE) -> решение для находок сторонней сборки без исправления. Версия - в ключе: тот же
    deb:nginx в образе может быть другой сборкой, чем на сервере."""
    todo = [m for m in merged if candidate(m)]
    cves = sorted({m.vuln_id for m in todo if m.vuln_id.startswith("CVE-")})
    affected: dict[str, list] = {}
    for i in range(0, len(cves), 1000):
        for vid, aff in (await db.execute(select(Vuln.id, Vuln.affected).where(Vuln.id.in_(cves[i:i + 1000])))).all():
            affected[vid] = aff or []
    return {(m.pkg_key, m.version, m.vuln_id): judge(m, affected.get(m.vuln_id)) for m in todo}


def apply(m: merge.Merged, d: Decision) -> None:
    """Решение - в совпадение: версия исправления апстрима, статус поставщика и пояснение для улик."""
    m.upstream_note = d.note
    if d.kind == NOT_AFFECTED:
        m.upstream_ok = True
        m.fix_state = STATE
    elif d.kind == AFFECTED:
        m.fix, m.fix_state = d.fix, ("fixed" if d.fix else "affected")
    else:
        m.fix_state = STATE
