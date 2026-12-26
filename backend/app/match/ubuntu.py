"""Решения Ubuntu для установленной копии компонента: backport, «не затронуто», метапакет.

Grype и Trivy сверяют пакеты языков (python3-jwt в /usr/lib/python3/dist-packages) с бюллетенями
PyPI по upstream-версии 2.10.1 и не видят, что Ubuntu закрыла уязвимость патчем в ревизии
2.10.1-4ubuntu1.5. Здесь находка проверяется по решению Canonical для той копии компонента,
которая реально стоит на сервере:

1. Копии. Пакет языка - каждая строка SBOM с этим pkg_key (python:pyjwt@2.10.1): путь и
   deb-владелец файла (агент читает /var/lib/dpkg/info/*.list для путей SBOM, collector/owners.go),
   его исходный пакет и версия исходного. Пакет ОС - бинарные пакеты этого исходного.
   Совпадения имени, версии модуля или каталога dist-packages недостаточно: нет владельца - нет
   решения. Снимок старого агента (report.file_owners.checked = false) - тоже нет решения.
2. Решение Canonical для того же выпуска, исходного пакета и CVE:
   - OSV Ubuntu (osv_affected, экосистема Ubuntu:XX.YY:LTS, бюллетени UBUNTU-CVE-* и USN-*):
     «исправлено в ревизии» или «затронуто, исправления нет»;
   - Canonical OpenVEX (ubuntu_vex, app/feeds/sources.py): fixed, not_affected (с обоснованием),
     affected, under_investigation.
   GHSA и другие id сопоставляются с CVE только по алиасу бюллетеня OSV (ровно один CVE).
   Отсутствие записи ничего не доказывает: копия остается открытой.
3. Установленная ревизия сравнивается через dpkg_compare (epoch, «~», суффиксы Ubuntu).
   not_affected применяется к оцененной сборке и более новым ревизиям того же исходного пакета.
   Сборка с той же upstream-версией без «ubuntu» в ревизии при исправлении в ревизии Ubuntu
   (сторонний репозиторий) не подтверждается. «Затронуто» Canonical к явно сторонней сборке
   (versions.third_party_build: nginx 1.30.9-1~noble из nginx.org) тоже не относится: копия не решена,
   находку ведет запись апстрима (app/match/thirdparty.py).
4. Конфликт записей (одна говорит «исправлено», другая «затронуто»), Vulnerable, Needs
   evaluation, нет владельца, нет записи - копия открыта.
   Файлы пакета-владельца на сервере отличаются от пакета (агент сверяет их MD5 с md5sums dpkg,
   host_packages.integrity = changed, app/provenance.py) - копия открыта: решение Canonical
   относится к пакету в том виде, в каком его собрали. Целостность не проверялась (старый агент,
   лимит сверки) - как раньше, без этого условия; в карточке видно «целостность не проверена».
5. Метапакет-переключатель: coreutils (исходный coreutils-from) движки сверяют по имени бинарного
   пакета с бюллетенями исходного coreutils. Если у самого coreutils-from записей нет, а у
   исходного coreutils есть, проверяются установленные сборки coreutils (gnu-coreutils): все
   исправлены - находка у метапакета закрывается с этим основанием; уязвимы - находка ведется у
   исходного coreutils (deb:coreutils среди результатов), иначе остается открытой.

Находка уходит из активных (status not_affected, status_by «Ubuntu»), только если решены все ее
копии. Иначе она открыта, а в basis.open_paths - пути уязвимых копий (их показывают задачи и
«Что обновить»). Решение считается заново при каждом сопоставлении: новый снимок, новое поколение
OSV или VEX (host_match.inputs). Ядра (linux*) не решаются: у них свой учет сборок (kernels.py).

Правило включается переключателем RULE_KEY (python -m app.match.ubuntu on). Выключено - находки
ведутся по-старому. Предварительный просмотр по сохраненному снимку, без изменения статусов:
python -m app.match.ubuntu preview --asset N.
"""

import argparse
import asyncio
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cmp_to_key

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.match import kernels, names, ranges
from app.match.versions import dpkg_compare, third_party_build
from app.models import AppSetting, OsvAdvisory, OsvAffected, UbuntuVex

RULE_KEY = "ubuntu_rule"
USER = "Ubuntu"
BASIS_VERSION = 1
MAX_COPIES = 20

FIXED, NOT_AFFECTED, META = "fixed", "not_affected", "meta"
VULNERABLE, PENDING, UNKNOWN = "vulnerable", "pending", "unknown"
RESOLVED = (FIXED, NOT_AFFECTED, META)
VEX_STATUSES = ("fixed", "not_affected", "affected", "under_investigation")

# Выпуск -> кодовое имя в purl Canonical OpenVEX (distro=resolute). Новый выпуск Ubuntu - добавить
# сюда: без кодового имени VEX для него не загружается, решения идут только по OSV.
CODENAMES = {
    "14.04": "trusty", "16.04": "xenial", "18.04": "bionic", "20.04": "focal", "22.04": "jammy",
    "24.04": "noble", "24.10": "oracular", "25.04": "plucky", "25.10": "questing", "26.04": "resolute",
    "26.10": "stonking",
}


def is_kernel_source(name: str) -> bool:
    """Исходные пакеты ядер: linux, linux-aws, linux-signed-hwe-6.8... (и linux-firmware - для
    простоты тоже: решений по ним нет)."""
    return name == "linux" or name.startswith("linux-")


def release_label(os_version: str) -> str:
    """26.04 -> «26.04 LTS»: LTS выходят в апреле четных лет."""
    major, _, minor = os_version.partition(".")
    lts = minor == "04" and major.isdecimal() and int(major) % 2 == 0
    return f"{os_version} LTS" if lts else os_version


def advisory_url(advisory: str, cve: str) -> str:
    if advisory.startswith("USN-"):
        return f"https://ubuntu.com/security/notices/{advisory}"
    return f"https://ubuntu.com/security/{cve}" if cve.startswith("CVE-") else ""


async def enabled(db: AsyncSession) -> bool:
    row = await db.get(AppSetting, RULE_KEY)
    return bool(row and row.value == "on")


async def state(db: AsyncSession, generation: str) -> str:
    """Часть отпечатка входа сопоставления (host_match.inputs["ubuntu"]): переключатель и поколение VEX."""
    return f"on:{generation}" if await enabled(db) else "off"


# ---------------------------------------------------------------- данные Canonical
@dataclass
class Record:
    origin: str  # osv | vex
    advisory: str  # USN-8697-1, UBUNTU-CVE-2025-5278, VEX
    status: str  # osv: ranges; vex: fixed | not_affected | affected | under_investigation
    version: str = ""
    doc: dict | None = None  # диапазоны OSV (app/match/ranges.py)
    note: str = ""


Records = dict[tuple[str, str], list[Record]]


def _chunks(items: list, size: int = 1000):
    for i in range(0, len(items), size):
        yield items[i:i + size]


async def load(db: AsyncSession, os_version: str, sources: set[str], cves: set[str]) -> Records:
    """Записи Canonical по (исходный пакет, CVE) выпуска сервера: OSV Ubuntu и OpenVEX."""
    out: Records = defaultdict(list)
    if not sources or not cves:
        return out
    ecos = names.os_ecosystems("ubuntu", os_version)
    wanted = sorted(cves)
    for part in _chunks(sorted(sources)):
        rows = (await db.execute(
            select(OsvAffected.advisory_id, OsvAffected.package, OsvAffected.ranges, OsvAdvisory.aliases)
            .join(OsvAdvisory, OsvAdvisory.id == OsvAffected.advisory_id)
            .where(OsvAffected.ecosystem.in_(ecos), OsvAffected.package.in_(part),
                   OsvAdvisory.withdrawn.is_(None), OsvAdvisory.aliases.overlap(wanted))
        )).all()
        for adv, pkg, doc, aliases in rows:
            for cve in set(aliases or []) & cves:
                out[(pkg, cve)].append(Record("osv", adv, "ranges", doc=doc))
        rows = (await db.execute(
            select(UbuntuVex.package, UbuntuVex.cve, UbuntuVex.status, UbuntuVex.version, UbuntuVex.justification,
                   UbuntuVex.note)
            .where(UbuntuVex.release == os_version, UbuntuVex.package.in_(part), UbuntuVex.cve.in_(wanted))
        )).all()
        for pkg, cve, st, ver, just, note in rows:
            out[(pkg, cve)].append(Record("vex", "VEX", st, version=ver, note=just or note))
    return out


async def cve_aliases(db: AsyncSession, ids: set[str]) -> dict[str, str]:
    """GHSA-..., PYSEC-... -> CVE по алиасам бюллетеня OSV: только если CVE ровно один."""
    out: dict[str, str] = {}
    for part in _chunks(sorted(ids)):
        for adv, aliases in (await db.execute(
                select(OsvAdvisory.id, OsvAdvisory.aliases).where(OsvAdvisory.id.in_(part)))).all():
            cves = {a for a in aliases or [] if a.startswith("CVE-")}
            if len(cves) == 1:
                out[adv] = cves.pop()
    return out


# ---------------------------------------------------------------- решение по одной копии
def _revision(v: str) -> tuple[str, str]:
    v = v.split(":", 1)[1] if ":" in v else v
    up, _, rev = v.rpartition("-")
    return (up, rev) if up else (v, "")


def _foreign_build(installed: str, fixed: str) -> bool:
    """Та же upstream-версия, исправление - в ревизии Ubuntu, а установленная ревизия не из Ubuntu
    (сторонний репозиторий пересобрал пакет): патча Ubuntu в ней может не быть."""
    up_i, rev_i = _revision(installed)
    up_f, rev_f = _revision(fixed)
    return up_i == up_f and "ubuntu" in rev_f and "ubuntu" not in rev_i


# Ревизия сборки из архива Ubuntu: цифры, ubuntuN/buildN, ~ubuntu/~NN.NN (бэкпорты в выпуски),
# +ubuntuNN.NN (нативные снапшоты), +esmN. Все остальное (+local1, 1local1, ~ppa1, +b1, +custom) -
# локальная или сторонняя пересборка: решение Canonical о ней ничего не говорит, даже если dpkg считает
# ее новее исправленной. Незнакомый вид ревизии тоже не подтверждается: находка остается видимой.
_ARCHIVE_REV = re.compile(r"[0-9][0-9.]*(?:(?:ubuntu|build)[0-9][0-9.]*)*(?:~(?:ubuntu)?[0-9][0-9.]*)*"
                          r"(?:\+ubuntu[0-9][0-9.]*)?(?:\+esm[0-9][0-9.]*)?")


# в нативной версии (без ревизии) вся строка - upstream: там ищем только явные признаки локальной сборки
_LOCAL_MARK = re.compile(r"local|ppa|custom|\+b[0-9]", re.I)


def archive_build(version: str) -> bool:
    """Версия похожа на сборку из архива Ubuntu (не локальную пересборку)."""
    v = version.split(":", 1)[1] if ":" in version else version
    if "-" not in v:
        return not _LOCAL_MARK.search(v)
    return bool(_ARCHIVE_REV.fullmatch(v.rpartition("-")[2]))


def _max(versions: list[str]) -> str:
    return max(versions, key=cmp_to_key(dpkg_compare)) if versions else ""


@dataclass
class Verdict:
    verdict: str
    fixed: str = ""  # версия с исправлением (fixed) или оцененная сборка (not_affected)
    status: str = ""  # что сказала Canonical: fixed | not_affected | affected | under_investigation | ""
    advisory: str = ""
    reason: str = ""


_ADVISORY_RANK = {"USN": 0, "UBU": 1, "VEX": 2}


def judge(installed: str, recs: list[Record]) -> Verdict:
    """Решение Canonical для установленной версии исходного пакета."""
    resolved: list[Verdict] = []
    opened: list[Verdict] = []
    for r in recs:
        if r.origin == "osv":
            doc = r.doc or {}
            try:
                hit = ranges.is_affected(installed, doc, dpkg_compare)
            except (ValueError, TypeError):
                continue
            if hit:
                fix = ranges.first_fix_above(installed, doc, dpkg_compare)
                opened.append(Verdict(VULNERABLE, fix, "affected", r.advisory,
                                      f"fixed in {fix}" if fix else "no fix from Canonical yet"))
                continue
            below = [f for f in ranges.fixed_versions(doc) if dpkg_compare(f, installed) <= 0]
            if below:
                resolved.append(Verdict(FIXED, _max(below), "fixed", r.advisory))
        elif r.status == "fixed" and r.version:
            if dpkg_compare(installed, r.version) >= 0:
                resolved.append(Verdict(FIXED, r.version, "fixed", r.advisory))
            else:
                opened.append(Verdict(VULNERABLE, r.version, "fixed", r.advisory, f"fixed in {r.version}"))
        elif r.status == "not_affected" and r.version:
            if dpkg_compare(installed, r.version) >= 0:
                resolved.append(Verdict(NOT_AFFECTED, r.version, "not_affected", r.advisory, r.note))
        elif r.status == "affected":
            opened.append(Verdict(VULNERABLE, "", "affected", r.advisory, "Canonical: vulnerable"))
        elif r.status == "under_investigation":
            opened.append(Verdict(PENDING, "", "under_investigation", r.advisory, "Canonical: needs evaluation"))
    if opened and third_party_build(installed):
        # nginx 1.30.9-1~noble из nginx.org: «затронуто» Canonical - о своем nginx 1.24.0, не об этой сборке.
        # Находку ведет запись апстрима (app/match/thirdparty.py), здесь копия просто не решена
        v = min(opened, key=lambda x: x.verdict != VULNERABLE)
        return Verdict(UNKNOWN, "", v.status, v.advisory,
                       f"installed {installed} is a third-party build: Canonical's record is about Ubuntu's own "
                       "package")
    if opened:
        v = min(opened, key=lambda x: x.verdict != VULNERABLE)
        if resolved:
            v.reason = (f"conflicting Canonical records: {resolved[0].advisory} says {resolved[0].status}, "
                        f"{v.advisory} says {v.status}")
        return v
    if not resolved:
        return Verdict(UNKNOWN, reason="no Canonical record applies to this build")
    if not archive_build(installed):
        r = resolved[0]
        return Verdict(UNKNOWN, r.fixed, r.status, r.advisory,
                       f"installed {installed} is a local or third-party rebuild, not an Ubuntu archive build: "
                       "Canonical's record does not cover it")
    fixed = [v for v in resolved if v.verdict == FIXED]
    if fixed:
        best = min(fixed, key=lambda x: (_ADVISORY_RANK.get(x.advisory[:3], 3), x.advisory))
        if _foreign_build(installed, best.fixed):
            return Verdict(UNKNOWN, best.fixed, "fixed", best.advisory,
                           "installed revision is not an Ubuntu build of the fixed version")
        return best
    return resolved[0]


# ---------------------------------------------------------------- копии и находка
@dataclass
class Pkgs:
    """Пакеты снимка для решений: пакеты ОС по исходному и пакеты языков по месту находки."""

    owners_checked: bool
    by_source: dict[str, list] = field(default_factory=lambda: defaultdict(list))
    by_key: dict[str, list] = field(default_factory=lambda: defaultdict(list))

    @classmethod
    def of(cls, rows, owners_checked: bool) -> "Pkgs":
        out = cls(owners_checked)
        for r in rows:
            if r.origin == "os" and r.type == "deb":
                out.by_source[r.source or r.name].append(r)
            elif r.origin == "sbom":
                out.by_key[f"{r.type}:{r.name}@{r.version}"].append(r)
        return out


CHANGED_REASON = "file differs from the package"


def intact(verdict: Verdict, integrity: str) -> Verdict:
    """Решение Canonical - о пакете в том виде, в каком его собрали. Файлы пакета на сервере другие
    (MD5 не совпал с md5sums dpkg) - копия не подтверждается, причина видна в карточке."""
    if integrity == "changed" and verdict.verdict in RESOLVED:
        return Verdict(UNKNOWN, verdict.fixed, verdict.status, verdict.advisory,
                       f"{CHANGED_REASON}: Canonical's record covers the package as built, not a modified copy")
    return verdict


def _copy(row, verdict: Verdict, *, path: str = "", package: str = "", version: str = "", source: str = "",
          source_version: str = "") -> dict:
    integrity = getattr(row, "integrity", "") or ""
    verdict = intact(verdict, integrity) if package else verdict
    c = {"path": path[:300], "package": package[:200], "version": version[:200], "source": source[:200],
         "source_version": source_version[:200], "verdict": verdict.verdict, "fixed": verdict.fixed[:200],
         "status": verdict.status, "advisory": verdict.advisory[:64], "reason": verdict.reason[:300],
         "integrity": integrity[:16] if package else ""}
    return {k: v for k, v in c.items() if v}


def _lang_copies(rows: list, cve: str, pkgs: Pkgs, recs: Records) -> list[dict]:
    out = []
    for r in rows:
        path = r.location or ""
        if not pkgs.owners_checked:
            out.append(_copy(r, Verdict(UNKNOWN, reason="snapshot has no file owners (agent too old)"), path=path))
        elif not r.owner:
            out.append(_copy(r, Verdict(UNKNOWN, reason="file is not from a deb package"), path=path))
        else:
            src = r.owner_source or r.owner
            sv = r.owner_source_version or r.owner_version
            found = recs.get((src, cve))
            v = judge(sv, found) if found else Verdict(UNKNOWN, reason=f"no Canonical record for source {src}")
            out.append(_copy(r, v, path=path, package=r.owner, version=r.owner_version, source=src,
                             source_version=sv))
    return out


def _deb_copies(source: str, cve: str, pkgs: Pkgs, recs: Records, reported: set[tuple[str, str]]) -> list[dict]:
    bins = pkgs.by_source.get(source) or []
    own = recs.get((source, cve))
    out = []
    if own:
        for b in bins:
            sv = b.source_version or b.version
            out.append(_copy(b, judge(sv, own), package=b.name, version=b.version, source=source, source_version=sv))
        return out
    # метапакет: движок сверил бинарный пакет по имени с бюллетенем другого исходного пакета
    for b in bins:
        target = b.name
        if target == source or not recs.get((target, cve)):
            continue
        sv = b.source_version or b.version
        builds = [x for x in pkgs.by_source.get(target) or [] if x is not b]
        if not builds:
            v = Verdict(UNKNOWN, reason=f"Canonical record is for source {target}, no build of it is installed")
        else:
            via = []
            for x in builds:
                xv = judge(x.source_version or x.version, recs[(target, cve)])
                via.append(_copy(x, xv, package=x.name, version=x.version, source=target,
                                 source_version=x.source_version or x.version))
            if all(c["verdict"] in RESOLVED for c in via):
                first = via[0]
                v = Verdict(META, first.get("fixed", ""), first.get("status", ""), first.get("advisory", ""),
                            f"advisory is for source {target}, installed {first['package']} {first['version']}")
            elif (f"deb:{target}", cve) in reported:
                v = Verdict(META, "", "affected", next((c.get("advisory", "") for c in via if c.get("advisory")), ""),
                            f"advisory is for source {target}: the finding is kept at deb:{target}")
            else:
                v = Verdict(VULNERABLE, "", "affected", reason=f"build of source {target} is vulnerable")
            c = _copy(b, v, package=b.name, version=b.version, source=source, source_version=sv)
            c["target"] = target
            c["via"] = via[:5]
            out.append(c)
            continue
        c = _copy(b, v, package=b.name, version=b.version, source=source, source_version=sv)
        c["target"] = target
        out.append(c)
    return out


def _note(kind: str, release: str, copies: list[dict], cve: str) -> str:
    """Короткое объяснение для status_note и истории (интерфейс строит свое из basis)."""
    c = copies[0]
    more = f" (+{len(copies) - 1} more copies)" if len(copies) > 1 else ""
    adv = c.get("advisory", "")
    ref = f" ({adv})" if adv and adv != "VEX" else " (Canonical VEX)" if adv else ""
    if kind == FIXED:
        return (f"Fixed by Ubuntu {release}: {c.get('package')} {c.get('version')} installed, "
                f"fixed since {c.get('fixed')}{ref}{more}")
    if kind == NOT_AFFECTED:
        why = f", {c['reason']}" if c.get("reason") else ""
        return (f"Not affected per Canonical, Ubuntu {release}: {c.get('package')} {c.get('version')}{why}"
                f"{ref}{more}")
    if kind == META:
        return f"Ubuntu {release}: {c.get('package')} is a metapackage of {c.get('source')}; {c.get('reason')}{ref}"
    if kind == "mixed":
        return f"Ubuntu {release}: every copy is fixed or not affected per Canonical{more}"
    bad = next((x for x in copies if x["verdict"] not in RESOLVED), c)
    where = bad.get("path") or bad.get("package") or ""
    return f"Ubuntu {release}: {where} - {bad.get('reason') or bad['verdict']}"[:1000]


def basis_for(pkg_key: str, vuln_id: str, cve: str, release: str, pkgs: Pkgs, recs: Records,
              reported: set[tuple[str, str]]) -> dict | None:
    ptype, _, rest = pkg_key.partition(":")
    if kernels.is_old(pkg_key):
        return None
    if ptype == "deb":
        if is_kernel_source(rest):
            return None
        copies = _deb_copies(rest, cve, pkgs, recs, reported)
    elif ptype in ("apk", "rpm"):
        return None
    else:
        copies = _lang_copies(pkgs.by_key.get(pkg_key) or [], cve, pkgs, recs)
    if not copies:
        return None
    # порядок строк из базы не задан: основание не должно меняться от прогона к прогону
    copies.sort(key=lambda c: (c.get("path", ""), c.get("package", ""), c.get("version", "")))
    verdicts = [c["verdict"] for c in copies]
    if all(v == UNKNOWN for v in verdicts) and not any(c.get("status") for c in copies):
        return None  # Canonical о копиях ничего не сказала: основания нет, показывать нечего
    resolved = all(v in RESOLVED for v in verdicts)
    if resolved:
        kind = verdicts[0] if len(set(verdicts)) == 1 else "mixed"
    else:
        kind = VULNERABLE if VULNERABLE in verdicts else PENDING if PENDING in verdicts else UNKNOWN
    basis = {
        "v": BASIS_VERSION, "resolved": resolved, "kind": kind, "release": release, "cve": cve,
        "url": advisory_url(next((c.get("advisory", "") for c in copies if c.get("advisory", "").startswith("USN-")),
                                 ""), cve),
        "copies": copies[:MAX_COPIES],
    }
    if cve != vuln_id:
        basis["alias"] = vuln_id
    if not resolved:
        basis["open_paths"] = sorted({c["path"] for c in copies if c["verdict"] not in RESOLVED and c.get("path")})[
            :MAX_COPIES]
    basis["note"] = _note(kind, release, copies, cve)[:1000]
    return basis


async def decide(db: AsyncSession, *, os_id: str, os_version: str, pkgs: Pkgs, merged: list) -> dict[
        tuple[str, str], dict]:
    """(место, id уязвимости) -> основание. merged - результаты слияния (pkg_key, vuln_id)."""
    if (os_id or "").lower() != "ubuntu" or not os_version:
        return {}
    todo = [(m.pkg_key, m.vuln_id) for m in merged if not kernels.is_old(m.pkg_key)
            and m.pkg_key.split(":", 1)[0] not in ("apk", "rpm")
            and not (m.pkg_key.startswith("deb:") and is_kernel_source(m.pkg_key[4:]))]
    if not todo:
        return {}
    aliases = await cve_aliases(db, {v for _k, v in todo if not v.startswith("CVE-")})
    cve_of = {v: (v if v.startswith("CVE-") else aliases.get(v, "")) for _k, v in todo}
    sources: set[str] = set()
    for key, _v in todo:
        ptype, _, rest = key.partition(":")
        if ptype == "deb":
            sources.add(rest)
            sources.update(b.name for b in pkgs.by_source.get(rest) or [])
        else:
            for r in pkgs.by_key.get(key) or []:
                if r.owner:
                    sources.add(r.owner_source or r.owner)
    cves = {c for c in cve_of.values() if c}
    recs = await load(db, os_version, sources, cves)
    # метапакет ведет к исходному пакету, у которого свои бинарные пакеты: их тоже в записи не надо
    reported = set(todo)
    release = release_label(os_version)
    out: dict[tuple[str, str], dict] = {}
    for key, vid in todo:
        cve = cve_of.get(vid) or ""
        if not cve:
            continue
        b = basis_for(key, vid, cve, release, pkgs, recs, reported)
        if b is not None:
            out[(key, vid)] = b
    return out


def open_paths(rows) -> dict[str, set[str] | None]:
    """Место находки (python:jaraco-context@6.0.1) -> пути копий, по которым есть открытая находка.

    rows - (location, basis) открытых находок. У находки с basis.open_paths уязвимы только эти копии,
    без основания - все копии места (None). Задачи и «Что обновить» показывают только уязвимые копии:
    системная, исправленная Ubuntu, не уводит в задачу «обновить пакет ОС» вместо вложенной."""
    out: dict[str, set[str] | None] = {}
    for loc, basis in rows:
        paths = (basis or {}).get("open_paths") if isinstance(basis, dict) else None
        if not paths:
            out[loc] = None
        elif loc not in out:
            out[loc] = set(paths)
        elif out[loc] is not None:
            out[loc] |= set(paths)
    return out


# ---------------------------------------------------------------- предварительный просмотр
@dataclass
class _Ref:
    pkg_key: str
    vuln_id: str


# integrity и sha256 - и в отпечатке входа сопоставления (service._packages_digest): другой SHA файла или
# измененные файлы пакета - пересопоставление и пересмотр ручных решений (app/vendor_fix.py)
PKG_COLS = ("origin", "type", "name", "version", "source", "source_version", "location", "owner", "owner_version",
            "owner_source", "owner_source_version", "integrity", "sha256")


def owners_checked(report: dict | None) -> bool:
    return bool(((report or {}).get("file_owners") or {}).get("checked"))


async def preview(db: AsyncSession, asset_id: int) -> dict:
    """Расчет по сохраненному снимку без изменения статусов: что стало бы с каждой находкой пакета."""
    from app.models import Finding, HostPackage, HostSnapshot

    snap = await db.scalar(select(HostSnapshot).where(HostSnapshot.asset_id == asset_id, HostSnapshot.mode != "k8s")
                           .order_by(HostSnapshot.id.desc()).limit(1))
    if snap is None:
        return {"asset_id": asset_id, "error": "no snapshot", "rows": []}
    cols = [getattr(HostPackage, c) for c in PKG_COLS]
    rows = (await db.execute(select(*cols).where(HostPackage.asset_id == asset_id))).all()
    checked = owners_checked(snap.report)
    pkgs = Pkgs.of(rows, checked)
    fs = (await db.scalars(select(Finding).where(Finding.asset_id == asset_id, Finding.source == "pkg",
                                                 Finding.status != "fixed").order_by(Finding.id))).all()
    refs = [_Ref(f.location, f.rule_id) for f in fs]
    bases = await decide(db, os_id=snap.os_id, os_version=snap.os_version, pkgs=pkgs, merged=refs)
    out = []
    for f in fs:
        b = bases.get((f.location, f.rule_id))
        if b and b["resolved"]:
            proposed = f.status if f.status in ("accepted", "false_positive") else "not_affected"
        elif f.status == "not_affected" and f.status_by == USER:
            proposed = "open"
        else:
            proposed = f.status
        copies = (b or {}).get("copies") or []
        paths = [r.location for r in pkgs.by_key.get(f.location) or [] if r.location]
        out.append({
            "finding": f.id, "vuln": f.rule_id, "location": f.location, "priority": f.priority,
            "paths": [c.get("path") for c in copies if c.get("path")] or paths,
            "owners": sorted({f"{c['package']} {c.get('version', '')}".strip() for c in copies if c.get("package")}),
            "status": f.status, "proposed": proposed,
            "evidence": (b or {}).get("note") or ("no file owners in the snapshot" if not checked
                                                  and not f.location.startswith("deb:") else "no Canonical basis"),
            "basis": b,
        })
    closing = [r for r in out if r["status"] == "open" and r["proposed"] == "not_affected"]
    return {
        "asset_id": asset_id, "snapshot_id": snap.id, "os": f"{snap.os_id} {snap.os_version}",
        "owners_checked": checked, "findings": len(out), "would_close": len(closing),
        "would_reopen": sum(1 for r in out if r["status"] == "not_affected" and r["proposed"] == "open"),
        "open_by_priority": _by_priority([r for r in out if r["status"] == "open"]),
        "open_after_by_priority": _by_priority([r for r in out if r["proposed"] == "open"]),
        "rows": out,
    }


def _by_priority(rows: list[dict]) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for r in rows:
        out[r["priority"] or "-"] += 1
    return dict(sorted(out.items()))


def _text(res: dict) -> str:
    lines = [f"asset {res['asset_id']} snapshot {res.get('snapshot_id')} {res.get('os', '')}; file owners in snapshot: "
             f"{'yes' if res.get('owners_checked') else 'no'}",
             f"package findings: {res.get('findings', 0)}, would close: {res.get('would_close', 0)}, "
             f"would reopen: {res.get('would_reopen', 0)}",
             f"open by priority now: {res.get('open_by_priority')}, after: {res.get('open_after_by_priority')}", ""]
    if res.get("error"):
        lines.append(res["error"])
    for r in res.get("rows") or []:
        mark = "CLOSE" if r["proposed"] != r["status"] else "keep "
        lines.append(f"{mark} #{r['finding']} {r['vuln']} {r['location']} [{r['status']} -> {r['proposed']}]")
        for p in r["paths"][:5]:
            lines.append(f"        path: {p}")
        if r["owners"]:
            lines.append(f"        owner: {', '.join(r['owners'][:5])}")
        lines.append(f"        {r['evidence']}")
    return "\n".join(lines)


async def _main(argv: list[str]) -> int:
    from app.config import get_settings
    from app.db import create_engine_and_factory

    ap = argparse.ArgumentParser(prog="python -m app.match.ubuntu",
                                 description="Ubuntu decisions: preview on the stored snapshot, switch the rule.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preview", help="what the rule would change, statuses stay as they are")
    p.add_argument("--asset", type=int, action="append", required=True)
    p.add_argument("--json", action="store_true")
    sub.add_parser("status")
    sub.add_parser("on", help="enable the rule: the matcher re-matches every asset")
    sub.add_parser("off", help="disable the rule: findings closed by it open again")
    args = ap.parse_args(argv)
    engine, factory = create_engine_and_factory(get_settings().db_url, "ubuntu-cli")
    try:
        async with factory() as db:
            if args.cmd == "preview":
                res = [await preview(db, a) for a in args.asset]
                await db.rollback()
                if args.json:
                    print(json.dumps(res, ensure_ascii=False, indent=1, default=str))  # noqa: T201
                else:
                    print("\n\n".join(_text(r) for r in res))  # noqa: T201
                return 0
            if args.cmd == "status":
                print("on" if await enabled(db) else "off")  # noqa: T201
                return 0
            row = await db.get(AppSetting, RULE_KEY)
            if row is None:
                db.add(AppSetting(key=RULE_KEY, value=args.cmd))
            else:
                row.value = args.cmd
            await db.commit()
            print(f"ubuntu rule: {args.cmd}")  # noqa: T201
            return 0
    finally:
        await engine.dispose()


if __name__ == "__main__":
    sys.exit(asyncio.run(_main(sys.argv[1:])))
