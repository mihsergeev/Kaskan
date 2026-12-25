"""Решение оператора «исправлено поставщиком» по уязвимости пакета сервера.

Бывает, что у Canonical (или другого поставщика) нет записи по CVE для выпуска, а оператор сам
проверил: патч есть в исходном пакете (debian/patches), сборка на сервере его содержит. Пример:
CVE в python3-jwt 2.10.1-4ubuntu1.5 - патч в пакете есть, а решения Canonical VEX для выпуска нет.
«Ложное срабатывание» или «принятый риск» здесь не подходят: они без структуры и переживают
обновление или откат пакета. Это решение - с доказательством и привязкой к установленной сборке:

- статус находки not_affected, status_by - оператор, status_note - обоснование;
- findings.decision (миграция 0054): kind = vendor_fix, обоснование, ссылка (только http/https,
  без логина в адресе) и/или артефакт (имя патча), копии компонента на момент решения, кто и когда.
  Копии: у пакета языка (python:pyjwt@2.10.1) - каждая строка SBOM с этим ключом: путь и
  deb-владелец файла с версией (host_packages.owner, owner_version, агент читает
  /var/lib/dpkg/info/*.list). Копия без владельца (pip, venv, Go-бинарник приложения) -
  привязка к (путь, SHA-256 файла), агент считает SHA (collector/provenance.go); без SHA (снимок
  старого агента, лимит) решения нет: привязать не к чему. У пакета ОС (deb:pyjwt) - бинарные
  пакеты этого исходного и их версии;
- целостность (app/provenance.py): файлы deb-пакета копии отличаются от md5sums dpkg - решение
  только с явной пометкой оператора (accept_changed), и оно привязано к измененным файлам (путь и
  фактический MD5): файл поменялся снова или стал как в пакете - решение снимается;
- только уязвимости пакетов сервера (source = pkg): у образов своих копий в host_packages нет.

Пересмотр (findings.ingest): при каждом сопоставлении копии места находки читаются заново из
host_packages. Другая версия владельца, другой SHA-256, файлы пакета стали отличаться от пакета,
исчезнувшая копия или новая копия по другому пути -
решение снимается, находка снова open, переход и причина в истории, оповещение как у повторного
открытия. Пока копии те же, решение держится между сканами и решения Ubuntu его не трогают
(basis у такой находки - только для показа). Находку не нашли совсем (пакет удалили) - она
закрывается как fixed, решение снимается. Человек меняет статус (снова открыть, принять риск) -
решение тоже снимается (findings.set_status).
"""

import unicodedata
from datetime import datetime
from urllib.parse import urlsplit

from sqlalchemy import false, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import provenance
from app.match.names import srpm_name
from app.models import Finding, FindingEvent, HostPackage

KIND = "vendor_fix"
VERSION = 1
SOURCE = "pkg"
OS_TYPES = ("deb", "rpm", "apk")
MAX_COPIES = 50
MAX_REASON, MAX_URL, MAX_ARTIFACT = 1000, 500, 200
NOT_AFFECTED = "not_affected"
_NOT_IN_URL = set('"<>\\^`{|}')


# ---------------------------------------------------------------- проверка ввода
def _bad_chars(value: str, multiline: bool = False) -> bool:
    """Управляющие и невидимые символы (в том числе смена направления текста) не допускаются."""
    for ch in value:
        if multiline and ch in "\n\t":
            continue
        if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            return True
    return False


def check_url(url: str) -> str:
    """Код причины отказа или "" - ссылка годится (пустая тоже: тогда нужен артефакт)."""
    if not url:
        return ""
    if len(url) > MAX_URL:
        return "bad_url"
    # пробелы и символы, которых в адресе быть не должно (RFC 3986): кавычки, угловые скобки, обратная косая
    if _bad_chars(url) or any(ch.isspace() or ch in _NOT_IN_URL for ch in url):
        return "bad_url"
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return "bad_url"
    if parts.scheme.lower() not in ("http", "https"):
        return "bad_scheme"
    if "@" in parts.netloc:
        return "credentials_in_url"
    if not host:
        return "bad_url"
    return ""


def check_input(reason: str, url: str, artifact: str) -> str:
    """Обоснование обязательно, плюс ссылка и/или артефакт. Код причины отказа или ""."""
    if not reason:
        return "reason_required"
    if len(reason) > MAX_REASON or len(artifact) > MAX_ARTIFACT:
        return "evidence_too_long"
    if _bad_chars(reason, multiline=True) or _bad_chars(artifact):
        return "bad_chars"
    if not url and not artifact:
        return "evidence_required"
    return check_url(url)


def blocked(f: Finding) -> str:
    """Можно ли этой находке решение «исправлено поставщиком»: код причины отказа или ""."""
    if f.source != SOURCE:
        return "not_package"
    if f.status == "fixed":
        return "bad_status"
    if f.status == NOT_AFFECTED and f.decision is None:
        return "auto_decided"  # VEX или Ubuntu уже решили сами
    return ""


# ---------------------------------------------------------------- копии компонента
def _clean(c: dict) -> dict:
    return {k: v for k, v in c.items() if v}


def _key(c: dict) -> str:
    return c.get("path") or c.get("package") or ""


async def _copies(db: AsyncSession, asset_id: int, location: str, sigs: dict[str, str]) -> list[dict]:
    ptype, _, rest = location.partition(":")
    if not ptype or not rest:
        return []
    if ptype in OS_TYPES:
        # место пакета ОС - исходный пакет (osv_engine.Pkg.key), Grype и Trivy иногда - бинарный
        rows = (await db.execute(
            select(HostPackage.name, HostPackage.version, HostPackage.source, HostPackage.integrity)
            .where(HostPackage.asset_id == asset_id, HostPackage.origin == "os", HostPackage.type == ptype,
                   or_(HostPackage.source == rest, HostPackage.name == rest,
                       # rpm: агент пишет source с версией (SOURCERPM), место находки - имя SRPM без нее
                       HostPackage.source.startswith(rest + "-", autoescape=True) if ptype == "rpm" else false()))
        )).all()
        src = (lambda r: srpm_name(r.source) if r.source else r.name) if ptype == "rpm" else \
            (lambda r: r.source or r.name)
        own = [r for r in rows if src(r) == rest]
        found = [{"package": r.name[:200], "version": r.version[:200], **_integrity(r.integrity, r.name, sigs)}
                 for r in (own or [r for r in rows if r.name == rest])]
    else:
        name, _, version = rest.rpartition("@")
        if not name:
            return []
        rows = (await db.execute(
            select(HostPackage.location, HostPackage.owner, HostPackage.owner_version, HostPackage.integrity,
                   HostPackage.sha256)
            .where(HostPackage.asset_id == asset_id, HostPackage.origin == "sbom", HostPackage.type == ptype,
                   HostPackage.name == name, HostPackage.version == version))).all()
        found = [{"path": (r.location or "")[:300], "package": r.owner[:200], "version": r.owner_version[:200],
                  "sha256": provenance.sha256_of(r.sha256),
                  **(_integrity(r.integrity, r.owner, sigs) if r.owner else {})}
                 for r in rows]
    uniq = {(c.get("path", ""), c["package"], c["version"], c.get("sha256", "")): _clean(c) for c in found}
    return [uniq[k] for k in sorted(uniq)]


def _integrity(integrity: str, package: str, sigs: dict[str, str]) -> dict:
    """Целостность копии для привязки решения: итог и, у измененной, отпечаток измененных файлов."""
    out = {"integrity": integrity or ""}
    if integrity == provenance.CHANGED:
        out["changed_sig"] = sigs.get(package, "")
    return out


async def copies(db: AsyncSession, asset_id: int, locations) -> dict[str, list[dict]]:
    """Место находки -> текущие копии компонента на сервере (последний снимок, host_packages)."""
    locs = sorted(set(locations))
    if not locs:
        return {}
    sigs = provenance.changed_sigs(await provenance.latest_report_parts(db, asset_id))
    return {loc: await _copies(db, asset_id, loc, sigs) for loc in locs}


def check_copies(found: list[dict], accept_changed: bool = False) -> str:
    """Копии, к которым можно привязать решение: код причины отказа или "".

    Копия без deb-владельца привязывается к SHA-256 файла; нет SHA - не к чему. Файлы deb-пакета
    копии отличаются от пакета - только с явной пометкой оператора (accept_changed)."""
    if not found:
        return "no_copies"
    if len(found) > MAX_COPIES:
        return "too_many_copies"
    for c in found:
        if (not c.get("package") and not c.get("sha256")) or (c.get("package") and not c.get("version")):
            return "no_owner"
    if not accept_changed and any(c.get("integrity") == provenance.CHANGED for c in found):
        return "file_changed"
    return ""


def _label(c: dict) -> str:
    who = f"{c.get('package', '')} {c.get('version', '')}".strip()
    if not who:
        who = f"SHA-256 {c['sha256'][:12]}" if c.get("sha256") else "no deb owner"
    if c.get("integrity") == provenance.CHANGED:
        who += " (files differ from the package)"
    return f"{who} at {c['path']}" if c.get("path") else who


def _differs(a: dict, b: dict) -> str:
    where = f" at {a['path']}" if a.get("path") else ""
    if (a.get("package"), a.get("version")) != (b.get("package"), b.get("version")):
        return (f"{a.get('package', '')} {a.get('version', '')} -> "
                f"{b.get('package') or 'no deb owner'} {b.get('version', '')}".strip() + where)
    if a.get("sha256") and a["sha256"] != b.get("sha256"):
        return f"SHA-256 {a['sha256'][:12]} -> {(b.get('sha256') or 'not reported')[:12]}{where}"
    # целостность: «не проверялась» и «совпадает» решение не снимают, изменение файлов пакета - снимает
    ia, ib = a.get("integrity", ""), b.get("integrity", "")
    if provenance.CHANGED in (ia, ib) and (ia != ib or a.get("changed_sig") != b.get("changed_sig")):
        pkg = a.get("package", "")
        if ib != provenance.CHANGED:
            return f"files of {pkg} are as in the package again{where}"
        if ia != provenance.CHANGED:
            return f"files of {pkg} differ from the package{where}"
        return f"modified files of {pkg} changed again{where}"
    return ""


def drift(decision: dict | None, current: list[dict]) -> str:
    """Чем текущие копии отличаются от копий на момент решения; "" - ничем, решение держится."""
    before = {_key(c): c for c in (decision or {}).get("copies") or []}
    now = {_key(c): c for c in current}
    out = []
    for k in sorted(before.keys() | now.keys()):
        a, b = before.get(k), now.get(k)
        if a is None:
            out.append(f"new copy: {_label(b)}")
        elif b is None:
            out.append(f"copy gone: {_label(a)}")
        elif why := _differs(a, b):
            out.append(why)
    return "; ".join(out)[:800]


def revoke_note(why: str) -> str:
    return f"vendor fix evidence does not match the installed build any more: {why}"[:1000]


# ---------------------------------------------------------------- решение
def note_of(decision: dict) -> str:
    """Короткая строка для истории находки."""
    parts = [f"Fixed by the vendor: {decision.get('reason', '')}"]
    if decision.get("artifact"):
        parts.append(f"artifact: {decision['artifact']}")
    if decision.get("url"):
        parts.append(f"link: {decision['url']}")
    bound = ", ".join(_label(c) for c in (decision.get("copies") or [])[:3])
    if bound:
        parts.append(f"bound to {bound}")
    return "; ".join(parts)[:1000]


def apply(db: AsyncSession, f: Finding, *, user: str, reason: str, url: str, artifact: str, found: list[dict],
          now: datetime, accept_changed: bool = False) -> None:
    """Без commit. Находка получает not_affected с доказательством; событие в истории."""
    decision = {"v": VERSION, "kind": KIND, "reason": reason, "url": url, "artifact": artifact,
                "copies": found, "by": user[:64], "at": now.isoformat()}
    if accept_changed and any(c.get("integrity") == provenance.CHANGED for c in found):
        # оператор явно отметил, что решение - о копии с файлами, отличными от пакета
        decision["accept_changed"] = True
    previous = f.status
    f.status, f.status_by, f.status_note = NOT_AFFECTED, user[:64], reason[:1000]
    f.accepted_until = f.fixed_at = None
    f.decision = decision
    db.add(FindingEvent(finding_id=f.id, kind=f"status:{previous}->{NOT_AFFECTED}", username=user[:64],
                        note=note_of(decision)))
