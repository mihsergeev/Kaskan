"""Целостность и происхождение установленных копий компонентов (агент: collector/provenance.go).

Агент присылает:
- file_integrity - сверку файлов deb-пакетов, которым принадлежат пути SBOM, с md5sums dpkg (без
  запуска dpkg). По пакету: ok | changed (с первыми измененными файлами и их MD5) | no_md5sums |
  unchecked (не хватило времени или лимита); по пути SBOM: ok | changed | unlisted;
- binaries - SHA-256 Go-бинарников и путей SBOM без deb-владельца и данные сборки Go-бинарников из
  ELF (основной модуль, версия, vcs.revision, vcs.time, vcs.modified, версия Go).

Это самоотчет агента, не подписанная аттестация. Панель:
- хранит у копии (host_packages.integrity, sha256, миграция 0056) итог целостности и SHA-256;
  в отчете снимка - список пакетов с измененными файлами и сборки Go-бинарников;
- не подтверждает решением Ubuntu копию, файлы пакета которой отличаются от пакета
  (app/match/ubuntu.py), и не принимает по ней ручное решение без явной пометки (app/vendor_fix.py);
- привязывает ручное решение по копии без deb-владельца к (путь, SHA-256);
- показывает в карточке находки go-module, из какого модуля и ревизии собран бинарник, чистая ли
  сборка. Версию сопоставления это не меняет и находку не закрывает: псевдоверсия, dirty-сборка или
  неизвестный SHA остаются видимыми для разбора.

integrity копии: "" - не проверялась (старый агент, не из deb), ok, changed, unknown (пакет без
md5sums, сверка не уложилась в лимит, путь не в md5sums).
"""

import hashlib
import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import go_tags
from app.models import Finding, HostPackage, HostSnapshot

OK, CHANGED, UNKNOWN = "ok", "changed", "unknown"
_RANK = {"": 0, OK: 1, UNKNOWN: 2, CHANGED: 3}
_SHA256 = re.compile(r"[0-9a-f]{64}")
# псевдоверсия Go: vX.Y.Z-[pre.]0.yyyymmddhhmmss-abcdef123456 или vX.0.0-yyyymmddhhmmss-abcdef123456
_PSEUDO = re.compile(r"(?:^|[-.])(\d{14})-([0-9a-f]{12})(?:\+[0-9A-Za-z.-]+)?$")
_TAG = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?")
_REVISION = re.compile(r"[0-9a-f]{7,64}")
MAX_COPIES = 50
MAX_CHANGED_SHOWN = 5


def sha256_of(value) -> str:
    v = (value or "").lower() if isinstance(value, str) else ""
    return v if _SHA256.fullmatch(v) else ""


def _get(obj, key: str, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _status(pkg) -> str:
    st = _get(pkg, "status", "")
    return OK if st == OK else CHANGED if st == CHANGED else UNKNOWN


def copy_integrity(fi, location: str, owner_list: str) -> str:
    """Итог целостности копии пакета языка: путь SBOM и пакет-владелец (имя .list, с :arch).

    Измененный файл где угодно в пакете - changed: правят обычно код рядом с METADATA."""
    if fi is None or not owner_list:
        return ""
    pkg = (_get(fi, "packages") or {}).get(owner_list)
    if pkg is None:
        return UNKNOWN
    path = (_get(fi, "paths") or {}).get(location, "")
    st = _status(pkg)
    if st == CHANGED or path == CHANGED:
        return CHANGED
    return OK if st == OK and path == OK else UNKNOWN


def package_integrity(fi) -> dict[str, str]:
    """Бинарный пакет (без :arch) -> итог целостности; у пакета нескольких архитектур - худший."""
    out: dict[str, str] = {}
    for name, pkg in ((_get(fi, "packages") or {}) if fi is not None else {}).items():
        base = name.split(":", 1)[0]
        st = _status(pkg)
        if _RANK[st] > _RANK.get(out.get(base, ""), 0):
            out[base] = st
    return out


def _changed(report: dict | None) -> dict[str, tuple[list[dict], int]]:
    """Пакет (без :arch) -> (измененные файлы из отчета снимка, сколько всего изменено)."""
    out: dict[str, tuple[list[dict], int]] = {}
    fi = (report or {}).get("file_integrity")
    pkgs = (fi.get("packages") if isinstance(fi, dict) else None) or {}
    if not isinstance(pkgs, dict):
        return out
    for name, pkg in pkgs.items():
        if isinstance(pkg, dict) and pkg.get("status") == CHANGED:
            files = [c for c in pkg.get("changed") or [] if isinstance(c, dict)]
            count = pkg.get("changed_count") if isinstance(pkg.get("changed_count"), int) else 0
            base = str(name).split(":", 1)[0]
            had, n = out.get(base, ([], 0))
            out[base] = (had + files, n + max(count, len(files)))
    return out


def changed_sigs(report: dict | None) -> dict[str, str]:
    """Пакет -> отпечаток его измененных файлов (путь и фактический MD5). Ручное решение по копии
    с измененными файлами привязывается к нему: файл поменялся снова - решение снимается."""
    out = {}
    for name, (files, count) in _changed(report).items():
        items = sorted(f"{f.get('path', '')}\0{f.get('md5', '')}" for f in files) + [str(count)]
        out[name] = hashlib.sha256("\n".join(items).encode()).hexdigest()[:32]
    return out


def integrity_digest(report: dict | None) -> list:
    """Часть отпечатка входа сопоставления: файлы пакета изменились снова - пересмотр решений."""
    return sorted(changed_sigs(report).items())


def go_builds(report: dict | None) -> dict[str, dict]:
    """Путь SBOM -> данные сборки Go-бинарника из отчета снимка."""
    out: dict[str, dict] = {}
    for b in ((report or {}).get("binaries") or {}).get("go") or []:
        if isinstance(b, dict) and isinstance(b.get("path"), str) and b["path"]:
            out.setdefault(b["path"], b)
    return out


def _bare(version: str) -> str:
    return version[1:] if version.startswith("v") else version


def go_view(build: dict, module: str = "") -> dict:
    """Происхождение Go-бинарника для карточки: модуль, ревизия, dirty и справка о версии.

    module - модуль находки (go-module:<module>@<version>). Справка «собран из тега» - только если
    основной модуль бинарника и есть модуль находки, версия - тег (не псевдоверсия) и сборка чистая.
    Для псевдоверсии тег по ревизии панель не угадывает: показывает ревизию, сверка - вручную."""
    version = str(build.get("version") or "")
    revision = str(build.get("revision") or "")
    if not _REVISION.fullmatch(revision):
        revision = ""
    modified = build.get("modified")
    pseudo = _PSEUDO.search(version)
    out = {
        "path": str(build.get("path") or "")[:500],
        "sha256": sha256_of(build.get("sha256")),
        "module": str(build.get("module") or "")[:300],
        "package": str(build.get("package") or "")[:300],
        "version": version[:200],
        "go_version": str(build.get("go_version") or "")[:40],
        "vcs": str(build.get("vcs") or "")[:16],
        "revision": revision,
        "time": str(build.get("time") or "")[:40],
        "modified": modified if isinstance(modified, bool) else None,
        "dirty": modified is True or version.endswith("+dirty"),
        "pseudo": bool(pseudo),
        "self": bool(module) and build.get("module") == module,
    }
    notes = []
    if pseudo and revision and not revision.startswith(pseudo.group(2)):
        notes.append("pseudo_revision_mismatch")
    if out["self"] and not pseudo and not out["dirty"] and version != "(devel)" and _TAG.fullmatch(version):
        out["tag"] = version if version.startswith("v") else f"v{version}"
    if out["dirty"]:
        notes.append("dirty")
    if out["self"] and pseudo:
        notes.append("pseudo")
    if modified is None and not revision:
        notes.append("no_vcs")
    out["notes"] = notes
    return {k: v for k, v in out.items() if v not in ("", None)} | {"dirty": out["dirty"], "self": out["self"]}


# ---------------------------------------------------------------- карточка находки
async def latest_report_parts(db: AsyncSession, asset_id: int) -> dict:
    """Целостность и бинарники из отчета последнего снимка сервера (без остального отчета)."""
    row = (await db.execute(
        select(HostSnapshot.report["file_integrity"], HostSnapshot.report["binaries"])
        .where(HostSnapshot.asset_id == asset_id, HostSnapshot.mode != "k8s")
        .order_by(HostSnapshot.id.desc()).limit(1))).first()
    if row is None:
        return {}
    fi, bins = row
    return {"file_integrity": fi if isinstance(fi, dict) else None,
            "binaries": bins if isinstance(bins, dict) else None}


async def finding_copies(db: AsyncSession, f: Finding) -> list[dict]:
    """Копии пакета языка с находкой: путь, deb-владелец, целостность, SHA-256 и, у go-module,
    сборка бинарника. У открытой находки с решением Ubuntu - только уязвимые копии (open_paths)."""
    if f.source != "pkg" or "@" not in f.location or f.location.startswith(("deb:", "apk:", "rpm:")):
        return []
    ptype, _, rest = f.location.partition(":")
    name, _, version = rest.rpartition("@")
    rows = (await db.execute(
        select(HostPackage.location, HostPackage.owner, HostPackage.owner_version, HostPackage.integrity,
               HostPackage.sha256)
        .where(HostPackage.asset_id == f.asset_id, HostPackage.origin == "sbom", HostPackage.type == ptype,
               HostPackage.name == name, HostPackage.version == version, HostPackage.location != "")
        .order_by(HostPackage.location).limit(200))).all()
    only = (f.basis or {}).get("open_paths") if f.status == "open" else None
    rows = [r for r in rows if not only or r.location in only]
    if not rows:
        return []
    parts = await latest_report_parts(db, f.asset_id)
    changed = _changed(parts)
    builds = go_builds(parts) if ptype == "go-module" else {}
    out: list[dict] = []
    seen: set[str] = set()
    for r in rows:
        if r.location in seen:
            continue
        seen.add(r.location)
        c = {"path": r.location, "package": r.owner, "version": r.owner_version, "integrity": r.integrity,
             "sha256": sha256_of(r.sha256)}
        if r.integrity == CHANGED and r.owner:
            files, count = changed.get(r.owner) or ([], 0)
            c["changed"] = [str(x.get("path", ""))[:500] for x in files[:MAX_CHANGED_SHOWN]]
            c["changed_count"] = count
        if b := builds.get(r.location):
            c["go"] = go_view(b, name)
        out.append({k: v for k, v in c.items() if v not in ("", None, [])})
        if len(out) >= MAX_COPIES:
            break
    await _go_tags(db, f, name, out)
    return out


async def _go_tags(db: AsyncSession, f: Finding, module: str, copies: list[dict]) -> None:
    """Тег выпуска по ревизии основного модуля (app/go_tags.py): из proxy.golang.org через feeds.
    Ревизии без ответа ставятся в очередь; у найденного тега - затронут ли он по тому же бюллетеню.
    Запрос выключен (KASKAN_GOPROXY=off, источник go_tags выключен) - в очередь не ставим, статус off.
    Постановка в очередь из GET карточки - запись (и у viewer): только пары публичного модуля с
    бюллетенем и ревизии из снимка, INSERT ... ON CONFLICT DO NOTHING, не больше MAX_COPIES."""
    wanted: set[tuple[str, str]] = set()
    for c in copies:
        if "go" in c and (pair := go_tags.candidate(c["go"], module)):
            c["go"]["_rev"] = pair
            wanted.add(pair)
    if not wanted:
        return
    found = await go_tags.lookup(db, wanted)
    on = await go_tags.enabled(db)
    if (missing := wanted - found.keys()) and on:
        await go_tags.queue(db, missing)
        await db.commit()
    assessed: dict[str, dict] = {}
    for c in copies:
        pair = c.get("go", {}).pop("_rev", None)
        if pair is None:
            continue
        row = found.get(pair)
        rev = go_tags.view(row, on) | {"revision": pair[1][:12]}
        if row is not None and row.status == go_tags.TAG:
            if row.version not in assessed:
                assessed[row.version] = await go_tags.tag_affected(db, f, module, row.version)
            rev |= assessed[row.version]
        c["go"]["rev"] = rev
