"""Уязвимости пакетов сервера: «Что обновить» и состояние сопоставления."""

import re
import shlex
from collections import defaultdict
from datetime import datetime
from functools import cmp_to_key

from fastapi import APIRouter, status
from pydantic import BaseModel
from sqlalchemy import select

from app import errors, pkg_where
from app import tasks as tk
from app.deps import AuthDep, DbDep
from app.match import health, kernels, service, ubuntu, versions
from app.match.merge import SOURCE
from app.models import AppSetting, Asset, Finding, HostMatch, HostPackage, HostSnapshot, ImageSbom, Vuln

router = APIRouter(tags=["match"])

KERNEL_COMMAND = ("sudo apt-get install --only-upgrade linux-{flavor} && sudo reboot"
                  "  # then: sudo apt autoremove --purge")
REBOOT_COMMAND = "sudo reboot  # the fixed kernel is already installed"
PRIORITY_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4, "": 5}
# после обновления этих пакетов нужен перезапуск хоста или служб
REBOOT_PACKAGES = ("linux", "linux-signed", "linux-meta", "glibc", "systemd", "dbus", "openssl", "libc")


class MatchState(BaseModel):
    matched_at: datetime | None
    snapshot_id: int | None
    duration_ms: int
    engines: dict[str, int]
    errors: dict[str, str]
    needs_review: int
    trivy_db: str
    grype_db: str
    pending: bool
    # ключи errors, которые не сбой, а ожидание (нет SBOM, выпуск ОС грузится в OSV): показываются спокойно
    waiting: list[str] = []
    # неполное сопоставление: с какого момента подряд падают движки сервера (app/match/health.py)
    failing_since: datetime | None = None
    # находки сверх предела matcher (service.MAX_PKG_FINDINGS, MAX_IMAGE_FINDINGS): самые несрочные
    # не записаны и не закрываются. Пакеты сервера и образы считаются отдельно
    dropped: int = 0
    limit: int = 0
    image_dropped: int = 0
    image_limit: int = 0


class WhereOut(BaseModel):
    """Где лежит пакет: приложение по пути из SBOM (app/pkg_where.py) или образ и его контейнеры."""
    kind: str  # binary | library | project | image
    key: str  # ключ приложения для фильтра: одинаковый у всех путей приложения
    app: str
    part: str
    path: str
    hint: str
    os_packages: list[str]
    containers: list[str]
    compose: list[str]


MAX_WHERE = 10


class UpdateItem(BaseModel):
    type: str
    package: str
    installed: str
    target: str
    vulns: int
    without_fix: int
    kev: int
    priority: str
    due_at: datetime | None
    exposed: bool
    binaries: list[str]
    # где найден пакет языка (бинарник Go, site-packages...): обновлять надо его владельца
    locations: list[str]
    command: str
    restart: bool
    # пакеты старых неработающих ядер: сборки (6.8.0-100); их не обновляют, а удаляют
    old_kernels: list[str] = []
    # где лежит пакет языка (приложение, которое обновлять) или образ с контейнерами
    where: list[WhereOut] = []


class UpdatesOut(BaseModel):
    match: MatchState
    items: list[UpdateItem]
    commands: dict[str, str]


def _compare_for(ptype: str):
    return {"deb": versions.dpkg_compare, "apk": versions.apk_compare, "python": versions.pep440_compare,
            "npm": versions.semver_compare, "go-module": versions.semver_compare}.get(ptype, versions.natural_compare)


# Имена пакетов приходят в отчете агента (или в загруженном файле), версии исправлений - из источников:
# недоверенные строки. Команду копируют и выполняют на сервере от root, поэтому в нее идут только имена
# и версии нужного вида, и каждое слово - через shlex.quote. Прежде имя «libssl3;curl ...|sh;#» из
# отчета попадало в «sudo apt-get install --only-upgrade ...» как есть.
_LANG_NAME = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9._/@+~-]{0,199}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_~-]{0,99}$")


def _command(ptype: str, names: list[str], target: str) -> str:
    if ptype in ("deb", "apk"):
        words = tk._shell_names(sorted(names))
        if not words:
            return ""
        return ("sudo apt-get install --only-upgrade " if ptype == "deb" else "apk add --upgrade ") + words
    if not names or not target or not _LANG_NAME.match(names[0]) or not _VERSION.match(target):
        return ""
    if ptype == "python":
        return "pip install " + shlex.quote(f"{names[0]}>={target}")
    if ptype == "npm":
        return "npm install " + shlex.quote(f"{names[0]}@^{target}")
    if ptype == "go-module":
        return "go get " + shlex.quote(f"{names[0]}@v{target.removeprefix('v')}")
    return ""


def _fixed_kernel_installed(key: str, target: str, split: kernels.Split, compare) -> bool:
    """Ядро с исправлением уже установлено (пакет того же исходного), но сервер в него не перезагружен."""
    return any(k == key and compare(ver, target) >= 0 for k, ver in split.newer)


def _old_kernels(ptype: str, name: str, fs: list[Finding], split: kernels.Split | None, kev: set[str]) -> UpdateItem:
    """Пакеты старых неработающих ядер: удалить, а не обновить; перезагрузка не нужна."""
    names = split.old_names if split is not None else []
    if ptype == "deb":
        words = tk._shell_names(names[:50])
        purge = f"sudo apt-get purge {words} && " if words else ""
        command = purge + "sudo apt-get autoremove --purge"
    elif ptype == "rpm" or name.startswith("kernel"):
        command = "sudo dnf remove --oldinstallonly"
    else:
        command = ""
    vers = sorted({f.package_version for f in fs if f.package_version}, key=cmp_to_key(_compare_for(ptype)))
    return UpdateItem(
        type=ptype, package=fs[0].package or name, installed=vers[0] if vers else "", target="", vulns=len(fs),
        without_fix=sum(1 for f in fs if not f.fix_version), kev=sum(1 for f in fs if set(f.cves) & kev),
        priority=min((f.priority or "" for f in fs), key=lambda p: PRIORITY_RANK.get(p, 5)),
        due_at=min((f.due_at for f in fs if f.due_at), default=None), exposed=False,
        binaries=names[:50], locations=[], command=command, restart=False,
        old_kernels=split.old_builds[:20] if split is not None else [],
    )


def _wheres(fs: list[Finding], paths: dict[str, list[str]], os_names: set[str]) -> list[WhereOut]:
    """Где лежат версии пакета с находками: по одному месту на путь, известные приложения первыми.
    Копии, закрытые решением Ubuntu по всем открытым CVE, не показываются (ubuntu.open_paths)."""
    seen: list[pkg_where.Where] = []
    only = ubuntu.open_paths((f.location, f.basis) for f in fs)
    for loc in dict.fromkeys(f.location for f in fs):
        keep = only.get(loc)
        for path in sorted(p for p in set(paths.get(loc, [])) if keep is None or p in keep):
            w = pkg_where.locate(path, os_names)
            if w is not None and w not in seen:
                seen.append(w)
    seen.sort(key=lambda w: (w.hint == pkg_where.PATH, w.app, w.part, w.path))
    return [WhereOut(kind=w.kind, key=w.key, app=w.app, part=w.part, path=w.path, hint=w.hint,
                     os_packages=list(w.os_packages), containers=[], compose=[]) for w in seen[:MAX_WHERE]]


def _locations(fs: list[Finding], paths: dict[str, list[str]]) -> list[str]:
    """Пути копий пакета языка с открытыми находками: версии с находками, без копий, закрытых
    решением Ubuntu по всем открытым CVE (ubuntu.open_paths)."""
    only = ubuntu.open_paths((f.location, f.basis) for f in fs)
    out: set[str] = set()
    for loc in {f.location for f in fs}:
        keep = only.get(loc)
        out.update(p for p in paths.get(loc, []) if keep is None or p in keep)
    return sorted(out)[:10]


def _image_where(p: tk.Place | None, image: str) -> WhereOut:
    return WhereOut(kind=pkg_where.IMAGE, key=f"image:{image}", app=image, part="", path="", hint="",
                    os_packages=[], containers=p.containers[:20] if p else [], compose=p.compose[:10] if p else [])


@router.get("/assets/{asset_id}/updates", response_model=UpdatesOut)
async def updates(asset_id: int, _: AuthDep, db: DbDep) -> UpdatesOut:
    asset = await db.get(Asset, asset_id)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    hm = await db.get(HostMatch, asset_id)
    # текущие версии баз публикует feeds: у бэкенда тома vulndb нет
    current = {e: (row.value if (row := await db.get(AppSetting, f"vulndb_{e}")) else "") for e in ("trivy", "grype")}
    latest = await db.scalar(select(HostSnapshot.id).where(HostSnapshot.asset_id == asset_id)
                             .order_by(HostSnapshot.id.desc()).limit(1))
    stats = (hm.stats or {}) if hm else {}
    errs = stats.get("errors") or {}
    image_stats = stats.get("image_stats") or {}
    issue = health.of_stats(stats, hm.matched_at) if hm else None
    state = MatchState(
        matched_at=hm.matched_at if hm else None, snapshot_id=hm.snapshot_id if hm else None,
        duration_ms=hm.duration_ms if hm else 0, engines=stats.get("engines") or {}, errors=errs,
        needs_review=int(stats.get("needs_review") or 0), trivy_db=hm.trivy_db if hm else "",
        grype_db=hm.grype_db if hm else "",
        pending=bool(latest is not None and (hm is None or hm.snapshot_id != latest
                                             or (current["trivy"] and hm.trivy_db != current["trivy"])
                                             or (current["grype"] and hm.grype_db != current["grype"]))),
        waiting=[k for k, v in errs.items()
                 if not k.startswith(health.IMAGE_PREFIX) and health.is_waiting(k, str(v), stats.get("waiting"))],
        failing_since=issue.since if issue is not None else None,
        dropped=int(stats.get("dropped") or 0), limit=int(stats.get("limit") or service.MAX_PKG_FINDINGS),
        image_dropped=int(image_stats.get("dropped") or 0),
        image_limit=int(image_stats.get("limit") or service.MAX_IMAGE_FINDINGS),
    )
    rows = (await db.scalars(select(Finding).where(Finding.asset_id == asset_id, Finding.source == SOURCE,
                                                   Finding.status == "open"))).all()
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in rows:
        key = f.location.split("@", 1)[0]
        # старые ядра rpm (rpm:kernel-core@5.14.0-362.el9#old-kernels) - тоже отдельно от работающего
        groups[kernels.mark(key) if kernels.is_old(f.location) else key].append(f)
    pkgs = (await db.scalars(select(HostPackage).where(HostPackage.asset_id == asset_id))).all()
    by_source: dict[str, list[str]] = defaultdict(list)
    paths: dict[str, list[str]] = defaultdict(list)  # go-module:golang.org/x/net@v0.23.0 -> пути
    os_names = {p.name for p in pkgs if p.origin == "os"}
    for p in pkgs:
        if p.origin == "os":
            by_source[f"{p.type}:{p.source or p.name}"].append(p.name)
        elif p.location:
            for ref in pkg_where.package_refs(p.type, p.name, p.version):
                paths[ref].append(p.location)

    # вариант ядра (generic, aws, azure...) - из работающего ядра последнего снимка
    report = await db.scalar(select(HostSnapshot.report).where(HostSnapshot.asset_id == asset_id)
                             .order_by(HostSnapshot.id.desc()).limit(1)) or {}
    release = str(((report.get("host") or {}).get("kernel") or {}).get("release") or "")
    flavor = release.split("-", 2)[2] if release.count("-") >= 2 else "generic"
    kernel_cmd = KERNEL_COMMAND.format(flavor=flavor if flavor.replace("-", "").isalnum() else "generic")
    split = kernels.classify(report, pkgs)
    cve_ids = list({c for f in rows for c in f.cves})
    kev: set[str] = set()
    if cve_ids:
        kev = set((await db.scalars(select(Vuln.id).where(Vuln.id.in_(cve_ids), Vuln.kev.is_(True)))).all())
    items: list[UpdateItem] = []
    for key, fs in groups.items():
        ptype, _, name = key.partition(":")
        compare = _compare_for(ptype)
        if kernels.is_old(key):
            items.append(_old_kernels(ptype, name.removesuffix(kernels.OLD_MARK), fs, split, kev))
            continue
        fixes = [f.fix_version for f in fs if f.fix_version]
        target = ""
        for fx in fixes:
            if not target or compare(fx, target) > 0:
                target = fx
        binaries = sorted(set(by_source.get(key, []))) if ptype in ("deb", "apk") else [fs[0].package]
        kernel = ptype == "deb" and (name == "linux" or name.startswith(("linux-signed", "linux-meta", "linux-hwe")))
        prio = min((f.priority or "" for f in fs), key=lambda p: PRIORITY_RANK.get(p, 5))
        dues = [f.due_at for f in fs if f.due_at]
        installed = fs[0].package_version
        command = ""
        if target and ptype in ("deb", "apk"):
            command = kernel_cmd if kernel else _command(ptype, binaries, target)
        if kernel:
            # «Было» - работающее ядро (у находок могут быть и версии установленного новее)
            installed = min((f.package_version for f in fs if f.package_version), key=cmp_to_key(compare),
                            default=installed)
            if ptype == "deb" and target and split is not None and _fixed_kernel_installed(key, target, split,
                                                                                            compare):
                command = REBOOT_COMMAND
        where_out = [] if ptype in ("deb", "apk", "rpm") else _wheres(fs, paths, os_names)
        if where_out and all(w.kind == pkg_where.BINARY for w in where_out):
            # модуль вшит в бинарники (Go, Rust): go get здесь не поможет, обновлять надо приложение
            command = ""
        items.append(UpdateItem(
            type=ptype, package=fs[0].package or name, installed=installed, target=target,
            vulns=len(fs), without_fix=sum(1 for f in fs if not f.fix_version),
            kev=sum(1 for f in fs if set(f.cves) & kev), priority=prio,
            due_at=min(dues) if dues else None, exposed=any(f.exposed for f in fs),
            binaries=binaries[:50] if ptype in ("deb", "apk") else [],
            locations=_locations(fs, paths) if ptype not in ("deb", "apk", "rpm") else [],
            # пакеты старых ядер с версией в имени не обновляются: нужно новое ядро и перезагрузка.
            # Пакеты языков входят в приложения (бинарник Go, системный Python): команду
            # не предлагаем - обновлять надо приложение или пакет ОС, в который они входят
            command=command,
            restart=kernel or any(name.startswith(r) for r in REBOOT_PACKAGES),
            where=where_out,
        ))
    # образы контейнеров: обновляется образ целиком, а не пакет внутри него
    img_rows = (await db.scalars(select(Finding).where(Finding.asset_id == asset_id, Finding.source == "image",
                                                       Finding.status == "open"))).all()
    by_image: dict[str, list[Finding]] = defaultdict(list)
    for f in img_rows:
        by_image[f.location.split("|", 1)[0].removeprefix("image:")].append(f)
    img_containers = {i.image: i.containers for i in (await db.scalars(
        select(ImageSbom).where(ImageSbom.asset_id == asset_id))).all()}
    img_places = tk.image_places_of(list(img_containers.items()), report)
    img_kev = set()
    img_cves = list({c for f in img_rows for c in f.cves})
    if img_cves:
        img_kev = set((await db.scalars(select(Vuln.id).where(Vuln.id.in_(img_cves), Vuln.kev.is_(True)))).all())
    for image, fs in by_image.items():
        dues = [f.due_at for f in fs if f.due_at]
        items.append(UpdateItem(
            type="image", package=image, installed="", target="", vulns=len(fs),
            without_fix=sum(1 for f in fs if not f.fix_version), kev=sum(1 for f in fs if set(f.cves) & img_kev),
            priority=min((f.priority or "" for f in fs), key=lambda p: PRIORITY_RANK.get(p, 5)),
            due_at=min(dues) if dues else None, exposed=any(f.exposed for f in fs),
            binaries=sorted(img_containers.get(image, []))[:20], locations=[], command="", restart=False,
            where=[_image_where(img_places.get(image), image)],
        ))
    items.sort(key=lambda i: (PRIORITY_RANK.get(i.priority, 5), -i.vulns, i.package))
    # одна команда на все пакеты ОС с исправлениями
    all_deb = sorted({b for i in items if i.type == "deb" and i.target and i.command != kernel_cmd
                      and i.command != REBOOT_COMMAND for b in i.binaries})
    all_apk = sorted({b for i in items if i.type == "apk" and i.target for b in i.binaries})
    commands = {}
    if all_deb:
        commands["deb"] = _command("deb", all_deb, "x")
    if all_apk:
        commands["apk"] = _command("apk", all_apk, "x")
    return UpdatesOut(match=state, items=items, commands=commands)
