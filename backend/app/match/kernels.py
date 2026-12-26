"""Пакеты ядра по сборкам: работающее ядро, старые неработающие, установленные новее.

После обновления ядра (и выпуска ОС: 24.04 -> 26.04) на диске остаются пакеты прежних
ядер: linux-modules-6.8.0-100-generic при работающем 7.0.0-44-generic. Их код не
загружен (модули чужой сборки работающее ядро не примет), опасны они только при загрузке
в старое ядро. Находки по ним уходят в отдельное место с пометкой OLD_MARK: задача
«Удалить старые ядра» с приоритетом P4, а не «срочно обновить ядро» со всеми CVE старых
сборок и «Было» - самой старой из них.

Сборка определяется только там, где она однозначна:
- deb (Ubuntu, Debian): сборка в имени пакета - linux-image-6.8.0-100-generic,
  linux-headers-6.1.0-28-common - против uname -r (7.0.0-44-generic, 6.1.0-28-amd64);
- rpm (RHEL и производные): kernel, kernel-core... - версия пакета 5.14.0-427.13.1.el9_4 против
  uname -r 5.14.0-427.13.1.el9_4.x86_64, и только если работающее ядро нашлось среди пакетов.
Иначе (нет uname в отчете, SUSE, Alpine, свое ядро без пакетов) - прежнее поведение.
Образы контейнеров сюда не попадают: ядра у них нет.
"""

import re
from dataclasses import dataclass, field

from app.match import names, versions

# пометка места находки (location) старых ядер: deb:linux#old-kernels
OLD_MARK = "#old-kernels"

# linux-modules-extra-6.8.0-100-generic, linux-headers-6.8.0-100, linux-aws-6.8-headers-6.8.0-1015,
# linux-image-6.1.0-28-cloud-amd64; не сборка - linux-kbuild-6.1, linux-libc-dev, linux-generic
_DEB_ABI = re.compile(r"^linux-(?:[a-z0-9.]+-)*?(\d+\.\d+\.\d+-\d+)(?:-[a-z0-9.+~-]+)?$")
_RELEASE_ABI = re.compile(r"^(\d+\.\d+\.\d+-\d+)(?:-|$)")
# installonly-пакеты ядра RHEL, Oracle UEK и RT: у каждого ядра своя версия
_RPM_KERNEL = re.compile(r"^kernel(?:-uek|-rt)?(?:-core|-modules(?:-core|-extra|-internal)?|-devel)?$")


@dataclass
class Split:
    # (место пакета, версия) старых ядер - так их узнают и свое сопоставление, и Grype с Trivy
    old: set[tuple[str, str]] = field(default_factory=set)
    # бинарные пакеты работающего ядра: их версия - «Было» в задаче обновления ядра
    running: set[str] = field(default_factory=set)
    # бинарные пакеты старых ядер (для команды удаления) и сами сборки: 6.8.0-100
    old_names: list[str] = field(default_factory=list)
    old_builds: list[str] = field(default_factory=list)
    # (место, версия) пакетов ядер новее работающего: установлено, но сервер не перезагружен
    newer: list[tuple[str, str]] = field(default_factory=list)


def release(report: dict | None) -> str:
    """uname -r из отчета сборщика."""
    return str((((report or {}).get("host") or {}).get("kernel") or {}).get("release") or "")


def _abi_key(abi: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.split(r"[.-]", abi))


def deb_build(name: str) -> str:
    """Сборка ядра в имени пакета deb: 6.8.0-100 из linux-modules-6.8.0-100-generic, иначе пусто."""
    m = _DEB_ABI.match(name or "")
    return m.group(1) if m else ""


def keys_of(p) -> set[str]:
    """Места пакета, под которыми его находят движки: исходный пакет у deb/apk (свое сопоставление,
    Grype, Trivy) и у rpm - имя SRPM без версии (Grype и Trivy, engines.OS_PKG_TYPES); у остальных - имя с версией."""
    if p.type in ("deb", "apk"):
        return {f"{p.type}:{p.source or p.name}"}
    if p.type == "rpm":
        return {f"rpm:{names.srpm_name(p.source) if p.source else p.name}"}
    return {f"{p.type}:{p.name}@{p.version}"}


def classify(report: dict | None, pkgs: list) -> Split | None:
    """Пакеты ядра по сборкам. pkgs - объекты с type, name, version, source, source_version
    (пакеты снимка сервера). None - работающее ядро неизвестно или пакетов ядра с понятной сборкой нет."""
    rel = release(report)
    if not rel:
        return None
    slots: list[tuple[object, str, str]] = []  # (пакет, old | running | newer, сборка)
    m = _RELEASE_ABI.match(rel)
    if m:
        run = _abi_key(m.group(1))
        for p in pkgs:
            if p.type != "deb" or not (p.source or p.name).startswith("linux"):
                continue
            build = deb_build(p.name)
            if not build:
                continue
            k = _abi_key(build)
            slots.append((p, "old" if k < run else "running" if k == run else "newer", build))
    rpms = [p for p in pkgs if p.type == "rpm" and _RPM_KERNEL.match(p.name or "") and p.version]
    current = next((p.version for p in rpms if rel == p.version or rel.startswith(p.version + ".")), "")
    if current:
        for p in rpms:
            c = versions.rpm_compare(p.version, current)
            slots.append((p, "old" if c < 0 else "running" if c == 0 else "newer", p.version))
    if not slots:
        return None
    out = Split()
    old: set[tuple[str, str]] = set()
    keep: set[tuple[str, str]] = set()
    builds: dict[str, None] = {}
    for p, slot, build in slots:
        pairs = {(k, v) for k in keys_of(p) for v in (p.version, p.source_version) if v}
        if slot == "old":
            old |= pairs
            out.old_names.append(p.name)
            builds[build] = None
        else:
            keep |= pairs
            if slot == "running":
                out.running.add(p.name)
            else:
                out.newer += [(k, v) for k in keys_of(p) for v in {p.version, p.source_version} if v]
    # версия, которая есть и у старого, и у работающего ядра, - не старая: прежнее поведение
    out.old = old - keep
    out.old_names = sorted(set(out.old_names))
    out.old_builds = sorted(builds, key=_natural)
    return out


# ядро как файл (Syft: /boot/vmlinuz-5.15.0-60-generic -> linux-kernel 5.15.0-60-generic, модули .ko):
# Grype сопоставляет его по CPE с NVD по версии апстрима и находит тысячи CVE с «исправлением» 7.x
BINARY_KERNEL_TYPES = ("linux-kernel", "linux-kernel-module")
_APK_KERNEL = re.compile(r"^linux-(?:lts|virt|edge|stable|rpi\d*)$")


def package_build(p) -> str:
    """uname -r ядра, которое ставит пакет дистрибутива, иначе пусто: deb linux-image-<сборка>
    (и unsigned), rpm kernel/kernel-core/kernel-uek... - версия пакета (без -devel: заголовки ставят и под
    чужое ядро), apk linux-lts 6.6.31-r0 -> 6.6.31-0-lts."""
    name = p.name or ""
    if p.type == "deb" and name.startswith("linux-image-"):
        build = name.removeprefix("linux-image-").removeprefix("unsigned-").removesuffix("-unsigned")
        return build if _RELEASE_ABI.match(build) else ""
    if p.type == "rpm" and _RPM_KERNEL.match(name) and not name.endswith("-devel"):
        return p.version or ""
    if p.type == "apk" and _APK_KERNEL.match(name):
        m = re.match(r"^(.+)-r(\d+)$", p.version or "")
        return f"{m.group(1)}-{m.group(2)}-{name.removeprefix('linux-')}" if m else ""
    return ""


def same_build(version: str, build: str) -> bool:
    """Версия файла ядра (uname -r или версия от Syft) - это сборка пакета: 5.15.0-60-generic,
    у rpm еще с архитектурой - 5.14.0-427.13.1.el9_4.x86_64 против пакета 5.14.0-427.13.1.el9_4."""
    return bool(version and build) and (version == build or version.startswith(build + "."))


def distro_builds(report: dict | None, pkgs) -> set[str]:
    """Сборки ядер из пакетов дистрибутива, если работающее ядро (uname -r) - одна из них; иначе пусто.

    Уязвимости такого ядра знает трекер дистрибутива с учетом бэкпортов (находки по пакету linux,
    kernel...), а сопоставление файла ядра с версиями апстрима для него неверно - Ubuntu 5.15.0-171
    содержит исправления, которых в апстримной 5.15.0 нет. Работает свое ядро (собранное, хостерское,
    mainline), а пакет дистрибутива просто остался, или uname неизвестен - пусто: совпадения по файлу ядра
    остаются видны, иначе автоматика спрятала бы реальные уязвимости."""
    rel = release(report)
    if not rel:
        return set()
    builds = {b for p in pkgs if (b := package_build(p))}
    return builds if any(same_build(rel, b) for b in builds) else set()


def drop_binary_kernel(found: list, builds: set[str]) -> list:
    """Без совпадений по файлу ядра и модулям, версия которых - сборка ядра из пакета (distro_builds):
    работающего или старого, оставшегося от прежних обновлений. Свое ядро рядом и модули со своей
    версией (не версией ядра) остаются."""
    if not builds:
        return found
    return [m for m in found
            if m.type not in BINARY_KERNEL_TYPES or not any(same_build(m.version or "", b) for b in builds)]


def _natural(v: str) -> list:
    return [(0, int(x)) if x.isdecimal() else (1, x) for x in re.split(r"(\d+)", v) if x]


def is_old(location: str) -> bool:
    """Находка о пакете старого ядра."""
    return (location or "").split("|", 1)[0].endswith(OLD_MARK)


def mark(key: str) -> str:
    return key if key.endswith(OLD_MARK) else key + OLD_MARK


def rekey(matches: list, old: set[tuple[str, str]]) -> None:
    """Совпадения движков по пакетам старых ядер - в отдельное место (на месте, повторно безопасно)."""
    if not old:
        return
    for m in matches:
        if (m.pkg_key, m.version) in old:
            m.pkg_key = mark(m.pkg_key)


def prepare(pkgs: list, split: Split | None) -> list:
    """Пакеты для своего сопоставления: старые ядра помечены, пакеты работающего ядра первыми
    (из нескольких версий исходного пакета linux находка берет первую найденную)."""
    if split is None:
        return pkgs
    for p in pkgs:
        p.old_kernel = any((k, p.match_version) in split.old for k in keys_of(p))
    return sorted(pkgs, key=lambda p: p.name not in split.running)
