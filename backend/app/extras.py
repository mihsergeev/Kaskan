"""Пакеты, которые на сервере часто стоят зря: подсказка «можно удалить, если не используется».

Используется в блоке «Ждем исправления» (app/tasks.py): исправления у уязвимости нет, но если пакет
серверу не нужен, ее можно убрать удалением. Панель ничего не удаляет - только подсказывает команды
проверки и удаления, человек решает сам.

Справочник консервативный: лучше не предложить, чем предложить удалить нужное. Уязвимость числится
за исходным пакетом (source: qemu, binutils), а удаляются бинарные пакеты (qemu-system-x86, libbinutils).
Подсказка бывает, только если правилу подходят ВСЕ установленные бинарные пакеты этого исходного:
иначе после удаления уязвимость осталась бы, а остаток часто как раз нужен (qemu-guest-agent на ВМ,
libgcc-s1 из исходного gcc-14, busybox-initramfs). Исключение одно - busybox_extras на Alpine (ниже).

Исходный пакет по семействам (host_packages.source от агента):
- deb - поле Source из dpkg (пусто - совпадает с именем);
- rpm - SOURCERPM без .src.rpm, то есть с версией: qemu-kvm-8.2.0-11.el9_4.6. Здесь он приводится к имени
  (qemu-kvm). Находки rpm приходят по бинарному имени (Grype: qemu-kvm-core) или по SRPM с версией
  (Trivy пишет их как deb:<srpm>) - оба сводятся к исходному;
- apk - поле o: (origin) из /lib/apk/db/installed.

Семейство определяет тип пакетов и os-release (id, id_like): deb - любые; rpm - только RHEL и производные
(RHEL, CentOS Stream, Rocky, Alma, Oracle Linux, Fedora, Amazon Linux); apk - только Alpine. SUSE (rpm,
zypper, другие имена пакетов) и прочие - без подсказок.

Правила:
- qemu: эмулятор (deb: qemu-system, qemu-user, qemu-kvm; rpm: qemu-kvm*, qemu-system-*, qemu-user*, вместе с
  qemu-img; apk: qemu-system-*, qemu-<арх>) без libvirt и без работающих гостей KVM (нет пакетов
  libvirt-daemon*, incus, virt-manager, vdsm, служб libvirtd/virtqemud, процессов qemu-system*/qemu-kvm).
  Гостевой агент qemu-guest-agent - остаток, который на ВМ нужен: на RHEL он из того же SRPM qemu-kvm.
  Один qemu-user (без системного эмулятора) при Docker, Podman, buildah или binfmt-support не предлагается:
  его ставят для сборки образов под другие архитектуры (binfmt, docker buildx);
- build: инструменты сборки (binutils, gcc, make), если никто не собирает модули ядра и пакеты: deb - dkms
  и *-dkms; rpm - dkms, akmods, akmod-*, kmod-* (кроме самого kmod), kernel-devel, rpm-build, mock; apk -
  akms, *-akms, abuild, alpine-sdk, linux-*-dev. На rpm и apk из исходного gcc стоят libgcc и libstdc++ -
  поэтому gcc там предлагается только отдельными сборками (gcc-toolset-N на RHEL). На Alpine метапакет
  build-base удаляется вместе с инструментами (Extra.also);
- dev: все бинарные пакеты исходного - заголовки (deb, apk: *-dev; rpm: *-devel), и сборщиков нет (см.
  build; плюс build-essential на deb, build-base на apk);
- vm_firmware: прошивки и микрокод на виртуальной машине (host.virtualization от агента: dmi и флаг
  hypervisor): deb - linux-firmware, amd64-microcode, intel-microcode; rpm - linux-firmware*, *-firmware,
  microcode_ctl; apk - linux-firmware*, amd-ucode, intel-ucode. Если прошивки тянет пакет ядра (Ubuntu:
  метапакет generic или lowlatency; Alpine: linux-lts, linux-edge, linux-stable), подсказка другая - без
  удаления: убрать их можно только вместе со сменой ядра на linux-virtual / linux-virt (vm_firmware_meta).
  linux-firmware-none на Alpine - пустая замена из того же origin: с ней не предлагаем. На aws не
  предлагается: по dmi не отличить ВМ от выделенного сервера (metal);
- busybox (только deb): busybox и busybox-static, если нет initramfs-tools (ему busybox нужен для initramfs).
  На rpm busybox не ставится по умолчанию (dracut его не берет): раз стоит - поставили намеренно. На Alpine
  busybox - системная оболочка и утилиты, его не предлагаем никогда;
- busybox_extras (только apk): busybox-extras (telnet, telnetd, ftpd, httpd, tftp) - подпакет origin busybox.
  Уязвимость busybox после его удаления останется (сам busybox системный), поэтому подсказка частичная:
  убрать отдельную копию busybox с сетевыми программами. Не предлагается, если слушает telnetd, ftpd,
  httpd, tftpd, inetd, tcpsvd, udpsvd или сам busybox-extras;
- legacy_net: клиенты telnet, ftp, rsh, talk, tftp (без серверных пакетов из того же исходного).
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
# значения host.virtualization от агента, при которых это точно виртуальная машина
VM_KINDS = {"kvm", "vmware", "virtualbox", "hyper-v", "xen", "gce", "openstack", "vm"}
# RHEL и производные: ID и ID_LIKE из os-release (SUSE - тоже rpm, но не здесь)
RHEL_IDS = {"rhel", "centos", "rocky", "almalinux", "ol", "fedora", "amzn"}
RHEL_LIKE = {"rhel", "centos", "fedora"}

# ---------------------------------------------------------------- deb
FIRMWARE_SOURCES = {"linux-firmware", "amd64-microcode", "intel-microcode"}
LEGACY_CLIENTS = {"telnet", "inetutils-telnet", "ftp", "inetutils-ftp", "tnftp", "rsh-client", "rsh-redone-client",
                  "rlogin", "talk", "inetutils-talk", "tftp", "tftp-hpa"}
LEGACY_SOURCES = {"netkit-telnet", "inetutils", "netkit-ftp", "tnftp", "rsh-redone", "netkit-rsh", "netkit-ntalk",
                  "tftp-hpa", "telnet", "ftp"}

_QEMU_TOOL = re.compile(r"^qemu-(system|user|kvm)")
_QEMU_REST = re.compile(r"^qemu(-(system|user|kvm|utils|block-extra)[a-z0-9.+-]*)?$")
_BINUTILS = re.compile(r"^(binutils[a-z0-9.+-]*|libbinutils|libctf0|libctf-nobfd0|libgprofng0|libsframe\d*)$")
_GCC_SOURCE = re.compile(r"^gcc-\d+$")
_GCC_BIN = re.compile(r"^((gcc|g\+\+|cpp|gfortran|gccgo|gnat)-\d+([a-z0-9.+-]*)?|gcc-\d+-base|lib[a-z0-9+]+-\d+-dev)$")
_MAKE = re.compile(r"^make(-guile)?$")
_FIRMWARE = re.compile(r"^(linux-firmware[a-z0-9.+-]*|amd64-microcode|intel-microcode)$")
_BUSYBOX = re.compile(r"^busybox(-static|-syslogd)?$")
# метапакеты ядра, которые на Ubuntu тянут linux-firmware и микрокод
_FULL_META = re.compile(r"^linux-(image-)?(generic|lowlatency)")

# ---------------------------------------------------------------- rpm
_RPM_QEMU_TOOL = re.compile(r"^qemu-(kvm|system-|user)")
_RPM_BINUTILS_SRC = re.compile(r"^(gcc-toolset-\d+-)?binutils$")
_RPM_BINUTILS = re.compile(r"^(gcc-toolset-\d+-)?binutils[a-z0-9._+-]*$")
_RPM_GCC_SRC = re.compile(r"^(gcc-toolset-\d+-gcc|gcc\d*)$")
# libgcc, libstdc++, libgomp и прочие библиотеки времени выполнения не подходят: с ними подсказки нет
_RPM_GCC = re.compile(r"^(gcc-toolset-\d+-)?(gcc[a-z0-9._+-]*|cpp|lib[a-z0-9+_]+-(devel|static))$")
_RPM_GCC_TOOL = re.compile(r"^(gcc-toolset-\d+-)?(gcc|cpp)")
_RPM_MAKE_SRC = re.compile(r"^(gcc-toolset-\d+-)?make$")
_RPM_MAKE = re.compile(r"^(gcc-toolset-\d+-)?make(-devel)?$")
_RPM_FIRMWARE = re.compile(r"^([a-z0-9._+-]*firmware[a-z0-9._+-]*|microcode_ctl)$")
RPM_LEGACY = {"telnet", "ftp", "rsh", "talk", "tftp"}  # и исходные, и клиенты; *-server - нет
# kmod и его библиотека - утилиты modprobe, а не сторонние модули
_RPM_KMOD_SYSTEM = {"kmod", "kmod-libs", "kmod-devel"}
# версия и выпуск в имени SRPM: qemu-kvm-8.2.0-11.el9_4.6 -> qemu-kvm
_RPM_NVR = re.compile(r"^(.+)-([^-]*\d[^-]*)-(\d[^-]*)$")

# ---------------------------------------------------------------- apk
_APK_QEMU_TOOL = re.compile(
    r"^qemu-(system-[a-z0-9_]+|aarch64(_be)?|alpha|arm(eb)?|cris|hexagon|hppa|i386|loongarch64|m68k|"
    r"microblaze(el)?|mips[a-z0-9]*|nios2|or1k|ppc[a-z0-9]*|riscv(32|64)|s390x|sh4(eb)?|sparc[a-z0-9]*|"
    r"x86_64|xtensa(eb)?)$")
_APK_BINUTILS = re.compile(r"^(binutils[a-z0-9._+-]*|libctf(-nobfd)?|gprofng[a-z0-9._+-]*)$")
_APK_GCC_SRC = re.compile(r"^gcc\d*$")
_APK_GCC = re.compile(r"^(gcc[a-z0-9._+-]*|g\+\+|cpp|gfortran|gdc|lib[a-z0-9+_]+-(dev|static))$")
_APK_GCC_TOOL = re.compile(r"^(gcc|g\+\+|cpp|gfortran|gdc)")
_APK_MAKE = re.compile(r"^make(-doc)?$")
_APK_FIRMWARE = re.compile(r"^(linux-firmware[a-z0-9._+-]*|amd-ucode|intel-ucode)$")
APK_FIRMWARE_SOURCES = {"linux-firmware", "intel-ucode"}
# ядра Alpine, которые зависят от linux-firmware-any (linux-virt - нет)
_APK_FULL_KERNEL = re.compile(r"^linux-(lts|edge|stable|rpi\d*)$")
APK_LEGACY_SOURCES = {"inetutils", "tnftp"}
APK_LEGACY_CLIENTS = {"inetutils-telnet", "inetutils-ftp", "inetutils-talk", "inetutils-tftp", "inetutils-rsh",
                      "inetutils-rlogin", "inetutils-rcp", "inetutils-rexec", "inetutils-doc", "tnftp", "tnftp-doc"}
_APK_EXTRAS = re.compile(r"^busybox-extras(-openrc|-doc)?$")
# процессы busybox-extras (имя ссылки, по которой запущен апплет)
APK_EXTRAS_PROCS = {"busybox-extras", "telnetd", "ftpd", "httpd", "tftpd", "inetd", "tcpsvd", "udpsvd", "dnsd"}

# сборка образов под другие архитектуры через binfmt: qemu-user тогда нужен
IMAGE_BUILDERS = {"podman", "buildah", "docker", "docker-ce", "docker-engine", "docker.io", "moby-engine",
                  "containerd.io", "nerdctl", "docker-cli-buildx", "docker-buildx-plugin", "binfmt-support"}


@dataclass
class Ctx:
    """Что известно о сервере из последнего снимка: тип пакетов, ОС, ВМ ли это, установленное и запущенное."""
    os_type: str = ""
    os_id: str = ""
    os_like: set[str] = field(default_factory=set)
    os_version: str = ""
    virt: str = ""
    binaries: dict[str, list[str]] = field(default_factory=dict)  # исходный пакет -> бинарные
    source_of: dict[str, str] = field(default_factory=dict)  # бинарный пакет -> исходный
    installed: set[str] = field(default_factory=set)
    services: set[str] = field(default_factory=set)  # запущенные службы без .service (только systemd)
    procs: set[str] = field(default_factory=set)  # процессы, слушающие порты
    docker: bool = False

    @property
    def vm(self) -> bool:
        return self.virt in VM_KINDS

    @property
    def family(self) -> str:
        """deb | rpm (RHEL и производные) | apk (Alpine) | "" - подсказок нет."""
        if self.os_type == "deb":
            return "deb"
        if self.os_type == "rpm" and (self.os_id in RHEL_IDS or self.os_like & RHEL_LIKE):
            return "rpm"
        if self.os_type == "apk" and (self.os_id == "alpine" or "alpine" in self.os_like):
            return "apk"
        return ""

    @property
    def pm(self) -> str:
        """Чем удалять: apt, dnf, yum (RHEL/CentOS 7, Amazon Linux 2), apk."""
        fam = self.family
        if fam == "rpm":
            major = self.os_version.split(".", 1)[0]
            old = (self.os_id == "amzn" and major == "2") or (
                self.os_id not in ("fedora", "amzn") and major.isdigit() and int(major) < 8)
            return "yum" if old else "dnf"
        return {"deb": "apt", "apk": "apk"}.get(fam, "")

    @property
    def init(self) -> str:
        """systemd, если агент видел его службы; на Alpine без них - OpenRC."""
        return "openrc" if self.family == "apk" and not self.services else "systemd"


@dataclass
class Extra:
    rule: str  # qemu | build | dev | vm_firmware | vm_firmware_meta | busybox | busybox_extras | legacy_net
    binaries: list[str]
    meta: list[str] = field(default_factory=list)  # пакеты ядра, которые тянут прошивки (vm_firmware_meta)
    pm: str = "apt"  # apt | dnf | yum | apk - для команд
    init: str = "systemd"  # systemd | openrc - для проверки служб
    also: list[str] = field(default_factory=list)  # удалить вместе: метапакет build-base на Alpine


def srpm_name(source: str) -> str:
    """Имя исходного пакета rpm без версии: qemu-kvm-8.2.0-11.el9_4.6(.src.rpm) -> qemu-kvm."""
    s = source.removesuffix(".src.rpm")
    m = _RPM_NVR.match(s)
    return m.group(1) if m else s


def context(report: dict | None, packages: Iterable[tuple[str, str, str]]) -> Ctx:
    """packages - (type, name, source) пакетов ОС из host_packages."""
    rep = report or {}
    host = rep.get("host") if isinstance(rep.get("host"), dict) else {}
    osi = host.get("os") if isinstance(host.get("os"), dict) else {}
    ctx = Ctx(virt=str(host.get("virtualization") or "").lower(), os_id=str(osi.get("id") or "").lower(),
              os_like=set(str(osi.get("id_like") or "").lower().split()), os_version=str(osi.get("version_id") or ""))
    types: dict[str, int] = {}
    for ptype, name, source in packages:
        name = str(name or "")
        src = str(source or "")
        if ptype == "rpm" and src:
            src = srpm_name(src)
        src = src or name
        types[ptype] = types.get(ptype, 0) + 1
        ctx.installed.add(name)
        ctx.binaries.setdefault(src, []).append(name)
        ctx.source_of[name] = src
    ctx.os_type = max(types, key=lambda k: types[k]) if types else ""
    for s in rep.get("services") or []:
        if isinstance(s, str):
            ctx.services.add(s.removesuffix(".service"))
    for lst in rep.get("listening") or []:
        if isinstance(lst, dict) and lst.get("process"):
            ctx.procs.add(str(lst["process"]))
    docker = rep.get("docker") if isinstance(rep.get("docker"), dict) else {}
    ctx.docker = bool(docker.get("present"))
    return ctx


def _all(bins: list[str], rx: re.Pattern) -> bool:
    return bool(bins) and all(rx.match(b) for b in bins)


def _libvirt(ctx: Ctx) -> bool:
    """Есть признаки виртуализации на этом сервере: libvirt, incus, oVirt или работающие гости qemu."""
    return (any(n.startswith(("libvirt-daemon", "libvirt-bin", "libvirt-qemu", "incus", "lxd", "virt-manager",
                              "virt-install", "pve-", "vdsm", "ovirt-host", "cockpit-machines",
                              "openstack-nova-compute", "nova-compute"))
                for n in ctx.installed)
            or any(s.startswith(("libvirtd", "virtqemud", "virtlogd", "incus", "lxd", "vdsm")) for s in ctx.services)
            or any(p.startswith(("qemu-system", "qemu-kvm", "libvirtd")) for p in ctx.procs))


def _image_builder(ctx: Ctx) -> bool:
    """Docker, Podman, buildah или binfmt-support: qemu-user может работать для сборки под другие архитектуры."""
    return ctx.docker or bool(ctx.installed & IMAGE_BUILDERS)


def _resolve(pkg: str, ctx: Ctx) -> str | None:
    """Исходный пакет находки: сам исходный (deb, apk, Grype с upstream), бинарный (Grype для rpm)
    или SRPM с версией (Trivy для rpm)."""
    if pkg in ctx.binaries:
        return pkg
    if pkg in ctx.source_of:
        return ctx.source_of[pkg]
    if ctx.family == "rpm" and srpm_name(pkg) in ctx.binaries:
        return srpm_name(pkg)
    return None


def suggest(pkg: str, ctx: Ctx) -> Extra | None:
    """Подсказка «похоже, лишний» для пакета находки (исходного или бинарного) или None."""
    rules = {"deb": _deb, "rpm": _rpm, "apk": _apk}.get(ctx.family)
    source = _resolve(pkg, ctx) if rules else None
    if source is None:
        return None
    bins = sorted(set(ctx.binaries.get(source) or []))
    if not bins or not all(SAFE_NAME.match(b) for b in bins):
        return None
    x = rules(source, bins, ctx)
    if x is not None:
        x.pm, x.init = ctx.pm, ctx.init
    return x


def _deb(source: str, bins: list[str], ctx: Ctx) -> Extra | None:
    has_dkms = "dkms" in ctx.installed or any(n.endswith("-dkms") for n in ctx.installed)

    if source.startswith("qemu"):
        tools = [b for b in bins if _QEMU_TOOL.match(b)]
        if not tools or not _all(bins, _QEMU_REST) or _libvirt(ctx):
            return None
        if _image_builder(ctx) and all(b.startswith("qemu-user") for b in tools):
            return None  # binfmt для docker buildx под другие архитектуры
        return Extra("qemu", bins)

    if source == "binutils" or _GCC_SOURCE.match(source) or source in ("make-dfsg", "make"):
        rx = _BINUTILS if source == "binutils" else _MAKE if source.startswith("make") else _GCC_BIN
        if has_dkms or not _all(bins, rx):
            return None
        if rx is _GCC_BIN and not any(re.match(r"^(gcc|g\+\+|cpp|gfortran|gccgo|gnat)-\d+", b) for b in bins):
            return None
        return Extra("build", bins)

    if source in FIRMWARE_SOURCES:
        if not ctx.vm or not _all(bins, _FIRMWARE):
            return None
        # имена со снимка идут в подсказку и в «Передать ИИ»: только безопасного вида, как bins
        meta = sorted(n for n in ctx.installed if _FULL_META.match(n) and SAFE_NAME.match(n))
        return Extra("vm_firmware_meta", bins, meta[:5]) if meta else Extra("vm_firmware", bins)

    if source == "busybox":
        if any(n.startswith("initramfs-tools") for n in ctx.installed) or not _all(bins, _BUSYBOX):
            return None
        return Extra("busybox", bins)

    if source in LEGACY_SOURCES:
        if not all(b in LEGACY_CLIENTS for b in bins):
            return None
        return Extra("legacy_net", bins)

    # от исходного пакета стоят только заголовки для сборки (*-dev): сами библиотеки - из другого
    if all(b.endswith("-dev") for b in bins) and not has_dkms and "build-essential" not in ctx.installed:
        return Extra("dev", bins)
    return None


def _rpm_builder(ctx: Ctx) -> bool:
    """Здесь собирают модули ядра или пакеты: компилятор и заголовки нужны."""
    return any(n in ("dkms", "akmods", "rpm-build", "mock") or n.endswith("-dkms")
               or n.startswith(("dkms-", "akmod-", "kernel-devel"))
               or (n.startswith("kmod-") and n not in _RPM_KMOD_SYSTEM)
               for n in ctx.installed)


def _rpm(source: str, bins: list[str], ctx: Ctx) -> Extra | None:
    if source.startswith("qemu"):
        tools = [b for b in bins if _RPM_QEMU_TOOL.match(b)]
        # остаток: qemu-img и модули - да, гостевой агент (на RHEL - из того же SRPM qemu-kvm) - нет
        rest_ok = all(re.match(r"^qemu(-[a-z0-9._+-]+)?$", b) and "guest-agent" not in b for b in bins)
        if not tools or not rest_ok or _libvirt(ctx):
            return None
        if _image_builder(ctx) and all(b.startswith("qemu-user") for b in tools):
            return None
        return Extra("qemu", bins)

    build = ((_RPM_BINUTILS_SRC.match(source) and _all(bins, _RPM_BINUTILS))
             or (_RPM_MAKE_SRC.match(source) and _all(bins, _RPM_MAKE))
             or (_RPM_GCC_SRC.match(source) and _all(bins, _RPM_GCC) and any(_RPM_GCC_TOOL.match(b) for b in bins)))
    if build:
        return None if _rpm_builder(ctx) else Extra("build", bins)

    if source in ("linux-firmware", "microcode_ctl") or source.endswith("-firmware"):
        if not ctx.vm or not _all(bins, _RPM_FIRMWARE):
            return None
        return Extra("vm_firmware", bins)

    if source in RPM_LEGACY:
        if not all(b in RPM_LEGACY for b in bins):
            return None  # telnet-server, tftp-server и т.п. из того же SRPM - служба, не трогаем
        return Extra("legacy_net", bins)

    if all(b.endswith("-devel") for b in bins) and not _rpm_builder(ctx):
        return Extra("dev", bins)
    return None


def _apk_builder(ctx: Ctx) -> bool:
    return any(n in ("akms", "abuild", "alpine-sdk") or n.endswith("-akms")
               or (n.startswith("linux-") and n.endswith("-dev"))
               for n in ctx.installed)


def _apk(source: str, bins: list[str], ctx: Ctx) -> Extra | None:
    if source == "qemu":
        tools = [b for b in bins if _APK_QEMU_TOOL.match(b)]
        rest_ok = all(re.match(r"^qemu(-[a-z0-9._+-]+)?$", b) and "guest-agent" not in b for b in bins)
        if not tools or not rest_ok or _libvirt(ctx):
            return None
        if _image_builder(ctx) and not any(b.startswith("qemu-system-") for b in tools):
            return None  # только qemu-<арх> (user mode): binfmt для сборки образов
        return Extra("qemu", bins)

    build = ((source == "binutils" and _all(bins, _APK_BINUTILS))
             or (source == "make" and _all(bins, _APK_MAKE))
             or (_APK_GCC_SRC.match(source) and _all(bins, _APK_GCC) and any(_APK_GCC_TOOL.match(b) for b in bins)))
    if build:
        if _apk_builder(ctx):
            return None
        # build-base зависит от них: apk del без него инструменты не удалит
        also = ["build-base"] if "build-base" in ctx.installed else []
        return Extra("build", bins, also=also)

    if source in APK_FIRMWARE_SOURCES:
        if not ctx.vm or not _all(bins, _APK_FIRMWARE) or "linux-firmware-none" in bins:
            return None
        kernels = sorted(n for n in ctx.installed if _APK_FULL_KERNEL.match(n))
        return Extra("vm_firmware_meta", bins, kernels[:5]) if kernels else Extra("vm_firmware", bins)

    if source == "busybox":
        # сам busybox - системный (/bin/sh, утилиты): не предлагаем никогда. Отдельно - busybox-extras
        extras = [b for b in bins if _APK_EXTRAS.match(b)]
        if not any(b.startswith("busybox-extras") for b in extras) or ctx.procs & APK_EXTRAS_PROCS:
            return None
        return Extra("busybox_extras", extras)

    if source in APK_LEGACY_SOURCES:
        if not all(b in APK_LEGACY_CLIENTS for b in bins) or not any(not b.endswith("-doc") for b in bins):
            return None
        return Extra("legacy_net", bins)

    if all(b.endswith("-dev") for b in bins) and not _apk_builder(ctx) and "build-base" not in ctx.installed:
        return Extra("dev", bins)
    return None
