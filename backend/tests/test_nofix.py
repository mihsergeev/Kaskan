"""Уязвимости без исправления: не задача, а блок «Ждем исправления».

- приоритет: без исправления - P4 без срока, кроме KEV и эксплойта при открытой наружу службе;
- такие пакеты не в задачах, счетчиках «Срочно/Важно», сроках и SLA; опасные - задача «ограничьте доступ»;
- подсказки, что можно сделать сейчас: лишний пакет (app/extras.py), открытая служба, статус поставщика;
- событие fix_available, когда исправление вышло: один раз на пакет и объект.

Данные синтетические: адреса 192.0.2.0/24, CVE-2099-*.
"""

import csv
import datetime as dt
import io

import pytest
from sqlalchemy import select

from app import extras, findings, reports
from app import tasks as tk
from app.hardening.catalog import VERSION as HVERSION
from app.match import merge
from app.models import Alert, Asset, Finding, HardeningResult, HostPackage, HostSnapshot, Job, Vuln
from app.sessions import utcnow
from tests.conftest import make_asset


# ---------------------------------------------------------------- приоритет
@pytest.mark.parametrize(("kw", "want"), [
    ({}, "P4"),
    ({"cvss": 9.8, "epss": 0.9, "severity": "critical"}, "P4"),  # без исправления высокий EPSS - не задача
    ({"criticality": "critical"}, "P4"),  # и критичный объект не поднимает
    ({"exploit": True}, "P4"),  # эксплойт, но служба не открыта наружу
    ({"exposed": True, "cvss": 9.8}, "P4"),
    ({"kev": True}, "P1"),
    ({"kev": True, "criticality": "low"}, "P1"),
    ({"exploit": True, "exposed": True}, "P1"),
    ({"exploit": True, "exposed": True, "criticality": "low"}, "P2"),
])
def test_priority_without_fix(kw, want):
    args = {"kev": False, "exploit": False, "exposed": False, "cvss": None, "epss": None, "severity": "high",
            "has_fix": False, "criticality": "medium", **kw}
    assert merge.priority(**args) == want


def test_vendor_state_prefers_vendor_decision():
    assert merge.vendor_state("will_not_fix") == "wont_fix" and merge.vendor_state("fix_deferred") == "deferred"
    assert merge.vendor_state("end_of_life") == "eol" and merge.vendor_state("not-fixed") == "affected"
    assert merge.vendor_state("whatever") == ""
    from app.match.osv_engine import Match

    def m(engine, state, fix=""):
        return Match(engine=engine, vuln_id="CVE-2099-8001", pkg_key="deb:busybox", name="busybox",
                     version="1:1.36.1-6", type="deb", fix=fix, fix_state=state)
    # OSV говорит «пока нет», Trivy - «не будет исправлено»: решение поставщика важнее
    got = merge.merge({"osv": [m("osv", "not-fixed")], "trivy": [m("trivy", "will_not_fix")]}, {"osv", "trivy"})
    assert got[0].fix_state == "wont_fix"
    f = merge.finding(got[0], None, exposed=False, criticality="medium", display="busybox")
    assert f["fix_state"] == "wont_fix" and f["priority"] == "P4" and "no fix (wont fix)" in f["evidence"]
    fixed = merge.merge({"osv": [m("osv", "fixed", "1:1.36.1-7")], "grype": [m("grype", "wont-fix")]},
                        {"osv", "grype"})
    assert merge.finding(fixed[0], None, exposed=False, criticality="medium", display="busybox")["fix_state"] == ""


# ---------------------------------------------------------------- справочник лишних пакетов
def _ctx(pkgs: list[tuple[str, str]], virt: str = "kvm", services: tuple = (), procs: tuple = (),
         docker: bool = False, os_type: str = "deb", os: tuple[str, str, str] = ("", "", "")) -> extras.Ctx:
    os_id, like, ver = os
    report = {"host": {"virtualization": virt, "os": {"id": os_id, "id_like": like, "version_id": ver}},
              "services": [f"{s}.service" for s in services],
              "listening": [{"address": "127.0.0.1", "port": 5900 + i, "proto": "tcp", "process": p}
                            for i, p in enumerate(procs)],
              "docker": {"present": docker}}
    return extras.context(report, [(os_type, n, s) for n, s in pkgs])


QEMU = [("qemu-system-x86", "qemu"), ("qemu-system-common", "qemu"), ("qemu-utils", "qemu"), ("bash", "bash")]


def test_extras_qemu_only_without_libvirt():
    x = extras.suggest("qemu", _ctx(QEMU))
    assert x is not None and x.rule == "qemu" and x.binaries == ["qemu-system-common", "qemu-system-x86", "qemu-utils"]
    # libvirt установлен, запущен или идут гости KVM - эмулятор нужен
    assert extras.suggest("qemu", _ctx([*QEMU, ("libvirt-daemon-system", "libvirt")])) is None
    assert extras.suggest("qemu", _ctx(QEMU, services=("libvirtd",))) is None
    assert extras.suggest("qemu", _ctx(QEMU, procs=("qemu-system-x86_64",))) is None
    # гостевой агент на ВМ нужен: остаток не удалить - подсказки нет
    assert extras.suggest("qemu", _ctx([*QEMU, ("qemu-guest-agent", "qemu")])) is None
    assert extras.suggest("qemu", _ctx([("qemu-guest-agent", "qemu")])) is None
    # qemu-user при Docker - для сборки образов под другие архитектуры
    assert extras.suggest("qemu", _ctx([("qemu-user-static", "qemu")], docker=True)) is None
    assert extras.suggest("qemu", _ctx([("qemu-user-static", "qemu")])).rule == "qemu"
    # rpm без известного семейства ОС (нет os-release, SUSE) - подсказок нет
    assert extras.suggest("qemu", _ctx(QEMU, os_type="rpm")) is None
    # сборка образов под другие архитектуры не только в Docker: Podman, binfmt-support
    assert extras.suggest("qemu", _ctx([("qemu-user-static", "qemu"), ("podman", "libpod")])) is None
    assert extras.suggest("qemu", _ctx([("qemu-user-static", "qemu"), ("binfmt-support", "binfmt-support")])) is None


def test_extras_microcode_and_firmware_only_on_vm():
    pkgs = [("amd64-microcode", "amd64-microcode"), ("linux-firmware", "linux-firmware"),
            ("linux-image-virtual", "linux-meta")]
    vm = extras.suggest("amd64-microcode", _ctx(pkgs, virt="kvm"))
    assert vm is not None and vm.rule == "vm_firmware" and vm.binaries == ["amd64-microcode"]
    assert extras.suggest("linux-firmware", _ctx(pkgs, virt="vmware")).rule == "vm_firmware"
    # железо, контейнер, неизвестно или aws (metal по dmi не отличить) - не предлагаем
    for virt in ("none", "container", "", "aws"):
        assert extras.suggest("amd64-microcode", _ctx(pkgs, virt=virt)) is None, virt
    # метапакет ядра generic тянет прошивки: подсказка без удаления
    meta = extras.suggest("linux-firmware", _ctx([*pkgs, ("linux-image-generic", "linux-meta")]))
    assert meta.rule == "vm_firmware_meta" and meta.meta == ["linux-image-generic"]
    assert "apt purge" not in tk.extra_commands(meta) and "rdepends" in tk.extra_commands(meta)
    # имя со снимка с переводом строки (разметка в «Передать ИИ») - не метапакет
    odd = extras.suggest("linux-firmware", _ctx([*pkgs, ("linux-generic\n## x", "linux-meta")]))
    assert odd.rule == "vm_firmware"


def test_extras_busybox_build_and_legacy():
    bb = [("busybox-static", "busybox")]
    assert extras.suggest("busybox", _ctx(bb)).rule == "busybox"
    # initramfs-tools берет busybox для initramfs - не предлагаем
    assert extras.suggest("busybox", _ctx([*bb, ("initramfs-tools", "initramfs-tools")])) is None
    assert extras.suggest("busybox", _ctx([("busybox-initramfs", "busybox")])) is None
    binutils = [("binutils", "binutils"), ("libbinutils", "binutils"), ("binutils-x86-64-linux-gnu", "binutils")]
    assert extras.suggest("binutils", _ctx(binutils)).rule == "build"
    assert extras.suggest("binutils", _ctx([*binutils, ("dkms", "dkms")])) is None  # dkms собирает модули ядра
    # из исходного gcc-14 стоят библиотеки времени выполнения - не трогаем
    assert extras.suggest("gcc-14", _ctx([("libgcc-s1", "gcc-14"), ("gcc-14", "gcc-14")])) is None
    assert extras.suggest("gcc-13", _ctx([("gcc-13", "gcc-13"), ("gcc-13-base", "gcc-13"),
                                          ("cpp-13", "gcc-13")])).rule == "build"
    assert extras.suggest("inetutils", _ctx([("inetutils-telnet", "inetutils")])).rule == "legacy_net"
    both = [("inetutils-telnet", "inetutils"), ("inetutils-ping", "inetutils")]
    assert extras.suggest("inetutils", _ctx(both)) is None  # ping из того же исходного нужен
    assert extras.suggest("openssl", _ctx([("libssl3", "openssl"), ("libssl-dev", "openssl")])) is None
    assert extras.suggest("zlib", _ctx([("zlib1g-dev", "zlib")])).rule == "dev"
    x = extras.suggest("binutils", _ctx(binutils))
    cmd = tk.extra_commands(x)
    assert cmd.startswith("apt-cache rdepends --installed binutils") and "apt purge binutils" in cmd
    hints = tk.item_hints(tk.PkgItem("binutils", "2.42", "", total=3, extra=x, exposed=True), "ru")
    assert [h["kind"] for h in hints] == ["extra", "exposed"] and "Можно удалить" in hints[0]["text"]
    assert "127.0.0.1" in hints[1]["text"] and "apt покажет" in hints[0]["note"]


# ---------------------------------------------------------------- RHEL и производные (rpm)
ROCKY = ("rocky", "rhel centos fedora", "9.4")
# агент пишет в source имя SRPM с версией
QEMU_RPM = [("qemu-kvm", "qemu-kvm-8.2.0-11.el9_4.6.src.rpm"), ("qemu-kvm-core", "qemu-kvm-8.2.0-11.el9_4.6"),
            ("qemu-img", "qemu-kvm-8.2.0-11.el9_4.6"), ("bash", "bash-5.1.8-9.el9")]


def _rpm(pkgs: list[tuple[str, str]], os: tuple[str, str, str] = ROCKY, **kw) -> extras.Ctx:
    return _ctx(pkgs, os_type="rpm", os=os, **kw)


def test_extras_rpm_qemu():
    assert extras.srpm_name("qemu-kvm-8.2.0-11.el9_4.6") == "qemu-kvm"
    assert extras.srpm_name("gcc-toolset-13-gcc-13.2.1-2.el9") == "gcc-toolset-13-gcc"
    assert extras.srpm_name("gcc-toolset-13-gcc") == "gcc-toolset-13-gcc"
    ctx = _rpm(QEMU_RPM)
    # находка по исходному, по бинарному (Grype) и по SRPM с версией (Trivy) - одна подсказка на весь SRPM
    for pkg in ("qemu-kvm", "qemu-kvm-core", "qemu-kvm-8.2.0-11.el9_4.6"):
        x = extras.suggest(pkg, ctx)
        assert x is not None and x.rule == "qemu" and x.binaries == ["qemu-img", "qemu-kvm", "qemu-kvm-core"], pkg
    cmd = tk.extra_commands(extras.suggest("qemu-kvm-core", ctx))
    assert cmd.splitlines() == ["rpm -q --whatrequires qemu-img qemu-kvm qemu-kvm-core",
                                "systemctl list-units | grep -E 'libvirt|qemu'",
                                "dnf remove qemu-img qemu-kvm qemu-kvm-core"]
    assert "apt" not in cmd
    # libvirt установлен или запущен, идут гости - нужен
    assert extras.suggest("qemu-kvm", _rpm([*QEMU_RPM, ("libvirt-daemon-kvm", "libvirt-10.0.0-6.el9")])) is None
    assert extras.suggest("qemu-kvm", _rpm(QEMU_RPM, services=("virtqemud",))) is None
    assert extras.suggest("qemu-kvm", _rpm(QEMU_RPM, procs=("qemu-kvm",))) is None
    # на RHEL гостевой агент - из того же SRPM qemu-kvm: на ВМ он нужен, подсказки нет
    assert extras.suggest("qemu-kvm", _rpm([*QEMU_RPM, ("qemu-guest-agent", "qemu-kvm-8.2.0-11.el9_4.6")])) is None
    # только qemu-img - не эмулятор
    assert extras.suggest("qemu-kvm", _rpm([("qemu-img", "qemu-kvm-8.2.0-11.el9_4.6")])) is None
    # Fedora: qemu-user при Podman - сборка образов под другие архитектуры
    fedora = ("fedora", "", "41")
    user = [("qemu-user-static-aarch64", "qemu-9.1.1-1.fc41")]
    assert extras.suggest("qemu", _rpm(user, os=fedora)).rule == "qemu"
    assert extras.suggest("qemu", _rpm([*user, ("podman", "podman-5.2.5-1.fc41")], os=fedora)) is None
    assert extras.suggest("qemu", _rpm(user, os=fedora, docker=True)) is None


def test_extras_rpm_firmware_build_legacy():
    mc = [("microcode_ctl", "microcode_ctl-20240531-1.el9"), ("linux-firmware", "linux-firmware-20240716-143.el9"),
          ("linux-firmware-whence", "linux-firmware-20240716-143.el9"),
          ("iwl7260-firmware", "linux-firmware-20240716-143.el9"), ("kernel-core", "kernel-5.14.0-427.13.1.el9_4")]
    vm = extras.suggest("microcode_ctl", _rpm(mc, virt="kvm"))
    assert vm is not None and vm.rule == "vm_firmware" and vm.binaries == ["microcode_ctl"]
    fw = extras.suggest("linux-firmware", _rpm(mc, virt="vmware"))
    assert fw.rule == "vm_firmware" and fw.binaries == ["iwl7260-firmware", "linux-firmware", "linux-firmware-whence"]
    hint = tk.item_hints(tk.PkgItem("microcode_ctl", "4:20240531-1.el9", "", total=1, extra=vm), "ru")[0]
    assert "dnf remove microcode_ctl" in hint["code"] and "kernel-core" in hint["note"] and "dnf" in hint["note"]
    for virt in ("none", "container", "", "aws"):
        assert extras.suggest("microcode_ctl", _rpm(mc, virt=virt)) is None, virt

    binutils = [("binutils", "binutils-2.35.2-43.el9"), ("binutils-gold", "binutils-2.35.2-43.el9")]
    assert extras.suggest("binutils", _rpm(binutils)).rule == "build"
    for builder in ("akmods", "akmod-nvidia", "kmod-nvidia", "dkms", "kernel-devel", "rpm-build"):
        assert extras.suggest("binutils", _rpm([*binutils, (builder, f"{builder}-1.0-1.el9")])) is None, builder
    # kmod - утилиты modprobe, а не сторонний модуль
    assert extras.suggest("binutils", _rpm([*binutils, ("kmod", "kmod-28-9.el9")])).rule == "build"
    # из SRPM gcc стоят libgcc и libstdc++ - не трогаем; gcc-toolset - отдельная сборка
    gcc = [("gcc", "gcc-11.4.1-3.el9"), ("cpp", "gcc-11.4.1-3.el9"), ("libgcc", "gcc-11.4.1-3.el9")]
    assert extras.suggest("gcc", _rpm(gcc)) is None
    ts = [("gcc-toolset-13-gcc", "gcc-toolset-13-gcc-13.2.1-2.el9"),
          ("gcc-toolset-13-gcc-c++", "gcc-toolset-13-gcc-13.2.1-2.el9"),
          ("gcc-toolset-13-libstdc++-devel", "gcc-toolset-13-gcc-13.2.1-2.el9")]
    assert extras.suggest("gcc-toolset-13-gcc", _rpm(ts)).rule == "build"

    # *-devel: только заголовки - да; при akmods (собирает модули ядра) - нет
    devel = [("zlib-devel", "zlib-ng-2.1.6-2.el9"), ("zlib", "zlib-1.2.11-40.el9")]
    dev = extras.suggest("zlib-ng", _rpm(devel))
    assert dev is not None and dev.rule == "dev" and dev.binaries == ["zlib-devel"]
    assert "(-devel)" in tk.item_hints(tk.PkgItem("zlib-ng", "1", "", extra=dev), "ru")[0]["text"]
    assert extras.suggest("zlib-ng", _rpm([*devel, ("akmods", "akmods-0.5.8-1.el9")])) is None
    assert extras.suggest("openssl", _rpm([("openssl-devel", "openssl-3.0.7-27.el9"),
                                           ("openssl-libs", "openssl-3.0.7-27.el9")])) is None

    telnet = [("telnet", "telnet-0.17-85.el9")]
    leg = extras.suggest("telnet", _rpm(telnet))
    assert leg.rule == "legacy_net" and "dnf remove telnet" in tk.extra_commands(leg)
    assert extras.suggest("telnet", _rpm([*telnet, ("telnet-server", "telnet-0.17-85.el9")])) is None
    # busybox на rpm сам не ставится (dracut его не берет): раз стоит - поставили намеренно
    assert extras.suggest("busybox", _rpm([("busybox", "busybox-1.36.1-2.el9")])) is None


def test_extras_rpm_family_and_package_manager():
    telnet = [("telnet", "telnet-0.17-66.el7")]
    # старые выпуски - yum: RHEL/CentOS 7, Amazon Linux 2; Amazon Linux 2023 и Fedora - dnf
    for os, pm in ((("centos", "rhel fedora", "7"), "yum"), (("amzn", "centos rhel fedora", "2"), "yum"),
                   (("amzn", "fedora", "2023"), "dnf"), (("ol", "fedora", "8.10"), "dnf"),
                   (("almalinux", "rhel centos fedora", "9.5"), "dnf"), (("rhel", "fedora", "10.0"), "dnf")):
        x = extras.suggest("telnet", _rpm(telnet, os=os))
        assert x is not None and x.pm == pm, os
        assert tk.extra_commands(x).splitlines()[-1] == f"{pm} remove telnet"
        assert f"{pm} покажет" in tk.item_hints(tk.PkgItem("telnet", "1", "", extra=x), "ru")[0]["note"]
    # SUSE - тоже rpm, но zypper и другие имена пакетов: не поддерживается
    for os in (("sles", "suse", "15.6"), ("opensuse-leap", "suse opensuse", "15.6"), ("", "", "")):
        assert extras.suggest("telnet", _rpm(telnet, os=os)) is None, os


# ---------------------------------------------------------------- Alpine (apk)
ALPINE = ("alpine", "", "3.20.3")
BUSYBOX = [("busybox", "busybox"), ("busybox-binsh", "busybox"), ("ssl_client", "busybox")]


def _apk(pkgs: list[tuple[str, str]], **kw) -> extras.Ctx:
    return _ctx(pkgs, os_type="apk", os=ALPINE, **kw)


def test_extras_alpine_busybox():
    # сам busybox - системный: никогда, при любом окружении
    assert extras.suggest("busybox", _apk(BUSYBOX)) is None
    assert extras.suggest("busybox", _apk([("busybox", "busybox")], virt="none")) is None
    # busybox-extras - отдельная копия с сетевыми программами: частичная подсказка, busybox не трогаем
    full = [*BUSYBOX, ("busybox-extras", "busybox"), ("busybox-extras-openrc", "busybox")]
    x = extras.suggest("busybox", _apk(full))
    assert x is not None and x.rule == "busybox_extras" and x.binaries == ["busybox-extras", "busybox-extras-openrc"]
    assert tk.extra_commands(x).splitlines() == [
        "apk info -r busybox-extras busybox-extras-openrc",
        "rc-status -a | grep -E 'telnetd|ftpd|httpd|tftpd|inetd'",
        "apk del busybox-extras busybox-extras-openrc"]
    hint = tk.item_hints(tk.PkgItem("busybox", "1.36.1-r29", "", total=2, extra=x), "ru")[0]
    assert "busybox системный" in hint["text"] and "apk del" in hint["note"]
    # telnetd или httpd из busybox-extras слушает порт - используется
    assert extras.suggest("busybox", _apk(full, procs=("telnetd",))) is None
    assert extras.suggest("busybox", _apk(full, procs=("httpd",))) is None


def test_extras_alpine_rules():
    qemu = [("qemu-system-x86_64", "qemu"), ("qemu-img", "qemu"), ("qemu", "qemu")]
    x = extras.suggest("qemu", _apk(qemu))
    assert x is not None and x.rule == "qemu" and "apk del qemu qemu-img qemu-system-x86_64" in tk.extra_commands(x)
    assert "rc-status -a | grep -E 'libvirt|qemu'" in tk.extra_commands(x)
    assert extras.suggest("qemu", _apk([*qemu, ("libvirt-daemon", "libvirt")])) is None
    assert extras.suggest("qemu", _apk([*qemu, ("qemu-guest-agent", "qemu")])) is None
    # qemu-<арх> (user mode) при Docker - binfmt для buildx
    assert extras.suggest("qemu", _apk([("qemu-aarch64", "qemu")], docker=True)) is None
    assert extras.suggest("qemu", _apk([("qemu-aarch64", "qemu")])).rule == "qemu"
    # Alpine на systemd: службы видны - проверка через systemctl
    assert "systemctl list-units" in tk.extra_commands(extras.suggest("qemu", _apk(qemu, services=("sshd",))))

    # инструменты сборки: build-base удаляется вместе с ними; gcc вместе с libgcc - нет
    binutils = [("binutils", "binutils"), ("binutils-doc", "binutils"), ("build-base", "build-base")]
    b = extras.suggest("binutils", _apk(binutils))
    assert b.rule == "build" and b.also == ["build-base"]
    assert tk.extra_commands(b).splitlines()[-1] == "apk del build-base binutils binutils-doc"
    assert extras.suggest("binutils", _apk([*binutils, ("akms", "akms")])) is None
    assert extras.suggest("binutils", _apk([*binutils, ("linux-lts-dev", "linux-lts")])) is None
    assert extras.suggest("gcc", _apk([("gcc", "gcc"), ("libgcc", "gcc"), ("libstdc++", "gcc")])) is None
    assert extras.suggest("make", _apk([("make", "make")])).rule == "build"
    assert extras.suggest("zlib", _apk([("zlib-dev", "zlib")])).rule == "dev"
    assert extras.suggest("zlib", _apk([("zlib-dev", "zlib"), ("build-base", "build-base")])) is None
    assert extras.suggest("zlib", _apk([("zlib-dev", "zlib"), ("zlib", "zlib")])) is None

    # прошивки на ВМ: при ядре linux-virt - удалить; при linux-lts - только со сменой ядра на linux-virt
    fw = [("linux-firmware-intel", "linux-firmware"), ("amd-ucode", "linux-firmware")]
    v = extras.suggest("linux-firmware", _apk([*fw, ("linux-virt", "linux-virt")]))
    assert v.rule == "vm_firmware" and "apk del amd-ucode linux-firmware-intel" in tk.extra_commands(v)
    m = extras.suggest("linux-firmware", _apk([*fw, ("linux-lts", "linux-lts")]))
    assert m.rule == "vm_firmware_meta" and m.meta == ["linux-lts"] and "apk del" not in tk.extra_commands(m)
    assert "linux-virt " in tk.item_hints(tk.PkgItem("linux-firmware", "1", "", extra=m), "ru")[0]["text"]
    assert extras.suggest("linux-firmware", _apk([*fw, ("linux-virt", "linux-virt")], virt="none")) is None
    assert extras.suggest("linux-firmware", _apk([("linux-firmware-none", "linux-firmware")])) is None
    assert extras.suggest("inetutils", _apk([("inetutils-telnet", "inetutils")])).rule == "legacy_net"
    # не Alpine (Wolfi и пр.) - нет
    assert extras.suggest("make", _ctx([("make", "make")], os_type="apk", os=("wolfi", "", "20230201"))) is None


async def test_nofix_rpm_hint_by_binary_name(app, admin, factory):
    """Grype пишет находки rpm по бинарному имени: подсказка - по всему SRPM, команды dnf."""
    a = await make_asset(admin, "host", "192.0.2.84", "srv-84")
    async with factory() as db:
        snap = HostSnapshot(asset_id=a["id"], mode="agent", collected_at=utcnow(), hostname="srv-84",
                            os_id="rocky", os_version="9.4", package_count=3, report={
                                "host": {"virtualization": "kvm",
                                         "os": {"id": "rocky", "id_like": "rhel centos fedora", "version_id": "9.4"}},
                                "services": ["sshd.service"], "listening": []})
        db.add(snap)
        await db.flush()
        db.add_all([HostPackage(asset_id=a["id"], snapshot_id=snap.id, origin="os", type="rpm", name=n,
                                version="8.2.0-11.el9_4.6", source=s) for n, s in QEMU_RPM])
        db.add(HardeningResult(asset_id=a["id"], snapshot_id=snap.id, kind="host", version=HVERSION, checks=[]))
        f = _f(a["id"], 1, rule="CVE-2099-8501", package="qemu-kvm-core", priority="P4", state="affected")
        f.location = "rpm:qemu-kvm-core@8.2.0-11.el9_4.6"
        db.add(f)
        await db.commit()
    w = (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["waiting"]
    hint = w["items"][0]["hints"][0]
    assert hint["rule"] == "qemu" and "dnf remove qemu-img qemu-kvm qemu-kvm-core" in hint["code"]
    assert hint["code"].startswith("rpm -q --whatrequires") and "dnf shows" in hint["note"]


# ---------------------------------------------------------------- задачи, счетчики, сроки
def _f(asset_id: int, n: int, *, rule: str, package: str, priority: str, fix: str = "", state: str = "",
       exposed: bool = False, due: dt.datetime | None = None, source: str = "pkg") -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"nofix-{asset_id}-{n}", source=source, rule_id=rule,
                   title=f"{rule} in {package}", severity="high", priority=priority, status="open",
                   location=f"deb:{package}", package=package, package_version="1.0-1", fix_version=fix,
                   fix_state=state if not fix else "", exposed=exposed, due_at=due, cves=[rule])


async def _seed(factory, asset_id: int) -> None:
    now = utcnow()
    async with factory() as db:
        snap = HostSnapshot(asset_id=asset_id, mode="agent", collected_at=now, hostname="srv-80",
                            os_id="ubuntu", os_version="24.04", package_count=4, report={
                                "host": {"virtualization": "kvm"}, "services": ["ssh.service"],
                                "listening": [{"address": "0.0.0.0", "port": 22, "proto": "tcp",  # noqa: S104
                                               "process": "sshd"}]})
        db.add(snap)
        await db.flush()
        db.add_all([
            HostPackage(asset_id=asset_id, snapshot_id=snap.id, origin="os", type="deb", name=n, version="1.0-1",
                        source=s)
            for n, s in (("qemu-system-x86", "qemu"), ("amd64-microcode", "amd64-microcode"),
                         ("busybox-static", "busybox"), ("initramfs-tools", "initramfs-tools"),
                         ("openssh-server", "openssh"), ("libssl3", "openssl"))])
        # оценка уже посчитана по этому снимку: отчет не пересчитывает ее из синтетического отчета
        db.add(HardeningResult(asset_id=asset_id, snapshot_id=snap.id, kind="host", version=HVERSION, checks=[]))
        db.add(Vuln(id="CVE-2099-8101", title="openssh", kev=True, severity="critical"))
        db.add_all([
            # без исправления, не опасно: P4, срока нет
            _f(asset_id, 1, rule="CVE-2099-8001", package="qemu", priority="P4", state="affected"),
            _f(asset_id, 2, rule="CVE-2099-8002", package="qemu", priority="P4", state="affected"),
            _f(asset_id, 3, rule="CVE-2099-8003", package="amd64-microcode", priority="P4", state="affected"),
            _f(asset_id, 4, rule="CVE-2099-8004", package="busybox", priority="P4", state="wont_fix"),
            _f(asset_id, 5, rule="CVE-2099-8005", package="rsync", priority="P4", state="deferred"),
            _f(asset_id, 6, rule="CVE-2099-8006", package="unbound", priority="P4", state="eol", exposed=True),
            # без исправления, но KEV при открытой службе: задача «ограничьте доступ»
            _f(asset_id, 7, rule="CVE-2099-8101", package="openssh", priority="P1", state="affected", exposed=True,
               due=now + dt.timedelta(hours=48)),
            # с исправлением - обычная задача обновления
            _f(asset_id, 8, rule="CVE-2099-8201", package="openssl", priority="P3", fix="3.0.13-0ubuntu3.5",
               due=now + dt.timedelta(days=30)),
        ])
        await db.commit()


async def test_nofix_is_not_a_task(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.80", "srv-80")
    await _seed(factory, a["id"])
    body = (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})).json()
    by_key = {t["key"]: t for t in body["tasks"]}
    assert set(by_key) == {"pkg:mitigate", "pkg:os"}
    mit = by_key["pkg:mitigate"]
    assert mit["title"] == "Исправления нет: ограничьте доступ к openssh" and mit["priority"] == "P1"
    assert "KEV" in mit["why"] and "127.0.0.1" in mit["fix"] and mit["code"] == "" and mit["due_at"]
    # счетчики: срочное - только опасное без исправления, P4 без исправления не считается и срока не дает
    s = body["stats"]
    assert s["urgent"] == 1 and s["important"] == 0 and s["packages_p1"] == 0

    w = body["waiting"]
    assert w["title"] == "Ждем исправления от вендора · 6 CVE в 5 пакетах"
    assert w["note"] == "исправлений пока нет; уведомим, когда выйдут"
    assert w["count"] == 6 and len(w["finding_ids"]) == 6
    items = {i["package"]: i for i in w["items"]}
    assert {p: i["section"] for p, i in items.items()} == {
        "qemu": "waiting", "amd64-microcode": "waiting", "busybox": "vendor", "rsync": "vendor", "unbound": "eol"}
    # лишнее: qemu без libvirt, микрокод на ВМ; busybox при initramfs-tools - нет; открытая служба - да
    assert [h["rule"] for h in items["qemu"]["hints"]] == ["qemu"]
    assert "apt purge qemu-system-x86" in items["qemu"]["hints"][0]["code"]
    assert [h["rule"] for h in items["amd64-microcode"]["hints"]] == ["vm_firmware"]
    assert items["busybox"]["hints"] == [] and items["rsync"]["hints"] == []
    assert [h["kind"] for h in items["unbound"]["hints"]] == ["exposed"]
    assert w["items"][0]["package"] == "unbound"  # что можно сделать сейчас - первым

    # первая страница отчета: срочных 1, важных 0; срок есть только у задач, SLA по ним
    async with factory() as db:
        assets = [await db.get(Asset, a["id"])]
        summ = await reports.scope_summary(db, assets, utcnow(), False, scores={}, addrs={})
    assert summ.totals["urgent"] == 1 and summ.totals["important"] == 0 and summ.totals["with_due"] == 2
    assert {g.key for g in summ.groups} == {"pkg:mitigate", "pkg:os"}
    assert [g.cves for g in summ.waiting] == [6] and [t.lead.key for t in summ.tasks] == ["pkg:mitigate", "pkg:os"]

    en = (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()
    assert en["waiting"]["title"].startswith("Waiting for a vendor fix")
    assert next(t for t in en["tasks"] if t["key"] == "pkg:mitigate")["title"] == "No fix: limit access to openssh"

    # принять риск можно и по блоку: тот же ключ группы
    r = await admin.post(f"/api/assets/{a['id']}/tasks/status", json={
        "key": w["key"], "finding_ids": w["finding_ids"], "status": "accepted", "note": "wait for vendor"})
    assert r.status_code == 200 and r.json()["changed"] == 6
    assert (await admin.get(f"/api/assets/{a['id']}/tasks")).json()["waiting"] is None


async def test_nofix_in_reports(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.81", "srv-81")
    await _seed(factory, a["id"])
    html = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Ждем исправления от вендора · 6 CVE в 5 пакетах" in html
    assert "Поставщик не будет исправлять" in html and "Выпуск ОС больше не поддерживается" in html
    assert "Исправления нет: ограничьте доступ к openssh" in html and "apt purge qemu-system-x86" in html
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert "### Нельзя обновить: смягчения" in md and "`qemu`" in md and "Можно удалить" in md
    assert "Исправления нет: ограничьте доступ к openssh" in md
    r = await admin.get(f"/api/exports/findings?format=csv&scope=asset&id={a['id']}&kind=packages")
    rows = list(csv.DictReader(io.StringIO(r.text.lstrip("﻿"))))
    states = {x["package"]: x["fix_state"] for x in rows}
    assert states["busybox"] == "wont_fix" and states["unbound"] == "eol" and states["openssl"] == ""
    assert all(x["due_at"] == "" for x in rows if x["fix_state"] and x["package"] != "openssh")


# ---------------------------------------------------------------- «Вышло исправление»
async def test_fix_available_alert_once(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.82", "srv-82")
    item = {"source": "pkg", "rule_id": "CVE-2099-8301", "title": "CVE-2099-8301 in rsync", "severity": "high",
            "location": "deb:rsync", "package": "rsync", "package_version": "3.2.7-1", "priority": "P4",
            "fix_state": "affected", "cves": ["CVE-2099-8301"]}
    item2 = {**item, "rule_id": "CVE-2099-8302", "title": "CVE-2099-8302 in rsync", "cves": ["CVE-2099-8302"]}
    async with factory() as db:
        job = Job(asset_id=a["id"], kind="collect", profile="passive", status="succeeded")
        db.add(job)
        await db.flush()
        await findings.ingest(db, job, [item, item2], ["pkg"], sources=["pkg"])
        await db.commit()
        rows = (await db.scalars(select(Finding).where(Finding.asset_id == a["id"]))).all()
        assert all(f.due_at is None and f.fix_seen_at is None for f in rows)
        # месяц спустя вышло исправление: срок - от его выхода, а не от первого обнаружения
        old = utcnow() - dt.timedelta(days=60)
        for f in rows:
            f.first_seen_at = old
        await db.commit()
        fixed = [{**x, "fix_version": "3.2.7-1ubuntu0.1", "fix_state": "", "priority": "P3"} for x in (item, item2)]
        await findings.ingest(db, job, fixed, ["pkg"], sources=["pkg"])
        await db.commit()
        for f in (await db.scalars(select(Finding).where(Finding.asset_id == a["id"]))).all():
            await db.refresh(f)
            assert f.fix_seen_at is not None and f.due_at - f.fix_seen_at == dt.timedelta(days=30)
            assert f.due_at > utcnow()
        # движки мигнули: исправление пропало и вернулось - второго события нет, срок не сдвинулся
        await findings.ingest(db, job, [item, item2], ["pkg"], sources=["pkg"])
        await findings.ingest(db, job, fixed, ["pkg"], sources=["pkg"])
        await db.commit()
        got = (await db.scalars(select(Alert).where(Alert.kind == "fix_available"))).all()
    assert len(got) == 1
    al = got[0]
    assert al.asset_id == a["id"] and al.severity == "medium" and not al.muted
    assert al.text_ru == "srv-82: вышло исправление: rsync - 2 CVE, обновите до 3.2.7-1ubuntu0.1"
    assert al.text_en == "srv-82: Fix available: rsync - 2 CVEs, update to 3.2.7-1ubuntu0.1"
    assert al.link == f"#/assets/{a['id']}/tasks" and al.details["count"] == 2
    # теперь это обычная задача обновления
    body = (await admin.get(f"/api/assets/{a['id']}/tasks")).json()
    assert [t["key"] for t in body["tasks"]] == ["pkg:os"] and body["waiting"] is None


async def test_fix_available_respects_threshold(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.83", "srv-83")
    r = await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause", "reason": "maintenance window"})
    assert r.status_code == 200, r.text
    item = {"source": "pkg", "rule_id": "CVE-2099-8401", "title": "x", "severity": "high", "location": "deb:zlib",
            "package": "zlib", "priority": "P4", "cves": ["CVE-2099-8401"]}
    async with factory() as db:
        job = Job(asset_id=a["id"], kind="collect", profile="passive", status="succeeded")
        db.add(job)
        await db.flush()
        await findings.ingest(db, job, [item], ["pkg"], sources=["pkg"])
        await findings.ingest(db, job, [{**item, "fix_version": "1:1.3.1", "priority": "P2"}], ["pkg"],
                              sources=["pkg"])
        await db.commit()
        al = (await db.scalars(select(Alert).where(Alert.kind == "fix_available"))).one()
    # объект на паузе: в ленте есть, в каналы не уходит; P2 - высокая важность
    assert al.muted and al.severity == "high"
