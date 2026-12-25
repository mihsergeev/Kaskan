"""Имена пакетов и экосистемы OSV для пакетов сервера."""

import re


def normalize_name(ecosystem: str, name: str) -> str:
    """Имя пакета в том виде, в каком его ищем в osv_affected."""
    base = ecosystem.split(":", 1)[0]
    if base == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


# Дистрибутивы, которые знает os_ecosystems: их экосистемы OSV разбиты по выпускам
OS_BASES = ("Ubuntu", "Debian", "Alpine")


def os_ecosystems(os_id: str, version_id: str) -> list[str]:
    """Экосистемы OSV пакетов ОС: Ubuntu:24.04:LTS, Debian:12, Alpine:v3.20."""
    os_id = os_id.lower()
    if os_id == "ubuntu" and version_id:
        return [f"Ubuntu:{version_id}:LTS", f"Ubuntu:{version_id}"]
    if os_id == "debian" and version_id:
        return [f"Debian:{version_id.split('.')[0]}"]
    if os_id == "alpine" and version_id:
        parts = version_id.split(".")
        return [f"Alpine:v{parts[0]}.{parts[1]}"] if len(parts) > 1 else []
    return []


# версия и выпуск в имени SRPM: qemu-kvm-8.2.0-11.el9_4.6 -> qemu-kvm
_RPM_NVR = re.compile(r"^(.+)-([^-]*\d[^-]*)-(\d[^-]*)$")


def srpm_name(source: str) -> str:
    """Имя исходного пакета rpm без версии: qemu-kvm-8.2.0-11.el9_4.6(.src.rpm) -> qemu-kvm. Агент пишет в
    source пакета rpm имя SRPM с версией (SOURCERPM), Trivy и Grype - имя без нее."""
    s = source.removesuffix(".src.rpm")
    m = _RPM_NVR.match(s)
    return m.group(1) if m else s


# Тип пакета Syft -> экосистема OSV
LANG_ECOSYSTEMS = {"python": "PyPI", "npm": "npm", "go-module": "Go"}
OS_TYPES = ("deb", "apk")


# Версия Go-тулчейна (стандартной библиотеки): Syft пишет «go1.23.1», Grype и Trivy в своих
# находках - то «1.23.1», то «v1.23.1». Без одного вида место находки разное, и одна CVE
# заводилась два-три раза (отпечаток - по месту).
_GO_TOOLCHAIN = re.compile(r"^(?:go|v)?(\d[0-9A-Za-z.+-]*)$")
GO_STDLIB_KEY = "go-module:stdlib"


def lang_key_version(ptype: str, name: str, version: str) -> str:
    """Версия для места находки пакета языка: у Go stdlib - как в SBOM («go1.23.1»), у остальных как есть."""
    if ptype == "go-module" and name == "stdlib":
        m = _GO_TOOLCHAIN.match(version or "")
        if m:
            return "go" + m.group(1)
    return version


def canonical_pkg_key(key: str) -> str:
    """Место находки (go-module:stdlib@1.23.1, у образа - после «|») с версией Go stdlib в виде SBOM."""
    head, sep, tail = key.rpartition("|")
    name, at, version = tail.rpartition("@")
    if at and name == GO_STDLIB_KEY:
        return f"{head}{sep}{name}@{lang_key_version('go-module', 'stdlib', version)}"
    return key


def lang_version(ptype: str, version: str) -> str:
    if ptype == "go-module":
        # OSV Go хранит версии без "v"; у стандартной библиотеки - "go1.22.1"
        v = version.removeprefix("go")
        return v.removeprefix("v")
    return version


_UBUNTU_RELEASE = re.compile(r"^Ubuntu:\d+\.\d+(:LTS)?$")


def wanted_ecosystem(ecosystem: str) -> bool:
    """Храним только то, что сопоставление спрашивает: варианты Ubuntu Pro, FIPS,
    Realtime и BlueField - отдельные подписки, их пакеты другие."""
    if ecosystem.startswith("Ubuntu"):
        return bool(_UBUNTU_RELEASE.match(ecosystem))
    return True
