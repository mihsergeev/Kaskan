"""Отчет коллектора: проверка, сохранение снимка и пакетов, находки.

Отчет приходит с сервера и считается недоверенным вводом: размер сжатого и
распакованного тела ограничен, каждое поле обрезается по длине, списки - по
числу элементов, лишние поля отбрасываются.
"""

import asyncio
import gzip
import json
import re
import weakref
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import delete, insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from app import alerts, findings, provenance
from app.collector import checks
from app.hardening import service as hardening_service
from app.hardening.score import summarize
from app.models import Asset, HostConnection, HostPackage, HostSnapshot, ImageSbom, Job
from app.sessions import utcnow

# Пределы тела отчета. Разобранный json.loads документ занимает в памяти ~4.7 размера JSON (замер на
# SBOM CycloneDX от Syft), а бэкенд - один процесс с пределом памяти 1 ГБ: 64 МБ JSON - это ~300 МБ
# объектов на время разбора. Настоящий отчет заметно меньше: SBOM сервера на 5 тыс. компонентов -
# ~3 МБ, за сбор агент строит SBOM не больше 15 образов. JSON жмется gzip в разы, поэтому сжатого
# хватает половины распакованного предела.
MAX_COMPRESSED = 32 * 1024 * 1024
MAX_RAW = 64 * 1024 * 1024
MAX_SBOM_PACKAGES = 20000
KEEP_SNAPSHOTS = 10
KEEP_SBOMS = 3
# Образы, SBOM которых агент не пересобирает: свежие (не старше недели - раз в неделю SBOM
# все-таки пересобирается, вдруг Syft научился находить больше) SBOM этого объекта. Список
# ограничен: старый агент (до known_images) не читает ответ на опрос больше 4 КБ, а 40 ID
# по 71 символу с кавычками и запятыми - около 3 КБ.
IMAGE_SBOM_FRESH = timedelta(days=7)
MAX_KNOWN_IMAGES = 40
# Образов в отчете: агент, который сказал при опросе max_images, получает в ответ этот предел и
# known_images до него же (старому агенту - 15 образов и 40 ID, как раньше). SBOM за сбор агент
# строит не больше чем у 15 образов, остальные идут из кэша (sbom_cached) или ждут следующего сбора:
# на сервере Kubernetes с сотней образов кэш копится за несколько сборов.
MAX_IMAGES = 100
LEGACY_MAX_IMAGES = 15
# Образы одного сбора стареют одновременно: чтобы недельная пересборка не стала тем же тяжелым
# сбором, за раз пересобираются не больше IMAGE_SBOM_REBUILDS устаревших (самые старые), а
# остальные ждут следующего сбора. Старше IMAGE_SBOM_MAX_AGE SBOM пересобирается всегда.
IMAGE_SBOM_REBUILDS = 3
IMAGE_SBOM_MAX_AGE = timedelta(days=14)
IMAGE_ID_RE = re.compile(r"sha256:[0-9a-f]{64}")


class ReportError(ValueError):
    pass


# Тяжелые разборы недоверенных документов (отчет сервера, снимок кластера, SBOM из CI): по одному
# одновременно на процесс, разбор и сжатие - в пуле потоков. Семафор держится, пока живут разобранные
# объекты (до конца записи), иначе несколько больших отчетов разом выйдут за предел памяти.
HEAVY_PARALLEL = 1
_heavy: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = weakref.WeakKeyDictionary()


def heavy() -> asyncio.Semaphore:
    """Семафор тяжелых разборов этого цикла событий (в тестах циклы разные)."""
    loop = asyncio.get_running_loop()
    sem = _heavy.get(loop)
    if sem is None:
        sem = _heavy[loop] = asyncio.Semaphore(HEAVY_PARALLEL)
    return sem


# PostgreSQL не принимает в JSONB и тексте нулевой символ (22P05, 22021), а одиночный суррогат из
# экранирования \ud800 не кодируется в UTF-8 драйвером: такие строки из недоверенного JSON чистятся
_BAD_TEXT = re.compile("[\x00\ud800-\udfff]")


def clean_text(value: str) -> str:
    """Строка, которую примет база: без нулевого символа, одиночные суррогаты - U+FFFD."""
    if not _BAD_TEXT.search(value):
        return value
    return _BAD_TEXT.sub(lambda m: "" if m.group() == "\x00" else "\ufffd", value)


def _clip(n: int):
    def f(v: Any) -> str:
        if v is None:
            return ""
        return clean_text(str(v)[:n])

    return BeforeValidator(f)


def S(n: int):  # noqa: N802 - короткое имя для типа «строка до n символов»
    return Annotated[str, _clip(n)]


def _head(n: int):
    """Список не длиннее n: лишнее отбрасывается; не список - пустой."""
    def f(v: Any) -> list:
        return list(v[:n]) if isinstance(v, list) else []

    return f


class _M(BaseModel):
    model_config = ConfigDict(extra="ignore")

    @model_validator(mode="before")
    @classmethod
    def _drop_nulls(cls, data: Any) -> Any:
        # Go кодирует пустые срезы и карты как null: берем значение по умолчанию
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if v is not None}
        return data


class OSIn(_M):
    id: S(64) = ""
    id_like: S(200) = ""
    version_id: S(64) = ""
    version_codename: S(64) = ""
    name: S(200) = ""
    pretty_name: S(200) = ""


class KernelIn(_M):
    release: S(128) = ""
    version: S(255) = ""
    installed: list[S(128)] = Field(default_factory=list, max_length=50)
    livepatch: bool = False


class CPUIn(_M):
    model: S(200) = ""
    cores: int = 0
    microcode: S(32) = ""


class MountIn(_M):
    path: S(200) = ""
    fstype: S(32) = ""
    options: S(300) = ""


class HostIn(_M):
    hostname: S(255) = ""
    machine_id: S(64) = ""
    os: OSIn = Field(default_factory=OSIn)
    kernel: KernelIn = Field(default_factory=KernelIn)
    arch: S(32) = ""
    uptime_s: int = 0
    virtualization: S(32) = ""
    cpu: CPUIn = Field(default_factory=CPUIn)
    cpu_vulnerabilities: dict[S(64), S(200)] = Field(default_factory=dict, max_length=64)
    reboot_required: bool = False
    reboot_packages: list[S(200)] = Field(default_factory=list, max_length=50)
    apparmor: S(16) = ""
    selinux: S(16) = ""
    sysctl: dict[S(80), S(100)] = Field(default_factory=dict, max_length=64)
    mounts: list[MountIn] = Field(default_factory=list, max_length=20)
    memory_total_mb: int = 0
    timezone: S(64) = ""
    auto_updates: S(32) = ""
    package_managers: list[S(16)] = Field(default_factory=list, max_length=10)
    # узел Kubernetes: k0s, k3s, rke2, microk8s, kubeadm, kubelet; пусто - нет
    kubernetes: S(16) = ""
    # адреса интерфейсов (новые агенты; у старых поля нет): есть ли у сервера свой публичный адрес или он за NAT
    # (app/exposure.py). Лишние адреса отбрасываются, а не отклоняют отчет
    addresses: Annotated[list[S(64)], BeforeValidator(_head(32))] = Field(default_factory=list)


class PackageIn(_M):
    name: S(200) = Field(min_length=1)
    version: S(200) = ""
    arch: S(32) = ""
    type: S(16) = ""
    source: S(200) = ""
    source_version: S(200) = ""


class ListenerIn(_M):
    proto: S(8) = ""
    address: S(64) = ""
    port: int = Field(ge=0, le=65535)
    pid: int = 0
    process: S(64) = ""
    user: S(64) = ""


class SSHIn(_M):
    present: bool = False
    version: S(100) = ""
    config: dict[S(64), S(1000)] = Field(default_factory=dict, max_length=80)
    error: S(300) = ""


class AccountIn(_M):
    name: S(64) = ""
    uid: int = 0
    shell: S(128) = ""
    login: bool = False
    password: S(16) = ""


class SudoRuleIn(_M):
    file: S(200) = ""
    rule: S(300) = ""


class KeyIn(_M):
    user: S(64) = ""
    file: S(200) = ""
    type: S(64) = ""
    fingerprint: S(64) = ""
    comment: S(100) = ""
    options: list[S(40)] = Field(default_factory=list, max_length=20)


class UsersIn(_M):
    accounts: list[AccountIn] = Field(default_factory=list, max_length=5000)
    uid0: list[S(64)] = Field(default_factory=list, max_length=100)
    empty_password: list[S(64)] = Field(default_factory=list, max_length=1000)
    sudo_nopasswd: list[SudoRuleIn] = Field(default_factory=list, max_length=500)
    privileged_groups: dict[S(32), list[S(64)]] = Field(default_factory=dict, max_length=20)
    authorized_keys: list[KeyIn] = Field(default_factory=list, max_length=2000)


class PortAccessIn(_M):
    """Доступность слушающего порта по правилам фаервола (collector/firewall.go)."""

    proto: S(8) = ""
    port: int = Field(ge=0, le=65535)
    address: S(64) = ""
    access: S(16) = ""
    v4: S(16) = ""
    v6: S(16) = ""
    allow: list[S(64)] = Field(default_factory=list, max_length=32)
    allow_more: int = Field(default=0, ge=0)
    ifaces: list[S(32)] = Field(default_factory=list, max_length=8)
    via: S(8) = ""
    reason: S(120) = ""


class FirewallChainIn(_M):
    """Базовая цепочка hook input (collector/fwinput.go)."""

    source: S(16) = ""  # nftables | iptables-nft | iptables-legacy
    family: S(8) = ""  # ip | ip6 | inet
    table: S(64) = ""
    chain: S(64) = ""
    policy: S(16) = ""
    rules: int = Field(default=0, ge=0)
    sets: int = Field(default=0, ge=0)  # правил с белыми списками (ipset, множества nft)
    v4: S(16) = ""  # drop_policy | drop_rule | accept | unknown, "" - не для этого семейства
    v6: S(16) = ""


class FirewallInputIn(_M):
    """Фильтруют ли входящие все цепочки hook input: filtered | open | unknown | none."""

    v4: S(16) = ""
    v6: S(16) = ""
    chains: list[FirewallChainIn] = Field(default_factory=list, max_length=16)
    errors: list[S(200)] = Field(default_factory=list, max_length=8)


class FirewallIn(_M):
    active: bool = False
    backend: S(16) = ""
    input_policy: S(16) = ""
    rules: int = 0
    ufw: S(16) = ""
    firewalld: S(32) = ""
    # None - агент не считал итог по портам (старый агент)
    ports: list[PortAccessIn] | None = Field(default=None, max_length=512)
    ports_note: S(32) = ""
    # None - старый агент: оценка по active, backend, input_policy, rules
    input: FirewallInputIn | None = None


# начало ошибки SBOM образа, отложенного агентом (errSBOMQueued в collector/docker.go)
SBOM_QUEUED_PREFIX = "queued:"


def mark_sbom_queued(doc: dict | None) -> dict | None:
    """Отчет снимка с stats.queued у отложенных образов - и для снимков, принятых до поля queued.

    Исходный dict не меняется: это значение из БД."""
    images = ((doc or {}).get("docker") or {}).get("images")
    if not isinstance(images, list):
        return doc
    out, changed = [], False
    for img in images:
        st = img.get("stats") if isinstance(img, dict) else None
        if (isinstance(st, dict) and not st.get("queued") and isinstance(st.get("error"), str)
                and st["error"].startswith(SBOM_QUEUED_PREFIX)):
            img = {**img, "stats": {**st, "queued": True}}
            changed = True
        out.append(img)
    if not changed:
        return doc
    return {**doc, "docker": {**doc["docker"], "images": out}}


class SBOMStatsIn(_M):
    format: S(32) = ""
    # пишется в колонки integer (host_snapshots.sbom_components, image_sboms.components): больше 2^31 - отказ
    # отчета с причиной, а не DataError базы и ответ 404
    components: int = Field(default=0, ge=0, le=2**31 - 1)
    by_type: dict[S(32), int] = Field(default_factory=dict, max_length=64)
    duration_ms: int = 0
    error: S(300) = ""
    # каталоги, которые агент пропустил сверх бюджета файлов: «/data: 267020»
    skipped: list[S(200)] = Field(default_factory=list, max_length=20)
    # SBOM образа отложен агентом до следующих сборов (предел за сбор): не сбой, error - пояснение
    queued: bool = False

    @model_validator(mode="after")
    def _queued_from_error(self) -> "SBOMStatsIn":
        # старый агент (до поля queued) присылает только текст ошибки
        if self.error.startswith(SBOM_QUEUED_PREFIX):
            self.queued = True
        return self


class DaemonIn(_M):
    storage_driver: S(64) = ""
    cgroup_version: S(8) = ""
    security_options: list[S(100)] = Field(default_factory=list, max_length=20)
    live_restore: bool = False
    rootless: bool = False
    userns_remap: bool = False
    insecure_registries: list[S(200)] = Field(default_factory=list, max_length=50)
    tcp_hosts: list[S(200)] = Field(default_factory=list, max_length=20)
    tls_verify: bool = False
    iptables: bool = True
    no_new_privileges: bool = False
    icc: bool = True
    swarm: S(32) = ""
    log_driver: S(32) = ""


class ContainerMountIn(_M):
    type: S(16) = ""
    source: S(300) = ""
    destination: S(300) = ""
    rw: bool = False


class ContainerPortIn(_M):
    host_ip: S(64) = ""
    host_port: int = Field(default=0, ge=0, le=65535)
    container_port: int = Field(default=0, ge=0, le=65535)
    proto: S(8) = ""


class ContainerNetworkIn(_M):
    name: S(64) = ""
    internal: bool = False  # агент отмечает только у прокси сокета


class SocketProxyIn(_M):
    """Фильтр прокси сокета Docker: только у образов известных прокси (collector/socket_proxy.go)."""

    kind: S(16) = ""
    args: list[S(320)] = Field(default_factory=list, max_length=40)  # флаги wollomatic: name=value
    env: list[S(320)] = Field(default_factory=list, max_length=40)  # переключатели прокси: NAME=VALUE


class ContainerIn(_M):
    id: S(12) = ""
    name: S(128) = ""
    image: S(255) = ""
    image_id: S(80) = ""
    state: S(16) = ""
    privileged: bool = False
    cap_add: list[S(32)] = Field(default_factory=list, max_length=50)
    cap_drop: list[S(32)] = Field(default_factory=list, max_length=50)
    network_mode: S(64) = ""
    pid_mode: S(64) = ""
    ipc_mode: S(64) = ""
    userns_mode: S(64) = ""
    user: S(64) = ""
    readonly_rootfs: bool = False
    security_opt: list[S(100)] = Field(default_factory=list, max_length=20)
    devices: list[S(100)] = Field(default_factory=list, max_length=50)
    mounts: list[ContainerMountIn] = Field(default_factory=list, max_length=50)
    ports: list[ContainerPortIn] = Field(default_factory=list, max_length=100)
    restart: S(32) = ""
    compose_project: S(64) = ""
    memory_limit: int = Field(default=0, ge=0)
    pids_limit: int = Field(default=0, ge=0)
    cpu_limited: bool = False
    healthcheck: bool = False
    networks: list[ContainerNetworkIn] = Field(default_factory=list, max_length=20)
    # None - старый агент (до socket_proxy) или не прокси сокета
    socket_proxy: SocketProxyIn | None = None


class ImageIn(_M):
    image_id: S(80) = ""
    image: S(255) = ""
    containers: list[S(128)] = Field(default_factory=list, max_length=50)
    stats: SBOMStatsIn | None = None
    # агент не строил SBOM: панель назвала образ в known_images, берем прежний SBOM
    sbom_cached: bool = False
    # откуда образ: containerd - контейнер Kubernetes (containers - namespace/pod/container), пусто - Docker
    runtime: S(16) = ""


class DockerIn(_M):
    present: bool = False
    version: S(64) = ""
    daemon: DaemonIn | None = None
    containers: list[ContainerIn] = Field(default_factory=list, max_length=300)
    images: list[ImageIn] = Field(default_factory=list, max_length=MAX_IMAGES)


class FileStatIn(_M):
    path: S(100) = ""
    exists: bool = False
    mode: S(6) = ""
    uid: int = -1
    gid: int = -1
    group: S(32) = ""
    dir: bool = False


class HardeningIn(_M):
    files: list[FileStatIn] = Field(default_factory=list, max_length=50)
    login_defs: dict[S(32), S(64)] = Field(default_factory=dict, max_length=20)
    useradd_inactive: S(16) = ""
    pwquality: dict[S(32), S(64)] = Field(default_factory=dict, max_length=20)
    pam_pwquality: bool = False
    pam_faillock: bool = False
    disabled_modules: list[S(32)] = Field(default_factory=list, max_length=30)
    loaded_modules: list[S(32)] = Field(default_factory=list, max_length=30)
    audit_rules: int = Field(default=0, ge=0)
    core_hard_zero: bool = False
    coredump_storage: S(32) = ""
    tmout: int = Field(default=0, ge=0)
    sudo_use_pty: bool = False
    sudo_logfile: bool = False
    grub_password: S(8) = ""
    issue_os_info: bool = False
    cron_allow: bool = False
    at_allow: bool = False


class FileOwnersIn(_M):
    """Владельцы файлов из SBOM (collector/owners.go): путь пакета языка -> deb-пакет.

    checked - агент сверил пути SBOM с /var/lib/dpkg/info/*.list (путь без владельца - не из deb).
    Нет блока или checked = false - снимок старого агента или чтение не удалось: решения Ubuntu
    по таким копиям не принимаются (app/match/ubuntu.py)."""

    checked: bool = False
    paths: int = Field(default=0, ge=0)
    owners: dict[S(500), S(200)] = Field(default_factory=dict, max_length=MAX_SBOM_PACKAGES)
    error: S(300) = ""


class ChangedFileIn(_M):
    path: S(500) = ""
    md5: S(40) = ""


class PkgIntegrityIn(_M):
    """Сверка файлов одного deb-пакета с его md5sums: ok | changed | no_md5sums | unchecked."""

    status: S(16) = ""
    files: int = Field(default=0, ge=0)
    missing: int = Field(default=0, ge=0)
    changed: list[ChangedFileIn] = Field(default_factory=list, max_length=50)
    changed_count: int = Field(default=0, ge=0)


class FileIntegrityIn(_M):
    """Целостность пакетов-владельцев путей SBOM (collector/provenance.go, app/provenance.py).

    packages - имя .list пакета -> итог сверки, paths - путь SBOM -> ok | changed | unlisted. Нет
    блока - снимок старого агента: целостность не проверена, решения как раньше."""

    checked: bool = False
    packages: dict[S(200), PkgIntegrityIn] = Field(default_factory=dict, max_length=MAX_SBOM_PACKAGES)
    paths: dict[S(500), S(16)] = Field(default_factory=dict, max_length=MAX_SBOM_PACKAGES)
    error: S(300) = ""


class GoBuildIn(_M):
    """Сборка Go-бинарника из его ELF (runtime/debug.BuildInfo): самоотчет агента, не аттестация."""

    path: S(500) = ""
    sha256: S(64) = ""
    size: int = Field(default=0, ge=0)
    go_version: S(40) = ""
    package: S(300) = ""
    module: S(300) = ""
    version: S(200) = ""
    vcs: S(16) = ""
    revision: S(80) = ""
    time: S(40) = ""
    modified: bool | None = None


class BinariesIn(_M):
    """SHA-256 Go-бинарников и путей SBOM без deb-владельца, сборки Go-бинарников."""

    checked: bool = False
    paths: int = Field(default=0, ge=0)
    sha256: dict[S(500), S(64)] = Field(default_factory=dict, max_length=MAX_SBOM_PACKAGES)
    go: list[GoBuildIn] = Field(default_factory=list, max_length=300)
    skipped: int = Field(default=0, ge=0)
    error: S(300) = ""


class AgentIn(_M):
    version: S(32) = ""
    mode: S(8) = ""
    euid: int = -1


# ---------------------------------------------------------------- Windows
# Ключи windows.security (агент Windows): что известно панели. Остальные ключи отбрасываются, значения -
# "true" | "false" | "unknown" или неотрицательное число строкой; прочее - "unknown".
WIN_SECURITY_KEYS = (
    "smb1_enabled", "rdp_enabled", "rdp_nla", "defender_realtime", "defender_signature_age_days",
    "firewall_domain", "firewall_private", "firewall_public", "tls10_server", "tls11_server", "llmnr_disabled",
    "winrm_listener", "uac_enabled", "lsa_ppl", "credential_guard", "auto_update",
    # ожидающая перезагрузка для обновлений: unknown - разделы не прочитаны (прежние сборки агента ключ не шлют)
    "reboot_pending",
)
WIN_INSTALL_TYPES = ("Server", "Server Core", "Client")
_WIN_VERSION = re.compile(r"^(?:10\.0|6\.[0-3])$")
_WIN_FILE_VERSION = re.compile(r"^\d{1,5}\.\d{1,5}\.\d{1,6}\.\d{1,7}$")
MAX_HOTFIXES = 500
MAX_FEATURES = 1000
_WIN_VALUE = re.compile(r"^(?:true|false|unknown|\d{1,6})$")
_KB_RE = re.compile(r"^KB\d{4,8}$")


def _win_security(v: Any) -> dict[str, str]:
    if not isinstance(v, dict):
        return {}
    out: dict[str, str] = {}
    for key in WIN_SECURITY_KEYS:
        if key not in v:
            continue
        raw = v[key]
        val = (str(raw).lower() if isinstance(raw, bool) else str(raw)).strip()[:16] if raw is not None else ""
        out[key] = val if _WIN_VALUE.match(val) else "unknown"
    return out


def _win_features(v: Any) -> Any:
    """Роли и компоненты: лишние обрезаются, а не отклоняют отчет (на сервере с множеством ролей их сотни)."""
    return v[:MAX_FEATURES] if isinstance(v, list) else v


def _win_hotfixes(v: Any) -> list:
    """KB-обновления: только вида KB<цифры>, без повторов, не больше MAX_HOTFIXES."""
    if not isinstance(v, list):
        return []
    out, seen = [], set()
    for h in v[:MAX_HOTFIXES * 2]:
        if not isinstance(h, dict):
            continue
        kb = str(h.get("id") or "").strip().upper()[:16]
        if not _KB_RE.match(kb) or kb in seen:
            continue
        seen.add(kb)
        out.append({"id": kb, "installed_on": h.get("installed_on")})
        if len(out) >= MAX_HOTFIXES:
            break
    return out


class HotfixIn(_M):
    id: S(16) = ""
    installed_on: S(32) = ""


MAX_MS_PRODUCTS = 200
MS_PRODUCT_KINDS = ("exchange", "sqlserver", "dotnet", "aspnetcore", "windowsdesktop", "dotnet-sdk", "dotnetfx",
                    "office-c2r")
_MS_BUILD = re.compile(r"^\d{1,5}(?:\.\d{1,6}){1,3}$")


def _ms_products(v: Any) -> Any:
    """Продукты Microsoft: неизвестные виды и не-словари отбрасываются, не больше MAX_MS_PRODUCTS. null или нет
    поля (агент до сбора продуктов) - None: «не собрано», а не «нет продуктов»."""
    if not isinstance(v, list):
        return None
    return [p for p in v if isinstance(p, dict) and p.get("kind") in MS_PRODUCT_KINDS][:MAX_MS_PRODUCTS]


class MSProductIn(_M):
    """Продукт Microsoft поверх ОС (агент: collector/winparse.go MSProduct). version - сборка как есть (15.2.1748.55,
    16.0.4335.5, 8.0.11); не сборка - пусто. error - продукт найден, версию прочитать не удалось."""

    kind: S(16) = ""
    name: S(200) = ""
    version: S(32) = ""
    base: S(200) = ""
    instance: S(100) = ""
    edition: S(100) = ""
    arch: S(8) = ""
    source: S(40) = ""
    error: S(200) = ""

    @model_validator(mode="after")
    def _build(self) -> "MSProductIn":
        if not _MS_BUILD.match(self.version):
            self.version = ""
        if self.arch not in ("x64", "x86"):
            self.arch = ""
        return self


class WindowsIn(_M):
    """Сведения Windows (агент Windows). Признак Windows-отчета - host.os.id == "windows" и этот объект."""

    edition_id: S(64) = ""
    # ProductName из реестра как есть («Windows 10 Pro» и на Windows 11): только для показа, продукт MSRC
    # выбирается по build и installation_type (app/match/msrc.py), pretty_name агент уже исправил
    product_name_raw: S(200) = ""
    installation_type: S(16) = ""
    display_version: S(16) = ""
    # «10.0» или «6.1» - «6.3» (legacy-агент: Server 2008 R2 - 2012 R2)
    version: S(8) = ""
    build: int = Field(default=0, ge=0, le=999_999)
    ubr: int = Field(default=0, ge=0, le=9_999_999)
    # версия ntoskrnl.exe у Windows 6.x (6.3.9600.23470): UBR там нет, ревизию ядра знает только файл
    kernel_build: S(32) = ""
    hotfixes: Annotated[list[HotfixIn], BeforeValidator(_win_hotfixes)] = Field(default_factory=list)
    last_update_at: S(40) = ""
    features: Annotated[list[S(100)], BeforeValidator(_win_features)] = Field(default_factory=list)
    security: Annotated[dict[str, str], BeforeValidator(_win_security)] = Field(default_factory=dict)
    # продукты Microsoft поверх ОС (app/match/msproducts.py); None - агент их не собирает
    products: Annotated[list[MSProductIn] | None, BeforeValidator(_ms_products)] = None

    @model_validator(mode="after")
    def _known_type(self) -> "WindowsIn":
        # неизвестный вид установки - пусто: по нему выбирается продукт MSRC (Server Core)
        if self.installation_type not in WIN_INSTALL_TYPES:
            self.installation_type = ""
        if not _WIN_VERSION.match(self.version):
            self.version = ""
        if not _WIN_FILE_VERSION.match(self.kernel_build):
            self.kernel_build = ""
        return self


def is_windows(report: "ReportIn | dict | None") -> bool:
    """Отчет агента Windows: host.os.id == "windows" и есть объект windows. Работает и со снимком (dict)."""
    if isinstance(report, dict):
        host = report.get("host") if isinstance(report.get("host"), dict) else {}
        os_ = host.get("os") if isinstance(host.get("os"), dict) else {}
        return str(os_.get("id") or "").lower() == "windows" and isinstance(report.get("windows"), dict)
    return report is not None and report.host.os.id.lower() == "windows" and report.windows is not None


class ReportIn(_M):
    schema_version: int = Field(alias="schema")
    agent: AgentIn = Field(default_factory=AgentIn)
    collected_at: datetime
    duration_ms: int = 0
    host: HostIn = Field(default_factory=HostIn)
    packages: list[PackageIn] = Field(default_factory=list, max_length=20000)
    listening: list[ListenerIn] = Field(default_factory=list, max_length=2000)
    services: list[S(128)] = Field(default_factory=list, max_length=1000)
    ssh: SSHIn = Field(default_factory=SSHIn)
    users: UsersIn = Field(default_factory=UsersIn)
    firewall: FirewallIn = Field(default_factory=FirewallIn)
    docker: DockerIn = Field(default_factory=DockerIn)
    # None - отчет старого коллектора (до 0.8.0): проверки по этим фактам «нет данных»
    hardening: HardeningIn | None = None
    sbom_stats: SBOMStatsIn | None = None
    file_owners: FileOwnersIn | None = None
    file_integrity: FileIntegrityIn | None = None
    binaries: BinariesIn | None = None
    # None - отчет Linux (или старый агент): поле в снимке не появляется
    windows: WindowsIn | None = None
    errors: list[S(300)] = Field(default_factory=list, max_length=100)


# ---------------------------------------------------------------- разбор
_STEP = 1 << 20


def decompress(body: bytes | bytearray, max_raw: int | None = None, max_compressed: int | None = None) -> bytearray:
    """gzip с пределом распакованного размера: защита от «zip-бомбы». Вход подается по 1 МБ, выход
    растет не дальше max_raw + 1 байт; копии всего буфера не делаются. Пределы по умолчанию - MAX_RAW
    и MAX_COMPRESSED (читаются при вызове)."""
    max_raw = MAX_RAW if max_raw is None else max_raw
    max_compressed = MAX_COMPRESSED if max_compressed is None else max_compressed
    if len(body) > max_compressed:
        raise ReportError("too_large")
    if bytes(body[:2]) != b"\x1f\x8b":
        raise ReportError("not_gzip")
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = bytearray()
    view, pos = memoryview(body), 0
    try:
        while not d.eof:
            if d.unconsumed_tail:
                data = d.unconsumed_tail
            elif pos < len(view):
                data, pos = view[pos:pos + _STEP], pos + _STEP
            else:
                break
            # max_length > 0 всегда: при переполнении выходим раньше (0 значило бы «без предела»)
            out += d.decompress(data, max_raw + 1 - len(out))
            if len(out) > max_raw:
                raise ReportError("too_large_raw")
    except zlib.error:
        raise ReportError("bad_gzip") from None
    finally:
        view.release()
    if not d.eof:
        raise ReportError("bad_gzip")
    return out


def _no_constant(name: str) -> Any:
    # NaN и Infinity - не JSON: база не примет их в JSONB
    raise ValueError(name)


def decode(raw: bytes | bytearray) -> str:
    """Текст документа. Вызывающий передает буфер временным объектом (decode(decompress(body))):
    распакованные байты отпускаются до того, как json.loads построит объекты."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ReportError("bad_json") from None


# Предел вложенности JSON агента: без него границу задает стек интерпретатора (RecursionError на одной
# машине, успешный разбор 100 000 уровней на другой). Отчеты агента вложены на единицы уровней.
JSON_MAX_DEPTH = 200
# Строка JSON - захватом без возврата (possessive), и незакрытая строка тоже совпадает до конца текста.
# Прежний r'"(?:[^"\\]|\\.)*"' на незакрытой строке из \" доходил до конца и не совпадал, а sub начинал
# заново с каждой следующей кавычки: квадратичное время под GIL (2 МБ текста - часы, весь бэкенд стоял).
# Незакрытую строку json.loads все равно отвергнет.
_JSON_STR = re.compile(r'"(?:[^"\\]++|\\.?)*+(?:"|\Z)', re.S)
_JSON_BRACKET = re.compile(r"[\[{\]}]")


def _json_too_deep(text: str) -> bool:
    if text.count("[") + text.count("{") <= JSON_MAX_DEPTH:
        return False
    depth = 0
    for m in _JSON_BRACKET.finditer(_JSON_STR.sub("", text)):
        if m.group() in "[{":
            depth += 1
            if depth > JSON_MAX_DEPTH:
                return True
        else:
            depth -= 1
    return False


def load_json(text: str | bytes | bytearray) -> Any:
    """JSON недоверенного документа: ReportError("bad_json") вместо ValueError, RecursionError, NaN и
    вложенности глубже JSON_MAX_DEPTH."""
    try:
        if not isinstance(text, str):
            text = bytes(text).decode("utf-8")
        if _json_too_deep(text):
            raise ValueError("json nesting too deep")
        return json.loads(text, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise ReportError("bad_json") from None


# Компонентов в одном SBOM (сервера, образа, из CI) вместе с вложенными. Предел числа строк host_packages
# (MAX_SBOM_PACKAGES) SBOM не ограничивал: Grype получает его целиком, память растет ~31 КБ на компонент
# (app/match/engines.py), и SBOM из сотен тысяч мелких компонентов (64 МБ gzip) ронял matcher по памяти -
# а после перезапуска он брал тот же объект снова, и сопоставление стояло у всех. У настоящих серверов и
# образов - единицы тысяч компонентов.
MAX_SBOM_COMPONENTS = 50_000
SBOM_TOO_BIG = "too_many_components"


def count_components(comps: Any, limit: int = MAX_SBOM_COMPONENTS) -> int:
    """Компоненты CycloneDX вместе с вложенными (components у компонента); счет останавливается на limit + 1.
    Без рекурсии: вложенность ограничивает JSON_MAX_DEPTH, но обход не должен зависеть от стека."""
    n = 0
    stack = [comps]
    while stack:
        items = stack.pop()
        for c in items if isinstance(items, list) else []:
            if isinstance(c, dict):
                n += 1
                if n > limit:
                    return n
                if isinstance(c.get("components"), list):
                    stack.append(c["components"])
    return n


def _sbom_too_big(sbom: dict) -> bool:
    return count_components(sbom.get("components")) > MAX_SBOM_COMPONENTS


def _note_sbom_error(holder: dict, key: str) -> None:
    """SBOM отброшен: причина - в статистике сбора (видна в карточке), как у сбоя SBOM на стороне агента."""
    st = holder.get(key)
    holder[key] = {**(st if isinstance(st, dict) else {}), "error": SBOM_TOO_BIG, "queued": False}


def parse(body: bytes | bytearray) -> tuple[ReportIn, dict | None, dict[str, dict]]:
    text = decode(decompress(body))
    doc = load_json(text)
    del text
    if not isinstance(doc, dict):
        raise ReportError("bad_json")
    sbom = doc.pop("sbom", None)
    if isinstance(sbom, dict) and _sbom_too_big(sbom):
        sbom = None
        _note_sbom_error(doc, "sbom_stats")
    # SBOM образов хранятся отдельно от отчета, по id образа
    image_sboms: dict[str, dict] = {}
    docker = doc.get("docker")
    if isinstance(docker, dict) and isinstance(docker.get("images"), list):
        for img in docker["images"][:MAX_IMAGES]:
            if isinstance(img, dict):
                isb = img.pop("sbom", None)
                valid = isinstance(isb, dict) and isb.get("bomFormat") == "CycloneDX"
                if valid and isinstance(img.get("image_id"), str):
                    if _sbom_too_big(isb):
                        _note_sbom_error(img, "stats")
                    else:
                        image_sboms[img["image_id"][:80]] = isb
    try:
        report = ReportIn.model_validate(doc)
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(p) for p in first.get("loc", ()))[:80]
        raise ReportError(f"bad_report:{loc}") from None
    if report.schema_version != 1:
        raise ReportError("unsupported_schema")
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
        sbom = None
    return report, sbom, image_sboms


def _props(component: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    props = component.get("properties")
    for p in props if isinstance(props, list) else []:
        if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str):
            out.setdefault(p["name"], p["value"])
    return out


def _text(value: Any, n: int) -> str:
    return clean_text(str(value or "")[:n])


# Пакеты ОС уже есть в отчете (с исходным пакетом), из SBOM берем остальное.
_OS_TYPES = {"deb", "rpm", "apk", "alpm", "portage", "snap"}


def _owner_name(name: str) -> str:
    """python3-jwt:amd64 (имя .list у пакетов Multi-Arch: same) -> python3-jwt."""
    return name.split(":", 1)[0]


def sbom_packages(sbom: dict | None, owners: FileOwnersIn | None = None,
                  os_packages: list[PackageIn] | None = None, integrity: FileIntegrityIn | None = None,
                  binaries: BinariesIn | None = None) -> list[dict]:
    """Пакеты языков из SBOM. owners - владельцы файлов от агента: у пакета появляются deb-владелец,
    его версия, исходный пакет и версия исходного (по пакетам ОС того же отчета). integrity и
    binaries - целостность пакета-владельца и SHA-256 файла (app/provenance.py)."""
    out: list[dict] = []
    debs = {p.name: p for p in os_packages or [] if p.type == "deb"}
    by_path = owners.owners if owners is not None and owners.checked else {}
    hashes = binaries.sha256 if binaries is not None else {}
    if not sbom:
        return out
    components = sbom.get("components")
    for c in components if isinstance(components, list) else []:
        if not isinstance(c, dict) or c.get("type") not in ("library", "application", "framework", None):
            continue
        props = _props(c)
        ptype = clean_text(props.get("syft:package:type", "")[:32])
        name = _text(c.get("name"), 200)
        if not name or not ptype or ptype in _OS_TYPES:
            continue
        location = clean_text(props.get("syft:location:0:path", "")[:500])
        owner_list = by_path.get(location, "") if location else ""
        owner = _owner_name(owner_list)
        deb = debs.get(owner) if owner else None
        out.append({
            "origin": "sbom", "type": ptype, "name": name, "version": _text(c.get("version"), 200),
            "arch": "", "source": "", "source_version": "", "purl": _text(c.get("purl"), 500),
            "location": location,
            # владелец - только установленный deb из отчета: иначе связь не подтверждена
            "owner": owner if deb else "", "owner_version": deb.version if deb else "",
            "owner_source": (deb.source or deb.name) if deb else "",
            "owner_source_version": (deb.source_version or deb.version) if deb else "",
            "integrity": provenance.copy_integrity(integrity, location, owner_list) if deb else "",
            "sha256": provenance.sha256_of(hashes.get(location)) if location else "",
        })
        if len(out) >= MAX_SBOM_PACKAGES:
            break
    return out


# ---------------------------------------------------------------- сохранение
@dataclass
class Prepared:
    """Отчет, разобранный в пуле потоков: все, что не требует базы. SBOM уже сжаты, разобранные
    словари SBOM отпущены - в памяти до записи остаются только байты и строки пакетов."""

    report: ReportIn
    doc: dict
    size: int
    sbom_gz: bytes | None = None
    sbom_rows: list[dict] = field(default_factory=list)
    image_gz: dict[str, bytes] = field(default_factory=dict)
    image_os: dict[str, dict | None] = field(default_factory=dict)


def _gz(doc: dict) -> bytes:
    return gzip.compress(json.dumps(doc, separators=(",", ":")).encode(), compresslevel=6, mtime=0)


def prepare(body: bytes | bytearray) -> Prepared:
    """Разбор и вся работа без базы. Синхронно: вызывать в пуле потоков (prepare_async)."""
    report, sbom, image_sboms = parse(body)
    # владельцы файлов уже в host_packages: в отчете снимка - только сводка
    # и пути целостности и SHA-256 файлов - тоже в host_packages (integrity, sha256)
    # у отчета Linux поля windows в снимке нет (а не null): снимки Linux - как до поддержки Windows
    doc = report.model_dump(mode="json", by_alias=True, exclude={
        "packages": True, "file_owners": {"owners"}, "file_integrity": {"paths"}, "binaries": {"sha256"},
        **({"windows": True} if report.windows is None else {})})
    out = Prepared(report=report, doc=doc, size=len(body))
    if sbom is not None:
        out.sbom_gz = _gz(sbom)
        out.sbom_rows = sbom_packages(sbom, report.file_owners, report.packages, report.file_integrity,
                                      report.binaries)
    del sbom
    for image_id in list(image_sboms):
        isb = image_sboms.pop(image_id)
        out.image_gz[image_id] = _gz(isb)
        # для ОС образа нужен один компонент: SBOM целиком на сотню образов - сотни мегабайт
        out.image_os[image_id] = hardening_service.os_only(isb)
    return out


async def prepare_async(body: bytes | bytearray) -> Prepared:
    """prepare в пуле потоков. Вызывать под heavy(): семафор держится до конца записи."""
    return await run_in_threadpool(prepare, body)


def finish_request(conn: HostConnection, started: datetime | None) -> None:
    """Отчет пришел: «Собрать сейчас» выполнено, если человек нажал до начала этого сбора. Нажатие во
    время сбора остается: отчет его не отражает, панель попросит собрать еще раз."""
    req = conn.collect_requested_at
    if req is not None and started is not None and req > started + timedelta(seconds=2):
        return
    conn.collect_requested_at = None


def _collected(report: ReportIn, now: datetime) -> datetime:
    """Время сбора от агента - только для показа: не из будущего и не раньше 2000 года. Порядок снимков
    (последний, чистка) - по id: агент может прислать любое время."""
    at = report.collected_at if report.collected_at.tzinfo else report.collected_at.replace(tzinfo=UTC)
    try:
        return now if at > now or at.year < 2000 else at
    except OverflowError:  # крайние смещения часового пояса у года 1 или 9999
        return now


async def store(
    db: AsyncSession, asset: Asset, conn: HostConnection | None, mode: str, body: bytes | bytearray | None = None,
    *, job: Job | None = None, requested_by: str = "", prepared: Prepared | None = None,
) -> dict:
    """Сохраняет отчет: снимок, пакеты, находки. Без commit.

    job - задача сканера для режима SSH; для агента, разового запуска и
    загрузки файла создается завершенная задача, чтобы находки и история
    сборов жили так же, как у сканов. prepared - отчет, уже разобранный под heavy()
    (прием от агента разбирает его до блокировки подключения); иначе разбор здесь.
    """
    if prepared is not None:
        return await _store(db, asset, conn, mode, prepared, job=job, requested_by=requested_by)
    async with heavy():
        prepared = await prepare_async(body)
        return await _store(db, asset, conn, mode, prepared, job=job, requested_by=requested_by)


async def _store(db: AsyncSession, asset: Asset, conn: HostConnection | None, mode: str, prepared: Prepared,
                 *, job: Job | None, requested_by: str) -> dict:
    from app.collector.service import clean_hostname

    report, doc = prepared.report, prepared.doc
    now = utcnow()
    if job is None:
        job = Job(asset_id=asset.id, kind="collect", profile="passive", status="succeeded",
                  requested_by=requested_by[:64], runner=mode, started_at=now, finished_at=now,
                  heartbeat_at=now, progress=100)
        db.add(job)
        await db.flush()

    prev = await db.scalar(select(HostSnapshot).where(HostSnapshot.asset_id == asset.id, HostSnapshot.mode != "k8s")
                           .order_by(HostSnapshot.id.desc()).limit(1))
    prev_report = prev.report if prev is not None else None
    prev_res = await hardening_service.latest(db, asset) if prev is not None else None
    waived = await hardening_service.waivers(db, asset.id)
    prev_score = summarize(prev_res.checks, waived)["score"] if prev_res is not None else None
    prev_failed = {c["id"] for c in prev_res.checks if c["status"] == "fail"} if prev_res is not None else set()
    # прежние SBOM образов с пометкой sbom_cached: в отчете снимка - их статистика и время
    cached = await _cached_image_sboms(db, asset.id, report, prepared.image_gz)
    prev_stats = _prev_image_stats(prev_report)
    for i, img in enumerate(report.docker.images):
        if not img.sbom_cached:
            doc["docker"]["images"][i].pop("sbom_cached", None)
        elif img.image_id in cached:
            _, sbom_at, components = cached[img.image_id]
            _mark_cached(doc, i, prev_stats.get(img.image_id), components, sbom_at)
    hostname = clean_hostname(report.host.hostname)
    snap = HostSnapshot(
        asset_id=asset.id, connection_id=conn.id if conn else None, job_id=job.id, mode=mode,
        collected_at=_collected(report, now), agent_version=report.agent.version, hostname=hostname,
        os_id=report.host.os.id, os_version=report.host.os.version_id, package_count=len(report.packages),
        sbom_components=report.sbom_stats.components if report.sbom_stats else 0, size_bytes=prepared.size,
        report=doc, sbom=prepared.sbom_gz,
    )
    db.add(snap)
    await db.flush()

    await db.execute(delete(HostPackage).where(HostPackage.asset_id == asset.id))
    # целостность бинарного deb-пакета - если он владеет каким-то путем SBOM и агент его сверил
    os_integrity = provenance.package_integrity(report.file_integrity)
    rows = [
        {"asset_id": asset.id, "snapshot_id": snap.id, "origin": "os", "type": p.type or "os", "name": p.name,
         "version": p.version, "arch": p.arch, "source": p.source, "source_version": p.source_version,
         "purl": "", "location": "", "owner": "", "owner_version": "", "owner_source": "", "owner_source_version": "",
         "integrity": os_integrity.get(p.name, "") if p.type == "deb" else "", "sha256": ""}
        for p in report.packages
    ]
    rows += [{"asset_id": asset.id, "snapshot_id": snap.id, **p} for p in prepared.sbom_rows]
    for i in range(0, len(rows), 2000):
        await db.execute(insert(HostPackage), rows[i:i + 2000])

    # SBOM образов: только последнего снимка. Образ с пометкой sbom_cached получает прежний
    # SBOM этого объекта (вместе с временем сборки); его нет - образ до следующего сбора без SBOM
    await db.execute(delete(ImageSbom).where(ImageSbom.asset_id == asset.id))
    os_sboms = dict(prepared.image_os)
    if cached:
        # распаковка прежних SBOM - в пуле потоков, как и разбор отчета
        os_sboms.update(await run_in_threadpool(
            lambda: {k: hardening_service.os_only(_unpack(v[0])) for k, v in cached.items()}))
    for img in report.docker.images:
        if img.image_id in cached:
            img_gz, sbom_at, components = cached[img.image_id]
            error = ""
        else:
            img_gz = prepared.image_gz.get(img.image_id)
            sbom_at = now if img_gz else None
            components = img.stats.components if img.stats else 0
            error = (img.stats.error if img.stats else "")[:300]
        db.add(ImageSbom(
            asset_id=asset.id, snapshot_id=snap.id, image_id=img.image_id, image=img.image,
            containers=img.containers, components=components, error=error, sbom=img_gz, sbom_at=sbom_at,
        ))

    names = {img.image_id: img.image for img in report.docker.images}
    image_list = await hardening_service.images_os(db, {names.get(k, k): v for k, v in os_sboms.items()})
    eol = await checks.load_eol(db, report.host.os.id, report)
    items = checks.host_findings(report, eol, now) + checks.image_os_findings(image_list, now.date())
    stats = await findings.ingest(db, job, items, ["host"])
    hres = await hardening_service.compute_host(db, asset, snap, report, image_list, {p.name for p in report.packages})
    await alerts.listener_diff(db, asset, prev_report, doc)
    # версия скрытой службы берется у агента: скан сервера и сайтов на нем пересопоставить с новым снимком
    from app.match import services as svc_match

    await svc_match.requeue_for_snapshot(db, asset)
    await alerts.hardening_drop(db, asset, prev_score, summarize(hres.checks, waived)["score"],
                                [c["id"] for c in hres.checks if c["status"] == "fail" and c["id"] not in prev_failed
                                 and c["id"] not in waived])
    job.result = {"snapshot_id": snap.id, "packages": len(rows), "sbom_components": snap.sbom_components,
                  "mode": mode, "findings_stats": stats, "errors": report.errors[:10]}
    await db.execute(update(Asset).where(Asset.id == asset.id).values(last_job_at=now))

    if conn is not None:
        conn.last_report_at = conn.last_seen_at = now
        # сбор по SSH начался, когда сканер взял задачу; агент - когда получил команду при опросе
        finish_request(conn, (job.started_at or job.created_at) if mode == "ssh" else conn.collect_started_at)
        conn.agent_version = report.agent.version[:32]
        conn.hostname = conn.hostname or hostname
        conn.last_error = ""

    await prune(db, asset.id)
    return {"snapshot_id": snap.id, "job_id": job.id, "packages": len(rows), "findings": stats}


async def _cached_image_sboms(db: AsyncSession, asset_id: int, report: ReportIn,
                              image_sboms: dict[str, Any]) -> dict[str, tuple[bytes, datetime | None, int]]:
    """Прежние SBOM образов, которые агент пометил sbom_cached: image_id -> (gzip, sbom_at,
    компонентов). Только этого объекта и только с SBOM. Байты копируются как есть: тот же SBOM
    дает тот же результат сопоставления."""
    ids = {img.image_id for img in report.docker.images if img.sbom_cached and img.image_id not in image_sboms}
    if not ids:
        return {}
    rows = (await db.execute(
        select(ImageSbom.image_id, ImageSbom.sbom, ImageSbom.sbom_at, ImageSbom.components)
        .where(ImageSbom.asset_id == asset_id, ImageSbom.image_id.in_(ids), ImageSbom.sbom.is_not(None))
        .order_by(ImageSbom.id))).all()
    return {r.image_id: (r.sbom, r.sbom_at, r.components) for r in rows}


def _unpack(sbom_gz: bytes) -> dict | None:
    try:
        doc = json.loads(gzip.decompress(sbom_gz))
    except (OSError, ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _prev_image_stats(prev_report: dict | None) -> dict[str, dict]:
    """Статистика SBOM образов из прошлого снимка: у образа из кэша она переходит дальше."""
    out: dict[str, dict] = {}
    images = ((prev_report or {}).get("docker") or {}).get("images") or []
    for img in images if isinstance(images, list) else []:
        if isinstance(img, dict) and isinstance(img.get("image_id"), str) and isinstance(img.get("stats"), dict):
            out[img["image_id"]] = img["stats"]
    return out


def _mark_cached(doc: dict, i: int, stats: dict | None, components: int, sbom_at: datetime | None) -> None:
    """В отчете снимка образ из кэша показывается со статистикой и временем прежнего SBOM."""
    img = doc["docker"]["images"][i]
    img["stats"] = stats or {"format": "CycloneDX", "components": components, "by_type": {}, "duration_ms": 0,
                             "error": "", "skipped": []}
    img["sbom_at"] = sbom_at.isoformat() if sbom_at else None


async def fresh_image_ids(db: AsyncSession, asset_id: int, now: datetime,
                          limit: int = MAX_KNOWN_IMAGES) -> list[str]:
    """ID образов этого объекта, SBOM которых агенту не надо строить (known_images в ответе на опрос).

    Свежие (не старше IMAGE_SBOM_FRESH) и устаревшие, кроме IMAGE_SBOM_REBUILDS самых старых:
    те пересоберутся в этот раз. Не больше limit (старому агенту MAX_KNOWN_IMAGES), самые свежие
    первыми, только вида sha256:<64 hex>: агент проверяет так же и прочее отбрасывает."""
    rows = (await db.execute(
        select(ImageSbom.image_id, ImageSbom.sbom_at)
        .where(ImageSbom.asset_id == asset_id, ImageSbom.sbom.is_not(None),
               ImageSbom.sbom_at >= now - IMAGE_SBOM_MAX_AGE)
        .order_by(ImageSbom.sbom_at.desc(), ImageSbom.id))).all()
    seen: set[str] = set()
    ids: list[tuple[str, bool]] = []
    for image_id, sbom_at in rows:
        if IMAGE_ID_RE.fullmatch(image_id) and image_id not in seen:
            seen.add(image_id)
            ids.append((image_id, sbom_at >= now - IMAGE_SBOM_FRESH))
    stale = sum(1 for _, fresh in ids if not fresh)
    # устаревшие идут в конце (сортировка по возрасту): отрезаем самые старые
    ids = ids[:len(ids) - min(stale, IMAGE_SBOM_REBUILDS)]
    return [image_id for image_id, _ in ids[:limit]]


async def prune(db: AsyncSession, asset_id: int) -> None:
    """Хранит последние KEEP_SNAPSHOTS снимков, SBOM - у последних KEEP_SBOMS. Порядок - по id (порядок
    приема), а не по collected_at от агента: отчет со старой датой иначе удалялся сразу после записи,
    а с ним каскадом - пакеты объекта."""
    ids = (await db.scalars(
        select(HostSnapshot.id).where(HostSnapshot.asset_id == asset_id).order_by(HostSnapshot.id.desc())
    )).all()
    if len(ids) > KEEP_SBOMS:
        await db.execute(update(HostSnapshot).where(HostSnapshot.id.in_(ids[KEEP_SBOMS:]),
                                                    HostSnapshot.sbom.is_not(None)).values(sbom=None))
    if len(ids) > KEEP_SNAPSHOTS:
        await db.execute(delete(HostSnapshot).where(HostSnapshot.id.in_(ids[KEEP_SNAPSHOTS:])))
