"""Подписанные сборки коллектора и установщик.

Сборки kaskan-agent подписываются офлайн-ключом ed25519 вне панели. Панель
только раздает их и сама проверяет подпись манифеста открытым ключом из
настроек: битый или подмененный каталог сборок не раздается. Установочный
скрипт на сервере проверяет ту же подпись еще раз до запуска бинарника.

Якорь доверия - вне панели. Открытые ключи релиза лежат в signing-keys.txt
(в репозитории, их отпечатки - в SECURITY.md и release notes). Установщик из
релиза на GitHub (deploy/release-installer.py) содержит только их, и ключ из
ответа панели он не принимает: взломанная панель может отказать в установке,
но не подсунуть свою сборку. Установщик, который раздает сама панель, добавляет
ключ панели (PANEL_KEYS), если его нет среди ключей релиза: это быстрый способ,
и он доверяет панели.

Манифест - простой текст, чтобы его разбирал и sh на сервере:

    kaskan-agent-manifest 1
    version 0.5.0
    released 2026-11-23T10:00:00Z
    min_version 0.5.0
    linux-amd64 <sha256 бинарника> <размер>
    linux-arm64 <sha256 бинарника> <размер>

Сборки Windows - в отдельном манифесте manifest-windows.txt (подпись manifest-windows.sig) с
строками windows-amd64: установленные агенты Linux разбирают manifest.txt строго и любую
незнакомую строку считают порчей, поэтому общий манифест для Windows не расширяется. Формат
и подпись те же, бинарник - kaskan-agent-windows-amd64.exe.gz; ставит его install.ps1.

Сборка для Windows Server 2008 R2 SP1 - 2012 R2 (Go 1.20: Go 1.21+ там не работает) - в своем
манифесте manifest-windows-legacy.txt (подпись manifest-windows-legacy.sig) с одной строкой
windows-amd64-legacy, бинарник kaskan-agent-windows-amd64-legacy.exe.gz. Ни агенты Linux, ни
install.ps1 этот манифест не читают. Ставит сборку она сама (kaskan-agent.exe install): скачивает
этот манифест с панели, проверяет подпись вшитыми ключами релиза и свой SHA-256 и размер.

min_version (необязательно): сборки младше этой версии отозваны. Агент
запоминает наибольший min_version из подписанных манифестов и не ставит сборку
ниже него. Подписывает манифест deploy/sign-collector.py на машине владельца
(build_manifest, sign_manifest), панель ключа подписи не видит.
"""

import base64
import binascii
import functools
import hashlib
import os
import re
from dataclasses import dataclass, field
from importlib import resources

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ARCHES = ("amd64", "arm64")
WINDOWS_ARCHES = ("amd64",)
LEGACY_ARCHES = ("amd64-legacy",)
LINUX, WINDOWS, WINDOWS_LEGACY = "linux", "windows", "windows-legacy"
PLATFORM_ARCHES = {LINUX: ARCHES, WINDOWS: WINDOWS_ARCHES, WINDOWS_LEGACY: LEGACY_ARCHES}
# arch из опроса агента -> (платформа, arch в ее манифесте); агент Windows сообщает windows-<arch>[-legacy]
AGENT_ARCHES = {"amd64": (LINUX, "amd64"), "arm64": (LINUX, "arm64"), "windows-amd64": (WINDOWS, "amd64"),
                "windows-amd64-legacy": (WINDOWS_LEGACY, "amd64-legacy")}


def agent_platform(arch: str) -> tuple[str, str]:
    """Платформа и arch манифеста для arch агента; не известен - Linux и пустой arch (старые агенты)."""
    return AGENT_ARCHES.get(arch, (LINUX, ""))
# строка сборки в манифесте: <префикс>-<arch>; у legacy - windows-amd64-legacy
LINE_PREFIX = {LINUX: "linux", WINDOWS: "windows", WINDOWS_LEGACY: "windows"}
_ARTIFACTS = {
    LINUX: re.compile(r"^linux-(amd64|arm64) ([0-9a-f]{64}) ([0-9]{1,12})$"),
    WINDOWS: re.compile(r"^windows-(amd64) ([0-9a-f]{64}) ([0-9]{1,12})$"),
    WINDOWS_LEGACY: re.compile(r"^windows-(amd64-legacy) ([0-9a-f]{64}) ([0-9]{1,12})$"),
}
# имена файлов манифеста и подписи у платформы
MANIFEST_FILES = {LINUX: ("manifest.txt", "manifest.sig"), WINDOWS: ("manifest-windows.txt", "manifest-windows.sig"),
                  WINDOWS_LEGACY: ("manifest-windows-legacy.txt", "manifest-windows-legacy.sig")}
_VERSION = re.compile(r"^[0-9A-Za-z.+-]{1,32}$")
MAX_MANIFEST = 4096

INSTALLER = "kaskan-install.sh"
WINDOWS_INSTALLER = "install.ps1"
RELEASE_KEYS_FILE = "signing-keys.txt"
# Релизы публичного репозитория: установщик и SHA256SUMS для проверенного способа
RELEASES_URL = "https://github.com/mihsergeev/Kaskan/releases"
_PLACEHOLDERS = ("@@TRUSTED_KEYS@@", "@@PANEL_KEYS@@", "@@MIN_VERSION@@", "@@BUILD@@")


class DistError(ValueError):
    pass


@dataclass(frozen=True)
class Dist:
    ok: bool
    error: str = ""
    version: str = ""
    released: str = ""
    min_version: str = ""
    artifacts: dict[str, tuple[str, int]] = field(default_factory=dict)
    manifest: bytes = b""
    signature: str = ""
    fingerprint: str = ""


def decode_pubkey(raw: str) -> bytes:
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise DistError("bad_pubkey") from None
    if len(key) != 32:
        raise DistError("bad_pubkey")
    return key


def fingerprint(pub: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(pub).digest()).decode().rstrip("=")


def parse_manifest(text: str) -> tuple[str, str, dict[str, tuple[str, int]]]:
    version, released, _, artifacts = parse_manifest_full(text)
    return version, released, artifacts


def parse_manifest_full(text: str, platform: str = LINUX) -> tuple[str, str, str, dict[str, tuple[str, int]]]:
    """Версия, дата, min_version и сборки. Тот же разбор у агента (collector/update.go);
    манифесты Windows - тот же формат со строками windows-<arch> (install.ps1, kaskan-agent.exe install)."""
    artifact_re = _ARTIFACTS[platform]
    lines = text.splitlines()
    if not lines or lines[0] != "kaskan-agent-manifest 1":
        raise DistError("bad_manifest")
    version = released = min_version = ""
    artifacts: dict[str, tuple[str, int]] = {}
    for line in lines[1:]:
        if line.startswith("version "):
            version = line[8:]
        elif line.startswith("released "):
            released = line[9:]
        elif line.startswith("min_version "):
            min_version = line[12:]
            if not _VERSION.match(min_version):
                raise DistError("bad_manifest")
        elif m := artifact_re.match(line):
            artifacts[m.group(1)] = (m.group(2), int(m.group(3)))
        elif line:
            raise DistError("bad_manifest")
    if not _VERSION.match(version) or not artifacts:
        raise DistError("bad_manifest")
    return version, released[:32], min_version, artifacts


def valid_version(v: str) -> bool:
    return bool(_VERSION.match(v or ""))


def _cmp_fields(a: str, b: str) -> int:
    """Числовые поля по порядку (недостающее - ноль), нечисловые части - разделители."""
    x, y = re.split(r"[^0-9]+", a), re.split(r"[^0-9]+", b)
    for i in range(max(len(x), len(y))):
        p = int(x[i]) if i < len(x) and x[i] else 0
        q = int(y[i]) if i < len(y) and y[i] else 0
        if p != q:
            return -1 if p < q else 1
    return 0


def _split_prerelease(v: str) -> tuple[str, str]:
    """"1.0.0-rc1" -> ("1.0.0", "rc1"); пред-выпуск - дефис и буква. Цифры после дефиса (0.12.0-1) -
    пересборка, не пред-выпуск: это просто еще одно числовое поле."""
    m = re.search(r"-[A-Za-z]", v)
    return (v[:m.start()], v[m.start() + 1:].lower()) if m else (v, "")


def version_less(a: str, b: str) -> bool:
    """a младше b, как versionLess у агента (collector/release.go) и ver_lt в install.sh: числовые
    поля по порядку (0.9.1 < 0.10.0); пред-выпуск младше выпуска с теми же числами (1.0.0-rc1 <
    1.0.0), два пред-выпуска - по метке (alpha < beta < rc), затем по ее числам."""
    ca, pa = _split_prerelease((a or "").removeprefix("v"))
    cb, pb = _split_prerelease((b or "").removeprefix("v"))
    if c := _cmp_fields(ca, cb):
        return c < 0
    if not pa or not pb:
        return bool(pa) and not pb
    la, lb = re.match(r"[a-z]*", pa).group(), re.match(r"[a-z]*", pb).group()
    if la != lb:
        return la < lb
    return _cmp_fields(pa, pb) < 0


def build_manifest(version: str, released: str, artifacts: dict[str, bytes], min_version: str = "",
                   platform: str = LINUX) -> bytes:
    """Манифест выпуска: версия, дата (UTC, RFC 3339), min_version и SHA-256 и размер
    каждого бинарника (без сжатия). Порядок строк постоянный."""
    if not _VERSION.match(version) or (min_version and not _VERSION.match(min_version)):
        raise DistError("bad_version")
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", released):
        raise DistError("bad_released")
    if min_version and version_less(version, min_version):
        raise DistError("bad_version")
    arches = PLATFORM_ARCHES.get(platform)
    if not arches or not artifacts or set(artifacts) - set(arches):
        raise DistError("bad_arch")
    lines = ["kaskan-agent-manifest 1", f"version {version}", f"released {released}"]
    if min_version:
        lines.append(f"min_version {min_version}")
    lines += [f"{LINE_PREFIX[platform]}-{a} {hashlib.sha256(artifacts[a]).hexdigest()} {len(artifacts[a])}"
              for a in arches if a in artifacts]
    return "".join(line + "\n" for line in lines).encode("ascii")


def sign_manifest(key: Ed25519PrivateKey, manifest: bytes) -> str:
    """Подпись манифеста (base64, как в manifest.sig) с проверкой сразу после."""
    sig = key.sign(manifest)
    key.public_key().verify(sig, manifest)
    return base64.b64encode(sig).decode()


def verify(manifest: bytes, signature_b64: str, pub: bytes) -> None:
    try:
        sig = base64.b64decode(signature_b64.strip(), validate=True)
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, manifest)
    except (binascii.Error, ValueError, InvalidSignature):
        raise DistError("bad_signature") from None


_cache: dict[tuple, Dist] = {}


def load(dist_dir: str, pubkey: str, platform: str = LINUX) -> Dist:
    """Читает и проверяет каталог сборок платформы. Результат кэшируется по mtime файлов."""
    mname, sname = MANIFEST_FILES[platform]
    mpath, spath = os.path.join(dist_dir, mname), os.path.join(dist_dir, sname)
    try:
        key = (dist_dir, pubkey, platform, os.stat(mpath).st_mtime_ns, os.stat(spath).st_mtime_ns)
    except OSError:
        return Dist(ok=False, error="no_dist")
    if key in _cache:
        return _cache[key]
    try:
        if not pubkey:
            raise DistError("no_pubkey")
        pub = decode_pubkey(pubkey)
        with open(mpath, "rb") as f:
            manifest = f.read(MAX_MANIFEST + 1)
        with open(spath, encoding="ascii") as f:
            signature = f.read(256).strip()
        if len(manifest) > MAX_MANIFEST:
            raise DistError("bad_manifest")
        verify(manifest, signature, pub)
        version, released, min_version, artifacts = parse_manifest_full(manifest.decode("ascii"), platform)
        dist = Dist(ok=True, version=version, released=released, min_version=min_version, artifacts=artifacts,
                    manifest=manifest, signature=signature, fingerprint=fingerprint(pub))
    except (DistError, UnicodeDecodeError, OSError) as exc:
        dist = Dist(ok=False, error=str(exc) if isinstance(exc, DistError) else "bad_manifest")
    # прежние записи этого каталога и платформы (старые mtime) больше не нужны
    for old in [k for k in _cache if k[:3] == key[:3]]:
        del _cache[old]
    _cache[key] = dist
    return dist


def artifact_name(arch: str, platform: str = LINUX) -> str:
    """Имя файла сборки в каталоге: kaskan-agent-linux-amd64.gz, kaskan-agent-windows-amd64.exe.gz,
    kaskan-agent-windows-amd64-legacy.exe.gz."""
    if arch not in PLATFORM_ARCHES.get(platform, ()):
        raise DistError("bad_arch")
    return f"kaskan-agent-linux-{arch}.gz" if platform == LINUX else f"kaskan-agent-windows-{arch}.exe.gz"


def artifact_path(dist_dir: str, arch: str, platform: str = LINUX) -> str:
    return os.path.join(dist_dir, artifact_name(arch, platform))


# ---------------------------------------------------------------- установщик
def parse_keys(text: str) -> list[str]:
    """Открытые ключи ed25519 (base64 от 32 байт), по одному в строке; # - комментарий."""
    keys: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        key = base64.b64encode(decode_pubkey(line)).decode()
        if key not in keys:
            keys.append(key)
    return keys


@functools.cache
def release_keys() -> tuple[str, ...]:
    """Ключи релиза из signing-keys.txt рядом с установщиком."""
    text = resources.files("app.collector").joinpath(RELEASE_KEYS_FILE).read_text("ascii")
    return tuple(parse_keys(text))


def render_installer(release: list[str] | tuple[str, ...], panel: list[str] | tuple[str, ...] = (),
                     min_version: str = "0", build: str = "", template: str = "install.sh") -> str:
    """Установщик с вшитыми ключами. release - ключи релиза, panel - ключ панели
    для быстрого способа (в релизе пусто). min_version - сборки младше не ставятся.
    template - install.sh (Linux) или install.ps1 (Windows): плейсхолдеры у них общие."""
    if template not in ("install.sh", WINDOWS_INSTALLER):
        raise DistError("bad_installer")
    release = [base64.b64encode(decode_pubkey(k)).decode() for k in release]
    panel = [k for k in (base64.b64encode(decode_pubkey(k)).decode() for k in panel) if k not in release]
    if not release and not panel:
        raise DistError("no_pubkey")
    if min_version != "0" and not _VERSION.match(min_version):
        raise DistError("bad_version")
    build = re.sub(r"[^0-9A-Za-z .:,+_()/-]", "", build)[:200]
    text = resources.files("app.collector").joinpath(template).read_text("utf-8")
    text = (text.replace("@@TRUSTED_KEYS@@", " ".join(release)).replace("@@PANEL_KEYS@@", " ".join(panel))
            .replace("@@MIN_VERSION@@", min_version).replace("@@BUILD@@", build))
    if any(p in text for p in _PLACEHOLDERS):
        raise DistError("bad_installer")
    return text


def panel_installer(pubkey: str, version: str, template: str = "install.sh") -> str:
    """Установщик, который раздает панель: ключи релиза плюс ключ панели, если он не из релиза."""
    pub = base64.b64encode(decode_pubkey(pubkey)).decode()
    keys = release_keys()
    return render_installer(keys, [pub], "0", f"installer from the panel, collector {version}", template)


def key_published(pubkey: str) -> bool:
    try:
        return base64.b64encode(decode_pubkey(pubkey)).decode() in release_keys()
    except DistError:
        return False


def release_download(version: str) -> str:
    """Каталог файлов релиза vX на GitHub."""
    return f"{RELEASES_URL}/download/v{version}"
