"""Проверка свежих шаблонов nuclei из общего тома перед запуском.

Шаблоны в общий том (/data/nuclei) кладет сервис feeds, сканер исполняет их против всех целей. Том пишет
другой контейнер, поэтому сканер ему не верит:

- режим pinned (по умолчанию, KASKAN_NUCLEI_SOURCE): только шаблоны, встроенные в образ. feeds в этом режиме
  качает ту же закрепленную версию, что и в образе, так что том ничего не добавляет;
- режим latest: каталог тома берется, только если сканер сам сверил его с релизом на GitHub. Сканер качает
  архив тега и список хэшей релиза (как feeds: доверие к GitHub и TLS), сверяет SHA-256 архива, строит из
  архива хэши всех файлов и сравнивает с томом: лишний файл, ссылка, другой хэш - отказ, скан идет на
  встроенных шаблонах, ошибка в журнале панели.

Сверка дорогая (архив, хэши 14 тысяч файлов) и идет в фоне (watch), при запуске nuclei проверяется только
отпечаток каталога: пути, inode, размер, mtime и ctime всех файлов (ctime нельзя выставить вручную - подмену
файла после сверки видно). Остаточный риск: файл, измененный во время прогона nuclei, - между проверкой
отпечатка и чтением шаблона.
"""

import asyncio
import hashlib
import io
import json
import logging
import os
import re
import tarfile
from pathlib import Path

import httpx

from kaskan_scanner import panel_errors

log = logging.getLogger("kaskan.scanner")

SOURCE = os.environ.get("KASKAN_NUCLEI_SOURCE", "pinned").strip().lower()
REPO = "projectdiscovery/nuclei-templates"
RELEASE_API = f"https://api.github.com/repos/{REPO}/releases/tags/v{{version}}"
ARCHIVE_URL = f"https://github.com/{REPO}/archive/refs/tags/v{{version}}.tar.gz"
# куда можно ходить за эталоном (и куда GitHub перенаправляет загрузки)
ALLOWED_HOSTS = frozenset({"api.github.com", "github.com", "codeload.github.com", "objects.githubusercontent.com",
                           "release-assets.githubusercontent.com"})
MAX_ARCHIVE = 96 * 1024 * 1024
MAX_SUMS = 1024 * 1024
MAX_FILES = 50_000
INTERVAL = 1800  # как часто смотреть, не сменилась ли версия в томе
ACTION = "scanner nuclei templates check"  # действие ошибки в журнале панели
_VERSION = re.compile(r"^\d+(?:\.\d+){1,3}$")

# каталог тома -> отпечаток, с которым он прошел сверку
_verified: dict[str, str] = {}
# версии, сверка которых не прошла (не повторять загрузку каждые INTERVAL)
_failed: dict[str, str] = {}


class VerifyError(Exception):
    pass


# ---------------------------------------------------------------- эталон из архива релиза
def manifest_from_tar(data: bytes) -> dict[str, str]:
    """Путь (без верхнего каталога архива) -> sha256 файла или «link:цель» для ссылки."""
    out: dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar:
            parts = member.name.split("/", 1)
            if len(parts) < 2 or not parts[1] or member.isdir():
                continue
            rel = parts[1].rstrip("/")
            if member.issym():
                out[rel] = "link:" + member.linkname
            elif member.isfile():
                f = tar.extractfile(member)
                out[rel] = hashlib.sha256(f.read() if f else b"").hexdigest()
            if len(out) > MAX_FILES:
                raise VerifyError("too many files in the archive")
    return out


def check_dir(path: Path, manifest: dict[str, str]) -> str:
    """Сверить каталог тома с эталоном. Пустая строка - совпадает, иначе причина отказа."""
    seen = 0
    for top, dirs, files in os.walk(path, followlinks=False):
        for name in [*dirs, *files]:
            full = Path(top) / name
            rel = full.relative_to(path).as_posix()
            if full.is_symlink():
                if manifest.get(rel) != "link:" + os.readlink(full):
                    return f"unexpected link {rel[:120]}"
                continue
            if full.is_dir():
                continue
            if not full.is_file():
                return f"unexpected special file {rel[:120]}"
            want = manifest.get(rel)
            if want is None:
                return f"file not in the release {rel[:120]}"
            if hashlib.sha256(full.read_bytes()).hexdigest() != want:
                return f"file differs from the release {rel[:120]}"
            seen += 1
            if seen > MAX_FILES:
                return "too many files"
        dirs[:] = [d for d in dirs if not (Path(top) / d).is_symlink()]
    if not (path / "http").is_dir():
        return "no http directory"
    return ""


def signature(path: Path) -> str:
    """Отпечаток каталога без чтения файлов: пути, тип, inode, размер, mtime и ctime."""
    h = hashlib.sha256()
    for top, dirs, files in os.walk(path, followlinks=False):
        dirs.sort()
        for name in sorted([*dirs, *files]):
            full = os.path.join(top, name)
            try:
                st = os.lstat(full)
            except OSError:
                h.update(b"?" + full.encode("utf-8", "replace"))
                continue
            h.update(f"{os.path.relpath(full, path)}\0{st.st_mode}\0{st.st_ino}\0{st.st_size}\0{st.st_mtime_ns}\0"
                     f"{st.st_ctime_ns}\n".encode("utf-8", "replace"))
    return h.hexdigest()


def verified(path: Path) -> bool:
    """Каталог прошел сверку и с тех пор не менялся."""
    want = _verified.get(str(path))
    if not want:
        return False
    try:
        return signature(path) == want
    except OSError:
        return False


# ---------------------------------------------------------------- загрузка эталона
async def _get(client: httpx.AsyncClient, url: str, limit: int) -> bytes:
    """GET с переходами только по ALLOWED_HOSTS и пределом размера."""
    for _ in range(5):
        host = httpx.URL(url).host
        if host not in ALLOWED_HOSTS or not url.startswith("https://"):
            raise VerifyError(f"unexpected host {host}")
        async with client.stream("GET", url, headers={"User-Agent": "Kaskan"}) as r:
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                url = str(r.url.join(r.headers["location"]))
                continue
            if r.status_code != 200:
                raise VerifyError(f"{host}: HTTP {r.status_code}")
            body = bytearray()
            async for chunk in r.aiter_bytes():
                body += chunk
                if len(body) > limit:
                    raise VerifyError(f"{host}: answer larger than {limit} bytes")
            return bytes(body)
    raise VerifyError("too many redirects")


async def reference(version: str, client: httpx.AsyncClient | None = None) -> dict[str, str]:
    """Эталон версии: архив тега, сверенный по списку хэшей релиза, -> хэши файлов."""
    own = client is None
    client = client or httpx.AsyncClient(timeout=60, follow_redirects=False)
    try:
        release = json.loads(await _get(client, RELEASE_API.format(version=version), MAX_SUMS))
        assets = release.get("assets") if isinstance(release, dict) else None
        url = next((a.get("browser_download_url") for a in assets or []
                    if isinstance(a, dict) and str(a.get("name", "")).endswith("_checksums.txt")), None)
        if not isinstance(url, str):
            raise VerifyError("checksums asset not found in the release")
        sums = (await _get(client, url, MAX_SUMS)).decode("utf-8", "replace")
        wanted = f"nuclei-templates-{version}.tar.gz"
        expected = next((ln.split()[0].lower() for ln in sums.splitlines() if ln.strip().endswith(wanted)), "")
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise VerifyError("archive checksum not listed")
        data = await _get(client, ARCHIVE_URL.format(version=version), MAX_ARCHIVE)
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected:
            raise VerifyError(f"archive checksum mismatch: {digest} != {expected}")
        return await asyncio.to_thread(manifest_from_tar, data)
    except (httpx.HTTPError, ValueError, tarfile.TarError, OSError) as exc:
        raise VerifyError(f"reference: {type(exc).__name__}: {str(exc)[:160]}") from None
    finally:
        if own:
            await client.aclose()


async def verify(path: Path, version: str, client: httpx.AsyncClient | None = None) -> str:
    """Сверить каталог версии с эталоном и запомнить отпечаток. Пустая строка - прошел, иначе причина."""
    try:
        manifest = await reference(version, client)
        before = await asyncio.to_thread(signature, path)
        reason = await asyncio.to_thread(check_dir, path, manifest)
        if not reason and await asyncio.to_thread(signature, path) != before:
            reason = "the directory changed during the check"
    except VerifyError as exc:
        reason = str(exc)
    except OSError as exc:
        reason = f"read: {type(exc).__name__}"
    if reason:
        _verified.pop(str(path), None)
        return reason
    _verified[str(path)] = before
    return ""


def shared_current(root: Path) -> tuple[Path, str] | None:
    """Каталог текущей версии в томе (файл current), если он есть."""
    try:
        version = (root / "current").read_text().strip()
    except OSError:
        return None
    if not _VERSION.match(version):
        return None
    path = root / f"templates-{version}"
    return (path, version) if (path / "http").is_dir() else None


async def refresh(root: Path, client: httpx.AsyncClient | None = None) -> str:
    """Режим latest: сверить текущую версию тома, если она еще не сверена. Возвращает причину отказа или ""."""
    if SOURCE != "latest":
        return ""
    found = shared_current(root)
    if found is None:
        return ""
    path, version = found
    if verified(path):
        return ""
    if version in _failed and _failed[version] == await asyncio.to_thread(signature, path):
        return "already refused"
    reason = await verify(path, version, client)
    if reason:
        _failed[version] = await asyncio.to_thread(signature, path)
        log.error("nuclei templates %s from the shared volume are not used: %s; the scanner keeps the built-in "
                  "templates", version, reason, extra={"panel_action": ACTION})
    else:
        _failed.pop(version, None)
        log.info("nuclei templates %s from the shared volume match the release", version)
        panel_errors.resolve(ACTION)  # прежний отказ (другая версия, сбой загрузки) больше не актуален
    return reason


async def watch(root: Path, interval: float = INTERVAL) -> None:
    """Фоновая сверка тома в режиме latest: при старте и раз в interval."""
    if SOURCE != "latest":
        return
    while True:
        try:
            await refresh(root)
        except Exception:  # noqa: BLE001 - сверка не должна ронять сканер
            log.exception("nuclei templates check failed", extra={"panel_action": ACTION})
        await asyncio.sleep(interval)
