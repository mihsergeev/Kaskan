"""Откуда берутся SBOM компонентов панели. Все источники - без выхода в интернет.

- backend: файл, запеченный в образ при сборке (Trivy rootfs, backend/Dockerfile);
- frontend и frontend-npm: запечены в образ nginx, бэкенд берет их с внутреннего порта 8081;
- db: запечен в образ PostgreSQL, бэкенд читает его функцией kaskan_db_sbom() (app/dbsetup.py: SECURITY DEFINER
  от суперпользователя, читает только этот файл), а без нее - pg_read_file учеткой суперпользователя;
- collector: модули Go из buildinfo подписанных сборок kaskan-agent в каталоге раздачи;
- scanner: присылает сам при старте (/internal/selfcheck/sbom), здесь не собирается.

Источник без SBOM (лабораторная сборка, старый образ, нет прав) дает Got(None, причина), а не
исключение: у компонента будет честное «нет данных».
"""

import asyncio
import gzip
import hashlib
import json
import logging
import os
from dataclasses import dataclass

import httpx
from sqlalchemy import text

from app.collector import dist as dist_mod
from app.config import Settings
from app.dbsetup import DB_SBOM, SBOM_FUNCTION
from app.selfcheck import gobin

log = logging.getLogger("kaskan.selfcheck")

MAX_SBOM = 32 * 1024 * 1024  # байт JSON на компонент
MAX_BINARY = 256 * 1024 * 1024
FETCH_TIMEOUT = 5


@dataclass
class Got:
    sbom: bytes | None
    error: str = ""


def read_file(path: str) -> Got:
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_SBOM + 1)
    except FileNotFoundError:
        return Got(None, "no_sbom")
    except OSError as exc:
        return Got(None, f"read_error: {type(exc).__name__}")
    if len(raw) > MAX_SBOM:
        return Got(None, "too_large")
    return Got(raw)


async def fetch(client: httpx.AsyncClient, url: str) -> Got:
    try:
        async with client.stream("GET", url) as r:
            if r.status_code == 404:
                return Got(None, "no_sbom")
            if r.status_code != 200:
                return Got(None, f"http_{r.status_code}")
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) > MAX_SBOM:
                    return Got(None, "too_large")
            return Got(bytes(buf))
    except httpx.HTTPError as exc:
        return Got(None, f"unreachable: {type(exc).__name__}")


async def frontend(base: str) -> dict[str, Got]:
    if not base:
        return {}
    base = base.rstrip("/")
    async with httpx.AsyncClient(timeout=FETCH_TIMEOUT, follow_redirects=False, trust_env=False) as client:
        web, npm = await asyncio.gather(fetch(client, f"{base}/frontend.cdx.json"),
                                        fetch(client, f"{base}/frontend-npm.cdx.json"))
    return {"frontend": web, "frontend-npm": npm}


async def database(factory) -> Got:
    """SBOM образа PostgreSQL изнутри самого PostgreSQL: другого канала к контейнеру базы нет.

    Роль kaskan_app читает его функцией kaskan_db_sbom(), которую создает шаг db-setup (app/dbsetup.py). Без
    функции (база до этого шага) - pg_read_file, он доступен только суперпользователю; у урезанной учетки прав
    не будет - это «нет данных», а не сбой."""
    try:
        async with factory() as db:
            if await db.scalar(text("SELECT to_regprocedure(:f) IS NOT NULL"), {"f": f"public.{SBOM_FUNCTION}()"}):
                raw = await db.scalar(text(f"SELECT public.{SBOM_FUNCTION}()"))
            else:
                raw = await db.scalar(text("SELECT pg_read_file(:p)"), {"p": DB_SBOM})
            await db.rollback()
    except Exception as exc:  # noqa: BLE001 - любой отказ базы здесь - просто нет данных
        msg = str(exc).lower()
        code = ("no_sbom" if "no such file" in msg or "could not open" in msg
                else "no_access" if "permission denied" in msg or "must be superuser" in msg
                else f"db_error: {type(exc).__name__}")
        return Got(None, code)
    if not raw:
        return Got(None, "no_sbom")
    data = raw.encode()
    return Got(None, "too_large") if len(data) > MAX_SBOM else Got(data)


_collector_cache: dict[bytes, Got] = {}


def collector(dist_dir: str, pubkey: str) -> Got:
    """CycloneDX сборок kaskan-agent: только из каталога с проверенной подписью манифеста."""
    d = dist_mod.load(dist_dir, pubkey)
    if not d.ok:
        return Got(None, "no_sbom" if d.error == "no_dist" else d.error)
    if d.manifest in _collector_cache:
        return _collector_cache[d.manifest]
    infos = []
    for arch, (sha, size) in sorted(d.artifacts.items()):
        try:
            with gzip.open(dist_mod.artifact_path(dist_dir, arch), "rb") as f:
                data = f.read(MAX_BINARY + 1)
        except (OSError, EOFError, dist_mod.DistError) as exc:
            return Got(None, f"read_error: {type(exc).__name__}")
        if len(data) != size or hashlib.sha256(data).hexdigest() != sha:
            return Got(None, "bad_artifact")  # бинарник не тот, что в подписанном манифесте
        try:
            infos.append(gobin.parse(data))
        except ValueError as exc:
            return Got(None, str(exc))
    doc = gobin.cyclonedx(infos, "kaskan-agent", d.version, d.released)
    got = Got(json.dumps(doc, separators=(",", ":"), sort_keys=True).encode())
    _collector_cache.clear()
    _collector_cache[d.manifest] = got
    return got


async def gather(factory, settings: Settings) -> dict[str, Got]:
    """Все источники, кроме сканера. Сеть - только внутренняя (nginx фронтенда)."""
    out: dict[str, Got] = {"backend": read_file(os.path.join(settings.sbom_dir, "backend.cdx.json"))}
    out.update(await frontend(settings.frontend_sbom_url))
    out["db"] = await database(factory)
    out["collector"] = await asyncio.to_thread(collector, settings.collector_dist, settings.collector_pubkey)
    return out
