"""Коллектор: установка на серверы, прием отчетов, подключения и снимки.

Публичная часть (/api/collector/...) без сессии: установочный скрипт,
подписанные сборки, регистрация установки, отчеты и опрос агента. Доступ к
изменяющим запросам - только по токенам подключения (Bearer). Неверные
токены считаются неудачами и упираются в лимит по адресу; запрос с верным
токеном лимит не останавливает (агенты за общим NAT с чужим перебором).

Отчет и регистрация: токен проверяется без блокировки строки, затем тело
читается с пределом и таймаутом, отчет разбирается в пуле потоков (по одному
за раз), и только потом подключение берется FOR UPDATE: медленная загрузка не
держит ни соединение пула, ни блокировку.

Помощник в кластере (mode=cluster) ходит в те же пути: регистрация, опрос и
отчет. Тип отчета определяется подключением токена: снимок кластера проходит
те же normalize/store и проверки, что снимок от сканера (app/api/k8s.py).
"""

import asyncio
import base64
import contextlib
import gzip
import hashlib
import json
import logging
import os
import re
import weakref
import zlib
from collections.abc import Hashable, Iterator
from datetime import datetime, timedelta
from typing import Literal, NoReturn

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer
from starlette.concurrency import run_in_threadpool

from app import audit, errors, jobs, k8s_push, ratelimit
from app.clientip import client_ip
from app.collector import agent_build, service
from app.collector import dist as dist_mod
from app.collector import report as report_mod
from app.collector import status as conn_status
from app.config import VERSION, get_settings
from app.deps import AdminDep, AdminElevatedDep, AuthDep, DbDep, OperatorDep
from app.models import Asset, HostConnection, HostPackage, HostSnapshot
from app.sessions import utcnow

router = APIRouter(tags=["collector"])
log = logging.getLogger("kaskan.collector")

MAX_ENROLL_BODY = 64 * 1024
# загрузка тела: регистрация - сотни байт, отчет - мегабайты по медленному каналу
ENROLL_READ_SECONDS = 30
REPORT_READ_SECONDS = 600
RETRY_COLLECT_MINUTES = 30
# аренда команды «собирать»: без отчета панель повторяет ее через RETRY_COLLECT_MINUTES, а агенту, который
# вышел на связь новым процессом (служба перезапущена посреди сбора: самообновление, рестарт, перезагрузка),
# - сразу, пока выдач без отчета меньше MAX_COLLECT_ATTEMPTS. Дальше на карточке «сбор прерван»
MAX_COLLECT_ATTEMPTS = 3
# запас на сеть и разницу в долях секунды: процесс, стартовавший позже выдачи команды больше чем на столько, -
# точно не тот, что ее получил
RESTART_SLACK_SECONDS = 5


# Загрузки тел отчетов в работе (от начала чтения тела до записи снимка): одна на подключение и не больше
# UPLOADS_PARALLEL всего. Тело читается в память целиком (до report.MAX_COMPRESSED), а разбор идет по одному
# (report.heavy): без предела пачка параллельных загрузок с одним токеном держала бы в памяти десятки тел по
# 32 МБ, пока ждет разбора, и роняла бэкенд по памяти. Сверх предела - 429 до чтения тела: агент пришлет
# отчет при следующем сборе. Бэкенд - один процесс, поэтому счетчик в памяти (свой у цикла событий).
UPLOADS_PARALLEL = 6
UPLOAD_BUSY = "upload_busy"
UPLOAD_RETRY_SECONDS = 60
_uploads: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, set[Hashable]]" = weakref.WeakKeyDictionary()
# SBOM снимка отдается потоком: распакованный он в разы больше сжатого (до report.MAX_RAW)
SBOM_CHUNK = 256 * 1024


def _busy_uploads() -> set[Hashable]:
    loop = asyncio.get_running_loop()
    busy = _uploads.get(loop)
    if busy is None:
        busy = _uploads[loop] = set()
    return busy


@contextlib.contextmanager
def upload_slot(key: Hashable) -> Iterator[None]:
    """Место для загрузки тела отчета: занято тем же ключом (подключение, объект) или все места заняты - 429.
    Проверка и захват - без await между ними."""
    busy = _busy_uploads()
    if key in busy or len(busy) >= UPLOADS_PARALLEL:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, UPLOAD_BUSY,
                            {"Retry-After": str(UPLOAD_RETRY_SECONDS)})
    busy.add(key)
    try:
        yield
    finally:
        busy.discard(key)


# ---------------------------------------------------------------- общие помощники
async def read_limited(request: Request, limit: int, seconds: float | None = None) -> bytearray:
    """Тело запроса с пределом размера, в том числе без Content-Length, и с общим таймаутом загрузки.
    Буфер отдается как есть (без копии в bytes): отчет - десятки мегабайт."""
    raw = request.headers.get("content-length")
    if raw and raw.isdigit() and int(raw) > limit:
        raise errors.fail("too_large", status.HTTP_413_CONTENT_TOO_LARGE)
    buf = bytearray()
    try:
        async with asyncio.timeout(seconds):
            async for chunk in request.stream():
                buf += chunk
                if len(buf) > limit:
                    raise errors.fail("too_large", status.HTTP_413_CONTENT_TOO_LARGE)
    except TimeoutError:
        raise errors.fail("timeout", status.HTTP_408_REQUEST_TIMEOUT) from None
    return buf


def _bearer(request: Request) -> str:
    return request.headers.get("authorization", "").removeprefix("Bearer ").strip()


def _limit_key(request: Request) -> str:
    return "collector:" + client_ip(request)


def _token_failed(request: Request) -> NoReturn:
    """Неверный токен. Лимит по адресу проверяется только здесь: агент с верным токеном за тем же NAT,
    что и чужой перебор, не блокируется (токен - 256 случайных бит, перебором его не угадать)."""
    key = _limit_key(request)
    if ratelimit.is_locked(key):
        raise errors.fail(errors.RATE_LIMITED, status.HTTP_429_TOO_MANY_REQUESTS)
    ratelimit.record_failure(key)
    raise errors.fail(errors.UNAUTHORIZED, status.HTTP_401_UNAUTHORIZED)


async def _check_source(db: AsyncSession, conn: HostConnection, request: Request) -> None:
    """При KASKAN_COLLECTOR_IPS=auto пускает только адреса подключения. Отказ
    запоминается в подключении: окно подключения покажет адрес и предложит его разрешить."""
    s = get_settings()
    ip = client_ip(request)
    if service.source_allowed(conn, ip, s.agent_allow_ips, s.collector_ips):
        return
    if conn.mode == "cluster" and conn.status == "pending" and not conn.source_ips:
        # адрес выхода кластера заранее не известен: первая регистрация его запоминает
        return
    conn_id = conn.id
    await db.rollback()
    await _note_error(db, conn_id, f"ip_denied:{ip}")
    raise errors.fail("ip_denied", status.HTTP_403_FORBIDDEN, ip)


def _dist(platform: str = dist_mod.LINUX) -> dist_mod.Dist:
    s = get_settings()
    return dist_mod.load(s.collector_dist, s.collector_pubkey, platform)


def _require_dist(platform: str = dist_mod.LINUX) -> dist_mod.Dist:
    d = _dist(platform)
    if not d.ok:
        raise errors.fail("collector_unavailable", status.HTTP_503_SERVICE_UNAVAILABLE, d.error)
    return d


# ---------------------------------------------------------------- публичная часть
@router.get("/collector/install.sh")
async def install_script() -> PlainTextResponse:
    """Быстрый способ: установщик с панели. Ключи релиза плюс ключ этой панели,
    если его нет среди ключей релиза, поэтому такой установщик доверяет панели.
    Проверенный способ берет установщик из релиза на GitHub."""
    d = _require_dist()
    text = dist_mod.panel_installer(get_settings().collector_pubkey, d.version)
    return PlainTextResponse(text, media_type="text/x-shellscript; charset=utf-8")


@router.get("/collector/install.ps1")
async def install_script_windows() -> PlainTextResponse:
    """Установщик для Windows Server (PowerShell от администратора): те же ключи, что у
    install.sh панели, проверка подписи манифеста Windows и SHA-256 сборки до запуска.
    С BOM: Windows PowerShell 5.1 читает файл .ps1 без BOM в кодировке ANSI и ломается на
    кириллице; команда через Invoke-RestMethod срезает его (.TrimStart([char]0xFEFF))."""
    d = _require_dist(dist_mod.WINDOWS)
    text = dist_mod.panel_installer(get_settings().collector_pubkey, d.version, dist_mod.WINDOWS_INSTALLER)
    return PlainTextResponse("﻿" + text, media_type="text/plain; charset=utf-8")


@router.get("/collector/manifest-windows.txt")
async def manifest_windows() -> Response:
    return Response(_require_dist(dist_mod.WINDOWS).manifest, media_type="text/plain; charset=us-ascii")


@router.get("/collector/manifest-windows.sig")
async def manifest_windows_sig() -> Response:
    return Response(_require_dist(dist_mod.WINDOWS).signature + "\n", media_type="text/plain; charset=us-ascii")


@router.get("/collector/manifest-windows-legacy.txt")
async def manifest_windows_legacy() -> Response:
    return Response(_require_dist(dist_mod.WINDOWS_LEGACY).manifest, media_type="text/plain; charset=us-ascii")


@router.get("/collector/manifest-windows-legacy.sig")
async def manifest_windows_legacy_sig() -> Response:
    d = _require_dist(dist_mod.WINDOWS_LEGACY)
    return Response(d.signature + "\n", media_type="text/plain; charset=us-ascii")


_legacy_exe: dict[tuple, bytes] = {}


def _read_legacy_exe(path: str, size: int) -> bytes:
    try:
        with gzip.open(path, "rb") as f:
            return f.read(size + 1)
    except (OSError, EOFError):
        return b""


@router.get("/collector/kaskan-agent-legacy.exe")
async def legacy_exe() -> Response:
    """Сборка для Windows Server 2008 R2 SP1 - 2012 R2 без сжатия: администратор скачивает ее и запускает
    kaskan-agent.exe install (на этих серверах нет штатной распаковки gzip). Отдается только та, что совпала
    с подписанным манифестом по размеру и SHA-256; сам exe перед установкой сверяет себя с манифестом еще раз."""
    d = _require_dist(dist_mod.WINDOWS_LEGACY)
    arch = dist_mod.LEGACY_ARCHES[0]
    if arch not in d.artifacts:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    want, size = d.artifacts[arch]
    path = dist_mod.artifact_path(get_settings().collector_dist, arch, dist_mod.WINDOWS_LEGACY)
    try:
        key = (path, os.stat(path).st_mtime_ns, want)
    except OSError:
        raise errors.fail("collector_unavailable", status.HTTP_503_SERVICE_UNAVAILABLE, "no_dist") from None
    data = _legacy_exe.get(key)
    if data is None:
        # распаковка и SHA-256 ~10 МБ - в пуле потоков, чтобы не держать цикл событий
        data = await run_in_threadpool(_read_legacy_exe, path, size)
        if len(data) != size or hashlib.sha256(data).hexdigest() != want:
            raise errors.fail("collector_unavailable", status.HTTP_503_SERVICE_UNAVAILABLE, "bad_artifact")
        _legacy_exe.clear()
        _legacy_exe[key] = data
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": 'attachment; filename="kaskan-agent.exe"',
                             "X-Content-Type-Options": "nosniff"})


@router.get("/collector/manifest.txt")
async def manifest() -> Response:
    return Response(_require_dist().manifest, media_type="text/plain; charset=us-ascii")


@router.get("/collector/manifest.sig")
async def manifest_sig() -> Response:
    return Response(_require_dist().signature + "\n", media_type="text/plain; charset=us-ascii")


@router.get("/collector/download/{arch}")
async def download(arch: str) -> FileResponse:
    """Сборка Linux (amd64, arm64) или Windows (windows-amd64, windows-amd64-legacy) из подписанного манифеста."""
    platform = dist_mod.LINUX
    if arch == "windows-amd64-legacy":
        platform, arch = dist_mod.WINDOWS_LEGACY, "amd64-legacy"
    elif arch.startswith("windows-"):
        platform, arch = dist_mod.WINDOWS, arch.removeprefix("windows-")
    d = _require_dist(platform)
    if arch not in d.artifacts:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    name = dist_mod.artifact_name(arch, platform)
    return FileResponse(os.path.join(get_settings().collector_dist, name), media_type="application/gzip", filename=name)


@router.post("/collector/enroll")
async def enroll(request: Request, db: DbDep) -> PlainTextResponse:
    token = _bearer(request)
    conn = await service.by_enroll_token(db, token, lock=False)
    if conn is None or conn.mode == "once":
        await db.rollback()
        _token_failed(request)
    await _check_source(db, conn, request)
    conn_id = conn.id
    await db.rollback()  # тело читается без соединения пула и блокировки
    try:
        body = json.loads(await read_limited(request, MAX_ENROLL_BODY, ENROLL_READ_SECONDS))
        if not isinstance(body, dict):
            raise ValueError
    except (ValueError, RecursionError):
        raise errors.fail("bad_request") from None
    conn = await service.by_enroll_token(db, token)
    if conn is None or conn.id != conn_id:
        await db.rollback()  # токен погашен, пока шла загрузка: это не перебор
        raise errors.fail(errors.UNAUTHORIZED, status.HTTP_401_UNAUTHORIZED)
    ip = client_ip(request)
    try:
        answer = await service.enroll(db, conn, body, ip)
    except service.ConnectionError_ as exc:
        await db.rollback()
        if str(exc) == "cluster_busy":
            # повторная регистрация кластера с нового адреса при живом поде: видно в подключении
            await _note_error(db, conn_id, f"cluster_busy:{ip}")
        raise errors.fail(str(exc)) from None
    # новая установка того же режима заменяет прежнюю
    await db.execute(
        update(HostConnection)
        .where(HostConnection.asset_id == conn.asset_id, HostConnection.mode == conn.mode,
               HostConnection.id != conn.id, HostConnection.status.in_(("pending", "active")))
        .values(status="revoked", enroll_token_hash=None, agent_token_hash=None)
    )
    await db.commit()
    await audit.record(db, "installer", "collector_enroll", f"connection:{conn.id}",
                       f"{conn.mode} {conn.hostname}", ip)
    return PlainTextResponse("".join(f"{k}={v}\n" for k, v in answer.items()))


@router.post("/collector/hello")
async def hello(request: Request, db: DbDep) -> dict:
    """Первый шаг установщика: токен верный и адрес пускают. Отвечает сразу,
    до долгого сбора; панель видит, что сервер до нее достучался."""
    conn = await service.by_enroll_token(db, _bearer(request))
    if conn is None:
        await db.rollback()
        _token_failed(request)
    await _check_source(db, conn, request)
    conn.last_seen_at, conn.remote_ip = utcnow(), client_ip(request)[:64]
    if conn.last_error.startswith("ip_denied:"):
        conn.last_error = ""
    await db.commit()
    return {"ok": True, "mode": conn.mode}


async def _report_conn(db: AsyncSession, token: str, *, lock: bool) -> HostConnection | None:
    if token.startswith(service.AGENT_PREFIX):
        return await service.by_agent_token(db, token, lock=lock)
    conn = await service.by_enroll_token(db, token, lock=lock)
    return conn if conn is not None and conn.mode == "once" else None


# Разбор недоверенного отчета (до базы): кривой тип, не учтенный проверкой, - отказ отчета с причиной в
# подключении, а не 500. При записи ловятся только ReportError и отказ базы принять значение
_BAD_INPUT = (report_mod.ReportError, TypeError, AttributeError, KeyError, IndexError, RecursionError, UnicodeError)


@router.post("/collector/report")
async def receive_report(request: Request, db: DbDep) -> dict:
    from app.api import k8s as k8s_api

    token = _bearer(request)
    conn = await _report_conn(db, token, lock=False)
    if conn is None:
        await db.rollback()
        _token_failed(request)
    await _check_source(db, conn, request)
    if service.report_too_soon(conn, utcnow()):
        await db.rollback()
        raise errors.fail("too_frequent", status.HTTP_429_TOO_MANY_REQUESTS)
    conn_id, cluster = conn.id, conn.mode == "cluster"
    await db.rollback()  # медленная загрузка не держит соединение пула и блокировку подключения
    # место берется до чтения тела: параллельные загрузки с одним токеном не копят тела в памяти
    with upload_slot(("connection", conn_id)):
        body = await read_limited(request, report_mod.MAX_COMPRESSED, REPORT_READ_SECONDS)
        async with report_mod.heavy():
            try:
                if cluster:
                    prepared = await run_in_threadpool(k8s_api.prepare, body)
                else:
                    prepared = await report_mod.prepare_async(body)
            except (*_BAD_INPUT, k8s_api.ReportError) as exc:
                if not isinstance(exc, ValueError):
                    log.warning("report of connection %s: %s while parsing", conn_id, type(exc).__name__)
                await _bad_report(db, conn_id, exc)
            size = len(body)
            del body
            conn = await _report_conn(db, token, lock=True)
            if conn is None or conn.id != conn_id:
                await db.rollback()  # токен погашен, пока шла загрузка: это не перебор
                raise errors.fail(errors.UNAUTHORIZED, status.HTTP_401_UNAUTHORIZED)
            asset = await db.get(Asset, conn.asset_id)
            ip = client_ip(request)
            try:
                if cluster:
                    if asset is None or asset.kind != "cluster":
                        await db.rollback()
                        raise errors.fail("not_a_cluster")
                    result = await k8s_api.store(db, asset, None, conn=conn, requested_by=f"cluster:{conn.id}",
                                                 doc=prepared, size=size)
                else:
                    result = await report_mod.store(db, asset, conn, conn.mode, requested_by=f"{conn.mode}:{conn.id}",
                                                    prepared=prepared)
            except (report_mod.ReportError, k8s_api.ReportError) as exc:
                await _bad_report(db, conn_id, exc)
            except DBAPIError as exc:
                if errors.bad_value(exc):
                    await _bad_report(db, conn_id, report_mod.ReportError("bad_value"))
                raise
            del prepared
            conn.remote_ip = ip[:64]
            if conn.mode == "once":
                # разовый токен израсходован
                conn.status, conn.enroll_token_hash, conn.enroll_expires_at = "done", None, None
                conn.installed_at = utcnow()
            await db.commit()
    return {"accepted": True, "snapshot_id": result["snapshot_id"], "packages": result.get("packages", 0)}


async def _bad_report(db: AsyncSession, conn_id: int, exc: Exception) -> NoReturn:
    """Отчет не принят: 400 bad_report и причина в подключении (окно подключения ее покажет)."""
    reason = str(exc) if isinstance(exc, ValueError) and str(exc) else f"bad_report:{type(exc).__name__}"
    await db.rollback()
    await _note_error(db, conn_id, reason)
    raise errors.fail("bad_report", reason=reason) from None


async def _note_error(db: AsyncSession, conn_id: int, error: str) -> None:
    await db.execute(update(HostConnection).where(HostConnection.id == conn_id).values(last_error=error[:500]))
    await db.commit()


class AgentUpdateIn(BaseModel):
    """Итог последней попытки самообновления (collector/update.go). Только для показа:
    значения проверяются, неизвестное отбрасывается, а не ломает опрос."""

    model_config = ConfigDict(populate_by_name=True)

    status: str = Field(default="", max_length=32)
    version: str = Field(default="", max_length=64)
    from_version: str = Field(default="", max_length=64, alias="from")
    at: str = Field(default="", max_length=64)
    error: str = Field(default="", max_length=2000)
    # когда таймер самообновления последний раз сверялся с панелью
    checked: str = Field(default="", max_length=64)


class PollIn(BaseModel):
    version: str = Field(default="", max_length=32)
    hostname: str = Field(default="", max_length=255)
    # включено ли самообновление в /etc/kaskan/agent.conf; None - агент не сообщает
    auto_update: bool | None = None
    update: AgentUpdateIn | None = None
    # почему не удался последний сбор (помощник в кластере): показывается в подключении
    error: str = Field(default="", max_length=2000)
    # сборка агента (app/collector/agent_build.py): SHA-256 бинарника, дата выпуска, архитектура.
    # Старые агенты полей не шлют; неверные значения отбрасываются, а не ломают опрос
    build: str = Field(default="", max_length=128)
    released: str = Field(default="", max_length=64)
    arch: str = Field(default="", max_length=32)  # windows-amd64-legacy - 20 символов
    # сколько образов агент пришлет в отчете и примет в known_images (агент с образами Kubernetes);
    # 0 - старый агент: до 15 образов и не больше 4 КБ ответа. Сверх предела панели - урезается
    max_images: int = 0
    # сколько секунд работает процесс агента: по нему панель видит, что команду собирать получил прежний
    # процесс (агент перезапущен посреди сбора). Старые агенты поле не шлют; вне пределов - как нет
    uptime: int | None = None


UPDATE_STATUSES = ("pending", "ok", "rolled_back", "failed")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _when(value: str, now: datetime) -> datetime | None:
    """Время от агента: только RFC 3339 с часовым поясом и не из будущего."""
    try:
        at = datetime.fromisoformat(value)
    except ValueError:
        return None
    return min(at, now) if at.tzinfo is not None else None


def _store_build(conn: HostConnection, body: PollIn, now: datetime) -> None:
    """Сборка агента. Каждый опрос заменяет прежнее: старый агент без полей - «не сообщает»."""
    conn.agent_build = body.build if _SHA256.match(body.build) else ""
    conn.agent_arch = body.arch if body.arch in dist_mod.AGENT_ARCHES else ""
    released = _when(body.released, now) if conn.agent_build else None
    if released is None:
        # дату не прислал: если агент работает на сборке, которую раздает панель, она известна
        platform, arch = dist_mod.agent_platform(conn.agent_arch)
        released = agent_build.released_for(_dist(platform), arch, conn.agent_build)
    conn.agent_released = released


def _restarted(conn: HostConnection, body: PollIn, prev_build: str, now: datetime) -> bool:
    """Агент вышел на связь новым процессом после выдачи команды собирать: тот процесс, что ее получил,
    остановлен, и отчета по ней не будет. Новый агент сообщает uptime (часы сервера не нужны: момент старта
    считается по часам панели), старый - только сборку: смена сборки - это самообновление."""
    if conn.collect_started_at is None:
        return False
    if body.uptime is not None and 0 <= body.uptime <= 10**9:
        started = now - timedelta(seconds=body.uptime)
        return started > conn.collect_started_at + timedelta(seconds=RESTART_SLACK_SECONDS)
    return bool(prev_build) and bool(conn.agent_build) and conn.agent_build != prev_build


def _store_update(conn: HostConnection, body: PollIn, now: datetime) -> None:
    conn.agent_auto_update = body.auto_update
    u = body.update
    conn.agent_update_checked = _when(u.checked, now) if u is not None else None
    if u is None or u.status not in UPDATE_STATUSES:
        return
    conn.agent_update_status = u.status
    conn.agent_update_version = u.version if dist_mod.valid_version(u.version) else ""
    conn.agent_update_from = u.from_version if dist_mod.valid_version(u.from_version) else ""
    conn.agent_update_at = _when(u.at, now)
    conn.agent_update_error = "".join(ch if ch.isprintable() else " " for ch in u.error)[:300]


@router.post("/collector/agent/poll")
async def agent_poll(body: PollIn, request: Request, db: DbDep) -> dict:
    conn = await service.by_agent_token(db, _bearer(request))
    if conn is None:
        await db.rollback()
        _token_failed(request)
    await _check_source(db, conn, request)
    now = utcnow()
    conn.last_seen_at, conn.remote_ip = now, client_ip(request)[:64]
    # версия и имя сервера - недоверенный ввод (агент или его токен у чужого): версия только
    # формата сборок, иначе прежняя; из имени выброшены управляющие и bidi-символы
    if dist_mod.valid_version(body.version):
        conn.agent_version = body.version
    prev_build = conn.agent_build
    _store_update(conn, body, now)
    _store_build(conn, body, now)
    if hostname := service.clean_hostname(body.hostname):
        conn.hostname = hostname
    if conn.mode == "cluster" and body.error:
        conn.last_error = "".join(ch if ch.isprintable() else " " for ch in body.error)[:300]
    collect = service.is_due(conn, now)
    fresh = True
    if collect and conn.collect_started_at is not None:
        # уже просили собрать и отчета пока нет: повтор не чаще раза в 30 минут, если только человек
        # не нажал «Собрать сейчас» после этого или команду не унес остановленный процесс агента
        requested_after = conn.collect_requested_at is not None and conn.collect_requested_at > conn.collect_started_at
        recent = (now - conn.collect_started_at).total_seconds() < RETRY_COLLECT_MINUTES * 60
        last_ok = conn.last_report_at is not None and conn.last_report_at >= conn.collect_started_at
        fresh = requested_after or last_ok
        lost = _restarted(conn, body, prev_build, now) and conn.collect_attempts < MAX_COLLECT_ATTEMPTS
        if recent and not fresh and not lost:
            collect = False
    answer: dict = {"collect": collect, "poll_seconds": get_settings().collector_poll_seconds}
    if collect:
        conn.collect_started_at = now
        conn.collect_attempts = 1 if fresh else conn.collect_attempts + 1
        if conn.mode == "agent":
            # образы со свежим SBOM: агент не строит их SBOM, а отчет получит прежний.
            # Старый агент поле не читает (лишние поля он отбрасывает)
            limit = min(max(body.max_images, 0), report_mod.MAX_IMAGES)
            if limit > report_mod.LEGACY_MAX_IMAGES:
                # агент сказал, сколько примет: столько образов в отчете и ID в known_images
                answer["max_images"] = limit
                answer["known_images"] = await report_mod.fresh_image_ids(db, conn.asset_id, now, limit)
            else:
                answer["known_images"] = await report_mod.fresh_image_ids(db, conn.asset_id, now)
    await db.commit()
    return answer


# ---------------------------------------------------------------- для интерфейса
class CollectorInfo(BaseModel):
    available: bool
    error: str
    version: str
    released: str
    fingerprint: str
    ssh_public_key: str
    poll_seconds: int
    enroll_minutes: int
    # проверяет ли панель адреса серверов (KASKAN_COLLECTOR_IPS=auto)
    ip_check: bool = False
    # адреса, с которых панель ходит по SSH: from= по умолчанию; пусто - не задано
    ssh_from: str = ""
    # отпечатки ключей релиза (signing-keys.txt): их же публикуют SECURITY.md и release notes
    release_fingerprints: list[str] = []
    # ключ подписи сборок этой панели - один из ключей релиза
    key_published: bool = False
    # релиз установщика для проверенного способа (версия панели)
    release_version: str = ""
    release_url: str = ""
    # сборка для Windows Server 2008 R2 SP1 - 2012 R2 (manifest-windows-legacy.txt): версия и SHA-256 exe, чтобы
    # администратор сверил скачанный файл (certutil -hashfile); пусто - сборки нет
    legacy_version: str = ""
    legacy_sha256: str = ""


@router.get("/collector/info", response_model=CollectorInfo)
async def info(_: AuthDep, db: DbDep) -> CollectorInfo:
    d = _dist()
    s = get_settings()
    pub = await service.ssh_public_key(db)
    ssh_from = await service.panel_ssh_from(db)
    await db.commit()
    legacy = _dist(dist_mod.WINDOWS_LEGACY)
    legacy_art = legacy.artifacts.get(dist_mod.LEGACY_ARCHES[0]) if legacy.ok else None
    return CollectorInfo(available=d.ok, error=d.error, version=d.version, released=d.released,
                         legacy_version=legacy.version if legacy_art else "",
                         legacy_sha256=legacy_art[0] if legacy_art else "",
                         fingerprint=d.fingerprint, ssh_public_key=pub, ip_check=s.collector_ips == "auto",
                         poll_seconds=s.collector_poll_seconds, enroll_minutes=s.collector_enroll_minutes,
                         ssh_from=ssh_from,
                         release_fingerprints=[dist_mod.fingerprint(dist_mod.decode_pubkey(k))
                                               for k in dist_mod.release_keys()],
                         key_published=dist_mod.key_published(s.collector_pubkey),
                         release_version=VERSION, release_url=f"{dist_mod.RELEASES_URL}/tag/v{VERSION}")


class SshFromIn(BaseModel):
    ssh_from: str = Field(default="", max_length=255)


class SshFromOut(BaseModel):
    ssh_from: str


@router.put("/collector/ssh-from", response_model=SshFromOut)
async def set_ssh_from(body: SshFromIn, request: Request, auth: AdminElevatedDep, db: DbDep) -> SshFromOut:
    """Адреса панели для from= в authorized_keys новых SSH-подключений. Уже
    установленные учетки не меняются: from= записан на сервере при установке."""
    try:
        value = await service.set_panel_ssh_from(db, body.ssh_from)
    except service.ConnectionError_ as exc:
        raise errors.fail(str(exc)) from None
    await db.commit()
    await audit.record(db, auth.user.username, "collector_ssh_from", "settings", value or "-", client_ip(request))
    return SshFromOut(ssh_from=value)


class ConnectionOut(BaseModel):
    id: int
    asset_id: int
    mode: str
    status: str
    hostname: str
    remote_ip: str
    agent_version: str
    ssh_user: str
    ssh_port: int
    ssh_from: str
    source_ips: str = ""
    host_keys: list[str]
    ttl_minutes: int | None
    expires_at: datetime | None
    interval_minutes: int
    collect_requested_at: datetime | None
    last_seen_at: datetime | None
    last_report_at: datetime | None
    last_error: str
    installed_at: datetime | None
    created_by: str
    created_at: datetime
    enroll_expires_at: datetime | None
    uninstall_command: str
    # помощник в кластере: команда обновления (новый под берет свежую подписанную сборку)
    restart_command: str = ""
    # вычисляемое состояние (app/collector/status.py): код, тон ok|warn|bad|muted, с какого момента
    state: str = "off"
    state_tone: str = "muted"
    state_since: datetime | None = None
    # когда агент получил команду собирать и когда ждать его следующий опрос
    collect_started_at: datetime | None = None
    next_poll_at: datetime | None = None
    poll_seconds: int = 0
    # самообновление агента: включено ли на сервере (None - агент не сообщает), версия
    # подписанных сборок панели, если она новее коллектора на сервере, и итог последней попытки
    auto_update: bool | None = None
    available_version: str = ""
    update_status: str = ""
    update_version: str = ""
    update_from: str = ""
    update_at: datetime | None = None
    update_error: str = ""
    # сборка агента (app/collector/agent_build.py): SHA-256, архитектура, дата выпуска, последняя
    # проверка таймером; build_state - latest|build|version|unknown|'', agent_state - что показать
    # одной строкой (rolled_back|no_timer|disabled или build_state); что раздает панель, если отстал
    build: str = ""
    arch: str = ""
    build_released: datetime | None = None
    update_checked: datetime | None = None
    build_state: str = ""
    agent_state: str = ""
    available_build: str = ""
    available_released: str = ""


def _available_version(c: HostConnection) -> str:
    """Версия сборок панели, если она новее коллектора на этом сервере."""
    if c.mode == "once" or c.status != "active" or not c.agent_version:
        return ""
    d = _dist()
    return d.version if d.ok and dist_mod.version_less(c.agent_version, d.version) else ""


def _host_key_fp(key: str) -> str:
    kind, _, blob = key.partition(" ")
    try:
        raw = base64.b64decode(blob.split(" ")[0])
    except ValueError:
        return kind
    return f"{kind} SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def _conn_out(c: HostConnection) -> ConnectionOut:
    poll = conn_status.poll_interval()
    st = conn_status.state(c, utcnow(), poll)
    ab = agent_build.for_connection(c, _dist(dist_mod.agent_platform(c.agent_arch)[0]))
    return ConnectionOut(
        id=c.id, asset_id=c.asset_id, mode=c.mode, status=c.status, hostname=c.hostname, remote_ip=c.remote_ip,
        agent_version=c.agent_version, ssh_user=c.ssh_user, ssh_port=c.ssh_port, ssh_from=c.ssh_from,
        source_ips=c.source_ips,
        host_keys=[_host_key_fp(k) for k in c.host_keys or []], ttl_minutes=c.ttl_minutes, expires_at=c.expires_at,
        interval_minutes=c.interval_minutes, collect_requested_at=c.collect_requested_at,
        last_seen_at=c.last_seen_at, last_report_at=c.last_report_at, last_error=c.last_error,
        installed_at=c.installed_at, created_by=c.created_by, created_at=c.created_at,
        enroll_expires_at=c.enroll_expires_at if c.enroll_token_hash else None,
        uninstall_command=service.uninstall_command(c.mode),
        restart_command=k8s_push.restart_command() if c.mode == "cluster" else "",
        state=st.code, state_tone=st.tone, state_since=st.since, collect_started_at=c.collect_started_at,
        next_poll_at=st.next_poll_at, poll_seconds=int(poll.total_seconds()),
        auto_update=c.agent_auto_update, available_version=_available_version(c),
        update_status=c.agent_update_status, update_version=c.agent_update_version,
        update_from=c.agent_update_from, update_at=c.agent_update_at, update_error=c.agent_update_error,
        build=c.agent_build, arch=c.agent_arch, build_released=c.agent_released,
        update_checked=c.agent_update_checked, build_state=ab.build, agent_state=ab.state,
        available_build=ab.available_build, available_released=ab.available_released,
    )


async def _host_asset(db: AsyncSession, asset_id: int, mode: str = "", *, lock: bool = False) -> Asset:
    """lock - строка объекта FOR UPDATE, как у смены цели (assets.update_asset): подключение, выданное под
    старую цель, не переживает параллельную смену цели (та отзывает подключения, но этого еще не было)."""
    asset = await db.get(Asset, asset_id, with_for_update=lock or None, populate_existing=lock)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if mode == "cluster":
        # помощник в кластере - только у объекта «Кластер»
        if asset.kind != "cluster":
            raise errors.fail("not_a_cluster")
        return asset
    if asset.kind != "host":
        raise errors.fail("not_a_host")
    if asset.system:  # объект самой панели: сервер панели - отдельный объект (app/selfcheck)
        raise errors.fail(errors.SYSTEM_ASSET, status.HTTP_409_CONFLICT)
    return asset


@router.get("/assets/{asset_id}/connections", response_model=list[ConnectionOut])
async def list_connections(asset_id: int, _: AuthDep, db: DbDep) -> list[ConnectionOut]:
    rows = (await db.scalars(
        select(HostConnection).where(HostConnection.asset_id == asset_id).order_by(HostConnection.id.desc())
    )).all()
    return [_conn_out(c) for c in rows]


class ConnectionIn(BaseModel):
    mode: Literal["ssh", "agent", "once", "cluster"]
    panel_url: str = Field(min_length=8, max_length=255)
    # временная SSH-учетка: удаляется сама через столько минут (5 минут - 30 дней)
    ttl_minutes: int | None = Field(default=None, ge=5, le=43200)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    # from= в authorized_keys; не передан - адреса панели из настроек коллектора
    ssh_from: str | None = Field(default=None, max_length=255)
    interval_minutes: int = Field(default=720, ge=60, le=10080)
    # с каких адресов сервер ходит в панель; пусто - адрес объекта
    source_ips: str = Field(default="", max_length=1000)


class ConnectionCreated(BaseModel):
    connection: ConnectionOut
    token: str
    # быстрый способ: установщик с панели (доверяет панели)
    command: str
    # проверенный способ: установщик из релиза на GitHub со своими ключами
    verified_command: str = ""
    # быстрый способ без токена в команде: shell спрашивает токен после запуска (не попадает в историю shell)
    prompt_command: str = ""
    # проверенный способ без токена в команде: токен спрашивается после сверки SHA256SUMS
    verified_prompt_command: str = ""
    expires_at: datetime
    # помощник в кластере: манифест для kubectl apply (command - он же через heredoc)
    manifest: str = ""
    # агент Windows (только постоянный): команда PowerShell для всех версий с токеном внутри; пусто - на панели
    # нет сборки для Windows
    windows_command: str = ""


def _windows_command(url: str, token: str) -> str:
    if not _dist(dist_mod.WINDOWS).ok:
        return ""
    legacy = _dist(dist_mod.WINDOWS_LEGACY)
    art = legacy.artifacts.get(dist_mod.LEGACY_ARCHES[0]) if legacy.ok else None
    return service.windows_install_command(url, token, art[0] if art else "")


def _created(conn: HostConnection, url: str, token: str) -> ConnectionCreated:
    if conn.mode == "cluster":
        text = _cluster_manifest(url, token, conn.enroll_expires_at)
        return ConnectionCreated(connection=_conn_out(conn), token=token, command=k8s_push.apply_command(text),
                                 manifest=text, expires_at=conn.enroll_expires_at)
    return ConnectionCreated(
        connection=_conn_out(conn), token=token, command=service.install_command(url, conn.mode, token),
        prompt_command=service.prompt_install_command(url, conn.mode),
        verified_command=service.verified_install_command(url, conn.mode, token, dist_mod.release_download(VERSION)),
        verified_prompt_command=service.verified_prompt_install_command(url, conn.mode,
                                                                        dist_mod.release_download(VERSION)),
        windows_command=_windows_command(url, token) if conn.mode == "agent" else "",
        expires_at=conn.enroll_expires_at)


def _cluster_manifest(url: str, token: str, expires: datetime | None) -> str:
    """Манифест помощника: ключи релиза и, если сборки панели подписаны не ими, ключ панели
    (как у быстрого установщика). Порог анти-отката - сборка, которую панель раздает сейчас."""
    d = _require_dist()
    s = get_settings()
    try:
        return k8s_push.manifest(
            url, token, release_keys=dist_mod.release_keys(), panel_keys=[s.collector_pubkey],
            floor_version=d.version, floor_released=d.released,
            expires=expires.strftime("%Y-%m-%d %H:%M UTC") if expires else "")
    except (k8s_push.PushError, dist_mod.DistError) as exc:
        raise errors.fail("collector_unavailable", status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None


@router.post("/assets/{asset_id}/connections", response_model=ConnectionCreated,
             status_code=status.HTTP_201_CREATED)
async def create_connection(asset_id: int, body: ConnectionIn, request: Request, auth: AdminElevatedDep,
                            db: DbDep) -> ConnectionCreated:
    asset = await _host_asset(db, asset_id, body.mode, lock=True)
    url = (get_settings().panel_url or body.panel_url).rstrip("/")
    if not service.panel_url_ok(url):
        raise errors.fail("bad_panel_url")
    if body.mode == "cluster":
        _require_dist()  # манифесту помощника нужны подписанные сборки
    try:
        ssh_from = ""
        if body.mode == "ssh":
            raw = body.ssh_from if body.ssh_from is not None else await service.panel_ssh_from(db)
            ssh_from = service.normalize_from(raw)
        # адрес выхода кластера не известен заранее: его запомнит первая регистрация пода
        default = "" if body.mode == "cluster" else await service.default_sources(asset.target)
        sources = service.normalize_sources(body.source_ips or default)
    except service.ConnectionError_ as exc:
        raise errors.fail(str(exc)) from None
    # прежние неиспользованные токены этого режима больше не нужны
    await db.execute(
        update(HostConnection)
        .where(HostConnection.asset_id == asset.id, HostConnection.mode == body.mode,
               HostConnection.status == "pending")
        .values(status="revoked", enroll_token_hash=None)
    )
    conn = HostConnection(
        asset_id=asset.id, mode=body.mode, status="pending", ssh_port=body.ssh_port, ssh_from=ssh_from,
        source_ips=sources,
        ttl_minutes=body.ttl_minutes if body.mode == "ssh" else None, interval_minutes=body.interval_minutes,
        created_by=auth.user.username, host_keys=[],
    )
    db.add(conn)
    token = await service.issue_enroll_token(conn)
    await db.commit()
    await audit.record(db, auth.user.username, "connection_create", f"{asset.kind}:{asset.target}",
                       f"#{conn.id} {body.mode}" + (f" ttl {body.ttl_minutes}m" if conn.ttl_minutes else ""),
                       client_ip(request))
    return _created(conn, url, token)


async def _connection(db: AsyncSession, conn_id: int) -> HostConnection:
    conn = await db.get(HostConnection, conn_id, with_for_update=True)
    if conn is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return conn


class ReissueIn(BaseModel):
    panel_url: str = Field(min_length=8, max_length=255)


@router.post("/connections/{conn_id}/token", response_model=ConnectionCreated)
async def reissue_token(conn_id: int, body: ReissueIn, request: Request, auth: AdminElevatedDep,
                        db: DbDep) -> ConnectionCreated:
    conn = await _connection(db, conn_id)
    if conn.status != "pending":
        raise errors.fail(errors.NOT_ACTIVE)
    url = (get_settings().panel_url or body.panel_url).rstrip("/")
    if not service.panel_url_ok(url):
        raise errors.fail("bad_panel_url")
    token = await service.issue_enroll_token(conn)
    await db.commit()
    await audit.record(db, auth.user.username, "connection_token", f"connection:{conn.id}", conn.mode,
                       client_ip(request))
    return _created(conn, url, token)


@router.post("/connections/{conn_id}/collect", response_model=ConnectionOut)
async def collect_now(conn_id: int, request: Request, auth: OperatorDep, db: DbDep) -> ConnectionOut:
    conn = await _connection(db, conn_id)
    if conn.status != "active" or conn.mode not in ("ssh", "agent", "cluster"):
        raise errors.fail(errors.NOT_ACTIVE)
    conn.collect_requested_at = utcnow()
    if conn.mode == "ssh":
        try:
            await jobs.enqueue_collect(db, conn, auth.user.username)
        except jobs.JobError as exc:
            await db.rollback()
            raise errors.fail(exc.code, status.HTTP_409_CONFLICT) from None
    await db.commit()
    await audit.record(db, auth.user.username, "collect_request", f"connection:{conn.id}", conn.mode,
                       client_ip(request))
    return _conn_out(conn)


class SourcesIn(BaseModel):
    source_ips: str = Field(max_length=1000)


@router.put("/connections/{conn_id}/sources", response_model=ConnectionOut)
async def set_sources(conn_id: int, body: SourcesIn, request: Request, auth: AdminElevatedDep,
                      db: DbDep) -> ConnectionOut:
    """Адреса, с которых сервер ходит в пути коллектора. Только админ: это расширяет доступ к панели."""
    conn = await _connection(db, conn_id)
    try:
        conn.source_ips = service.normalize_sources(body.source_ips)
    except service.ConnectionError_ as exc:
        raise errors.fail(str(exc)) from None
    if conn.last_error.startswith("ip_denied:"):
        conn.last_error = ""
    await db.commit()
    await audit.record(db, auth.user.username, "connection_sources", f"connection:{conn.id}", conn.source_ips,
                       client_ip(request))
    return _conn_out(conn)


class ConnectionPatch(BaseModel):
    interval_minutes: int = Field(ge=60, le=10080)


@router.patch("/connections/{conn_id}", response_model=ConnectionOut)
async def update_connection(conn_id: int, body: ConnectionPatch, request: Request, auth: OperatorDep,
                            db: DbDep) -> ConnectionOut:
    conn = await _connection(db, conn_id)
    conn.interval_minutes = body.interval_minutes
    await db.commit()
    await audit.record(db, auth.user.username, "connection_update", f"connection:{conn.id}",
                       f"interval {body.interval_minutes}m", client_ip(request))
    return _conn_out(conn)


@router.delete("/connections/{conn_id}", response_model=ConnectionOut)
async def delete_connection(conn_id: int, request: Request, auth: AdminDep, db: DbDep) -> ConnectionOut:
    """Отключение на стороне панели: токены отозваны, сбор прекращен. На сервере
    учетку или службу удаляет команда uninstall_command."""
    conn = await _connection(db, conn_id)
    if conn.status in ("pending", "active"):
        conn.status = "revoked"
    conn.enroll_token_hash = conn.agent_token_hash = None
    conn.enroll_expires_at = None
    await db.commit()
    await audit.record(db, auth.user.username, "connection_delete", f"connection:{conn.id}", conn.mode,
                       client_ip(request))
    return _conn_out(conn)


# ---------------------------------------------------------------- снимки и пакеты
class SnapshotMeta(BaseModel):
    id: int
    asset_id: int
    connection_id: int | None
    job_id: int | None
    mode: str
    collected_at: datetime
    received_at: datetime
    agent_version: str
    hostname: str
    os_id: str
    os_version: str
    package_count: int
    sbom_components: int
    size_bytes: int
    has_sbom: bool


class HostState(BaseModel):
    snapshot: SnapshotMeta
    report: dict


def _meta(s: HostSnapshot, has_sbom: bool) -> SnapshotMeta:
    return SnapshotMeta(
        id=s.id, asset_id=s.asset_id, connection_id=s.connection_id, job_id=s.job_id, mode=s.mode,
        collected_at=s.collected_at, received_at=s.received_at, agent_version=s.agent_version,
        hostname=s.hostname, os_id=s.os_id, os_version=s.os_version, package_count=s.package_count,
        sbom_components=s.sbom_components, size_bytes=s.size_bytes, has_sbom=has_sbom,
    )


@router.get("/assets/{asset_id}/host", response_model=HostState | None)
async def host_state(asset_id: int, _: AuthDep, db: DbDep) -> HostState | None:
    # последний принятый (id), а не по collected_at от агента; SBOM (мегабайты) не читается
    row = (await db.execute(
        select(HostSnapshot, HostSnapshot.sbom.is_not(None)).options(defer(HostSnapshot.sbom))
        .where(HostSnapshot.asset_id == asset_id).order_by(HostSnapshot.id.desc()).limit(1)
    )).first()
    if row is None:
        return None
    snap, has_sbom = row
    # снимки до поля stats.queued: отложенный SBOM образа - не ошибка
    return HostState(snapshot=_meta(snap, has_sbom), report=report_mod.mark_sbom_queued(snap.report))


@router.get("/assets/{asset_id}/snapshots", response_model=list[SnapshotMeta])
async def list_snapshots(asset_id: int, _: AuthDep, db: DbDep) -> list[SnapshotMeta]:
    # только короткие поля: report (сотни КБ JSONB) и SBOM каждого снимка списку не нужны
    rows = await db.execute(
        select(HostSnapshot, HostSnapshot.sbom.is_not(None))
        .options(defer(HostSnapshot.report), defer(HostSnapshot.sbom), defer(HostSnapshot.summary))
        .where(HostSnapshot.asset_id == asset_id).order_by(HostSnapshot.id.desc())
    )
    return [_meta(s, has) for s, has in rows]


class PackageOut(BaseModel):
    origin: str
    type: str
    name: str
    version: str
    arch: str
    source: str
    source_version: str
    purl: str
    location: str


class PackagePage(BaseModel):
    total: int
    items: list[PackageOut]
    types: dict[str, int]


@router.get("/assets/{asset_id}/packages", response_model=PackagePage)
async def list_packages(
    asset_id: int, _: AuthDep, db: DbDep,
    q: str = Query(default="", max_length=100),
    type: str = Query(default="", max_length=32),  # noqa: A002 - имя параметра API
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100000),
) -> PackagePage:
    base = select(HostPackage).where(HostPackage.asset_id == asset_id)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        base = base.where(HostPackage.name.ilike(like) | HostPackage.source.ilike(like))
    types = dict((await db.execute(
        select(HostPackage.type, func.count()).where(HostPackage.asset_id == asset_id).group_by(HostPackage.type)
    )).all())
    if type:
        base = base.where(HostPackage.type == type)
    total = await db.scalar(select(func.count()).select_from(base.subquery()))
    rows = (await db.scalars(base.order_by(HostPackage.name, HostPackage.id).limit(limit).offset(offset))).all()
    return PackagePage(
        total=total or 0, types=types,
        items=[PackageOut(origin=p.origin, type=p.type, name=p.name, version=p.version, arch=p.arch,
                          source=p.source, source_version=p.source_version, purl=p.purl, location=p.location)
               for p in rows],
    )


@router.get("/snapshots/{snap_id}/sbom")
async def download_sbom(snap_id: int, _: AuthDep, db: DbDep) -> Response:
    snap = await db.get(HostSnapshot, snap_id)
    if snap is None or snap.sbom is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    name = "".join(ch for ch in (snap.hostname or f"asset-{snap.asset_id}") if ch.isalnum() or ch in "-_.")[:60]
    stamp = snap.collected_at.strftime("%Y%m%d-%H%M")
    sbom = snap.sbom
    await db.rollback()  # отдача потоком не держит соединение пула

    def chunks() -> Iterator[bytes]:
        # распаковка кусками в пуле потоков (StreamingResponse так обходит синхронный итератор): десятки
        # мегабайт JSON не распаковываются разом в цикле событий и не лежат в памяти целиком
        d = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)
        for i in range(0, len(sbom), SBOM_CHUNK):
            if out := d.decompress(sbom[i:i + SBOM_CHUNK], SBOM_CHUNK * 8):
                yield out
            while d.unconsumed_tail:
                if out := d.decompress(d.unconsumed_tail, SBOM_CHUNK * 8):
                    yield out
        if out := d.flush():
            yield out

    return StreamingResponse(chunks(), media_type="application/vnd.cyclonedx+json",
                             headers={"Content-Disposition": f'attachment; filename="sbom-{name}-{stamp}.cdx.json"'})


@router.post("/assets/{asset_id}/report")
async def upload_report(asset_id: int, request: Request, auth: OperatorDep, db: DbDep) -> dict:
    """Отчет из закрытого контура: kaskan-agent collect --out report.json.gz.

    Как прием от агента: тело читается с таймаутом и без открытой транзакции, под местом загрузки
    (одна на объект, общий предел с агентами)."""
    await _host_asset(db, asset_id)
    username = auth.user.username  # rollback делает объекты сессии просроченными
    await db.rollback()  # медленная загрузка не держит соединение пула
    with upload_slot(("asset", asset_id)):
        body = await read_limited(request, report_mod.MAX_COMPRESSED, REPORT_READ_SECONDS)
        asset = await _host_asset(db, asset_id)  # пока шла загрузка, объект могли удалить или сменить тип
        try:
            result = await report_mod.store(db, asset, None, "file", body, requested_by=username)
        except report_mod.ReportError as exc:
            await db.rollback()
            raise errors.fail("bad_report", reason=str(exc)) from None
        await db.commit()
    await audit.record(db, username, "report_upload", f"host:{asset.target}",
                       f"snapshot {result['snapshot_id']}, {len(body)} bytes", client_ip(request))
    return {"accepted": True, **result}
