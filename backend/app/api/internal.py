"""Внутренний API сканера.

Сканер живет в отдельном контейнере без доступа к базе и ключам. Он видит
бэкенд только по отдельной внутренней сети и ходит сюда с токеном
KASKAN_SCANNER_TOKEN. nginx фронтенда проксирует только /api/, поэтому снаружи
/internal/ недоступен. Запрос, прошедший через прокси (есть X-Forwarded-For),
отвергается на всякий случай. Кроме токена проверяется адрес соединения: только сканер
(KASKAN_SCANNER_IPS, по умолчанию сервис scanner compose) и loopback. Соседи бэкенда по
сетям (фронтенд в app, feeds, matcher и notifier в db) до /internal не допускаются.

Токен один на все сканеры панели: сканер - доверенный компонент той же установки (свой контейнер,
своя внутренняя сеть scanapi). Задачу закрывает только тот, кто ее взял (runner в задаче), но сканер
с токеном может назваться любым именем. Отдельные токены на сканер - если появятся внешние сканеры.

Итог задачи: до MAX_RESULT байт - JSON в /finish; больше (много находок на подсети или большом
сайте) - тот же JSON в gzip в /finish-gz: до MAX_RESULT_GZ сжатого и MAX_RESULT_RAW после распаковки.
"""

import asyncio
import hmac
import ipaddress
import json
import logging
import time
import zlib
from collections import deque
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select

from app import clientip, errors, jobs, system, targets, wayback_cache
from app import panel_errors as pe
from app.api.collector import read_limited
from app.collector import report as report_mod
from app.config import get_settings
from app.deps import DbDep
from app.models import Asset, HostConnection, Job, PanelError
from app.schemas import ClaimIn, FinishIn, ProgressIn, RunnerName, ScannerErrorIn
from app.selfcheck import service as selfcheck_service
from app.selfcheck.sources import MAX_SBOM, Got

router = APIRouter(prefix="/internal", tags=["internal"], include_in_schema=False)
log = logging.getLogger("kaskan.internal")

MAX_RESULT = 512 * 1024
# сжатый итог (/finish-gz): тексты находок повторяются по правилам и сжимаются в десятки раз
MAX_RESULT_GZ = 4 * 1024 * 1024
MAX_RESULT_RAW = 16 * 1024 * 1024
# ошибки сканера: столько записей в минуту на процесс бэкенда, остальное молча отбрасывается
# (сканер сам складывает одинаковые, это страховка от зациклившегося сканера)
SCANNER_ERRORS_PER_MIN = 30

_scanner_hits: deque[float] = deque()
# SBOM сканера для самопроверки: сканер шлет его при старте, чаще раза в минуту не принимаем
SBOM_INTERVAL = 60
_sbom_at = 0.0


def _scanner_hit(now: float | None = None) -> bool:
    now = time.monotonic() if now is None else now
    while _scanner_hits and now - _scanner_hits[0] >= 60:
        _scanner_hits.popleft()
    if len(_scanner_hits) >= SCANNER_ERRORS_PER_MIN:
        return False
    _scanner_hits.append(now)
    return True


def reset_limits() -> None:
    global _sbom_at
    _scanner_hits.clear()
    _sbom_at = 0.0


_foreign_at = 0.0


def _note_foreign(request: Request) -> None:
    """Отказ по адресу - в журнал бэкенда не чаще раза в минуту: видно, если сканер стоит не там, где ждут
    (KASKAN_SCANNER_IPS)."""
    global _foreign_at
    now = time.monotonic()
    if now - _foreign_at >= 60:
        _foreign_at = now
        log.warning("internal API refused for %s: not in KASKAN_SCANNER_IPS",
                    request.client.host if request.client else "unknown")


async def scanner_auth(request: Request) -> None:
    token = get_settings().scanner_token
    if len(token) < 32:
        raise errors.fail(errors.SCANNER_DISABLED, status.HTTP_503_SERVICE_UNAVAILABLE)
    if "x-forwarded-for" in request.headers:
        raise errors.fail(errors.FORBIDDEN, status.HTTP_403_FORBIDDEN)
    if not clientip.scanner_peer(request):
        # токен один на установку: кроме сканера, в сети бэкенда его никто не должен предъявлять - фронтенд,
        # feeds, matcher и notifier до /internal не допускаются, даже если токен утек
        _note_foreign(request)
        raise errors.fail(errors.FORBIDDEN, status.HTTP_403_FORBIDDEN)
    given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    if not hmac.compare_digest(given.encode(), token.encode()):
        raise errors.fail(errors.UNAUTHORIZED, status.HTTP_401_UNAUTHORIZED)


Scanner = Annotated[None, Depends(scanner_auth)]


@router.post("/jobs/claim")
async def claim(body: ClaimIn, _: Scanner, db: DbDep, response: Response):
    await system.mark_scanner_seen(db)
    await db.commit()
    spec = await jobs.claim(db, body.runner, body.running)
    if spec is None:
        response.status_code = status.HTTP_204_NO_CONTENT
        return None
    return spec


@router.post("/jobs/{job_id}/progress")
async def progress(job_id: int, body: ProgressIn, _: Scanner, db: DbDep) -> dict:
    await system.mark_scanner_seen(db)
    await db.commit()
    return {"cancel": await jobs.heartbeat(db, job_id, body.runner, body.progress, body.message)}


def _parse_result(body: bytes) -> FinishIn:
    return FinishIn.model_validate(json.loads(body))


@router.post("/jobs/{job_id}/finish")
async def finish(job_id: int, _: Scanner, db: DbDep, request: Request) -> dict:
    """Итог задачи до MAX_RESULT байт JSON. Размер проверяется до разбора, в том числе без Content-Length
    (chunked): тело не читается в память сверх предела и не разбирается. Разбор - в потоке, как у /finish-gz."""
    body = await read_limited(request, MAX_RESULT)
    try:
        fin = await asyncio.to_thread(_parse_result, bytes(body))
    except (ValueError, RecursionError, ValidationError):
        raise errors.fail("bad_request") from None
    ok = await jobs.finish(db, job_id, fin.runner, fin.status, fin.result, fin.error)
    return {"accepted": ok}


class _TooLarge(Exception):
    pass


def _unpack_result(body: bytes, limit: int = MAX_RESULT_RAW) -> FinishIn:
    """gzip -> JSON итога задачи с пределом размера после распаковки (gzip-бомба не раздует память)."""
    d = zlib.decompressobj(wbits=31)
    raw = d.decompress(body, limit + 1)
    if len(raw) > limit or d.unconsumed_tail:
        raise _TooLarge()
    if not d.eof:
        raise ValueError("truncated gzip")
    return FinishIn.model_validate(json.loads(raw))


@router.post("/jobs/{job_id}/finish-gz")
async def finish_gz(job_id: int, _: Scanner, db: DbDep, request: Request) -> dict:
    """Итог задачи больше MAX_RESULT: тот же FinishIn, сжатый gzip. Разбор - в потоке, не в цикле событий."""
    body = await read_limited(request, MAX_RESULT_GZ)
    try:
        fin = await asyncio.to_thread(_unpack_result, body)
    except _TooLarge:
        raise errors.fail("too_large", status.HTTP_413_CONTENT_TOO_LARGE) from None
    except (ValueError, RecursionError, ValidationError, zlib.error, EOFError):
        raise errors.fail("bad_request") from None
    ok = await jobs.finish(db, job_id, fin.runner, fin.status, fin.result, fin.error)
    return {"accepted": ok}


@router.post("/jobs/{job_id}/report")
async def job_report(job_id: int, _: Scanner, db: DbDep, request: Request) -> dict:
    """Отчет коллектора, полученный сканером по SSH (сырой gzip)."""
    runner = request.headers.get("x-kaskan-runner", "")
    body = await read_limited(request, report_mod.MAX_COMPRESSED)
    job = await db.get(Job, job_id, with_for_update=True)
    if job is None or job.kind != "collect" or job.status != "running" or job.runner != runner:
        await db.rollback()
        raise errors.fail(errors.NOT_ACTIVE, status.HTTP_409_CONFLICT)
    asset = await db.get(Asset, job.asset_id)
    conn = await db.scalar(
        select(HostConnection).where(HostConnection.asset_id == job.asset_id, HostConnection.mode == "ssh",
                                     HostConnection.status == "active")
        .order_by(HostConnection.id.desc()).limit(1).with_for_update()
    )
    try:
        result = await report_mod.store(db, asset, conn, "ssh", body, job=job)
    except report_mod.ReportError as exc:
        await db.rollback()
        raise errors.fail("bad_report", reason=str(exc)) from None
    await db.commit()
    return result


@router.post("/jobs/{job_id}/k8s")
async def job_k8s(job_id: int, _: Scanner, db: DbDep, request: Request) -> dict:
    """Сведения из API Kubernetes, собранные сканером (gzip JSON)."""
    from app.api import k8s as k8s_api

    runner = request.headers.get("x-kaskan-runner", "")
    body = await read_limited(request, report_mod.MAX_COMPRESSED)
    job = await db.get(Job, job_id, with_for_update=True)
    if job is None or job.kind != "k8s" or job.status != "running" or job.runner != runner:
        await db.rollback()
        raise errors.fail(errors.NOT_ACTIVE, status.HTTP_409_CONFLICT)
    asset = await db.get(Asset, job.asset_id)
    try:
        result = await k8s_api.store(db, asset, job, body)
    except k8s_api.ReportError as exc:
        await db.rollback()
        raise errors.fail("bad_report", reason=str(exc)) from None
    await db.commit()
    return result


async def _wayback_host(db, job_id: int, request: Request) -> str:
    """Имя хоста идущего внешнего скана этого сканера (из объекта задачи, не из запроса)."""
    runner = request.headers.get("x-kaskan-runner", "")
    job = await db.get(Job, job_id)
    asset = await db.get(Asset, job.asset_id) if job is not None else None
    if job is None or asset is None or job.kind != "external" or job.status != "running" or job.runner != runner:
        raise errors.fail(errors.NOT_ACTIVE, status.HTTP_409_CONFLICT)
    try:
        host = wayback_cache.norm_host(targets.parse_asset(asset).host)
    except targets.TargetError:
        host = ""
    try:
        ipaddress.ip_address(host)
        host = ""
    except ValueError:
        pass
    if not host:
        raise errors.fail(errors.NOT_ACTIVE, status.HTTP_409_CONFLICT)
    return host


@router.get("/jobs/{job_id}/wayback")
async def wayback_get(job_id: int, _: Scanner, db: DbDep, request: Request, response: Response):
    """Список адресов хоста задачи из веб-архива, если он моложе 7 дней (app/wayback_cache.py); 204 - нет."""
    got = await wayback_cache.load(db, await _wayback_host(db, job_id, request))
    if got is None:
        response.status_code = status.HTTP_204_NO_CONTENT
        return None
    return got


@router.put("/jobs/{job_id}/wayback")
async def wayback_put(job_id: int, _: Scanner, db: DbDep, request: Request) -> dict:
    """Успешный ответ веб-архива по хосту задачи - в кэш на 7 дней. Тело - недоверенный ввод."""
    host = await _wayback_host(db, job_id, request)
    body = await read_limited(request, wayback_cache.MAX_BODY)
    try:
        data = wayback_cache.validate(json.loads(body))
    except (ValueError, RecursionError):
        data = None
    if data is None:
        raise errors.fail("bad_request")
    await wayback_cache.save(db, host, data)
    await db.commit()
    return {"stored": len(data["rows"])}


@router.post("/panel-error")
async def panel_error(body: ScannerErrorIn, _: Scanner, request: Request) -> dict:
    """Сбой самого сканера - в журнал ошибок панели. Сканер маскирует секреты сам, record
    маскирует еще раз: текст ошибки может содержать то, что прислала проверяемая система."""
    if not _scanner_hit():
        return {"recorded": False}
    head = f"Сканер: {body.runner}" + (f", задача #{body.job_id}" if body.job_id else "")
    action = (body.action.strip() or "scanner") + (f" #{body.job_id}" if body.job_id else "")
    rid = await pe.record(request.app.state.session_factory, source="scanner", action=action,
                          message=body.message, detail=f"{head}\n{body.detail}".rstrip())
    return {"recorded": rid is not None}


# Ошибки сканера, которые он сам закрывает, когда проверка снова проходит: самопроверка фаервола выхода идет раз
# в 6 часов, и без закрытия ошибка висела бы открытой после того, как фаервол поставили; сверка шаблонов nuclei
# из общего тома - так же
SELF_RESOLVED_ACTIONS = frozenset({"scanner egress self-check", "scanner nuclei templates check"})


class ScannerResolveIn(BaseModel):
    runner: RunnerName
    action: str = Field(min_length=1, max_length=200)


@router.post("/panel-error/resolve")
async def panel_error_resolve(body: ScannerResolveIn, _: Scanner, db: DbDep) -> dict:
    """Проверка сканера снова проходит: его открытые ошибки с этим действием закрываются (только из
    SELF_RESOLVED_ACTIONS и только этого сканера - по строке «Сканер: имя» в подробностях)."""
    if body.action not in SELF_RESOLVED_ACTIONS:
        raise errors.fail("bad_request")
    head = f"Сканер: {body.runner}"
    rows = (await db.scalars(select(PanelError).where(
        PanelError.source == "scanner", PanelError.action == body.action, PanelError.resolved.is_(False)))).all()
    now = datetime.now(UTC)
    done = 0
    for row in rows:
        if (row.detail or "").split("\n", 1)[0] == head:
            row.resolved, row.resolved_at, row.resolved_by, row.reopened = True, now, "scanner", False
            done += 1
    await db.commit()
    return {"resolved": done}


@router.post("/selfcheck/sbom")
async def selfcheck_sbom(_: Scanner, request: Request, db: DbDep) -> dict:
    """SBOM образа сканера (CycloneDX, запечен при сборке) для самопроверки панели (app/selfcheck).

    Сканер шлет его при старте. Это недоверенный ввод: разбирается с пределом размера,
    в matcher идет как SBOM образа. Пустое тело - в образе сканера SBOM нет."""
    global _sbom_at
    if not get_settings().selfcheck:
        return {"accepted": False}
    now = time.monotonic()
    if _sbom_at and now - _sbom_at < SBOM_INTERVAL:
        return {"accepted": False}
    body = await read_limited(request, MAX_SBOM)
    _sbom_at = now
    res = await selfcheck_service.apply(db, {"scanner": Got(body or None, "" if body else "no_sbom")})
    await db.commit()
    return {"accepted": True, "changed": res["changed"]}
