"""Проверка SBOM из CI: «стоп / можно» до выкатки.

    curl -sS --fail-with-body -H "Authorization: Bearer $KASKAN_TOKEN" \\
         -H "Content-Type: application/json" --data-binary @sbom.cdx.json \\
         "$KASKAN_URL/api/ci/sbom?project=shop-api&ref=$CI_COMMIT_SHA&fail_on=P2&wait=180"

Ответ: 200 - можно, 409 - стоп (есть уязвимости приоритета fail_on и выше),
202 - еще проверяется (опросить GET /api/ci/checks/{id}), 502 - проверить не
удалось. SBOM - CycloneDX или SPDX в JSON, до 20 МБ (можно gzip).
"""

import asyncio
import gzip
import json
import re
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import defer
from starlette.concurrency import run_in_threadpool

from app import audit, errors
from app.api.collector import read_limited
from app.clientip import client_ip
from app.collector import report as report_mod
from app.deps import AuthDep, DbDep
from app.models import CiCheck

router = APIRouter(prefix="/ci", tags=["ci"])

MAX_SBOM = 20 * 1024 * 1024
# распакованный gzip: втрое больше предела без сжатия, а не 200 МБ (разобранный JSON - ~5 размеров в памяти)
MAX_RAW = 64 * 1024 * 1024
MAX_COMPONENTS = 50_000
READ_SECONDS = 300
# очередь: у одного пользователя (со всеми его токенами) и всего - сколько проверок могут ждать matcher
MAX_QUEUED_USER = 5
MAX_QUEUED_TOTAL = 30
# сколько запросов могут одновременно ждать результат (wait); остальные сразу получают 202
MAX_WAITING = 8
_waiting = 0
# загрузки SBOM в работе (тело читается, разбирается): в базе их еще нет, поэтому лимиты очереди считают их
# здесь, иначе пачка параллельных загрузок проходила проверку очереди разом. Не больше MAX_UPLOADING всего:
# тело до 20 МБ лежит в памяти, пока ждет разбора. Бэкенд - один процесс, счетчики в памяти
MAX_UPLOADING = 4
_uploading: dict[str, int] = {}
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:-]{0,127}$")
Priority = Literal["P1", "P2", "P3", "P4"]
# колонки, которые меняет matcher: ожидание результата перечитывает только их, а не SBOM
_STATE = ["status", "verdict", "result", "error", "finished_at"]
NO_SBOM = [defer(CiCheck.sbom)]


def _text(raw: bytes | bytearray) -> str:
    """Текст SBOM в кодировке, которую понимал json.loads(bytes): UTF-8 (и с BOM), UTF-16, UTF-32."""
    try:
        return raw.decode(json.detect_encoding(raw)).removeprefix("\ufeff")
    except (UnicodeDecodeError, LookupError):
        raise report_mod.ReportError("bad_json") from None


def parse_sbom(body: bytes | bytearray) -> tuple[bytes, str, int]:
    """(SBOM в gzip для matcher, формат, число компонентов). ValueError(code) - не SBOM. Синхронно:
    вызывать в пуле потоков (разбор до 64 МБ JSON)."""
    try:
        text = _text(report_mod.decompress(body, MAX_RAW, MAX_SBOM) if body[:2] == b"\x1f\x8b" else body)
        doc = report_mod.load_json(text)
    except report_mod.ReportError as exc:
        raise ValueError(str(exc)) from None
    if not isinstance(doc, dict):
        raise ValueError("not_sbom")
    if doc.get("bomFormat") == "CycloneDX":
        items, fmt = doc.get("components"), "cyclonedx"
    elif str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        items, fmt = doc.get("packages"), "spdx"
    else:
        raise ValueError("not_sbom")
    if items is None:
        items = []
    if not isinstance(items, list):
        raise ValueError("bad_sbom")
    # вместе с вложенными (components у компонента): иначе один верхний компонент нес сотни тысяч вложенных
    n = len(items) if fmt == "spdx" else report_mod.count_components(items, MAX_COMPONENTS)
    if n > MAX_COMPONENTS:
        raise ValueError("too_many_components")
    del doc, items
    # matcher получает присланный текст как есть, сжатым: без повторной сериализации разобранного
    return gzip.compress(text.encode(), compresslevel=6, mtime=0), fmt, n


def _user_checks(username: str):
    """Проверки пользователя со всеми его токенами (requested_by: «имя» или «имя (token ...)»)."""
    esc = username.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return or_(CiCheck.requested_by == username, CiCheck.requested_by.like(esc + " (token %", escape="\\"))


class CheckOut(BaseModel):
    id: int
    project: str
    ref: str
    fail_on: str
    format: str
    components: int
    status: str
    verdict: str
    result: dict
    error: str
    requested_by: str
    created_at: datetime
    finished_at: datetime | None


def _out(c: CiCheck) -> CheckOut:
    return CheckOut(id=c.id, project=c.project, ref=c.ref, fail_on=c.fail_on, format=c.format,
                    components=c.components, status=c.status, verdict=c.verdict, result=c.result or {},
                    error=c.error, requested_by=c.requested_by, created_at=c.created_at, finished_at=c.finished_at)


def _response(c: CiCheck) -> JSONResponse:
    if c.status == "done":
        code = status.HTTP_409_CONFLICT if c.verdict == "stop" else status.HTTP_200_OK
    elif c.status == "failed":
        code = status.HTTP_502_BAD_GATEWAY
    else:
        code = status.HTTP_202_ACCEPTED
    return JSONResponse(_out(c).model_dump(mode="json"), status_code=code)


@router.post("/sbom")
async def submit(request: Request, auth: AuthDep, db: DbDep, project: str = Query(..., max_length=128),
                 ref: str = Query("", max_length=128), fail_on: Priority = "P2",
                 wait: int = Query(0, ge=0, le=300)) -> JSONResponse:
    if auth.user.role == "viewer":  # и для токена: ci-токен зрителя SBOM не отправляет
        raise errors.fail(errors.FORBIDDEN, status.HTTP_403_FORBIDDEN)
    if not PROJECT_RE.match(project):
        raise errors.fail("bad_project")
    username = auth.user.username
    # очередь до загрузки и разбора: лимит на пользователя (все его токены и проекты) и общий
    pending = CiCheck.status.in_(("queued", "running"))
    mine = await db.scalar(select(func.count()).select_from(CiCheck).where(pending, _user_checks(username)))
    total = await db.scalar(select(func.count()).select_from(CiCheck).where(pending))
    # после await выше - проверка и учет загрузки без await между ними
    uploading = sum(_uploading.values())
    if (mine + _uploading.get(username, 0) >= MAX_QUEUED_USER or total + uploading >= MAX_QUEUED_TOTAL
            or uploading >= MAX_UPLOADING):
        raise errors.fail("too_many_checks", status.HTTP_429_TOO_MANY_REQUESTS)
    _uploading[username] = _uploading.get(username, 0) + 1
    try:
        who = username + (f" (token {auth.token.name})" if auth.token is not None else "")
        await db.commit()  # загрузка и разбор - без соединения пула
        body = await read_limited(request, MAX_SBOM, READ_SECONDS)
        async with report_mod.heavy():
            try:
                sbom_gz, fmt, n = await run_in_threadpool(parse_sbom, body)
            except ValueError as exc:
                raise errors.fail(str(exc)) from None
        del body
        c = CiCheck(project=project, ref="".join(ch for ch in ref if ch.isprintable())[:128], fail_on=fail_on,
                    format=fmt, components=n, status="queued", requested_by=who[:80], sbom=sbom_gz)
        del sbom_gz
        db.add(c)
        await db.commit()
    finally:
        left = _uploading.get(username, 0) - 1
        if left > 0:
            _uploading[username] = left
        else:
            _uploading.pop(username, None)
    db.expire(c, ["sbom"])  # ожидание результата не держит SBOM в памяти сессии
    await audit.record(db, auth.user.username, "ci_check", f"ci:{project}", f"#{c.id} {fmt} {n} components",
                       client_ip(request))
    global _waiting
    if wait and _waiting < MAX_WAITING:
        # ожидающий запрос не держит соединение пула: commit после каждого чтения
        _waiting += 1
        try:
            for _ in range(wait // 2):
                if c.status in ("done", "failed"):
                    break
                await asyncio.sleep(2)
                await db.refresh(c, _STATE)
                await db.commit()
        finally:
            _waiting -= 1
    return _response(c)


@router.get("/checks/{check_id}")
async def get_check(check_id: int, _: AuthDep, db: DbDep) -> JSONResponse:
    c = await db.get(CiCheck, check_id, options=NO_SBOM)
    if c is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return _response(c)


@router.get("/checks", response_model=list[CheckOut])
async def list_checks(_: AuthDep, db: DbDep, project: str | None = Query(None, max_length=128),
                      limit: int = Query(50, ge=1, le=200)) -> list[CheckOut]:
    q = select(CiCheck).options(*NO_SBOM).order_by(CiCheck.id.desc()).limit(limit)
    if project:
        q = q.where(CiCheck.project == project)
    return [_out(c) for c in (await db.scalars(q)).all()]
