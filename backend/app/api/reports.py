"""HTML-отчеты и выгрузки находок. Доступны и по токену API с правом read.

Находки, скрытые порогом показа или паузой объекта (app/threshold.py), входят в отчет и выгрузку
только с muted=1."""

import re
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Query, Request, Response, status
from pydantic import BaseModel

from app import audit, branding, datacache, errors, reports
from app.clientip import client_ip
from app.deps import AuthDep, DbDep
from app.reports import ai_brief, export
from app.reports.html import AUDIENCES, CSP, SECTIONS, render
from app.sessions import utcnow

router = APIRouter(tags=["reports"])

Scope = Literal["all", "group", "asset"]
Audience = Literal["exec", "ops", "audit"]
Kind = Literal["findings", "packages", "all"]
Status = Literal["open", "fixed", "accepted", "false_positive", "not_affected", "all"]


def _via(auth) -> str:
    return f" via token {auth.token.name}" if auth.token is not None else ""


def _file(body: str, media: str, name: str, extra: dict[str, str] | None = None) -> Response:
    return Response(body.encode("utf-8"), media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{name}"',
        "X-Content-Type-Options": "nosniff",
        # отчет нельзя открыть как страницу панели: песочница без скриптов
        "Content-Security-Policy": CSP + "; frame-ancestors 'none'; sandbox",
        **(extra or {}),
    })


async def _assets(db, scope: str, scope_id: int | None, limit: int = reports.MAX_ASSETS + 1):
    try:
        return await reports.resolve_scope(db, scope, scope_id, limit)
    except reports.ScopeError as exc:
        code = status.HTTP_404_NOT_FOUND if str(exc) == "not_found" else status.HTTP_400_BAD_REQUEST
        raise errors.fail(str(exc), code) from None


def _sections(raw: str | None) -> list[str] | None:
    """sections=summary,top,details,tasks - через запятую; без параметра - набор аудитории."""
    if raw is None:
        return None
    out = list(dict.fromkeys(s.strip() for s in raw.split(",") if s.strip()))
    if not out or any(s not in SECTIONS for s in out):
        raise errors.fail("bad_sections", reason=",".join(SECTIONS))
    return out


@router.get("/reports/html")
async def html_report(request: Request, auth: AuthDep, db: DbDep, scope: Scope = "all", id: int | None = None,
                      lang: Literal["ru", "en"] = "ru", audience: Audience = "ops",
                      sections: str | None = Query(None, max_length=200), muted: bool = False) -> Response:
    chosen = _sections(sections)
    await _assets(db, scope, id)
    try:
        rep = await reports.gather(db, scope, id, include_muted=muted)
    except reports.ScopeError as exc:
        raise errors.fail(str(exc), status.HTTP_404_NOT_FOUND) from None
    body = render(rep, lang, audience, chosen, await branding.report_brand(db))
    stamp = utcnow().strftime("%Y%m%d-%H%M")
    used = ",".join(s for s in SECTIONS if s in (chosen or AUDIENCES[audience]))
    await audit.record(db, auth.user.username, "report_html", f"{scope}:{id or ''}",
                       f"{len(rep.assets)} assets, {audience}: {used}{' +muted' if muted else ''}{_via(auth)}",
                       client_ip(request))
    return _file(body, "text/html; charset=utf-8", f"kaskan-report-{scope}{'-' + str(id) if id else ''}-{stamp}.html")


def _slug(name: str) -> str:
    """Имя для файла: латиница, цифры, точка, дефис; без латинских букв - пусто (тогда scope и id)."""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")[:60]
    return slug if re.search(r"[A-Za-z]", slug) else ""


@router.get("/reports/ai-brief")
async def ai_brief_report(request: Request, auth: AuthDep, db: DbDep, scope: Scope = "asset", id: int | None = None,
                          lang: Literal["ru", "en"] = "ru") -> Response:
    """Задание для ИИ-агента в Markdown («Передать ИИ»): те же задачи, что во вкладке «Задачи» и в
    HTML-отчете. Скрытое порогом показа или паузой не входит никогда (только числом в «исключено»)."""
    await _assets(db, scope, id)
    try:
        rep = await reports.gather(db, scope, id)
    except reports.ScopeError as exc:
        raise errors.fail(str(exc), status.HTTP_404_NOT_FOUND) from None
    body = await ai_brief.render(db, rep, lang)
    label = _slug(rep.title) if scope != "all" else "all"
    name = f"kaskan-{label or f'{scope}-{id}'}-{utcnow().strftime('%Y%m%d')}.md"
    tasks = sum(len(a.groups) for a in rep.assets)
    await audit.record(db, auth.user.username, "report_ai", f"{scope}:{id or ''}",
                       f"{len(rep.assets)} assets, {tasks} tasks, {len(body.encode())} bytes{_via(auth)}",
                       client_ip(request))
    return _file(body, "text/markdown; charset=utf-8", name)


class PreviewWhere(BaseModel):
    id: int
    asset: str
    address: str


class PreviewTask(BaseModel):
    """Строка «Что сделать»: задача к исправлению (app/fix_tasks.py) на одном или нескольких объектах."""
    number: int
    level: int
    label: str
    # тип самой срочной группы задачи (как у групп объекта): значок строки на обзоре
    kind: str
    category: str
    key: str
    task: str  # вид задачи к исправлению: os | panel | images | app | lang | stale | oldkernel | rule | mitigate
    title: str
    fix: str
    code: str  # команда-подсказка: панель ее не выполняет
    items: list[str]  # что внутри: образы, пути, «ядро Linux», приложения
    items_more: int
    amount: str
    where: list[PreviewWhere]
    more: int
    due: datetime | None
    overdue: bool


class PreviewHighlight(BaseModel):
    strong: str
    text: str


class PreviewRisk(BaseModel):
    id: int
    asset: str
    address: str
    urgent: int
    important: int


class PreviewRows(BaseModel):
    tasks: int
    findings: int
    packages: int
    fixed: int
    accepted: int
    waivers: int


class PreviewMuted(BaseModel):
    """Объект, у которого что-то скрыто порогом показа или паузой (app/threshold.py)."""

    asset: str
    level: Literal["all", "medium", "high", "critical", "pause"]
    source: Literal["own", "group", "global"]
    group: str = ""
    until: datetime | None
    hidden: int


class ReportPreviewOut(BaseModel):
    scope: str
    scope_name: str
    generated_at: datetime
    truncated: bool
    assets: int
    score: int | None
    grade: str
    score_prev: int | None
    verdict: Literal["critical", "attention", "ok", "nodata"]
    verdict_text: str
    critical: int
    p1: int
    overdue: int
    # срочные находки (критичные находки сканов и P1 пакетов) и сколько задач они составляют
    urgent: int
    urgent_tasks: int
    important: int
    urgent_prev: int | None
    important_prev: int | None
    sla: int | None
    kev: int
    highlights: list[PreviewHighlight]
    tasks: list[PreviewTask]
    # еще строк «Что сделать» сверх показанных и задач к исправлению всего (на каждом объекте свои)
    tasks_more: int = 0
    fix_tasks: int = 0
    risk: list[PreviewRisk]
    rows: PreviewRows
    fixed_total: int
    new_total: int
    first_total: int
    accepted_total: int
    history_days: int
    muted: list[PreviewMuted] = []


@router.get("/reports/preview", response_model=ReportPreviewOut)
async def report_preview(_: AuthDep, db: DbDep, scope: Scope = "all", id: int | None = None,
                         lang: Literal["ru", "en"] = "ru", muted: bool = False) -> ReportPreviewOut:
    """Первая страница HTML-отчета для конструктора на странице «Отчеты» и героя обзора: те же цифры,
    задачи и «Главное за месяц», что в файле. Без записи в журнал: это то же чтение, что сводка находок.

    Одинакова для всех ролей и токенов (видят все объекты), поэтому кэшируется по параметрам и версии
    данных (app/datacache.py): повторный обзор не считает ее заново, любое изменение данных - считает."""
    await _assets(db, scope, id)
    if scope == "all":
        id = None  # noqa: A001 - у всей панели id не учитывается: разные id не плодят записи кэша и расчеты
    data = await datacache.cached(db, ("report_preview", scope, id, lang, muted),
                                  lambda: reports.preview(db, scope, id, include_muted=muted, lang=lang))
    return ReportPreviewOut(**data)


class ExportPreviewOut(BaseModel):
    columns: list[str]
    rows: list[dict]
    total: int
    limited: bool
    # в области больше объектов, чем входит в выгрузку (reports.EXPORT_MAX_ASSETS): выгружены первые по имени
    truncated: bool = False


async def _export_assets(db, scope: str, scope_id: int | None):
    """Объекты выгрузки: не отчетный предел MAX_ASSETS (выгрузка молча теряла находки объектов после 500-го),
    а свой, с явным признаком обрезки."""
    assets, title = await _assets(db, scope, scope_id, reports.EXPORT_MAX_ASSETS + 1)
    truncated = len(assets) > reports.EXPORT_MAX_ASSETS
    return assets[:reports.EXPORT_MAX_ASSETS], title, truncated


@router.get("/exports/preview", response_model=ExportPreviewOut)
async def export_preview(_: AuthDep, db: DbDep, scope: Scope = "all", id: int | None = None, kind: Kind = "all",
                         status_: Status = Query("open", alias="status"), muted: bool = False) -> ExportPreviewOut:
    """Первые строки выгрузки находок (длинные поля обрезаны) и число строк."""
    assets, _title, truncated = await _export_assets(db, scope, id)
    return ExportPreviewOut(**await export.preview(db, assets, kind, status_, include_muted=muted),
                            truncated=truncated)


@router.get("/exports/findings")
async def export_findings(request: Request, auth: AuthDep, db: DbDep,
                          format: Literal["csv", "json", "sarif"] = "csv", scope: Scope = "all",
                          id: int | None = None, kind: Kind = "all",
                          status_: Status = Query("open", alias="status"), muted: bool = False) -> Response:
    assets, title, truncated = await _export_assets(db, scope, id)
    items = await export.rows(db, assets, kind, status_, include_muted=muted)
    stamp = utcnow().strftime("%Y%m%d-%H%M")
    name = f"kaskan-findings-{scope}{'-' + str(id) if id else ''}-{stamp}"
    await audit.record(db, auth.user.username, "export_findings", f"{scope}:{id or ''}",
                       f"{format} {kind} {len(items)}{' +muted' if muted else ''}{' truncated' if truncated else ''}"
                f"{_via(auth)}", client_ip(request))
    # у CSV и SARIF нет места для meta: обрезка области видна в заголовке ответа
    extra = {"X-Kaskan-Truncated": "1"} if truncated else None
    if format == "csv":
        return _file(export.to_csv(items), "text/csv; charset=utf-8", name + ".csv", extra)
    if format == "json":
        meta = {"scope": scope, "scope_name": title, "kind": kind, "status": status_, "include_muted": muted,
                "generated_at": utcnow().isoformat(), "assets": len(assets), "truncated": truncated}
        return _file(export.to_json(items, meta), "application/json", name + ".json", extra)
    return _file(export.to_sarif(items), "application/sarif+json", name + ".sarif", extra)
