"""Ряды по дням для обзора: мини-графики на плитках."""

from datetime import date, timedelta

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import Date, cast, func, select

from app import fix_tasks, reports, threshold, vuln_overview
from app.api.findings import PACKAGE_SOURCES
from app.deps import AuthDep, DbDep
from app.models import Asset, Finding, Vuln
from app.sessions import utcnow

router = APIRouter(prefix="/overview", tags=["overview"])


class TrendsOut(BaseModel):
    days: list[date]
    assets: list[int]
    new_findings_high: list[int]
    new_packages_urgent: list[int]
    # новые срочные находки (то же «Срочно», что в карточке объекта и герое обзора: reports.URGENT)
    new_urgent: list[int]
    new_cves: list[int]


class VulnCountsOut(BaseModel):
    # исправить сейчас: P1, P2, критичные и высокие (urgent + important); fix_packages - из них уязвимостей пакетов
    fix_now: int
    urgent: int
    important: int
    fix_packages: int
    plan: int  # P3 и средние
    plan_packages: int  # из них уязвимостей пакетов (P3)
    low: int  # P4 и низкие
    low_packages: int  # из них уязвимостей пакетов (P4 и без приоритета)
    review: int  # на разборе (нашел один движок из нескольких), входят в свой приоритет
    vendor_closed: int  # сейчас закрыто решением Ubuntu, VEX или «исправлено поставщиком»


class FixTaskAssetOut(BaseModel):
    id: int
    name: str
    closes: int  # находок к исправлению (P1/P2, критичные и высокие) закроет на этом объекте


class FixTaskRowOut(BaseModel):
    """Строка «Что сделать»: одна задача (app/fix_tasks.py) на нескольких объектах."""
    key: str
    kind: str  # os | panel | images | svc | app | lang | stale | oldkernel | rule | mitigate
    section: str  # updates | cleanup | settings | nofix
    title: str
    hint: str  # у приложения: как обновлять (pkg_where: distro, kaskan, env, project, app, path)
    # что внутри: образы, пути старых копий, бинарники приложения, приложения из пакетов ОС, пакеты
    items: list[str]
    items_more: int
    kernel: bool  # пакеты ОС: в задаче есть ядро, нужна перезагрузка
    level: int  # 0 - срочно, 1 - важно
    assets: list[FixTaskAssetOut]
    more_assets: int
    # закроет находок: p1 - P1 и критичных, p2 - P2 и высоких; total - всего находок задачи
    p1: int
    p2: int
    total: int


class KindCellOut(BaseModel):
    n: int  # задач этого вида на объекте
    level: int  # самая срочная из них: 0 - срочно, 1 - важно


class AssetTasksOut(BaseModel):
    """Строка «По объектам»: задачи к исправлению объекта по видам (kind задачи, как у FixTaskRowOut)."""
    id: int
    name: str
    kinds: dict[str, KindCellOut]
    total: int
    urgent: int  # из них срочных (уровень 0)


class VulnOverviewOut(BaseModel):
    counts: VulnCountsOut
    # задачи к исправлению: всего (на каждом объекте свои) и на скольких объектах
    tasks: int
    task_assets: int
    # плитки «Запланировать» и «Низкий приоритет»: задачи вне счета «к исправлению» уровня 2 и ниже
    # (fix_tasks.FixTask.tier) - сколько, на скольких объектах и сколько в них находок
    plan_tasks: int = 0
    plan_task_assets: int = 0
    plan_task_findings: int = 0
    low_tasks: int = 0
    low_task_assets: int = 0
    low_task_findings: int = 0
    # плитка «Просрочено»: задачи (любого уровня) с уязвимостями пакетов, у которых вышел срок исправления
    overdue_tasks: int = 0
    overdue_task_assets: int = 0
    actions: list[FixTaskRowOut]
    actions_more: int  # еще строк «Что сделать»
    # «По объектам»: объекты с задачами к исправлению, больше срочных - первыми (vuln_overview.asset_matrix)
    by_asset: list[AssetTasksOut] = []
    days: list[date]
    fix: list[int]  # «к исправлению» на конец каждого дня UTC, сегодня последним
    # объектов больше vuln_overview.MAX_ASSETS: считаны первые (по id), остальные не вошли
    truncated: bool = False
    max_assets: int


@router.get("/vulns", response_model=VulnOverviewOut)
async def vulns(_: AuthDep, db: DbDep, days: int = Query(14, ge=7, le=60),
                limit: int = Query(vuln_overview.MAX_ACTIONS, ge=1, le=100),
                lang: str = Query("ru", pattern="^(ru|en)$")) -> VulnOverviewOut:
    """Общая картина уязвимостей по всем объектам: счетчики, задачи, «что сделать», задачи по объектам и ряд
    «к исправлению»."""
    now = utcnow()
    names = dict((await db.execute(select(Asset.id, Asset.name).order_by(Asset.id)
                                   .limit(vuln_overview.MAX_ASSETS + 1))).all())
    truncated = len(names) > vuln_overview.MAX_ASSETS
    ids = list(names)[:vuln_overview.MAX_ASSETS]
    n_tasks, n_assets, rows, by_asset, below = await vuln_overview.fix_tasks_overview(db, ids, now, lang, names)
    out = []
    for r in rows[:limit]:
        on = sorted(r.assets.items(), key=lambda kv: (-kv[1], names.get(kv[0], "")))
        out.append(FixTaskRowOut(
            key=r.key, kind=r.kind, section=fix_tasks.SECTION[r.kind],
            title=fix_tasks.row_title(r.kind, r.lead, lang, r.kernel), hint=r.hint, items=r.items,
            items_more=max(0, r.items_total - len(r.items)), kernel=r.kernel, level=r.level,
            assets=[FixTaskAssetOut(id=i, name=names.get(i, ""), closes=n)
                    for i, n in on[:vuln_overview.MAX_ACTION_ASSETS]],
            more_assets=max(0, len(on) - vuln_overview.MAX_ACTION_ASSETS), p1=r.p1, p2=r.p2, total=r.total))
    today = now.date()
    return VulnOverviewOut(counts=VulnCountsOut(**await vuln_overview.counts(db, ids, now)), tasks=n_tasks,
                           task_assets=n_assets, **below, actions=out, actions_more=max(0, len(rows) - limit),
                           by_asset=[AssetTasksOut(**a) for a in by_asset],
                           days=[today - timedelta(days=days - 1 - i) for i in range(days)],
                           fix=await vuln_overview.fix_trend(db, ids, now, days), truncated=truncated,
                           max_assets=vuln_overview.MAX_ASSETS)


def _fill(days: list[date], rows) -> list[int]:
    got = {d: int(n) for d, n in rows}
    return [got.get(d, 0) for d in days]


@router.get("/trends", response_model=TrendsOut)
async def trends(_: AuthDep, db: DbDep, days: int = Query(14, ge=7, le=60)) -> TrendsOut:
    """Все ряды - по дням UTC за последние days дней, сегодня последним."""
    today = utcnow().date()
    span = [today - timedelta(days=days - 1 - i) for i in range(days)]
    since = utcnow() - timedelta(days=days)

    def per_day(col, *where):
        d = cast(func.timezone("UTC", col), Date)
        return select(d, func.count()).where(col >= since, *where).group_by(d)

    # находки скана отдельно от уязвимостей пакетов серверов и образов (как в сводке находок);
    # скрытое порогом показа или паузой не считается
    visible = threshold.visible()
    findings_high = (await db.execute(per_day(Finding.first_seen_at, Finding.source.notin_(PACKAGE_SOURCES),
                                              Finding.severity.in_(("critical", "high")), visible))).all()
    packages_urgent = (await db.execute(per_day(Finding.first_seen_at, Finding.source.in_(PACKAGE_SOURCES),
                                                Finding.priority.in_(("P1", "P2")), visible))).all()
    # новые срочные: без принятых рисков и ложных (как в плитке), исправленные в тот же день - считаются
    urgent = (await db.execute(per_day(Finding.first_seen_at, reports.URGENT, Finding.status.notin_(reports.DECIDED),
                                       visible))).all()
    cves = (await db.execute(per_day(Vuln.published))).all()
    # объекты на конец каждого дня: сколько создано до него (удаленных история не хранит)
    created = (await db.scalars(select(Asset.created_at))).all()
    assets = [sum(1 for c in created if c.date() <= d) for d in span]
    return TrendsOut(days=span, assets=assets, new_findings_high=_fill(span, findings_high),
                     new_packages_urgent=_fill(span, packages_urgent), new_urgent=_fill(span, urgent),
                     new_cves=_fill(span, cves))
