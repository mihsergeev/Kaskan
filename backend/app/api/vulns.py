"""Каталог уязвимостей и состояние источников.

«Есть у нас» (фильтр in_use, счетчик в сводке) и объекты в карточке CVE не учитывают
находки, скрытые порогом показа или паузой объекта (app/threshold.py), - то же правило, что в списке находок."""

from datetime import timedelta

from fastapi import APIRouter, Query, Request, status
from sqlalchemy import func, literal, or_, select, text, update
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import load_only

from app import audit, datacache, errors, threshold
from app.clientip import client_ip
from app.deps import AdminDep, AuthDep, DbDep
from app.feeds.parse import cursor_info
from app.feeds.sources import FEEDS, FEEDS_BY_NAME, Feed
from app.models import Asset, FeedState, Finding, OsvAdvisory, Vuln
from app.schemas import FeedOut, FeedPatch, OsvOut, VulnAssetOut, VulnBrief, VulnDetailOut, VulnOut, VulnStatsOut
from app.sessions import utcnow

router = APIRouter(tags=["vulns"])

PERIODS = {"1d": 1, "7d": 7, "30d": 30, "90d": 90}
_PUBLISHED = Vuln.state == literal("PUBLISHED", literal_execute=True)
_HAS_EXPLOITS = func.jsonb_array_length(Vuln.exploits) > literal(0, literal_execute=True)


# Поиск по описаниям - полный просмотр каталога (сотни тысяч CVE, индекса по описанию нет):
# только от DESCRIPTION_MIN символов и с пределом времени запроса.
DESCRIPTION_MIN = 3
SEARCH_TIMEOUT = "5s"


def like_term(q: str) -> str:
    """Подстрока для LIKE ... ESCAPE '\\': % и _ из запроса - обычные символы, а не шаблон
    (иначе «%» или «_» превращали поиск в полный просмотр), без управляющих символов
    (нулевой байт база в тексте не принимает)."""
    term = " ".join("".join(ch for ch in q if ch.isprintable() or ch.isspace()).split())
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _query_canceled(exc: DBAPIError) -> bool:
    """query_canceled (57014): вышел statement_timeout."""
    code = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
    return code == "57014" or "statement timeout" in str(exc.orig)


def _out(v: Vuln, cls=VulnOut):
    item = cls.model_validate(v)
    item.exploit_count = len(v.exploits or [])
    return item


def _in_use_ids():
    """CVE, которые встречаются в видимых (не скрытых порогом показа или паузой) находках наших активов."""
    return (select(func.unnest(Finding.cves))
            .where(Finding.status.in_(("open", "accepted")), threshold.visible()).scalar_subquery())


@router.get("/vulns", response_model=list[VulnOut])
async def list_vulns(
    _: AuthDep, db: DbDep,
    q: str | None = Query(None, max_length=100),
    kev: bool = False,
    exploit: bool = False,
    in_use: bool = False,
    severity: str | None = Query(None, pattern="^[a-z,]{1,60}$"),
    period: str | None = Query(None, pattern="^(1d|7d|30d|90d)$"),
    sort: str = Query("published", pattern="^(published|epss|cvss|first_seen)$"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100_000),
) -> list[VulnOut]:
    stmt = select(Vuln).options(load_only(
        Vuln.id, Vuln.state, Vuln.published, Vuln.title, Vuln.description,
        Vuln.cvss_score, Vuln.cvss_version, Vuln.severity, Vuln.kev, Vuln.epss,
        Vuln.epss_percentile, Vuln.exploits, Vuln.first_seen_at, raiseload=True,
    )).where(_PUBLISHED)
    heavy = False
    term = like_term(q or "")
    if term:
        if term.upper().startswith("CVE-"):
            stmt = stmt.where(Vuln.id.like(f"{term.upper()}%", escape="\\"))
        else:
            like = f"%{term}%"
            cond = Vuln.title.ilike(like, escape="\\")
            # короче 3 символов триграммный индекс по названию не работает: тоже полный просмотр каталога,
            # и предел времени нужен так же
            heavy = True
            if len(q.strip()) >= DESCRIPTION_MIN:
                cond = or_(cond, Vuln.description.ilike(like, escape="\\"))
            stmt = stmt.where(cond)
    if kev:
        stmt = stmt.where(Vuln.kev)
    if exploit:
        stmt = stmt.where(_HAS_EXPLOITS)
    if in_use:
        stmt = stmt.where(Vuln.id.in_(_in_use_ids()))
    if severity:
        stmt = stmt.where(Vuln.severity.in_(severity.split(",")))
    if period:
        stmt = stmt.where(Vuln.published >= utcnow() - timedelta(days=PERIODS[period]))
    order = {
        "published": Vuln.published.desc().nulls_last(),
        "epss": Vuln.epss.desc().nulls_last(),
        "cvss": Vuln.cvss_score.desc().nulls_last(),
        "first_seen": Vuln.first_seen_at.desc(),
    }[sort]
    if heavy:
        await db.execute(text(f"SET LOCAL statement_timeout = '{SEARCH_TIMEOUT}'"))
    try:
        rows = (await db.scalars(stmt.order_by(order, Vuln.id.desc()).limit(limit).offset(offset))).all()
    except DBAPIError as exc:
        if not _query_canceled(exc):
            raise
        await db.rollback()
        raise errors.fail("search_timeout", status.HTTP_400_BAD_REQUEST) from None
    return [_out(v) for v in rows]


def _published_count(*conditions):
    return select(func.count()).select_from(Vuln).where(_PUBLISHED, *conditions).scalar_subquery()


# Сводка каталога на обзоре. Итоги по всему каталогу (сотни тысяч CVE) меняют только источники:
# они считаются раз в CATALOG_TTL. «Новые за сутки» и «есть у нас» дешевле и зависят от находок:
# изменения находок сбрасывают их сразу (версия данных, app/datacache.py), иначе - раз в STATS_TTL.
CATALOG_TTL = 600.0
STATS_TTL = 60.0


@router.get("/vulns/stats", response_model=VulnStatsOut)
async def vuln_stats(_: AuthDep, db: DbDep) -> VulnStatsOut:
    catalog = await datacache.cached(db, ("vuln_catalog",), lambda: _catalog(db), CATALOG_TTL, versioned=False)
    ours = await datacache.cached(db, ("vuln_ours",), lambda: _ours(db), STATS_TTL)
    return VulnStatsOut.model_validate({**catalog, **ours})


async def _catalog(db) -> dict:
    # Отдельные WHERE позволяют использовать разные индексы в одном снимке базы.
    counts = (await db.execute(select(
        _published_count().label("total"),
        _published_count(Vuln.kev).label("kev"),
        _published_count(_HAS_EXPLOITS).label("with_exploits"),
        _published_count(Vuln.severity == "critical").label("critical"),
    ))).mappings().one()
    return dict(counts)


async def _ours(db) -> dict:
    sub = (select(func.unnest(Finding.cves).label("id"))
           .where(Finding.status.in_(("open", "accepted")), threshold.visible()).subquery())
    counts = (await db.execute(select(
        _published_count(Vuln.published >= utcnow() - timedelta(days=1)).label("new_24h"),
        select(func.count(func.distinct(sub.c.id))).scalar_subquery().label("in_use"),
    ))).mappings().one()
    return dict(counts)


@router.get("/vulns/{vuln_id}", response_model=VulnDetailOut)
async def get_vuln(
    vuln_id: str, _: AuthDep, db: DbDep,
    muted: bool = Query(False, description="Include findings hidden by the display threshold (marked muted=true)."),
) -> VulnDetailOut:
    v = await db.get(Vuln, vuln_id.upper()[:32])
    if v is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    out = _out(v, VulnDetailOut)
    osv = (await db.scalars(select(OsvAdvisory).where(OsvAdvisory.aliases.contains([v.id]))
                            .order_by(OsvAdvisory.ecosystem, OsvAdvisory.id).limit(60))).all()
    out.osv = [OsvOut.model_validate(o) for o in osv]
    with_cve = Finding.cves.contains(array([literal(v.id)]))
    hidden = threshold.hidden()
    stmt = (select(Finding.id, Finding.asset_id, Asset.name, Finding.status, Finding.location, hidden.label("muted"))
            .join(Asset, Asset.id == Finding.asset_id).where(with_cve))
    if not muted:
        # находки ниже порога показа объекта (или на паузе) - только по muted=1, как в списке находок
        stmt = stmt.where(~hidden)
    rows = (await db.execute(stmt.order_by(Finding.status, Asset.name).limit(100))).all()
    out.assets = [VulnAssetOut(finding_id=r[0], asset_id=r[1], asset_name=r[2], status=r[3], location=r[4],
                               muted=bool(r[5])) for r in rows]
    out.muted = await db.scalar(select(func.count()).select_from(Finding).where(with_cve, threshold.hidden())) or 0
    return out


async def briefs(db, cves: list[str]) -> list[VulnBrief]:
    """Короткие сведения о CVE для карточки находки."""
    if not cves:
        return []
    rows = (await db.scalars(select(Vuln).where(Vuln.id.in_(cves)))).all()
    return [VulnBrief(id=v.id, cvss_score=v.cvss_score, severity=v.severity, kev=v.kev, epss=v.epss,
                      exploit_count=len(v.exploits or [])) for v in rows]


# ---------------------------------------------------------------- источники
CURSOR_HINT = 500  # сырой курсор - только подсказка; у OSV это JSON по всем экосистемам


def _feed_out(row: FeedState, feed: Feed) -> FeedOut:
    item = FeedOut.model_validate(row)
    item.interval_minutes = feed.interval_minutes
    item.cursor = row.cursor if len(row.cursor) <= CURSOR_HINT else row.cursor[:CURSOR_HINT] + "…"
    item.data_date, item.version = cursor_info(row.cursor)
    item.total_bytes, item.delta = feed.total_bytes, feed.delta
    if item.total is None and not feed.delta and not feed.total_bytes and feed.total and row.last_items:
        # каталог целиком (KEV, EPSS, эксплойты, endoflife.date): до первого подсчета
        # полученное за проход и есть размер
        item.total = row.last_items
    return item


@router.get("/feeds", response_model=list[FeedOut])
async def list_feeds(_: AuthDep, db: DbDep) -> list[FeedOut]:
    rows = {r.name: r for r in (await db.scalars(select(FeedState))).all()}
    out = []
    for f in FEEDS:
        r = rows.get(f.name)
        if r is None:
            out.append(FeedOut(name=f.name, enabled=True, status="pending", last_run_at=None, last_success_at=None,
                               last_error="", last_items=0, duration_ms=0, next_run_at=None,
                               interval_minutes=f.interval_minutes, total_bytes=f.total_bytes, delta=f.delta))
            continue
        out.append(_feed_out(r, f))
    return out


def _feed_name(name: str) -> str:
    if name not in FEEDS_BY_NAME:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return name


@router.post("/feeds/{name}/run", status_code=status.HTTP_204_NO_CONTENT)
async def run_feed(name: str, request: Request, auth: AdminDep, db: DbDep) -> None:
    name = _feed_name(name)
    result = await db.execute(update(FeedState).where(FeedState.name == name).values(next_run_at=utcnow()))
    if not result.rowcount:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    await db.commit()
    await audit.record(db, auth.user.username, "feed_run", name, ip=client_ip(request))


@router.patch("/feeds/{name}", response_model=FeedOut)
async def patch_feed(name: str, body: FeedPatch, request: Request, auth: AdminDep, db: DbDep) -> FeedOut:
    name = _feed_name(name)
    row = await db.get(FeedState, name)
    if row is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    row.enabled = body.enabled
    if body.enabled:
        row.next_run_at = utcnow()
    await db.commit()
    await audit.record(db, auth.user.username, "feed_update", name, f"enabled={body.enabled}", client_ip(request))
    return _feed_out(row, FEEDS_BY_NAME[name])
