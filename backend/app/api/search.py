"""Поиск по панели (окно Ctrl K): объекты, CVE каталога и открытые находки.

Отдает только то, что любой вошедший и так видит в списках объектов, находок и
уязвимостей, и только поля для строки результата: без заметок, доказательств,
токенов подтверждения и прочего, что есть в карточках.

Порог показа (app/threshold.py) действует как в списке находок: скрытые им находки
не показываются (muted=1 - показываются с пометкой muted). Сам объект на паузе
находится всегда и помечен paused: через него паузу и снимают."""

import re

from fastapi import APIRouter, Query
from sqlalchemy import Select, any_, case, func, literal, or_, select, text

from app import selfcheck, threshold
from app.api.findings import SEVERITY_RANK
from app.deps import AuthDep, DbDep
from app.models import Asset, Finding, Vuln
from app.schemas import SearchAssetOut, SearchFindingOut, SearchOut, SearchVulnOut

router = APIRouter(tags=["search"])

LIMIT = 8
MIN_QUERY = 2
# по названию CVE ищем от 3 символов: короче триграммный индекс не помогает,
# и запрос прошел бы по всем ~430 тыс. строк каталога
MIN_VULN_TITLE = 3
CVE_RE = re.compile(r"(?:CVE-)?(\d{4}-\d{4,7})", re.IGNORECASE)


def cve_id(term: str) -> str | None:
    """CVE-2026-1234, cve-2026-1234 или просто 2026-1234 -> CVE-2026-1234."""
    m = CVE_RE.fullmatch(term)
    return f"CVE-{m.group(1)}" if m else None


def _escape(term: str) -> str:
    # % и _ из запроса - обычные символы, а не шаблон LIKE
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _contains(term: str) -> str:
    return f"%{_escape(term)}%"


async def _rows(db, stmt: Select, more: list[str], group: str) -> list:
    """Строки группы; одна лишняя строка говорит, что совпадений больше лимита."""
    rows = list((await db.execute(stmt.limit(LIMIT + 1))).all())
    if len(rows) > LIMIT:
        more.append(group)
    return rows[:LIMIT]


@router.get("/search", response_model=SearchOut)
async def search(
    _: AuthDep, db: DbDep,
    q: str = Query("", max_length=100),
    muted: bool = Query(False, description="Include findings hidden by the display threshold (marked muted=true)."),
) -> SearchOut:
    # без управляющих символов: нулевой байт база в тексте не принимает
    term = " ".join("".join(ch for ch in q if ch.isprintable() or ch.isspace()).split())
    out = SearchOut(q=q)
    if len(term) < MIN_QUERY:
        return out
    like = _contains(term)
    prefix = _escape(term) + "%"
    cve = cve_id(term)

    # объекты: имя, цель (адрес, домен, подсеть), теги; сначала точное имя, потом начало имени
    rank = case((func.lower(Asset.name) == term.lower(), 0), (Asset.name.ilike(prefix, escape="\\"), 1), else_=2)
    stmt = (
        select(Asset.id, Asset.name, Asset.kind, Asset.target, Asset.system, Asset.tags,
               threshold.paused_cond().label("paused"))
        # служебная цель объекта панели (app/selfcheck) не ищется и не показывается
        .where(or_(Asset.name.ilike(like, escape="\\"), Asset.target.ilike(like, escape="\\") & (Asset.system == ""),
                   func.array_to_string(Asset.tags, " ").ilike(like, escape="\\")))
        .order_by(rank, Asset.name, Asset.id)
    )
    out.assets = [SearchAssetOut(id=r.id, name=r.name, kind=r.kind, target=selfcheck.display_target(r),
                                 tags=list(r.tags or []), paused=bool(r.paused), system=r.system)
                  for r in await _rows(db, stmt, out.more, "assets")]

    # каталог CVE: точный id - по первичному ключу; название - ILIKE по триграммному
    # индексу ix_vulns_title_trgm, только опубликованные
    vuln_cols = (Vuln.id, Vuln.title, Vuln.severity, Vuln.cvss_score, Vuln.kev, Vuln.published)
    vuln_stmt = None
    if cve is not None:
        vuln_stmt = select(*vuln_cols).where(Vuln.id == cve)
    elif len(term) >= MIN_VULN_TITLE:
        # план - под конкретный шаблон: общий план подготовленного запроса не видит
        # шаблона и идет по индексу даты, а для редкого слова это проход по всем строкам
        # каталога (~0.4 с на 430 тыс.) вместо выборки по триграммам (единицы мс)
        await db.execute(text("SET LOCAL plan_cache_mode = force_custom_plan"))
        vuln_stmt = (
            select(*vuln_cols)
            .where(Vuln.state == literal("PUBLISHED", literal_execute=True), Vuln.title.ilike(like, escape="\\"))
            .order_by(Vuln.published.desc().nulls_last(), Vuln.id.desc())
        )
    if vuln_stmt is not None:
        out.vulns = [SearchVulnOut(id=r.id, title=r.title, severity=r.severity, cvss_score=r.cvss_score, kev=r.kev,
                                   published=r.published)
                     for r in await _rows(db, vuln_stmt, out.more, "vulns")]

    # открытые находки: CVE, правило (у пакетов это id уязвимости), название, пакет;
    # скрытые порогом показа или паузой - только по muted=1, как в списке находок
    conds = [Finding.rule_id.ilike(like, escape="\\"), Finding.title.ilike(like, escape="\\"),
             Finding.package.ilike(like, escape="\\")]
    if cve is not None:
        conds.append(literal(cve) == any_(Finding.cves))
    hidden = threshold.hidden()
    stmt = (
        select(Finding.id, Finding.asset_id, Asset.name.label("asset_name"), Finding.source, Finding.rule_id,
               Finding.title, Finding.severity, Finding.location, Finding.package, Finding.package_version,
               Finding.fix_version, hidden.label("muted"))
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.status == "open", or_(*conds))
        .order_by(SEVERITY_RANK, Finding.last_seen_at.desc(), Finding.id)
    )
    if not muted:
        stmt = stmt.where(~hidden)
    out.findings = [SearchFindingOut.model_validate(r._asdict())
                    for r in await _rows(db, stmt, out.more, "findings")]
    return out
