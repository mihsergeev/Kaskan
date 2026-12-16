"""Общая картина уязвимостей: задачи и «к исправлению» в строке объекта, счетчики обзора и «что сделать».

К исправлению - открытые видимые находки уровня «срочно» и «важно» (reports.URGENT и IMPORTANT): уязвимости
пакетов P1 и P2, находки сканов критичные и высокие. Решения «не исправлять» (принятый риск, ложное,
not_affected - решение Ubuntu, VEX, «исправлено поставщиком») сюда не входят: у них другой статус.
Находки «на разборе» (needs_review: нашел один движок из нескольких) входят в свой приоритет и
считаются отдельно - их не прячут ради красивой цифры.

Главная цифра строки объекта и плитки обзора - задачи к исправлению (app/fix_tasks.py): то, что администратор
делает руками. Тысячи CVE пакетов ОС закрываются одним обновлением - это одна задача, число уязвимостей
показывается рядом мелко. «Что сделать» - те же задачи по всем объектам: одно и то же действие на нескольких
серверах - одна строка; сначала срочные, в уровне - на большем числе объектов, затем больше P1 и P2. Второй вид
блока - «По объектам»: у каждого объекта число задач каждого вида и самая срочная (asset_matrix). Находки без
исправления, которые просто ждут поставщика, в задачи не входят. Плитки «Запланировать» и «Низкий приоритет» -
тоже задачи: вне счета «к исправлению» уровня 2 и ниже (fix_tasks.FixTask.tier), как раздел ниже «к исправлению»
на вкладке «Задачи» объекта; P3 пакетов ОС, которые закроет обновление из «к исправлению», там уже не считаются.
Все считается несколькими запросами на всю область, без запроса на объект.
"""

from datetime import UTC, datetime, time, timedelta

from sqlalchemy import DateTime, and_, bindparam, func, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession

from app import fix_tasks, reports, threshold
from app.models import Finding

SCAN = Finding.source.notin_(reports.PACKAGE_SOURCES)
FIX_NOW = or_(reports.URGENT, reports.IMPORTANT)
PLAN = or_(and_(SCAN, Finding.severity == "medium"), and_(~SCAN, Finding.priority == "P3"))
# у пакета без приоритета - P4, как в счетчиках списка объектов
LOW = or_(and_(SCAN, Finding.severity == "low"), and_(~SCAN, Finding.priority.in_(("P4", ""))))
VENDOR_CLOSED = "not_affected"
# с чем сравнивать «к исправлению» в строке объекта
TREND_DAYS = 7
# строк «Что сделать»: блок группирует их по срочности и прячет хвост «Важно» под «Еще N»
MAX_ACTIONS = 40
MAX_ACTION_ASSETS = 20
# счетчики блока обзора; *_packages - из них уязвимостей пакетов (остальное - находки сканов и серверов):
# у пакетов и сканов разные списки, обзор ведет в каждый своим числом
COUNT_KEYS = ("fix_now", "urgent", "important", "fix_packages", "plan", "plan_packages", "low", "low_packages",
              "review", "vendor_closed")
# объектов в обзоре не больше: дальше - флаг truncated, как у отчетов (reports.MAX_ASSETS)
MAX_ASSETS = 2000
# плитки «Запланировать» и «Низкий приоритет» задачами: сколько задач, на скольких объектах, сколько в них находок
BELOW_KEYS = ("plan_tasks", "plan_task_assets", "plan_task_findings", "low_tasks", "low_task_assets",
              "low_task_findings", "overdue_tasks", "overdue_task_assets")


def _then(at: datetime):
    """Находка была открыта на момент at: по датам обнаружения и исправления (как reports.counts_at)."""
    return and_(Finding.first_seen_at <= at,
                or_(Finding.status == "open", and_(Finding.status == "fixed", Finding.fixed_at > at)))


async def asset_counts(db: AsyncSession, assets: list, now: datetime) -> dict[int, dict]:
    """Для строк списка объектов пакетом запросов на всю страницу: задачи к исправлению и худший их уровень
    (fix_tasks), на разборе, закрыто Ubuntu/поставщиком и «к исправлению» TREND_DAYS дней назад (None, если
    объекта тогда еще не было)."""
    ids = [a.id for a in assets]
    if not ids:
        return {}
    at = now - timedelta(days=TREND_DAYS)
    rows = await db.execute(
        select(Finding.asset_id,
               func.count().filter(Finding.status == "open", Finding.needs_review.is_(True)),
               func.count().filter(Finding.status == VENDOR_CLOSED),
               func.count().filter(_then(at), FIX_NOW))
        .where(Finding.asset_id.in_(ids), threshold.visible(now),
               or_(Finding.status.in_(("open", VENDOR_CLOSED)), and_(Finding.status == "fixed", Finding.fixed_at > at)))
        .group_by(Finding.asset_id))
    got = {r[0]: (int(r[1]), int(r[2]), int(r[3])) for r in rows.all()}
    tasks = await fix_tasks.fix_now_by_asset(db, ids, now)
    out = {}
    for a in assets:
        review, vendor, prev = got.get(a.id, (0, 0, 0))
        existed = a.created_at is not None and a.created_at <= at
        own = tasks.get(a.id, [])
        out[a.id] = {"review": review, "vendor_closed": vendor, "fix_prev": prev if existed else None,
                     "tasks": len(own), "tasks_level": min((t.level for t in own), default=None)}
    return out


async def counts(db: AsyncSession, ids: list[int], now: datetime) -> dict[str, int]:
    """Счетчики блока обзора по открытым видимым находкам области."""
    if not ids:
        return dict.fromkeys(COUNT_KEYS, 0)
    is_open = Finding.status == "open"
    row = (await db.execute(
        select(func.count().filter(is_open, FIX_NOW), func.count().filter(is_open, reports.URGENT),
               func.count().filter(is_open, reports.IMPORTANT), func.count().filter(is_open, FIX_NOW, ~SCAN),
               func.count().filter(is_open, PLAN), func.count().filter(is_open, PLAN, ~SCAN),
               func.count().filter(is_open, LOW), func.count().filter(is_open, LOW, ~SCAN),
               func.count().filter(is_open, Finding.needs_review.is_(True)),
               func.count().filter(Finding.status == VENDOR_CLOSED))
        .where(Finding.asset_id.in_(ids), Finding.status.in_(("open", VENDOR_CLOSED)), threshold.visible(now)))).one()
    return dict(zip(COUNT_KEYS, (int(v) for v in row), strict=True))


def day_ends(now: datetime, days: int) -> list[datetime]:
    """Конец каждого дня UTC за days дней, сегодня - текущий момент."""
    today = now.astimezone(UTC).date()
    out = []
    for i in range(days - 1, -1, -1):
        d = today - timedelta(days=i)
        out.append(min(now, datetime.combine(d + timedelta(days=1), time.min, tzinfo=UTC)))
    return out


async def fix_trend(db: AsyncSession, ids: list[int], now: datetime, days: int) -> list[int]:
    """«К исправлению» на конец каждого дня, одним запросом: по датам обнаружения и исправления, с текущим
    приоритетом. Находки, которые с тех пор приняли или закрыли решением, не считаются: когда, не видно."""
    ends = day_ends(now, days)
    if not ids:
        return [0] * days
    at = (func.unnest(bindparam("ends", ends, type_=ARRAY(DateTime(timezone=True))))
          .table_valued("at").render_derived(name="d"))
    lo = ends[0]
    q = (select(at.c.at, func.count(Finding.id)).select_from(at)
         .outerjoin(Finding, and_(Finding.asset_id.in_(ids), FIX_NOW, threshold.visible(now), _then(at.c.at),
                                  or_(Finding.status == "open",
                                      and_(Finding.status == "fixed", Finding.fixed_at > lo))))
         .group_by(at.c.at))
    got = {r[0]: int(r[1]) for r in (await db.execute(q)).all()}
    return [got.get(e, 0) for e in ends]


def row_order(r: fix_tasks.Row) -> tuple:
    """Порядок строк «Что сделать»: срочные первыми, в уровне - на большем числе объектов, затем больше P1/P2.
    Тот же порядок показывает блок, поэтому limit отрезает самое неважное."""
    return r.level, -len(r.assets), -(r.p1 + r.p2), -r.p1, r.key


def asset_matrix(by: dict[int, list[fix_tasks.FixTask]], names: dict[int, str]) -> list[dict]:
    """«По объектам»: у объекта с задачами к исправлению - сколько задач каждого вида (fix_tasks.FixTask.kind) и
    самый срочный их уровень, всего задач и сколько срочных. Больше срочных - первыми, затем больше задач."""
    out = []
    for aid, tasks in by.items():
        if not tasks:
            continue
        kinds: dict[str, dict] = {}
        for t in tasks:
            c = kinds.setdefault(t.kind, {"n": 0, "level": t.level})
            c["n"] += 1
            c["level"] = min(c["level"], t.level)
        out.append({"id": aid, "name": names.get(aid, ""), "kinds": kinds, "total": len(tasks),
                    "urgent": sum(1 for t in tasks if t.level == 0)})
    return sorted(out, key=lambda a: (-a["urgent"], -a["total"], a["name"], a["id"]))


def below_counts(every: dict[int, list[fix_tasks.FixTask]]) -> dict[str, int]:
    """«Запланировать» и «Низкий приоритет»: задачи вне счета «к исправлению» по tier, на скольких объектах и
    сколько в них находок. Задача, в которую вошла группа ниже уровня (P3 пакетов ОС в «Обновить пакеты ОС»),
    здесь не считается второй раз: у нее tier fix. Сумма по объектам - как раздел ниже «к исправлению» вкладки."""
    out = dict.fromkeys(BELOW_KEYS, 0)
    for tasks in every.values():
        for tier in ("plan", "low"):
            own = [t for t in tasks if t.tier == tier]
            out[f"{tier}_tasks"] += len(own)
            out[f"{tier}_task_assets"] += int(bool(own))
            out[f"{tier}_task_findings"] += sum(t.count for t in own)
        # «Просрочено»: задачи любого уровня, в которых есть уязвимости пакетов с вышедшим сроком
        late = [t for t in tasks if t.overdue]
        out["overdue_tasks"] += len(late)
        out["overdue_task_assets"] += int(bool(late))
    return out


async def fix_tasks_overview(db: AsyncSession, ids: list[int], now: datetime, lang: str,
                             names: dict[int, str] | None = None
                             ) -> tuple[int, int, list[fix_tasks.Row], list[dict], dict[str, int]]:
    """Задачи к исправлению по всем объектам: сколько их всего (на каждом объекте свои), на скольких объектах,
    строки «Что сделать» (одно действие на нескольких объектах - одна строка, по row_order), «По объектам» и
    задачи вне счета для плиток «Запланировать» и «Низкий приоритет» (below_counts). Один набор запросов:
    задачи к исправлению - те же, что у fix_tasks.fix_now_by_asset."""
    every = await fix_tasks.all_by_asset(db, ids, now)
    by = {aid: own for aid, ts in every.items() if (own := fix_tasks.fix_now(ts))}
    return (sum(len(v) for v in by.values()), len(by), sorted(fix_tasks.rows(by, lang), key=row_order),
            asset_matrix(by, names or {}), below_counts(every))
