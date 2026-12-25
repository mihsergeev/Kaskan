"""Отчеты: сбор данных по активу, группе или всем активам.

Данные сканов и серверов - недоверенный ввод. Здесь они только собираются;
экранирование - в html.py (каждая строка), а в выгрузках CSV - защита от
формул.

Находки, скрытые порогом показа или паузой объекта (app/threshold.py), в отчет
по умолчанию не входят (include_muted=True - войдут), а объекты области, у которых
что-то скрыто, перечисляются отдельно, чтобы читатель отчета видел, что что-то скрыто.

Первая страница (scope_summary) считается одинаково для файла и для предпросмотра
на странице «Отчеты»: одни и те же запросы и группировка (tasks.py).
"""

import asyncio
import contextlib
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Integer, String, and_, any_, case, distinct, exists, func, literal, or_, select, true
from sqlalchemy.dialects.postgresql import ARRAY, aggregate_order_by, distinct_on
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased, defer

from app import alerts, asset_groups, exposure, extras, pkg_where, selfcheck, threshold
from app import tasks as tk
from app.config import VERSION
from app.hardening import service as hardening_service
from app.hardening.catalog import CHECKS
from app.hardening.score import grade, summarize
from app.match import kernels, ubuntu
from app.models import (
    Asset,
    AssetGroup,
    Finding,
    HardeningResult,
    HardeningWaiver,
    HostPackage,
    HostSnapshot,
    ImageSbom,
    Job,
    Vuln,
)
from app.sessions import utcnow

MAX_ASSETS = 500
# выгрузка находок (CSV, JSON, SARIF) - не обрезается по отчетному пределу объектов: строк и так не больше
# export.MAX_ROWS. Предел объектов - только против запроса с десятками тысяч параметров (IN по id)
EXPORT_MAX_ASSETS = 20_000
MAX_FINDINGS = 300
MAX_PACKAGES = 30
# строк уязвимостей пакетов на объект для списка «было -> станет» в задачах
MAX_PACKAGE_ITEMS = 600
MAX_UPGRADE_NAMES = 60
PACKAGE_SOURCES = ("pkg", "image")
# решения «не исправлять»: человек (риск принят, ложное), VEX компонентов панели и решения Ubuntu (не затронуто)
DECIDED = ("accepted", "false_positive", "not_affected")
# windows - ОС Windows (MSRC, app/match/msrc.py), windows-program - программы Windows (app/match/winapps.py):
# обновляются, как ОС, а не как зависимости приложения
OS_PREFIXES = ("deb", "apk", "rpm", "windows", "windows-program")
WINAPP_PREFIX = "windows-program"
# продукты Microsoft поверх Windows (app/match/msproducts.py): своя задача, не ОС (os_type задачи ОС не смешивается)
MSAPP_PREFIX = "msapp"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PRIO_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3, "": 4}
# «Исправленное за период», «было» на первой странице и «Принятые риски»: окно и предел строк
HISTORY_DAYS = 30
MAX_HISTORY = 300
MAX_KEV_ROWS = 5000


class ScopeError(ValueError):
    pass


@dataclass
class AssetReport:
    asset: Asset
    group: str
    # порог показа, если у объекта что-то скрыто (элемент muted_assets), иначе None
    show: dict | None = None
    findings: list[Finding] = field(default_factory=list)
    packages: list[Finding] = field(default_factory=list)
    package_counts: dict[str, int] = field(default_factory=dict)
    package_total: int = 0
    package_overdue: int = 0
    ports: list[dict] = field(default_factory=list)
    port_scan_at: datetime | None = None
    # итог последнего скана портов (exposure.scan_summary): сколько проверено и открыто, что опознано
    port_scan: dict | None = None
    hardening: dict | None = None
    hardening_failed: list[dict] = field(default_factory=list)
    host: dict | None = None
    # первая страница и паспорт
    address: str = ""
    counts: dict[str, int] = field(default_factory=dict)
    score_prev: int | None = None
    groups: list[tk.Group] = field(default_factory=list)
    # без исправления: блок «Ждем исправления» (не задачи), tasks.split_waiting
    waiting: tk.Group | None = None
    vuln_packages: int = 0
    accepted: int = 0
    # задачи к исправлению объекта (fix_tasks.classify по groups): сначала к исправлению, затем ниже уровня
    fix: list = field(default_factory=list)


@dataclass
class Summary:
    """Первая страница: одинаково для файла и предпросмотра."""
    verdict: str
    score: int | None
    score_prev: int | None
    totals: dict
    prev: dict | None  # срочных и важных HISTORY_DAYS дней назад, если область тогда уже была
    sla: int | None  # доля открытых находок со сроком, у которых срок не вышел, %
    kev: dict[str, list[int]]  # CVE из KEV -> объекты
    groups: list[tk.Group]
    tasks: list[tk.Task]
    waiting: list[tk.Group]  # «Ждем исправления» по объектам: не задачи, без срока
    overdue_assets: list[tuple[int, int]]
    fixed_total: int
    new_total: int
    first_total: int  # найдено при первой проверке объектов, добавленных за период
    accepted_total: int
    waivers_total: int
    names: dict[int, str]
    addrs: dict[int, str]
    crit: dict[int, str]
    counts: dict[int, dict[str, int]]
    scores: dict[int, dict]
    prev_scores: dict[int, int]
    # задачи к исправлению каждого объекта (app/fix_tasks.py classify: сначала к исправлению, затем ниже
    # этого уровня) и менеджер пакетов объектов, у которых он не виден из групп (для команды пакетов ОС)
    fix: dict[int, list] = field(default_factory=dict)
    os_types: dict[int, str] = field(default_factory=dict)

    @property
    def grade(self) -> str:
        return grade(self.score)

    @property
    def findings_total(self) -> int:
        return sum(g.count for g in self.groups)


@dataclass
class Report:
    scope: str
    title: str
    generated_at: datetime
    version: str
    assets: list[AssetReport]
    kev_in_use: list[str] = field(default_factory=list)
    truncated: bool = False
    # итоги по открытым находкам всей области (open_counts), а не по показанным строкам
    totals: dict = field(default_factory=dict)
    risk: list[tuple[str, int, int]] = field(default_factory=list)  # объект, срочных, важных
    fixed: list[Finding] = field(default_factory=list)
    fixed_total: int = 0
    new_total: int = 0
    accepted: list[Finding] = field(default_factory=list)
    accepted_total: int = 0
    waivers: list[HardeningWaiver] = field(default_factory=list)
    names: dict[int, str] = field(default_factory=dict)
    # объекты области, у которых что-то скрыто порогом показа или паузой (muted_assets),
    # и включены ли их скрытые находки в отчет
    muted: list[dict] = field(default_factory=list)
    include_muted: bool = False
    summary: Summary | None = None


_SCAN = Finding.source.notin_(PACKAGE_SOURCES)
# срочно и важно: находки сканов по важности, уязвимости пакетов по приоритету. Это одно определение
# «Срочно» для всей панели: плитка карточки объекта (asset_tasks), первая страница отчета и герой обзора
# (preview), плитка «Срочно» обзора и ее ряд по дням (api/overview). Вместе с условием открытой видимой
# находки (_open: без скрытого порогом и паузой, без принятых рисков и ложных) - это находки, а задачи
# с такими находками - группы уровня 0 (tasks.level); P4 без исправления сюда не входит, P1 «ограничьте
# доступ» (mitigate) - входит.
URGENT = or_(and_(_SCAN, Finding.severity == "critical"), and_(~_SCAN, Finding.priority == "P1"))
IMPORTANT = or_(and_(_SCAN, Finding.severity == "high"), and_(~_SCAN, Finding.priority == "P2"))
COUNT_KEYS = ("findings", "packages", "critical", "p1", "overdue", "urgent", "important", "with_due",
              "urgent_overdue")


def _shown(now: datetime, include_muted: bool) -> list:
    """Условия на Finding: без скрытого порогом показа или паузой, если его не просили включить."""
    return [] if include_muted else [threshold.visible(now)]


def _open(ids: list[int], now: datetime, include_muted: bool) -> list:
    return [Finding.asset_id.in_(ids), Finding.status == "open", *_shown(now, include_muted)]


async def muted_assets(db: AsyncSession, assets: list[Asset], now: datetime) -> list[dict]:
    """Объекты области, у которых сейчас что-то скрыто порогом показа или паузой, и сколько открытых
    находок у каждого скрыто. Свое значение и значение группы - всегда, общий порог - если скрыто хоть что-то."""
    cfg = await threshold.load_settings(db)
    groups = await threshold.load_groups(db)
    res = {a.id: threshold.resolve_asset(a, groups, cfg, now).current for a in assets}
    rows = [a for a in assets if res[a.id].level != "all"]
    if not rows:
        return []
    hidden = dict((await db.execute(
        select(Finding.asset_id, func.count()).where(Finding.asset_id.in_([a.id for a in rows]),
                                                     Finding.status == "open", threshold.hidden(now))
        .group_by(Finding.asset_id))).all())
    out = []
    for a in rows:
        cur, n = res[a.id], int(hidden.get(a.id, 0))
        if cur.source == "global" and not n:
            continue
        out.append({"id": a.id, "asset": a.name, "level": cur.level, "source": cur.source, "group": cur.group_name,
                    "until": cur.until, "reason": cur.reason, "by": cur.by, "at": cur.at, "hidden": n})
    return out


async def open_counts(db: AsyncSession, ids: list[int], now: datetime,
                      include_muted: bool = False) -> dict[int, dict[str, int]]:
    """Открытые находки по объектам одним запросом: для сводки отчета и предпросмотра."""
    if not ids:
        return {}
    late = and_(Finding.due_at.is_not(None), Finding.due_at < now)
    cols = (func.count().filter(_SCAN), func.count().filter(~_SCAN),
            func.count().filter(Finding.severity == "critical"), func.count().filter(Finding.priority == "P1"),
            func.count().filter(late), func.count().filter(URGENT), func.count().filter(IMPORTANT),
            func.count().filter(Finding.due_at.is_not(None)), func.count().filter(late, URGENT))
    rows = await db.execute(select(Finding.asset_id, *cols).where(*_open(ids, now, include_muted))
                            .group_by(Finding.asset_id))
    return {r[0]: dict(zip(COUNT_KEYS, (int(v) for v in r[1:]), strict=True)) for r in rows.all()}


def totals(counts: dict[int, dict[str, int]]) -> dict[str, int]:
    return {k: sum(c[k] for c in counts.values()) for k in COUNT_KEYS}


def risk_ids(counts: dict[int, dict[str, int]], names: dict[int, str], limit: int) -> list[tuple[int, str, dict]]:
    """Объекты с наибольшим числом срочных (критичные, P1) и важных (высокие, P2) находок."""
    rows = [(i, names[i], c) for i, c in counts.items() if i in names and (c["urgent"] or c["important"])]
    rows.sort(key=lambda r: (-(10 * r[2]["urgent"] + 4 * r[2]["important"]), r[1]))
    return rows[:limit]


def risk_rows(counts: dict[int, dict[str, int]], names: dict[int, str], limit: int) -> list[tuple[str, int, int]]:
    return [(n, c["urgent"], c["important"]) for _, n, c in risk_ids(counts, names, limit)]


def _since(now: datetime) -> datetime:
    return now - timedelta(days=HISTORY_DAYS)


async def history_counts(db: AsyncSession, ids: list[int], now: datetime,
                         include_muted: bool = False) -> dict[str, int]:
    """Исправлено и появилось за период, принятые риски и исключения проверок защищенности.

    Новые - только реально новые проблемы:
    - находки объектов, добавленных за период, считаются отдельно (first): это первая проверка
      нового объекта, а не новые проблемы;
    - уязвимость пакета, которая на этом объекте уже была раньше под другим местом (пакет языка
      хранится с версией, образ - с тегом, поэтому обновление на еще уязвимую версию заводит новую
      находку и закрывает старую), не новая; и, наоборот, такая закрытая находка не считается
      исправленной, пока открыта ее замена."""
    if not ids:
        return {"fixed": 0, "new": 0, "first": 0, "accepted": 0, "waivers": 0}
    in_scope = and_(Finding.asset_id.in_(ids), *_shown(now, include_muted))
    since = _since(now)
    other = aliased(Finding)
    same = and_(other.asset_id == Finding.asset_id, other.source == Finding.source,
                other.rule_id == Finding.rule_id, other.package == Finding.package, other.id != Finding.id)
    pkg = Finding.source.in_(PACKAGE_SOURCES)
    replaced = and_(pkg, exists().where(same, other.status == "open", other.first_seen_at >= Finding.first_seen_at))
    seen_before = and_(pkg, exists().where(same, other.first_seen_at < Finding.first_seen_at))
    fixed = await db.scalar(select(func.count()).where(in_scope, Finding.status == "fixed",
                                                       Finding.fixed_at >= since, ~replaced))
    added = select(Asset.id).where(Asset.id.in_(ids), Asset.created_at >= since)
    new = await db.scalar(select(func.count()).where(in_scope, Finding.first_seen_at >= since,
                                                     Finding.asset_id.notin_(added), ~seen_before))
    first = await db.scalar(select(func.count()).where(in_scope, Finding.first_seen_at >= since,
                                                       Finding.asset_id.in_(added)))
    accepted = await db.scalar(select(func.count()).where(in_scope,
                                                          Finding.status.in_(DECIDED)))
    waivers = await db.scalar(select(func.count()).select_from(HardeningWaiver)
                              .where(HardeningWaiver.asset_id.in_(ids)))
    return {"fixed": fixed or 0, "new": new or 0, "first": first or 0, "accepted": accepted or 0,
            "waivers": waivers or 0}


async def counts_at(db: AsyncSession, ids: list[int], at: datetime, now: datetime,
                    include_muted: bool = False) -> dict[str, int]:
    """Срочных и важных на момент at: по датам обнаружения и исправления, с текущей важностью.

    Находки, которые с тех пор приняли как риск или ложное срабатывание, не считаются: когда
    их приняли, по находке не видно."""
    if not ids:
        return {"urgent": 0, "important": 0}
    then = and_(Finding.first_seen_at <= at,
                or_(Finding.status == "open", and_(Finding.status == "fixed", Finding.fixed_at > at)))
    row = (await db.execute(select(func.count().filter(URGENT), func.count().filter(IMPORTANT))
                            .where(Finding.asset_id.in_(ids), then, *_shown(now, include_muted)))).one()
    return {"urgent": int(row[0]), "important": int(row[1])}


async def kev_on_assets(db: AsyncSession, ids: list[int], now: datetime,
                        include_muted: bool = False) -> dict[str, list[int]]:
    """CVE из каталога KEV в открытых находках области -> объекты."""
    if not ids:
        return {}
    # CVE находки (и правило, если это CVE) - строками, а каталог KEV (сотни записей) - хэшем: соединение
    # «vulns.id = rule_id OR vulns.id = ANY(cves)» перебирало каждую пару KEV и открытой находки
    cve = (select(func.unnest(func.array_append(Finding.cves, Finding.rule_id)).label("id"))
           .correlate(Finding).lateral("cve"))
    kev = select(Vuln.id).where(Vuln.kev.is_(True)).subquery("kev")
    q = (select(kev.c.id, Finding.asset_id).distinct().select_from(Finding)
         .join(cve, true()).join(kev, kev.c.id == cve.c.id)
         .where(*_open(ids, now, include_muted)).limit(MAX_KEV_ROWS))
    out: dict[str, list[int]] = {}
    for cve, aid in (await db.execute(q)).all():
        out.setdefault(cve, []).append(aid)
    return out


async def scan_findings(db: AsyncSession, ids: list[int], now: datetime,
                        include_muted: bool = False) -> dict[int, list[Finding]]:
    """Список находок сканов и сервера в отчете: открытые по объектам, самые важные первыми, не больше
    MAX_FINDINGS на объект (предел отбирает база). Только для показа: задачи - scan_groups, по всем находкам."""
    out: dict[int, list[Finding]] = {}
    if not ids:
        return out
    sev = case(*((Finding.severity == k, v) for k, v in SEV_ORDER.items()), else_=9)
    rank = func.row_number().over(partition_by=Finding.asset_id, order_by=(sev, Finding.title, Finding.id))
    top = select(Finding.id, rank.label("rank")).where(*_open(ids, now, include_muted), _SCAN).subquery("top")
    rows = (await db.scalars(select(Finding).join(top, top.c.id == Finding.id).where(top.c.rank <= MAX_FINDINGS)
                             .order_by(Finding.asset_id, top.c.rank))).all()
    for f in rows:
        out.setdefault(f.asset_id, []).append(f)
    return out


# столбцы находки, которых хватает для группировки в задачи (tasks.rule_groups) - без длинных описания и
# рекомендации: их читаем только у первой находки каждой группы (scan_groups)
_GROUP_COLS = (Finding.id, Finding.asset_id, Finding.source, Finding.rule_id, Finding.location, Finding.severity,
               Finding.priority, Finding.title, Finding.evidence, Finding.due_at,
               # улики служб (tasks.evidence_of): продукт, версия, исправление, CVSS для порядка CVE
               Finding.package, Finding.package_version, Finding.fix_version, Finding.cvss,
               literal("", String).label("remediation"), literal("", String).label("description"))
# номеров первых находок групп в одном запросе текстов
LEAD_CHUNK = 5000


async def scan_groups(db: AsyncSession, ids: list[int], now: datetime,
                      include_muted: bool = False) -> dict[int, list[tk.Group]]:
    """Группы задач по находкам сканов и сервера (tasks.rule_groups) по объектам - по ВСЕМ открытым видимым
    находкам, как задачи обзора (fix_tasks.all_by_asset) и списки находок задач (task_finding_ids): предел
    MAX_FINDINGS только у списка находок в отчете (scan_findings), иначе у объекта с сотнями находок средние и
    низкие выпадали из задач «Запланировать» и «Низкий приоритет».

    Находок бывает много (отчет - до MAX_ASSETS объектов), поэтому читаются только столбцы для группировки
    (_GROUP_COLS, без объектов ORM), а описание и рекомендация - отдельным запросом для первых находок групп."""
    out: dict[int, list[tk.Group]] = {}
    if not ids:
        return out
    rows = (await db.execute(select(*_GROUP_COLS).where(*_open(ids, now, include_muted), _SCAN)
                             .order_by(Finding.asset_id, Finding.id))).all()
    per: dict[int, list] = {}
    for r in rows:
        per.setdefault(r.asset_id, []).append(r)
    for aid, lst in per.items():
        out[aid] = tk.rule_groups(aid, lst, now)
    leads = {g.lead: g for gs in out.values() for g in gs}
    lead_ids = sorted(leads)
    for i in range(0, len(lead_ids), LEAD_CHUNK):
        part = lead_ids[i:i + LEAD_CHUNK]
        for fid, rem, desc in (await db.execute(
                select(Finding.id, Finding.remediation, Finding.description)
                .where(Finding.id == any_(literal(part, ARRAY(Integer)))))).all():
            leads[fid].remediation, leads[fid].description = rem, desc
    return out


_KERNEL = or_(func.lower(Finding.package).in_(("linux", "kernel")), func.lower(Finding.package).like("kernel-%"),
              and_(func.lower(Finding.package).like("linux-%"), func.lower(Finding.package).notin_(tk.NOT_KERNEL)))


MITIGATE_PRIORITIES = ("P1", "P2")


# места находок ОС Windows, снятой с поддержки (msrc.Host.key): 2008 R2 SP1, 2012 и 2012 R2, и Server Core
_ESU_PLACES = ("windows:windows-server-2008-r2-%", "windows:windows-server-2012")


def os_type_sql():
    """Тип пакетов задачи ОС по месту находки: deb, rpm, apk, windows, windows-program; у Windows, снятой с
    поддержки, - windows-esu (обновления только по ESU, tasks.WINDOWS_UPDATE)."""
    esu = or_(Finding.location.like(_ESU_PLACES[0]), Finding.location == _ESU_PLACES[1],
              Finding.location.like(_ESU_PLACES[1] + "-%"))
    return case((esu, tk.ESU), else_=func.split_part(Finding.location, ":", 1))


def _pkg_kind_sql():
    os_pkg = func.split_part(Finding.location, ":", 1).in_(OS_PREFIXES)
    # программы Windows - своя задача: обновляются установщиком производителя или winget, а не Windows Update
    winapp = func.split_part(Finding.location, ":", 1) == WINAPP_PREFIX
    msapp = func.split_part(Finding.location, ":", 1) == MSAPP_PREFIX
    # пакеты старых неработающих ядер - своя задача «удалить старые ядра», с исправлением или без;
    # без исправления (и в образах тоже) - опасное (P1/P2) задачей «ограничьте доступ», остальное -
    # «Ждем исправления»: «обновить образ» без исправленной версии ничего не закроет
    kind = case((and_(Finding.source != "image", Finding.location.endswith(kernels.OLD_MARK)), "oldkernel"),
                (and_(Finding.fix_version == "", Finding.priority.in_(MITIGATE_PRIORITIES)), tk.MITIGATE),
                (Finding.fix_version == "", tk.WAITING), (Finding.source == "image", "image"),
                (winapp, tk.WINAPP), (msapp, tk.MSAPP), (and_(os_pkg, _KERNEL), "kernel"), (os_pkg, "os"),
                else_="lang")
    image = case((Finding.source == "image", func.split_part(func.substr(Finding.location, 7), "|", 1)), else_="")
    return kind, image, os_pkg


def pkg_kind(f: Finding) -> tuple[str, str]:
    """То же, что _pkg_kind_sql, для находки в памяти: (вид группы, образ)."""
    if f.source != "image" and kernels.is_old(f.location):
        return "oldkernel", ""
    if not f.fix_version:
        return (tk.MITIGATE if f.priority in MITIGATE_PRIORITIES else tk.WAITING), ""
    if f.source == "image":
        return "image", f.location[6:].split("|", 1)[0]
    prefix = f.location.split(":", 1)[0]
    if prefix == WINAPP_PREFIX:
        return tk.WINAPP, ""
    if prefix == MSAPP_PREFIX:
        return tk.MSAPP, ""
    if prefix not in OS_PREFIXES:
        return "lang", ""
    return ("kernel" if tk.is_kernel_package(f.package) else "os"), ""


# ---------------------------------------------------------------- где лежат зависимости приложений
async def _lang_rows(db: AsyncSession, ids: list[int], now: datetime, include_muted: bool) -> list:
    """Открытые находки зависимостей приложений (вид lang: пакеты языков с исправлением)."""
    kind, _image, _os = _pkg_kind_sql()
    return list((await db.execute(
        select(Finding.id, Finding.asset_id, Finding.location, Finding.rule_id, Finding.package,
               Finding.package_version, Finding.fix_version, Finding.priority, Finding.due_at)
        .where(*_open(ids, now, include_muted), ~_SCAN, kind == "lang")
        .order_by(func.nullif(Finding.priority, "").nulls_last(), Finding.rule_id, Finding.id))).all())


# пакеты ОС, которые могут владеть известными путями (pkg_where.KNOWN)
_KNOWN_OS_PACKAGES = sorted({x for k in pkg_where.KNOWN for x in k.packages})


async def lang_wheres(db: AsyncSession, ids: list[int], now: datetime,
                      include_muted: bool = False) -> dict[int, dict[str, list[pkg_where.Where]]]:
    """Объект -> место находки пакета языка (go-module:golang.org/x/net@v0.23.0) -> где он лежит.

    Путь - из SBOM последнего снимка (host_packages.location): один модуль одной версии бывает в
    нескольких бинарниках. Пакеты ОС на сервере - только чтобы назвать владельца известных путей."""
    out: dict[int, dict[str, list[pkg_where.Where]]] = {}
    if not ids:
        return out
    kind, _image, _os = _pkg_kind_sql()
    f = (select(Finding.asset_id, Finding.location).distinct()
         .where(*_open(ids, now, include_muted), ~_SCAN, kind == "lang").subquery("f"))
    # только равенство: соединение по хэшу на всей области. Go stdlib сопоставление пишет как в SBOM
    # («stdlib@go1.23.1», правила 5, миграция 0057), второе сравнение без «go» больше не нужно
    ref = func.concat(HostPackage.type, ":", HostPackage.name, "@", HostPackage.version)
    rows = (await db.execute(
        select(HostPackage.asset_id, f.c.location, HostPackage.location).distinct()
        .join(f, and_(f.c.asset_id == HostPackage.asset_id, f.c.location == ref))
        .where(HostPackage.origin == "sbom", HostPackage.location != ""))).all()
    if not rows:
        return out
    # копии, закрытые решением Ubuntu по всем открытым CVE места, - не в задачах (ubuntu.open_paths)
    only: dict[int, list] = {}
    for aid, loc, basis in (await db.execute(
            select(Finding.asset_id, Finding.location, Finding.basis)
            .where(*_open(ids, now, include_muted), ~_SCAN, kind == "lang", Finding.basis.is_not(None)))).all():
        only.setdefault(aid, []).append((loc, basis))
    plain = {(a, loc) for a, loc in (await db.execute(
        select(Finding.asset_id, Finding.location).distinct()
        .where(*_open(ids, now, include_muted), ~_SCAN, kind == "lang", Finding.basis.is_(None)))).all()}
    keep = {aid: ubuntu.open_paths(lst) for aid, lst in only.items()}
    rows = [r for r in rows if (r[0], r[1]) in plain or (k := keep.get(r[0], {}).get(r[1])) is None or r[2] in k]
    if not rows:
        return out
    names = set(_KNOWN_OS_PACKAGES)
    for _a, _l, path in rows:
        names.update(pkg_where.sys_bin_packages(pkg_where.clean(path).rsplit("/", 1)[-1]))
    owned: dict[int, set[str]] = {}
    for aid, name in (await db.execute(select(HostPackage.asset_id, HostPackage.name).distinct().where(
            HostPackage.asset_id.in_({r[0] for r in rows}), HostPackage.origin == "os",
            HostPackage.name.in_(sorted(names)[:5000])))).all():
        owned.setdefault(aid, set()).add(name)
    for aid, loc, path in sorted(rows, key=lambda r: (r[0], r[1], r[2])):
        w = pkg_where.locate(path, owned.get(aid, set()))
        if w is not None:
            lst = out.setdefault(aid, {}).setdefault(loc, [])
            if w not in lst:
                lst.append(w)
    return out


LangSplit = tuple[dict[str, list], dict[str, tk.Place], dict[str, list[pkg_where.Where]]]


async def lang_split(db: AsyncSession, ids: list[int], now: datetime,
                     include_muted: bool = False) -> dict[int, LangSplit]:
    """Находки зависимостей приложений по объектам и задачам (tasks.split_apps): объект -> (ключ задачи ->
    находки, ключ -> место, место находки -> пути)."""
    rows = await _lang_rows(db, ids, now, include_muted)
    if not rows:
        return {}
    wheres = await lang_wheres(db, ids, now, include_muted)
    by_asset: dict[int, list] = {}
    for r in rows:
        by_asset.setdefault(r.asset_id, []).append(r)
    out = {}
    for aid, lst in by_asset.items():
        ws = wheres.get(aid, {})
        by, places = tk.split_apps(lst, ws)
        out[aid] = (by, places, ws)
    return out


def _lang_aggregate(key: str, rows: list, place: tk.Place | None, now: datetime) -> dict:
    dues = [r.due_at for r in rows if r.due_at is not None]
    prios = [r.priority for r in rows if r.priority]
    return {"kind": "lang", "image": "", "key": key, "place": place if key != tk.LANG_KEY else None,
            "count": len(rows), "cves": len({r.rule_id for r in rows}), "packages": len({r.package for r in rows}),
            "due": min(dues) if dues else None, "priority": min(prios) if prios else None,
            "overdue": sum(1 for d in dues if d < now), "os_type": None}


async def package_aggregates(db: AsyncSession, ids: list[int], now: datetime,
                             include_muted: bool = False) -> dict[int, list[dict]]:
    """Уязвимости пакетов по объектам и видам групп (tasks.py): сколько CVE, пакетов, срок, приоритет.
    Зависимости приложений - по приложению, в которое они собраны (lang_split)."""
    out: dict[int, list[dict]] = {}
    if not ids:
        return out
    kind, image, os_pkg = _pkg_kind_sql()
    q = (select(Finding.asset_id, kind, image, func.count(), func.count(distinct(Finding.rule_id)),
                func.count(distinct(Finding.package)), func.min(Finding.due_at),
                func.min(func.nullif(Finding.priority, "")),
                func.count().filter(Finding.due_at.is_not(None), Finding.due_at < now),
                func.min(case((os_pkg, os_type_sql()), else_=None)))
         .where(*_open(ids, now, include_muted), ~_SCAN, kind != "lang").group_by(Finding.asset_id, kind, image))
    for r in (await db.execute(q)).all():
        out.setdefault(r[0], []).append({"kind": r[1], "image": r[2], "count": r[3], "cves": r[4], "packages": r[5],
                                         "due": r[6], "priority": r[7], "overdue": r[8], "os_type": r[9]})
    for aid, (by, places, _ws) in (await lang_split(db, ids, now, include_muted)).items():
        for key, rows in by.items():
            out.setdefault(aid, []).append(_lang_aggregate(key, rows, places.get(key), now))
    return out


async def image_places(db: AsyncSession, asset_id: int) -> dict[str, tk.Place]:
    """Образы последнего снимка: запущенные на них контейнеры и проекты compose этих контейнеров."""
    imgs = (await db.execute(select(ImageSbom.image, ImageSbom.containers).where(ImageSbom.asset_id == asset_id)
                             .order_by(ImageSbom.id))).all()
    if not imgs:
        return {}
    report = await db.scalar(select(HostSnapshot.report).where(HostSnapshot.asset_id == asset_id,
                                                               HostSnapshot.mode != "self")
                             .order_by(HostSnapshot.id.desc()).limit(1))
    return tk.image_places_of(list(imgs), report)


async def asset_scores(db: AsyncSession, assets: list[Asset]) -> dict[int, dict]:
    """Оценка защищенности серверов и кластеров (summarize, с исключениями) и невыполненные проверки."""
    out: dict[int, dict] = {}
    results = await hardening_service.latest_many(db, assets)
    all_waived = await hardening_service.waivers_many(db, list(results))
    for a in assets:
        res = results.get(a.id)
        if res is None:
            continue
        waived = all_waived.get(a.id, {})
        s = summarize(res.checks, waived)
        if s["score"] is None:
            continue
        failed = [c for c in res.checks if c["status"] == "fail" and c["id"] not in waived]
        failed.sort(key=lambda c: (-(CHECKS[c["id"]].weight if c["id"] in CHECKS else 0), c["id"]))
        out[a.id] = {**s, "failed": failed[:25], "waived": waived}
    return out


async def prev_scores(db: AsyncSession, scores: dict[int, dict], at: datetime) -> dict[int, int]:
    """Оценка на момент at: последний результат проверок не позже at, с нынешними исключениями.

    Панель хранит последние 50 результатов на объект и по одному в день за 120 дней
    (hardening/service.py KEEP, DAILY_DAYS): если более старых нет, оценки «тогда» нет
    и изменение не показывается."""
    if not scores:
        return {}
    when = func.coalesce(HardeningResult.collected_at, HardeningResult.computed_at)
    q = (select(HardeningResult).ext(distinct_on(HardeningResult.asset_id))
         .where(HardeningResult.asset_id.in_(list(scores)), when <= at)
         .order_by(HardeningResult.asset_id, when.desc(), HardeningResult.id.desc()))
    out = {}
    for r in (await db.scalars(q)).all():
        s = summarize(r.checks, scores[r.asset_id]["waived"])["score"]
        if s is not None:
            out[r.asset_id] = s
    return out


async def latest_snapshots(db: AsyncSession, assets: list[Asset], *, full: bool = False) -> dict[int, HostSnapshot]:
    """Последний снимок серверов и кластеров. По умолчанию без report и SBOM: для host_info хватает коротких
    фактов (summary), а распаковывать большой отчет по каждому объекту области дорого. full=True - с report."""
    ids = [a.id for a in assets if a.kind in ("host", "cluster")]
    if not ids:
        return {}
    # снимок самой панели (self) - не сервер: сведений о хосте в отчете у нее нет
    q = (select(HostSnapshot).ext(distinct_on(HostSnapshot.asset_id))
         .where(HostSnapshot.asset_id.in_(ids), HostSnapshot.mode != "self")
         .order_by(HostSnapshot.asset_id, HostSnapshot.id.desc()))
    q = q.options(defer(HostSnapshot.sbom)) if full else q.options(defer(HostSnapshot.report), defer(HostSnapshot.sbom))
    return {s.asset_id: s for s in (await db.scalars(q)).all()}


def host_info(asset: Asset, snap: HostSnapshot | None) -> dict | None:
    """Что известно о сервере или кластере из последнего снимка (только короткие факты summary)."""
    if snap is None:
        return None
    sm = snap.summary if isinstance(snap.summary, dict) else {}
    if snap.mode == "k8s":
        return {"collected_at": snap.collected_at, "mode": snap.mode, "hostname": "",
                "os": "", "kernel": "", "packages": 0, "k8s": str(sm.get("k8s") or ""),
                "nodes": sm.get("nodes"), "containers": None, "docker": "", "addresses": []}
    addresses = [a for a in sm.get("addresses") or [] if isinstance(a, str) and a != asset.target][:5]
    return {"collected_at": snap.collected_at, "mode": snap.mode, "hostname": snap.hostname,
            "os": sm.get("os_name") or f"{snap.os_id} {snap.os_version}".strip(),
            "kernel": sm.get("kernel") or "", "packages": snap.package_count,
            "k8s": "", "nodes": None,
            "containers": sm.get("containers") if sm.get("docker") else None,
            "docker": str(sm.get("docker_version") or ""),
            "addresses": addresses}


def address(asset: Asset, host: dict | None) -> str:
    """Адрес объекта для таблиц: цель и имя сервера из снимка, если оно другое."""
    if selfcheck.is_panel(asset):
        return selfcheck.display_target(asset)  # служебная цель объекта панели не показывается
    name = extra_hostname(asset, host)
    return f"{asset.target} · {name}" if name else asset.target


def extra_hostname(asset: Asset, host: dict | None) -> str:
    """Имя сервера из снимка, если оно что-то добавляет к цели и имени объекта (без регистра и домена)."""
    name = (host or {}).get("hostname") or ""
    if not name:
        return ""
    short = name.lower().split(".", 1)[0]
    target = asset.target.lower()
    if (name.lower() == target or target.startswith(short + ".") or short == asset.name.lower().split(".", 1)[0]):
        return ""
    return name


async def scope_summary(db: AsyncSession, assets: list[Asset], now: datetime, include_muted: bool, *,
                        scores: dict[int, dict], addrs: dict[int, str]) -> Summary:
    """Первая страница: оценка и ее изменение, плитки, задачи и данные для «Главного за месяц»."""
    ids = [a.id for a in assets]
    names = {a.id: a.name for a in assets}
    crit = {a.id: a.criticality for a in assets}
    since = _since(now)
    need_prev = any(a.created_at is not None and a.created_at <= since for a in assets)
    # Транзакция основной сессии закрывается до параллельных запросов: иначе отчет держал бы одно
    # соединение пула впустую, пока parallel берет еще PARALLEL. Пересчитанные оценки защищенности
    # (asset_scores) при этом сохраняются - их и так сохраняет конец отчета.
    await db.commit()
    got = await parallel(db, {
        "counts": lambda s: open_counts(s, ids, now, include_muted),
        "hist": lambda s: history_counts(s, ids, now, include_muted),
        "prev": (lambda s: counts_at(s, ids, since, now, include_muted)) if need_prev else None,
        "pscores": lambda s: prev_scores(s, scores, since),
        "kev": lambda s: kev_on_assets(s, ids, now, include_muted),
        "rules": lambda s: scan_groups(s, ids, now, include_muted),
        "pkgs": lambda s: package_aggregates(s, ids, now, include_muted),
    })
    counts, hist, prev, pscores, kev, pkgs, rules = (got[k] for k in ("counts", "hist", "prev", "pscores", "kev",
                                                                       "pkgs", "rules"))
    t = totals(counts)
    avg = round(sum(s["score"] for s in scores.values()) / len(scores)) if scores else None
    avg_prev = None
    if scores and all(i in pscores for i in scores):
        avg_prev = round(sum(pscores[i] for i in scores) / len(scores))
    groups: list[tk.Group] = []
    waiting: list[tk.Group] = []
    for a in assets:
        groups += rules.get(a.id, [])
        own, wait = tk.split_waiting([tk.package_group(a.id, r) for r in pkgs.get(a.id, [])])
        groups += own
        if wait is not None:
            waiting.append(wait)
    tk.link_same(groups, names)
    # данные есть, если объекты проверялись или у них уже есть находки (в том числе исправленные)
    scanned = (any(a.last_job_at is not None for a in assets) or t["findings"] + t["packages"] > 0
               or hist["fixed"] > 0 or hist["accepted"] > 0)
    sla = round(100 * (t["with_due"] - t["overdue"]) / t["with_due"]) if t["with_due"] else None
    verdict = tk.verdict(assets=len(assets), scanned=scanned, score=avg, urgent=t["urgent"],
                         important=t["important"], overdue=t["overdue"], urgent_overdue=t["urgent_overdue"],
                         kev=len(kev))
    ordered = tk.order(groups, crit)
    fix, types = await asset_fix_tasks(db, ordered)
    return Summary(verdict=verdict, score=avg, score_prev=avg_prev, totals=t, prev=prev, sla=sla, kev=kev,
                   groups=ordered, tasks=tk.top_tasks(groups, crit), waiting=waiting,
                   overdue_assets=[(i, c["overdue"]) for i, c in counts.items() if c["overdue"]],
                   fixed_total=hist["fixed"], new_total=hist["new"], first_total=hist["first"],
                   accepted_total=hist["accepted"],
                   waivers_total=hist["waivers"], names=names, addrs=addrs, crit=crit, counts=counts,
                   scores=scores, prev_scores=pscores, fix=fix, os_types=types)


async def asset_fix_tasks(db: AsyncSession, groups: list[tk.Group]) -> tuple[dict[int, list], dict[int, str]]:
    """Группы области, собранные в задачи к исправлению по объектам (fix_tasks.classify), и менеджер пакетов
    объектов, у которых задача пакетов ОС собрана только из приложений (Docker, snapd): он нужен для команды
    и берется по пакетам ОС снимка, как на вкладке «Задачи» (api/asset_tasks)."""
    from app import fix_tasks  # fix_tasks сам импортирует reports

    by: dict[int, list[tk.Group]] = {}
    for g in groups:
        by.setdefault(g.asset_id, []).append(g)
    fix = {aid: fix_tasks.classify(own) for aid, own in by.items()}
    need = [aid for aid, ts in fix.items()
            if any(t.kind == "os" and not any(g.os_type for g in t.groups) for t in ts)]
    types: dict[int, str] = {}
    if need:
        types = {aid: tp for aid, tp in (await db.execute(
            select(HostPackage.asset_id, func.min(HostPackage.type))
            .where(HostPackage.asset_id.in_(need), HostPackage.origin == "os")
            .group_by(HostPackage.asset_id))).all() if tp}
    return fix, types


# сколько запросов первой страницы идет одновременно (каждый своим соединением из пула)
PARALLEL = 4
# Сколько отчетов (файл, предпросмотр, задание для ИИ) считается одновременно. Каждый берет до PARALLEL
# соединений: без предела дюжина одновременных GET /api/reports/html выбирала весь пул бэкенда, и
# остальные запросы панели ждали соединения. Ожидающий отчет соединение не держит (heavy_report).
REPORTS_PARALLEL = 2
_report_gates: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = weakref.WeakKeyDictionary()


@contextlib.asynccontextmanager
async def heavy_report(db: AsyncSession) -> AsyncIterator[None]:
    """Место для тяжелого отчета. Транзакция сессии закрывается до ожидания: очередь отчетов не держит
    соединений пула."""
    await db.commit()
    loop = asyncio.get_running_loop()
    gate = _report_gates.get(loop)
    if gate is None:
        gate = _report_gates[loop] = asyncio.Semaphore(REPORTS_PARALLEL)
    async with gate:
        yield


async def parallel(db: AsyncSession, jobs: dict[str, Callable[[AsyncSession], Awaitable[Any]] | None]) -> dict:
    """Независимые запросы сводки - одновременно, каждый в своей сессии того же движка: первая страница -
    десяток проходов по открытым находкам, и подряд они складывались. Только чтение: объекты ORM в
    результатах (если есть) отсоединены от сессии, их поля уже загружены. None - пропустить (None
    в ответе)."""
    gate = asyncio.Semaphore(PARALLEL)

    async def run(fn):
        async with gate, AsyncSession(db.bind, expire_on_commit=False) as s:
            return await fn(s)

    todo = {k: fn for k, fn in jobs.items() if fn is not None}
    values = await asyncio.gather(*(run(fn) for fn in todo.values()))
    return {k: dict(zip(todo, values, strict=True)).get(k) for k in jobs}


async def resolve_scope(db: AsyncSession, scope: str, scope_id: int | None,
                        limit: int = MAX_ASSETS + 1) -> tuple[list[Asset], str]:
    """Объекты области (до limit, по имени) и ее название. Отчет берет MAX_ASSETS + 1, чтобы знать, что
    область обрезана; выгрузка находок - свой предел (EXPORT_MAX_ASSETS)."""
    q = select(Asset).order_by(Asset.name, Asset.id)
    if scope == "asset":
        a = await db.get(Asset, scope_id) if scope_id else None
        if a is None:
            raise ScopeError("not_found")
        return [a], a.name
    if scope == "group":
        g = await db.get(AssetGroup, scope_id) if scope_id else None
        if g is None:
            raise ScopeError("not_found")
        tree = asset_groups.subtree(g.id)
        query = q.where(Asset.group_id.in_(select(tree.c.id))).limit(limit)
        return list((await db.scalars(query)).all()), g.name
    if scope == "all":
        return list((await db.scalars(q.limit(limit))).all()), ""
    raise ScopeError("bad_scope")


async def _package_items(db: AsyncSession, asset_id: int, now: datetime, include_muted: bool,
                         groups: list[tk.Group]) -> None:
    """Пакеты групп объекта: строка на пакет («linux 7.0.0-28.28 -> 7.0.0-43.43 · 327 CVE») и имена
    пакетов для команды обновления. Целевая версия - наибольшая из версий исправления."""
    by_key = {g.key: g for g in groups if g.kind not in ("rule", tk.WAITING)}
    wait = next((g for g in groups if g.kind == tk.WAITING), None)
    if wait is not None:
        await _waiting_items(db, asset_id, now, include_muted, wait)
    if not by_key:
        return
    kind, image, _os = _pkg_kind_sql()
    name = func.coalesce(func.nullif(Finding.package, ""), Finding.location)
    prio = func.min(func.nullif(Finding.priority, ""))
    q = (select(kind, image, name, func.array_agg(distinct(Finding.package_version)),
                func.array_agg(distinct(Finding.fix_version)), func.count(distinct(Finding.rule_id)),
                func.array_agg(aggregate_order_by(Finding.rule_id, Finding.priority, Finding.rule_id)), prio)
         .where(*_open([asset_id], now, include_muted), ~_SCAN).group_by(kind, image, name)
         .order_by(prio.nulls_last(), func.count(distinct(Finding.rule_id)).desc(), name)
         .limit(MAX_PACKAGE_ITEMS))
    for k, img, pkg, versions, fixes, total, ids, _p in (await db.execute(q)).all():
        if k == "lang":
            continue  # по приложениям - _lang_items
        g = by_key.get(f"image:{img}" if k == "image" else f"pkg:{k}")
        if g is None:
            continue
        if k == tk.MITIGATE and img:
            pkg = f"{pkg} ({img})"  # пакет образа без исправления: в каком образе (как в _waiting_items)
        vers = sorted((v for v in versions or [] if v), key=tk.version_key)
        fix = max((v for v in fixes or [] if v), key=tk.version_key, default="")
        g.items.append(tk.PkgItem(pkg, vers[0] if vers else "", fix, list(dict.fromkeys(ids or []))[:2], total))
    if any(g.kind == "lang" for g in by_key.values()):
        await _lang_items(db, asset_id, now, include_muted, by_key)
    if any(g.kind == "image" for g in by_key.values()):
        places = await image_places(db, asset_id)
        for g in by_key.values():
            if g.kind == "image" and g.image in places:
                g.place = places[g.image]
    os_group = by_key.get("pkg:os")
    if os_group is not None and os_group.items:
        wanted = sorted({it.package for it in os_group.items})
        # у rpm место находки - имя SRPM без версии (rpm:krb5), а агент пишет source с версией (krb5-1.21.1-1.el9):
        # бинарные пакеты (krb5-libs) - по имени SRPM без версии и выпуска (names.srpm_name)
        srpm = and_(HostPackage.type == "rpm",
                    func.regexp_replace(HostPackage.source, r"-[^-]*[0-9][^-]*-[0-9][^-]*$", "").in_(wanted))
        bins = (await db.scalars(select(HostPackage.name).distinct().where(
            HostPackage.asset_id == asset_id, HostPackage.origin == "os",
            or_(HostPackage.source.in_(wanted), HostPackage.name.in_(wanted), srpm))
            .order_by(HostPackage.name).limit(MAX_UPGRADE_NAMES))).all()
        os_group.names = list(bins) or wanted[:MAX_UPGRADE_NAMES]
    kernel = by_key.get("pkg:kernel")
    if kernel is not None and kernel.os_type in ("deb", "apk"):
        # новое ядро ставят метапакеты (linux-image-generic, linux-virtual, linux-lts): версии ядра в именах
        # бинарных пакетов (linux-image-6.8.0-49-generic) обновлением не меняются
        meta = (HostPackage.source.like("linux-meta%") if kernel.os_type == "deb"
                else HostPackage.name.in_(("linux-lts", "linux-virt", "linux-edge", "linux-rpi")))
        kernel.names = list((await db.scalars(select(HostPackage.name).distinct().where(
            HostPackage.asset_id == asset_id, HostPackage.origin == "os", meta)
            .order_by(HostPackage.name).limit(MAX_UPGRADE_NAMES))).all())
    old = by_key.get("pkg:oldkernel")
    if old is not None:
        # сборки старых ядер и их пакеты для команды удаления - по последнему снимку
        report = await db.scalar(select(HostSnapshot.report).where(HostSnapshot.asset_id == asset_id)
                                 .order_by(HostSnapshot.id.desc()).limit(1))
        rows = (await db.execute(select(HostPackage.type, HostPackage.name, HostPackage.version,
                                        HostPackage.source, HostPackage.source_version).where(
            HostPackage.asset_id == asset_id, HostPackage.origin == "os",
            or_(HostPackage.name.like("linux-%"), HostPackage.name.like("kernel%"))))).all()
        split = kernels.classify(report, list(rows))
        if split is not None:
            old.old_kernels = split.old_builds[:20]
            old.names = split.old_names[:MAX_UPGRADE_NAMES]
        for it in old.items:
            it.fix = ""  # старое ядро не обновляют, а удаляют


async def _lang_items(db: AsyncSession, asset_id: int, now: datetime, include_muted: bool,
                      by_key: dict[str, tk.Group]) -> None:
    """Пакеты задач зависимостей приложений: строка на пакет и где он лежит (бинарники приложения или,
    в общей задаче, приложения)."""
    split = (await lang_split(db, [asset_id], now, include_muted)).get(asset_id)
    if split is None:
        return
    by, places, wheres = split
    for key, rows in by.items():
        g = by_key.get(key)
        if g is None:
            continue
        if g.place is None and key != tk.LANG_KEY:
            g.place = places.get(key)
        g.items.extend(tk.lang_items(key, rows, wheres)[:MAX_PACKAGE_ITEMS])


MAX_WAITING_ITEMS = 300


async def _waiting_items(db: AsyncSession, asset_id: int, now: datetime, include_muted: bool, g: tk.Group) -> None:
    """Пакеты блока «Ждем исправления»: строка на пакет и статус поставщика, служба открыта наружу,
    подсказка «похоже, лишний» по последнему снимку (app/extras.py)."""
    kind, image, _os = _pkg_kind_sql()
    name = func.coalesce(func.nullif(Finding.package, ""), Finding.location)
    # пакет образа без исправления - с именем образа: на самом сервере такого пакета может не быть
    name = case((Finding.source == "image", func.concat(name, " (", image, ")")), else_=name)
    q = (select(name, Finding.fix_state, func.array_agg(distinct(Finding.package_version)),
                func.count(distinct(Finding.rule_id)),
                func.array_agg(aggregate_order_by(Finding.rule_id, Finding.severity, Finding.rule_id)),
                func.bool_or(Finding.exposed), func.min(Finding.location))
         .where(*_open([asset_id], now, include_muted), ~_SCAN, kind == tk.WAITING)
         .group_by(name, Finding.fix_state)
         .order_by(func.bool_or(Finding.exposed).desc(), func.count(distinct(Finding.rule_id)).desc(), name)
         .limit(MAX_WAITING_ITEMS))
    rows = (await db.execute(q)).all()
    if not rows:
        return
    report = await db.scalar(select(HostSnapshot.report).where(HostSnapshot.asset_id == asset_id,
                                                               HostSnapshot.mode != "self")
                             .order_by(HostSnapshot.id.desc()).limit(1))
    ctx = None
    if report is not None:
        pkgs = (await db.execute(select(HostPackage.type, HostPackage.name, HostPackage.source).where(
            HostPackage.asset_id == asset_id, HostPackage.origin == "os"))).all()
        ctx = extras.context(report, [tuple(r) for r in pkgs])
    for pkg, state, versions, total, ids, exposed, loc in rows:
        vers = sorted((v for v in versions or [] if v), key=tk.version_key)
        os_pkg = (loc or "").split(":", 1)[0] in OS_PREFIXES
        extra = extras.suggest(pkg, ctx) if ctx is not None and os_pkg else None
        g.items.append(tk.PkgItem(pkg, vers[0] if vers else "", "", list(dict.fromkeys(ids or []))[:2], total,
                                  state=state or "affected", exposed=bool(exposed), extra=extra))
    # сначала то, что можно сделать уже сейчас: открытые службы и лишние пакеты
    g.items.sort(key=lambda it: (not it.exposed, it.extra is None, -it.total, it.package))


async def asset_task_groups(db: AsyncSession, asset: Asset, now: datetime,
                            include_muted: bool = False) -> list[tk.Group]:
    """Задачи одного объекта - те же группы, что в отчете по нему (и вкладка «Задачи» карточки).
    Группа «Ждем исправления» (kind nofix) тоже здесь: задачи и ее разделяет tasks.split_waiting."""
    rules = await scan_groups(db, [asset.id], now, include_muted)
    pkgs = await package_aggregates(db, [asset.id], now, include_muted)
    groups = rules.get(asset.id, [])
    groups += [tk.package_group(asset.id, r) for r in pkgs.get(asset.id, [])]
    groups = tk.order(groups, {asset.id: asset.criticality})
    await _package_items(db, asset.id, now, include_muted, groups)
    return groups


async def task_finding_ids(db: AsyncSession, asset_id: int, now: datetime,
                           include_muted: bool = False) -> dict[str, list[int]]:
    """Открытые находки объекта по ключам групп (tasks.Group.key): для «принять риск» и списка находок."""
    out: dict[str, list[int]] = {}
    rows = (await db.execute(select(Finding.id, Finding.source, Finding.rule_id, Finding.location,
                                    Finding.fix_version, Finding.package, Finding.priority)
                             .where(*_open([asset_id], now, include_muted)).order_by(Finding.id))).all()
    scan = [f for f in rows if f.source not in PACKAGE_SOURCES]
    for f, (key, _) in zip(scan, tk.rule_keys(scan), strict=True):
        out.setdefault(key, []).append(f.id)
    apps = await lang_keys(db, asset_id, now, include_muted)
    for f in rows:
        if f.source in PACKAGE_SOURCES:
            kind, image = pkg_kind(f)
            if kind == "lang":
                for key in apps.get(f.id) or [tk.LANG_KEY]:
                    out.setdefault(key, []).append(f.id)
                continue
            out.setdefault(f"image:{image}" if kind == "image" else f"pkg:{kind}", []).append(f.id)
    return out


async def lang_keys(db: AsyncSession, asset_id: int, now: datetime,
                    include_muted: bool = False) -> dict[int, list[str]]:
    """Находка зависимости приложения -> ключи ее задач (одна находка бывает в нескольких приложениях)."""
    split = (await lang_split(db, [asset_id], now, include_muted)).get(asset_id)
    out: dict[int, list[str]] = {}
    if split is not None:
        for key, rows in split[0].items():
            for r in rows:
                out.setdefault(r.id, []).append(key)
    return out


async def gather(db: AsyncSession, scope: str, scope_id: int | None, include_muted: bool = False) -> Report:
    async with heavy_report(db):
        return await _gather(db, scope, scope_id, include_muted)


async def _gather(db: AsyncSession, scope: str, scope_id: int | None, include_muted: bool) -> Report:
    assets, title = await resolve_scope(db, scope, scope_id)
    truncated = len(assets) > MAX_ASSETS
    assets = assets[:MAX_ASSETS]
    groups = {g.id: g.name for g in (await db.scalars(select(AssetGroup))).all()}
    now = utcnow()
    shown = _shown(now, include_muted)
    ids = [a.id for a in assets]
    snaps = await latest_snapshots(db, assets)
    scores = await asset_scores(db, assets)
    findings = await scan_findings(db, ids, now, include_muted)
    out: list[AssetReport] = []
    addrs: dict[int, str] = {}
    for a in assets:
        ar = AssetReport(asset=a, group=groups.get(a.group_id, ""), findings=findings.get(a.id, []))
        ar.host = host_info(a, snaps.get(a.id))
        ar.address = addrs[a.id] = address(a, ar.host)
        counts = dict((await db.execute(
            select(Finding.priority, func.count()).where(Finding.asset_id == a.id, Finding.status == "open",
                                                         Finding.source.in_(PACKAGE_SOURCES), *shown)
            .group_by(Finding.priority))).all())
        ar.package_counts = {k or "-": v for k, v in counts.items()}
        ar.package_total = sum(counts.values())
        ar.package_overdue = await db.scalar(select(func.count()).where(
            Finding.asset_id == a.id, Finding.status == "open", Finding.source.in_(PACKAGE_SOURCES),
            Finding.due_at.is_not(None), Finding.due_at < now, *shown)) or 0
        ar.packages = list((await db.scalars(
            select(Finding).where(Finding.asset_id == a.id, Finding.status == "open",
                                  Finding.source.in_(PACKAGE_SOURCES), *shown)
            .order_by(Finding.priority, Finding.due_at.nulls_last(), Finding.rule_id).limit(MAX_PACKAGES))).all())
        ar.vuln_packages = await db.scalar(select(func.count(distinct(Finding.package))).where(
            Finding.asset_id == a.id, Finding.status == "open", Finding.source == "pkg", *shown)) or 0
        # последний скан портов
        for job in (await db.scalars(select(Job).where(Job.asset_id == a.id, Job.status == "succeeded",
                                                       Job.kind.in_(("discovery", "external")))
                                     .order_by(Job.finished_at.desc().nulls_last()).limit(5))).all():
            if alerts.has_port_scan(job.result):
                ar.port_scan_at = job.finished_at
                ar.port_scan = exposure.scan_summary(job.kind, job.profile, job.result)
                for h in job.result.get("hosts") or []:
                    for p in (h.get("open_ports") or [])[:100]:
                        if isinstance(p, dict):
                            http = p.get("http") if isinstance(p.get("http"), dict) else {}
                            ar.ports.append({"ip": str(h.get("ip", "")), "port": p.get("port"),
                                             "product": exposure.scan_product(p),
                                             "product_how": exposure.scan_product_how(p),
                                             "version_hidden": exposure.version_hidden(p),
                                             "cdn": exposure.cdn_name(p),
                                             "service": str(p.get("service") or ""),
                                             "banner": str(p.get("banner") or ""),
                                             "http_status": http.get("status"),
                                             "http_title": str(http.get("title") or ""),
                                             "http_server": str((http.get("headers") or {}).get("server") or "")})
                break
        s = scores.get(a.id)
        if s is not None:
            ar.hardening = {k: v for k, v in s.items() if k not in ("failed", "waived")}
            ar.hardening_failed = s["failed"]
        out.append(ar)
    summary = await scope_summary(db, assets, now, include_muted, scores=scores, addrs=addrs)
    by_asset: dict[int, list[tk.Group]] = {}
    for g in summary.groups:
        by_asset.setdefault(g.asset_id, []).append(g)
    waiting = {g.asset_id: g for g in summary.waiting}
    for ar in out:
        ar.counts = summary.counts.get(ar.asset.id, dict.fromkeys(COUNT_KEYS, 0))
        ar.score_prev = summary.prev_scores.get(ar.asset.id)
        ar.groups = by_asset.get(ar.asset.id, [])
        ar.fix = summary.fix.get(ar.asset.id, [])
        ar.waiting = waiting.get(ar.asset.id)
        await _package_items(db, ar.asset.id, now, include_muted,
                             ar.groups + ([ar.waiting] if ar.waiting is not None else []))
    names = summary.names
    muted = await muted_assets(db, assets, now)
    shown_by = {m["id"]: m for m in muted}
    for ar in out:
        ar.show = shown_by.get(ar.asset.id)
    fixed: list[Finding] = []
    accepted: list[Finding] = []
    waivers: list[HardeningWaiver] = []
    if ids:
        fixed = list((await db.scalars(select(Finding).where(
            Finding.asset_id.in_(ids), Finding.status == "fixed", Finding.fixed_at >= _since(now), *shown)
            .order_by(Finding.fixed_at.desc(), Finding.id).limit(MAX_HISTORY))).all())
        accepted = list((await db.scalars(select(Finding).where(
            Finding.asset_id.in_(ids), Finding.status.in_(DECIDED), *shown)
            .order_by(Finding.asset_id, Finding.id).limit(MAX_HISTORY))).all())
        accepted.sort(key=lambda f: (names[f.asset_id], SEV_ORDER.get(f.severity, 9), f.title))
        waivers = list((await db.scalars(select(HardeningWaiver).where(HardeningWaiver.asset_id.in_(ids))
                                         .order_by(HardeningWaiver.asset_id, HardeningWaiver.check_id)
                                         .limit(MAX_HISTORY))).all())
        per_asset = dict((await db.execute(
            select(Finding.asset_id, func.count()).where(Finding.asset_id.in_(ids),
                                                         Finding.status.in_(DECIDED),
                                                         *shown).group_by(Finding.asset_id))).all())
        for ar in out:
            ar.accepted = int(per_asset.get(ar.asset.id, 0))
    await db.commit()  # оценка защищенности могла быть пересчитана
    return Report(scope=scope, title=title, generated_at=now, version=VERSION, assets=out,
                  kev_in_use=sorted(summary.kev), truncated=truncated, totals=summary.totals,
                  risk=risk_rows(summary.counts, names, 10), fixed=fixed, fixed_total=summary.fixed_total,
                  new_total=summary.new_total, accepted=accepted, accepted_total=summary.accepted_total,
                  waivers=waivers, names=names, muted=muted, include_muted=include_muted, summary=summary)


async def preview(db: AsyncSession, scope: str, scope_id: int | None, include_muted: bool = False,
                  lang: str = "ru") -> dict:
    """Цифры первой страницы отчета без сборки всего отчета: те же запросы и группировка, что в файле."""
    async with heavy_report(db):
        return await _preview(db, scope, scope_id, include_muted, lang)


async def _preview(db: AsyncSession, scope: str, scope_id: int | None, include_muted: bool, lang: str) -> dict:
    from app.reports import html  # тексты первой страницы общие с файлом

    assets, title = await resolve_scope(db, scope, scope_id)
    truncated = len(assets) > MAX_ASSETS
    assets = assets[:MAX_ASSETS]
    now = utcnow()
    snaps = await latest_snapshots(db, assets)
    addrs = {a.id: address(a, host_info(a, snaps.get(a.id))) for a in assets}
    scores = await asset_scores(db, assets)
    s = await scope_summary(db, assets, now, include_muted, scores=scores, addrs=addrs)
    muted = await muted_assets(db, assets, now)
    await db.commit()  # оценка защищенности могла быть пересчитана
    t = s.totals
    page = html.first_page_data(s, lang, now)
    return {
        "scope": scope, "scope_name": title, "generated_at": now, "truncated": truncated,
        "assets": len(assets), "score": s.score, "grade": s.grade, "score_prev": s.score_prev,
        "verdict": s.verdict, "verdict_text": page["verdict"],
        "critical": t["critical"], "p1": t["p1"], "overdue": t["overdue"],
        "urgent": t["urgent"], "important": t["important"],
        # те же срочные находки, собранные в задачи к исправлению (fix_tasks): ядро P1 и пакеты ОС P1 - одна
        # задача «Обновить пакеты ОС», как «Срочно» в «Что сделать» обзора и на вкладке «Задачи» карточки
        "urgent_tasks": sum(1 for ts in s.fix.values() for x in ts if x.counted and x.level == 0),
        "urgent_prev": s.prev["urgent"] if s.prev else None,
        "important_prev": s.prev["important"] if s.prev else None,
        "sla": s.sla, "kev": len(s.kev),
        "highlights": [{"strong": a, "text": b} for a, b in page["highlights"]],
        "tasks": page["tasks"], "tasks_more": page["tasks_more"],
        "fix_tasks": sum(sum(1 for x in ts if x.counted) for ts in s.fix.values()),
        "risk": [{"id": i, "asset": n, "address": addrs.get(i, ""), "urgent": c["urgent"],
                  "important": c["important"]} for i, n, c in risk_ids(s.counts, s.names, 5)],
        # размеры разделов - для оценки числа страниц при печати
        "rows": {"tasks": len(s.groups), "findings": sum(min(c["findings"], MAX_FINDINGS) for c in s.counts.values()),
                 "packages": sum(min(c["packages"], MAX_PACKAGES) for c in s.counts.values()),
                 "fixed": min(s.fixed_total, MAX_HISTORY), "accepted": min(s.accepted_total, MAX_HISTORY),
                 "waivers": min(s.waivers_total, MAX_HISTORY)},
        "fixed_total": s.fixed_total, "new_total": s.new_total, "first_total": s.first_total,
        "accepted_total": s.accepted_total,
        "history_days": HISTORY_DAYS,
        "muted": [{"asset": m["asset"], "level": m["level"], "source": m["source"], "group": m["group"],
                   "until": m["until"], "hidden": m["hidden"]} for m in muted],
    }
