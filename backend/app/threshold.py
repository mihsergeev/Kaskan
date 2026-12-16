"""Порог показа: какие находки объекта видны в списках, сводках, отчетах и оповещениях.

Сканы и сбор идут как обычно (данные копятся), меняется только видимость. Уровни:
- all - видно все;
- medium, high, critical - видны находки не ниже уровня. Находки сканов сравниваются по
  важности, уязвимости пакетов и образов - по приоритету, которым панель меряет срочность:
  critical - P1, high - P1-P2, medium - P1-P3 (P4 - low или без исправления);
- pause - не видно ничего, оповещений нет.
События без находки (порт, служба, защищенность) сравниваются по своей важности (hides_severity).

Откуда уровень: свое значение объекта, иначе ближайшая вверх по дереву группа со своим
значением, иначе общий порог панели (app_settings, ключ SETTINGS_KEY; без паузы). У значения
объекта и группы есть срок (None - бессрочно): истекшее перестает действовать сразу при чтении,
а фоновый цикл (jobs.maintenance -> expire) снимает его и пишет в журнал действий.

Флаг kev общего порога: находки с CVE из каталога KEV видны и ниже порога (на паузу не действует).
«Горячие» CVE (alerts/hot.py) определяются в Python по списку ПО и не выражаются условием SQL:
ниже порога они учитываются только в «Горячем» и его оповещениях (hidden(hot=True)).

Условие видимости стоит в каждом списке находок, поэтому дерево групп в нем не обходится:
действующий уровень денормализован в assets.show_eff (до show_eff_until, потом show_eff_next)
и show_kev. recompute() пересчитывает их после любого изменения - общего порога, значения
группы или объекта, переноса объекта, смены родителя или удаления группы, создания объекта,
снятия по сроку. hidden() - коррелированный exists по объекту.
"""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache

from sqlalchemy import and_, any_, bindparam, case, exists, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnElement

from app import asset_groups, selfcheck
from app.models import AppSetting, Asset, AssetGroup, AuditLog, Finding, Vuln
from app.sessions import utcnow

LEVELS = ("all", "medium", "high", "critical", "pause")
THRESHOLDS = ("all", "medium", "high", "critical")  # общий порог: без паузы
REASON_MAX = 500
PACKAGE_SOURCES = ("pkg", "image")
SETTINGS_KEY = "show_threshold"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# уровень -> минимальная важность находки скана и видимые приоритеты уязвимостей пакетов
MIN_RANK = {"all": 0, "medium": 2, "high": 3, "critical": 4}
KEEP_PRIORITIES = {"medium": ("P1", "P2", "P3"), "high": ("P1", "P2"), "critical": ("P1",)}
SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class Settings:
    level: str = "all"
    kev: bool = True


@dataclass(frozen=True)
class Value:
    """Значение в цепочке: свое объекта, группы или общий порог."""

    level: str
    source: str  # own | group | global
    until: datetime | None = None
    reason: str = ""
    by: str = ""
    at: datetime | None = None
    group_id: int | None = None
    group_name: str = ""


@dataclass(frozen=True)
class Resolved:
    current: Value  # действует сейчас
    inherited: Value  # действовало бы без своего значения объекта
    next_level: str  # что будет после current.until


@dataclass(frozen=True)
class GroupRow:
    id: int
    name: str
    parent_id: int | None
    level: str
    until: datetime | None
    reason: str = ""
    by: str = ""
    at: datetime | None = None


# ---------------------------------------------------------------- общий порог
def parse_settings(raw: str | None) -> Settings:
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    level = data.get("level")
    return Settings(level=level if level in THRESHOLDS else "all", kev=data.get("kev") is not False)


async def load_settings(db: AsyncSession) -> Settings:
    row = await db.get(AppSetting, SETTINGS_KEY)
    return parse_settings(row.value if row else None)


async def save_settings(db: AsyncSession, s: Settings) -> None:
    value = json.dumps({"level": s.level, "kev": s.kev})
    stmt = insert(AppSetting).values(key=SETTINGS_KEY, value=value)
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": stmt.excluded.value}))


# ---------------------------------------------------------------- цепочка значений
async def load_groups(db: AsyncSession) -> dict[int, GroupRow]:
    rows = await db.execute(select(AssetGroup.id, AssetGroup.name, AssetGroup.parent_id, AssetGroup.show_level,
                                   AssetGroup.show_until, AssetGroup.show_reason, AssetGroup.show_by,
                                   AssetGroup.show_at))
    return {r[0]: GroupRow(*r) for r in rows.all()}


def own_value(level: str, until: datetime | None, reason: str = "", by: str = "",
              at: datetime | None = None) -> Value | None:
    return Value(level, "own", until, reason, by, at) if level in LEVELS else None


def group_chain(group_id: int | None, groups: dict[int, GroupRow]) -> list[Value]:
    """Значения групп от группы объекта вверх по дереву (группы без значения пропускаются)."""
    out: list[Value] = []
    seen: set[int] = set()
    gid = group_id
    while gid is not None and gid not in seen and gid in groups:
        seen.add(gid)
        g = groups[gid]
        if g.level in LEVELS:
            out.append(Value(g.level, "group", g.until, g.reason, g.by, g.at, g.id, g.name))
        gid = g.parent_id
    return out


def _live(v: Value, at: datetime) -> bool:
    return v.until is None or v.until > at


def resolve(own: Value | None, group_id: int | None, groups: dict[int, GroupRow], cfg: Settings,
            now: datetime) -> Resolved:
    chain = [*([own] if own else []), *group_chain(group_id, groups), Value(cfg.level, "global")]
    active = [v for v in chain if _live(v, now)]
    current = active[0]
    inherited = next(v for v in active if v.source != "own")
    nxt = current.level
    if current.until is not None:
        nxt = next(v for v in active[1:] if _live(v, current.until)).level
    return Resolved(current, inherited, nxt)


def resolve_asset(asset: Asset, groups: dict[int, GroupRow], cfg: Settings, now: datetime) -> Resolved:
    own = own_value(asset.show_level, asset.show_until, asset.show_reason, asset.show_by, asset.show_at)
    return resolve(own, asset.group_id, groups, cfg, now)


async def recompute(db: AsyncSession, asset_ids: Iterable[int] | None = None, now: datetime | None = None) -> int:
    """Пересчитать действующий уровень объектов (None - всех). Без commit. Возвращает число измененных."""
    now = now or utcnow()
    await asset_groups.lock_membership(db)
    cfg = await load_settings(db)
    groups = await load_groups(db)
    q = select(Asset.id, Asset.group_id, Asset.show_level, Asset.show_until, Asset.show_eff, Asset.show_eff_until,
               Asset.show_eff_next, Asset.show_kev)
    if asset_ids is not None:
        ids = list(set(asset_ids))
        if not ids:
            return 0
        q = q.where(Asset.id.in_(ids))
    changes = []
    for aid, gid, level, until, eff, eff_until, eff_next, kev in (await db.execute(q)).all():
        r = resolve(own_value(level, until), gid, groups, cfg, now)
        new = (r.current.level, r.current.until, r.next_level, cfg.kev)
        if new != (eff, eff_until, eff_next, kev):
            changes.append({"aid": aid, "eff": new[0], "eff_until": new[1], "eff_next": new[2], "kev": new[3]})
    if changes:
        stmt = (update(Asset.__table__).where(Asset.__table__.c.id == bindparam("aid"))
                .values(show_eff=bindparam("eff"), show_eff_until=bindparam("eff_until"),
                        show_eff_next=bindparam("eff_next"), show_kev=bindparam("kev")))
        await db.execute(stmt, changes)
    return len(changes)


async def subtree_assets(db: AsyncSession, group_id: int) -> list[int]:
    tree = asset_groups.subtree(group_id)
    return list((await db.scalars(select(Asset.id).where(Asset.group_id.in_(select(tree.c.id))))).all())


# ---------------------------------------------------------------- условие видимости в SQL
def _level(a, now: datetime) -> ColumnElement[str]:
    return case((or_(a.show_eff_until.is_(None), a.show_eff_until > now), a.show_eff), else_=a.show_eff_next)


def _kept(lvl) -> ColumnElement[bool]:
    """Находка не ниже уровня lvl (lvl - выражение all/medium/high/critical)."""
    scan = Finding.source.notin_(PACKAGE_SOURCES)
    sev = or_(lvl == "all", Finding.severity == "critical",
              and_(lvl.in_(("high", "medium")), Finding.severity == "high"),
              and_(lvl == "medium", Finding.severity == "medium"))
    prio = or_(lvl == "all", Finding.priority == "P1",
               and_(lvl.in_(("high", "medium")), Finding.priority == "P2"),
               and_(lvl == "medium", Finding.priority == "P3"))
    return or_(and_(scan, sev), and_(~scan, prio))


def kev_cond() -> ColumnElement[bool]:
    """У находки есть CVE из каталога KEV (по индексу первичного ключа vulns)."""
    # correlate явно: внутри hidden() это exists в exists, и findings - из внешнего запроса
    kev = exists().where(Vuln.id == any_(Finding.cves), Vuln.kev.is_(True)).correlate(Finding)
    return and_(func.cardinality(Finding.cves) > 0, kev)


def hidden(now: datetime | None = None, *, hot: bool = False) -> ColumnElement[bool]:
    """Условие на Finding: находка скрыта порогом или паузой своего объекта.

    Подзапрос по псевдониму assets, поэтому годится и для запросов с join на Asset, и без него.
    hot=True - для «Горячего»: при флаге kev ниже порога не скрывается ничего, только пауза."""
    return _hidden(now or utcnow(), hot)


# выражение неизменяемо и годится для любого числа запросов: отчет по 500 объектам строит его тысячи раз
# с одним now, а сборка (псевдонимы, коррелированные exists) стоит миллисекунды
@lru_cache(maxsize=16)
def _hidden(now: datetime, hot: bool) -> ColumnElement[bool]:
    a = aliased(Asset)
    lvl = _level(a, now)
    if hot:
        below = and_(~a.show_kev, ~_kept(lvl))
    else:
        below = and_(~_kept(lvl), ~and_(a.show_kev, kev_cond()))
    # сначала - объект с порогом вообще (их обычно единицы): список считается один раз на запрос и
    # проверяется хэшем, а подзапрос по самой находке (уровень, KEV) идет только для их находок
    limited = aliased(Asset)
    some = Finding.asset_id.in_(select(limited.id).where(_level(limited, now) != "all"))
    return and_(some, exists().where(a.id == Finding.asset_id, lvl != "all", or_(lvl == "pause", below)))


def visible(now: datetime | None = None, *, hot: bool = False) -> ColumnElement[bool]:
    return ~hidden(now, hot=hot)


def paused_cond(a=Asset, now: datetime | None = None) -> ColumnElement[bool]:
    return _level(a, now or utcnow()) == "pause"


def limited_cond(a=Asset, now: datetime | None = None) -> ColumnElement[bool]:
    """У объекта сейчас скрыто хоть что-то (уровень не all)."""
    return _level(a, now or utcnow()) != "all"


# ---------------------------------------------------------------- то же в памяти
def level_of(asset: Asset | None, now: datetime | None = None) -> str:
    """Действующий уровень объекта по денормализованным полям."""
    if asset is None:
        return "all"
    now = now or utcnow()
    if asset.show_eff_until is not None and asset.show_eff_until <= now:
        return asset.show_eff_next or "all"
    return asset.show_eff or "all"


def keeps(level: str, source: str, severity: str, priority: str) -> bool:
    """Находка не ниже уровня (без KEV и паузы)."""
    if level == "all":
        return True
    if level == "pause":
        return False
    if source in PACKAGE_SOURCES:
        return (priority or "") in KEEP_PRIORITIES.get(level, ())
    return SEVERITY_RANK.get(severity, 0) >= MIN_RANK.get(level, 0)


def hides_finding(asset: Asset | None, f: Finding, now: datetime | None = None, *, kev: bool = False) -> bool:
    """То же, что hidden(), для одной находки в памяти (события при приеме скана). kev - у находки CVE из KEV."""
    level = level_of(asset, now)
    if level == "all":
        return False
    if level == "pause":
        return True
    if kev and asset is not None and asset.show_kev:
        return False
    return not keeps(level, f.source, f.severity, f.priority)


def hides_severity(asset: Asset | None, severity: str, now: datetime | None = None) -> bool:
    """Событие без находки (порт, служба, защищенность): сравнивается с порогом по своей важности."""
    level = level_of(asset, now)
    if level == "all":
        return False
    if level == "pause":
        return True
    return SEVERITY_RANK.get(severity, 0) < MIN_RANK[level]


async def kev_ids(db: AsyncSession, cves: Iterable[str]) -> set[str]:
    ids = sorted({c for c in cves if c})
    if not ids:
        return set()
    return set((await db.scalars(select(Vuln.id).where(Vuln.id.in_(ids), Vuln.kev.is_(True)))).all())


# ---------------------------------------------------------------- журнал и срок
def describe(level: str, until: datetime | None, reason: str) -> str:
    """Короткое описание для журнала действий."""
    when = until.isoformat(timespec="minutes") if until else "forever"
    return f"{level} until {when}" + (f": {reason[:200]}" if reason else "")


def clear(obj: Asset | AssetGroup) -> None:
    obj.show_level, obj.show_until = "", None
    obj.show_reason, obj.show_by, obj.show_at = "", "", None


async def expire(db: AsyncSession, now: datetime | None = None) -> int:
    """Снимает истекшие значения объектов и групп, пишет это в журнал и пересчитывает уровни.
    Без commit (jobs.maintenance)."""
    now = now or utcnow()
    assets = (await db.scalars(select(Asset).where(Asset.show_level != "", Asset.show_until.is_not(None),
                                                   Asset.show_until <= now)
                               .with_for_update(skip_locked=True))).all()
    for asset in assets:
        db.add(AuditLog(username="system", action="asset_show_expired", target=selfcheck.audit_target(asset)[:255],
                        detail=f"{describe(asset.show_level, asset.show_until, asset.show_reason)} "
                               f"(set by {asset.show_by})"[:2000]))
        clear(asset)
    groups = (await db.scalars(select(AssetGroup).where(AssetGroup.show_level != "", AssetGroup.show_until.is_not(None),
                                                        AssetGroup.show_until <= now)
                               .with_for_update(skip_locked=True))).all()
    for g in groups:
        db.add(AuditLog(username="system", action="group_show_expired", target=g.name[:255],
                        detail=f"{describe(g.show_level, g.show_until, g.show_reason)} (set by {g.show_by})"[:2000]))
        clear(g)
    await db.flush()
    # действующий уровень истек (свой, группы или следующий за ним) - пересчет этих объектов
    stale = set((await db.scalars(select(Asset.id).where(Asset.show_eff_until.is_not(None),
                                                         Asset.show_eff_until <= now))).all())
    stale.update(a.id for a in assets)
    for g in groups:
        stale.update(await subtree_assets(db, g.id))
    if stale:
        await recompute(db, stale, now)
    return len(assets) + len(groups)


# ---------------------------------------------------------------- превью счетчиков
CountRow = tuple[int, bool, str, str, bool, int]


async def open_rows(db: AsyncSession, asset_ids: list[int] | None = None) -> list[CountRow]:
    """Открытые находки, сгруппированные для подсчета видимого: (объект, пакет?, важность, приоритет, KEV?, число)."""
    cond = [Finding.status == "open"]
    if asset_ids is not None:
        if not asset_ids:
            return []
        cond.append(Finding.asset_id.in_(asset_ids))
    inner = select(Finding.asset_id, Finding.source.in_(PACKAGE_SOURCES).label("pkg"), Finding.severity,
                   Finding.priority, kev_cond().label("kev")).where(*cond).subquery()
    rows = await db.execute(select(inner.c.asset_id, inner.c.pkg, inner.c.severity, inner.c.priority, inner.c.kev,
                                   func.count())
                            .group_by(inner.c.asset_id, inner.c.pkg, inner.c.severity, inner.c.priority, inner.c.kev))
    return [(int(a), bool(p), s or "", pr or "", bool(k), int(n)) for a, p, s, pr, k, n in rows.all()]


def count_visible(rows: list[CountRow], level_for, kev: bool) -> int:
    """Сколько из rows видно, если у объекта уровень level_for(asset_id) (None - объект не считается)."""
    n = 0
    for aid, pkg, sev, prio, is_kev, cnt in rows:
        level = level_for(aid)
        if level is None or level == "pause":
            continue
        if keeps(level, PACKAGE_SOURCES[0] if pkg else "", sev, prio) or (kev and is_kev):
            n += cnt
    return n


def affected_by_group(group_id: int, own_live: bool, asset_group: int | None, groups: dict[int, GroupRow],
                      now: datetime) -> bool:
    """Значение группы group_id действовало бы на объект: нет своего значения и нет ближе группы со значением."""
    if own_live:
        return False
    seen: set[int] = set()
    gid = asset_group
    while gid is not None and gid not in seen and gid in groups:
        if gid == group_id:
            return True
        seen.add(gid)
        g = groups[gid]
        if g.level in LEVELS and (g.until is None or g.until > now):
            return False
        gid = g.parent_id
    return False
