"""Рекомендуемое расписание внешних проверок после подключения агента.

Агент видит сервер изнутри (пакеты, CVE, настройки), внешний скан - что реально
доступно из интернета (фаервол, TLS, веб, админки). Поэтому, когда агент впервые
прислал отчет, а внешних проверок по расписанию у объекта нет, карточка предлагает:
пассивную раз в сутки и стандартную раз в неделю (стандартную - только если активные
проверки объекта разрешены).

Время запуска - ночное окно (то же, что у глубокого скана, по умолчанию 01:00-05:00
UTC) с разбросом по объектам: смещение - хэш id объекта, поэтому сотня серверов не
стартует разом, а у одного объекта время всегда одно и то же. Пассивная - в первой
половине окна, стандартная - во второй с тем же смещением: в ночь стандартной обе
проверки одного вида (external) не сталкиваются в очереди. Стандартная - в ночь
с субботы на воскресенье.
"""

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import jobs, targets
from app.models import Asset, HostConnection, Schedule

KIND = "external"
DAY = 1440
WEEK = 7 * DAY
# виды проверок снаружи: если хоть одна такая по расписанию есть, предложение не нужно
EXTERNAL_KINDS = ("external", "discovery")
# первый запуск не раньше чем через столько: успеть передумать, как у обычного расписания
LEAD = timedelta(minutes=5)
SATURDAY, SUNDAY = 5, 6


@dataclass
class Item:
    kind: str
    profile: str
    interval_minutes: int
    next_run_at: datetime


def spread(asset_id: int, span: int) -> int:
    """Детерминированное смещение объекта в минутах: 0 <= x < span."""
    digest = hashlib.blake2b(f"kaskan-schedule:{asset_id}".encode(), digest_size=8).digest()
    return int.from_bytes(digest, "big") % max(span, 1)


def slots(asset_id: int, window: tuple[int, int]) -> tuple[int, int]:
    """Минуты от полуночи UTC для пассивной и стандартной проверки объекта."""
    start, end = window
    length = (end - start) % DAY or DAY
    half = max(length // 2, 1)
    off = spread(asset_id, half)
    return (start + off) % DAY, (start + half + off) % DAY


def _midnight(now: datetime) -> datetime:
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def next_daily(now: datetime, minute: int) -> datetime:
    at = _midnight(now) + timedelta(minutes=minute)
    while at <= now + LEAD:
        at += timedelta(days=1)
    return at


def next_weekend_night(now: datetime, minute: int) -> datetime:
    """Ближайшая ночь с субботы на воскресенье: вечерние минуты - суббота, после полуночи - воскресенье."""
    weekday = SATURDAY if minute >= 12 * 60 else SUNDAY
    at = _midnight(now) + timedelta(days=(weekday - now.weekday()) % 7, minutes=minute)
    while at <= now + LEAD:
        at += timedelta(days=7)
    return at


def plan(asset: Asset, window: tuple[int, int], now: datetime, active: bool) -> list[Item]:
    """Что предложить объекту. active - активные проверки сейчас разрешены (стандартный профиль)."""
    passive_at, standard_at = slots(asset.id, window)
    items = []
    # пассивный профиль ничего не собирает по адресам подсети
    if asset.kind != "network":
        items.append(Item(KIND, "passive", DAY, next_daily(now, passive_at)))
    if active:
        items.append(Item(KIND, "standard", WEEK, next_weekend_night(now, standard_at)))
    return items


@dataclass
class State:
    show: bool
    # почему не показывается: dismissed, has_schedules, no_agent, not_host
    why: str
    active: bool
    reason: str  # почему активные проверки не разрешены (код scope.decide)
    window: str
    items: list[Item]
    existing: set[tuple[str, str]]


async def active_decision(db: AsyncSession, asset: Asset) -> tuple[bool, str]:
    """Разрешен ли стандартный профиль прямо сейчас (со свежим DNS, как при запуске)."""
    try:
        _, decision = await jobs.decide_for(asset, "standard", await jobs.load_rules(db))
    except targets.TargetError as exc:
        return False, str(exc)
    return decision.allowed, decision.reason


async def existing(db: AsyncSession, asset_id: int) -> list[Schedule]:
    return list((await db.scalars(select(Schedule).where(Schedule.asset_id == asset_id))).all())


async def agent_reported(db: AsyncSession, asset_id: int) -> bool:
    """Агент подключен и уже прислал отчет."""
    found = await db.scalar(
        select(HostConnection.id).where(HostConnection.asset_id == asset_id, HostConnection.mode == "agent",
                                        HostConnection.status == "active",
                                        HostConnection.last_report_at.is_not(None)).limit(1))
    return found is not None


async def state(db: AsyncSession, asset: Asset, now: datetime) -> State:
    window_text = await jobs.deep_window(db)
    window = jobs.parse_window(window_text) or jobs.parse_window(jobs.DEEP_WINDOW_DEFAULT)
    assert window is not None
    rows = await existing(db, asset.id)
    have = {(s.kind, s.profile) for s in rows}
    if asset.kind != "host" or asset.system:
        why = "not_host"
    elif asset.schedule_hint_dismissed_at is not None:
        why = "dismissed"
    elif any(s.kind in EXTERNAL_KINDS for s in rows):
        why = "has_schedules"
    elif not await agent_reported(db, asset.id):
        why = "no_agent"
    else:
        why = ""
    active, reason = await active_decision(db, asset)
    return State(show=not why, why=why, active=active, reason="" if active else reason, window=window_text,
                 items=plan(asset, window, now, active), existing=have)
