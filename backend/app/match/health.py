"""Неполное сопоставление: движок упал, и находки сервера не закрываются сами.

matcher (app/match/service.py) не закрывает находки, если хоть один движок не отработал: упавший
движок не должен «исправлять» то, что он не проверил. Это правильно, но раньше было видно только
во вкладке пакетов: Trivy месяцами падал на SBOM сервера, исправленное висело открытым, и никто
не знал. Здесь - что считать неполным сопоставлением, для карточки, списка объектов и оповещения.

Что лежит в host_match.stats (пишет service._write):
- errors - движок -> текст ошибки: osv, grype, trivy и «image <образ>/<движок>» для образов;
- waiting - ключи errors, которые не сбой: нет SBOM, выпуск ОС еще грузится в OSV. Повтор по таймеру
  их не лечит, сопоставление придет само; показывать их как сбой нельзя;
- failing_since - с какого сопоставления подряд падает хоть один движок сервера (эпизод);
- images_failing_since - то же для образов контейнеров: находки образов тоже не закрываются, но это мягче;
- retries - повторы после сбоя на том же входе.
У строк до этой версии waiting и *_since нет: ожидание узнается по тексту, начало эпизода - время
сопоставления.

Оповещение match_incomplete (watch, проход jobs.maintenance): сбой движков сервера держится дольше
ALERT_AFTER или ALERT_RETRIES повторов подряд. Одно событие на эпизод: ключ дедупликации - начало
эпизода, после восстановления и нового сбоя оно другое. Сбой одних образов не оповещается.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import alerts
from app.alerts import fmt
from app.models import Asset, HostMatch
from app.sessions import utcnow

NO_SBOM = "no sbom"  # Grype и Trivy без SBOM сервера (service.NO_SBOM)
LOADING = "is still loading"  # из osv_scope.pending_message
IMAGE_PREFIX = "image "
ALERT_AFTER = timedelta(hours=6)
ALERT_RETRIES = 3
ALERT_DEDUP_HOURS = 24 * 30
SHORT_LEN = 120


@dataclass
class EngineError:
    key: str  # trivy, osv, grype; у образа - «<образ>/<движок>»
    error: str
    short: str


@dataclass
class Issue:
    engines: list[EngineError] = field(default_factory=list)
    images: list[EngineError] = field(default_factory=list)
    since: datetime | None = None
    images_since: datetime | None = None
    matched_at: datetime | None = None
    retries: int = 0
    # начало эпизода записано matcher, а не взято из времени сопоставления (строка до этой версии)
    since_known: bool = False


def short(error: str, n: int = SHORT_LEN) -> str:
    """Суть ошибки движка одной строкой. Trivy и Grype пишут цепочку причин через «: »
    («exit 1: ... FATAL run error: scan error: ...: multiple types of OS packages in SBOM are not
    supported»): в длинной строке главное - последнее звено."""
    lines = [x for x in (fmt.flat(line) for line in str(error or "").splitlines()) if x]
    text = lines[-1] if lines else ""
    if len(text) > n:
        tail = text.rsplit(": ", 1)[-1].strip()
        if len(tail) >= 15:
            text = tail
    return fmt.clip(text, n)


def is_waiting(key: str, error: str, waiting: list | None) -> bool:
    """Не сбой: нет SBOM, выпуск ОС еще грузится в OSV."""
    if isinstance(waiting, list):
        return key in waiting
    return error == NO_SBOM or (key == "osv" and LOADING in error)


def _dt(value: object, default: datetime | None) -> datetime | None:
    if not isinstance(value, str):
        return default
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return default
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def issue(errors: object, waiting: object, since: object, images_since: object, retries: object,
          matched_at: datetime | None) -> Issue | None:
    """Неполное сопоставление по полям stats; None - все движки отработали или только ожидание."""
    if not isinstance(errors, dict) or not errors:
        return None
    wait = waiting if isinstance(waiting, list) else None
    out = Issue(matched_at=matched_at, retries=retries if isinstance(retries, int) and retries > 0 else 0)
    for key, msg in sorted(errors.items()):
        msg = str(msg or "")
        if key.startswith(IMAGE_PREFIX):
            out.images.append(EngineError(key.removeprefix(IMAGE_PREFIX), msg, short(msg)))
        elif not is_waiting(key, msg, wait):
            out.engines.append(EngineError(key, msg, short(msg)))
    if not out.engines and not out.images:
        return None
    if out.engines:
        out.since = _dt(since, matched_at)
        out.since_known = _dt(since, None) is not None
    if out.images:
        out.images_since = _dt(images_since, matched_at)
    return out


def of_stats(stats: dict | None, matched_at: datetime | None) -> Issue | None:
    s = stats or {}
    return issue(s.get("errors"), s.get("waiting"), s.get("failing_since"), s.get("images_failing_since"),
                 s.get("retries"), matched_at)


# поля stats для списка объектов и сторожа: без чтения всего stats (у старых строк в нем лежал кэш)
COLUMNS = (HostMatch.asset_id, HostMatch.matched_at, HostMatch.stats["errors"], HostMatch.stats["waiting"],
           HostMatch.stats["failing_since"], HostMatch.stats["images_failing_since"], HostMatch.stats["retries"])


async def load(db: AsyncSession, asset_ids: list[int]) -> dict[int, Issue]:
    """Неполные сопоставления серверов списка одним запросом."""
    if not asset_ids:
        return {}
    rows = await db.execute(select(*COLUMNS).where(HostMatch.asset_id.in_(asset_ids), HostMatch.error != ""))
    out = {}
    for asset_id, matched_at, errors, waiting, since, images_since, retries in rows:
        found = issue(errors, waiting, since, images_since, retries, matched_at)
        if found is not None:
            out[asset_id] = found
    return out


# ---------------------------------------------------------------- оповещение
def _span(d: timedelta, lang: str) -> str:
    h = max(1, int(d.total_seconds() // 3600))
    if h < 48:
        return f"{h} ч" if lang == "ru" else f"{h} h"
    return f"{h // 24} дн." if lang == "ru" else f"{h // 24} days"


def due(found: Issue, now: datetime) -> bool:
    """Сбой движков сервера держится дольше порога: оповещать."""
    # строка до этой версии: начало эпизода неизвестно, ключ дедупликации плавал бы с каждым повтором.
    # Новая версия панели все равно пересопоставляет все серверы и запишет failing_since
    if not found.engines or found.since is None or not found.since_known:
        return False
    return now - found.since >= ALERT_AFTER or found.retries >= ALERT_RETRIES


async def watch(db: AsyncSession, now: datetime | None = None) -> int:
    """Без commit. Событие match_incomplete: одно на эпизод сбоя движков сервера."""
    now = now or utcnow()
    rows = await db.execute(select(*COLUMNS).where(HostMatch.error != "").order_by(HostMatch.asset_id))
    made = 0
    for asset_id, matched_at, errors, waiting, since, images_since, retries in rows.all():
        found = issue(errors, waiting, since, images_since, retries, matched_at)
        if found is None or not due(found, now):
            continue
        asset = await db.get(Asset, asset_id)
        if asset is None:
            continue
        names = [e.key for e in found.engines]
        first = found.engines[0]
        start = found.since.strftime("%Y-%m-%d %H:%M UTC")
        what_ru = f"Сопоставление пакетов неполное {_span(now - found.since, 'ru')}"
        what_en = f"Package matching incomplete for {_span(now - found.since, 'en')}"
        fact_ru = f"{first.key}: {first.short}" + (f" (и еще {len(names) - 1})" if len(names) > 1 else "")
        fact_en = f"{first.key}: {first.short}" + (f" (and {len(names) - 1} more)" if len(names) > 1 else "")
        a = await alerts.emit(
            db, "match_incomplete", "high", what_ru, what_en,
            facts_ru=[fact_ru, f"находки не закрываются автоматически, сбой с {start}"],
            facts_en=[fact_en, f"findings are not closed automatically, failing since {start}"],
            asset=asset, link=f"#/assets/{asset.id}/packages",
            details={"engines": {e.key: e.short for e in found.engines}, "since": found.since.isoformat(),
                     "retries": found.retries},
            dedup_key=f"match_incomplete:{asset.id}:{found.since.isoformat()}",
            dedup_hours=ALERT_DEDUP_HOURS, group=f"match_incomplete:{','.join(names)}")
        made += a is not None
    return made
