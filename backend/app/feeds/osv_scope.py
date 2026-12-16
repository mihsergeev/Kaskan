"""Какие экосистемы OSV хранить.

Архив OSV дистрибутива (Ubuntu, Debian, Alpine) содержит все его выпуски, а свое сопоставление
спрашивает только выпуск ОС сервера: Ubuntu:24.04:LTS, Debian:12, Alpine:v3.20. Большая часть
osv_affected приходилась на выпуски, которых нет ни на одном сервере. Поэтому для выпусков ОС
храним только нужные: те, что стоят на серверах (последний снимок каждого), и еще GRACE после того,
как выпуск пропал, - удаление сервера и тут же новый снимок не вызывают перезагрузку.

Языковые экосистемы (PyPI, npm, Go) хранятся целиком, как раньше: они небольшие, пакеты языков на
серверах появляются и исчезают чаще выпусков ОС, а их бюллетени нужны и в карточке CVE.

Образы контейнеров и проверки из CI сопоставляются только Grype и Trivy (у них свои базы), поэтому
выпуски ОС образов здесь не учитываются.

Состояние - AppSetting osv_scope. Пишет только источник osv под своим advisory lock:
  bases  - дистрибутивы из KASKAN_FEEDS_OSV_ECOSYSTEMS;
  loaded - выпуски, загруженные целиком и поддерживаемые инкрементальными обновлениями;
  needed - когда выпуск последний раз был нужен.
Matcher читает loaded: сервер, выпуска которого там нет, получает явное «база OSV еще загружается»
вместо молчаливых 0 находок, а runner по тому же признаку запускает источник раньше срока.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.feeds.parse import parse_dt
from app.match import names
from app.models import AppSetting, HostSnapshot
from app.sessions import utcnow

KEY = "osv_scope"
GRACE = timedelta(days=7)
WAKE_GAP = timedelta(minutes=5)  # внеочередной запуск источника не чаще


def base(ecosystem: str) -> str:
    return ecosystem.split(":", 1)[0]


def managed(ecosystem: str) -> bool:
    """Выпуск ОС, который храним по необходимости (остальное - целиком, как раньше)."""
    return ":" in ecosystem and base(ecosystem) in names.OS_BASES


@dataclass
class Scope:
    bases: list[str]
    loaded: dict[str, str]
    needed: dict[str, str]
    current: set[str] = field(default_factory=set)
    now: datetime = field(default_factory=utcnow)

    @property
    def write(self) -> set[str]:
        """Выпуски, которые пишем: нужны сейчас или были нужны меньше GRACE назад."""
        return {e for e, ts in self.needed.items() if (dt := parse_dt(ts)) is not None and self.now - dt < GRACE}

    def keep(self, ecosystem: str) -> bool:
        return not managed(ecosystem) or ecosystem in self._write

    def keep_advisory(self, ecosystems: list[str]) -> bool:
        """Бюллетень, все выпуски ОС которого не нужны, не храним (матчер его не спросит)."""
        own = [e for e in ecosystems if managed(e)]
        return not own or any(e in self._write for e in own)

    def missing(self, base_name: str) -> list[str]:
        """Нужные сейчас выпуски дистрибутива, еще не загруженные целиком."""
        return sorted(e for e in self.current if base(e) == base_name and e not in self.loaded)

    def written(self, base_name: str) -> list[str]:
        return sorted(e for e in self._write if base(e) == base_name)

    def expired(self) -> list[str]:
        """Выпуски, не нужные дольше GRACE: их строки удаляются."""
        return sorted(e for e in self.needed if managed(e) and e not in self._write)

    def __post_init__(self) -> None:
        self._write = self.write

    def refresh_write(self) -> None:
        self._write = self.write

    async def save(self, db: AsyncSession) -> None:
        value = json.dumps({"bases": self.bases, "loaded": self.loaded, "needed": self.needed}, sort_keys=True)
        stmt = insert(AppSetting).values(key=KEY, value=value)
        await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": value}))


async def load_raw(db: AsyncSession) -> dict | None:
    row = await db.get(AppSetting, KEY)
    if row is None:
        return None
    try:
        doc = json.loads(row.value or "{}")
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    return {k: doc.get(k) if isinstance(doc.get(k), t) else t() for k, t in
            (("bases", list), ("loaded", dict), ("needed", dict))}


async def needed_now(db: AsyncSession) -> set[str]:
    """Выпуски ОС из последнего снимка каждого сервера."""
    latest = (select(func.max(HostSnapshot.id)).where(HostSnapshot.mode != "k8s")
              .group_by(HostSnapshot.asset_id).scalar_subquery())
    rows = (await db.execute(select(HostSnapshot.os_id, HostSnapshot.os_version)
                             .where(HostSnapshot.id.in_(latest)).distinct())).all()
    return {e for os_id, ver in rows for e in names.os_ecosystems(os_id or "", ver or "") if managed(e)}


# все экосистемы osv_affected по индексу (ecosystem, package): по одному шагу на экосистему
_PRESENT = text(
    "WITH RECURSIVE e(eco) AS ("
    " (SELECT ecosystem FROM osv_affected ORDER BY ecosystem LIMIT 1)"
    " UNION ALL"
    " SELECT (SELECT f.ecosystem FROM osv_affected f WHERE f.ecosystem > e.eco ORDER BY f.ecosystem LIMIT 1)"
    " FROM e WHERE e.eco IS NOT NULL"
    ") SELECT eco FROM e WHERE eco IS NOT NULL"
)


async def present(db: AsyncSession) -> set[str]:
    return {e for e in (await db.scalars(_PRESENT)).all() if managed(e)}


async def refresh(db: AsyncSession, bases: list[str], cursors: dict, now: datetime | None = None) -> Scope:
    """Состояние на начало прогона источника. Без commit."""
    now = now or utcnow()
    stamp = now.isoformat()
    current = await needed_now(db)
    have = await present(db)
    raw = await load_raw(db)
    if raw is None:
        # первый прогон с фильтром: прежние загрузки были полными, все уже лежащее в базе
        # и все нужные выпуски уже загруженных дистрибутивов - загружены. Срок для ненужных
        # отсчитывается с этого момента, удаление - не раньше чем через GRACE.
        loaded = {e: stamp for e in have} | {e: stamp for e in current if base(e) in cursors}
        needed: dict[str, str] = {}
    else:
        loaded, needed = dict(raw["loaded"]), dict(raw["needed"])
    for e in have:
        needed.setdefault(e, stamp)
    for e in current:
        needed[e] = stamp
    scope = Scope(bases=[b for b in bases if b in names.OS_BASES], loaded=loaded, needed=needed, current=current,
                  now=now)
    await scope.save(db)
    return scope


async def pending(db: AsyncSession, os_id: str, os_version: str) -> list[str]:
    """Выпуск ОС сервера, база OSV которого еще не загружена ([] - загружена или не ведется)."""
    ecos = names.os_ecosystems(os_id or "", os_version or "")
    if not ecos:
        return []
    state = await load_raw(db)
    if state is None:  # фильтр еще не включался: база полная, как раньше
        return []
    ecos = [e for e in ecos if base(e) in state["bases"]]
    if not ecos or any(e in state["loaded"] for e in ecos):
        return []
    return ecos


def pending_message(ecos: list[str]) -> str:
    return f"OSV data for {ecos[0]} is still loading, OS packages are not checked by OSV yet"


async def wake(db: AsyncSession) -> bool:
    """Нужен внеочередной прогон источника: появился сервер с незагруженным выпуском ОС."""
    state = await load_raw(db)
    if state is None:
        return False
    bases = set(state["bases"])
    return any(base(e) in bases and e not in state["loaded"] for e in await needed_now(db))
