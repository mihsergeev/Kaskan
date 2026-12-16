"""Раздел «События»: новые для учетки события и блок «Горячее».

Отметка «прочитано» и скрытые карточки хранятся у учетки (users.alerts_seen_at,
users.hot_hidden), поэтому одинаковы на всех устройствах. Права как у ленты:
любой вошедший, зритель тоже; меняет только свое.
"""

from datetime import datetime

from fastapi import APIRouter, Path, status
from pydantic import BaseModel
from sqlalchemy import func, select, update

from app.alerts import hot as hot_mod
from app.deps import AuthDep, DbDep
from app.models import Alert, User
from app.schemas import UtcDatetime
from app.sessions import utcnow

router = APIRouter(tags=["notify"])

# больше счетчик не считает: в шапке все равно «99+»
UNSEEN_CAP = 1000


class UnseenOut(BaseModel):
    count: int
    seen_at: datetime
    # время сервера: им страница отмечает «прочитано до момента загрузки»
    now: datetime


class SeenIn(BaseModel):
    until: UtcDatetime | None = None


async def _unseen(db, seen_at: datetime) -> UnseenOut:
    # события, скрытые порогом показа или паузой, есть в ленте, но в счетчик «новых» не входят
    sub = select(Alert.id).where(Alert.created_at > seen_at, Alert.muted.is_(False)).limit(UNSEEN_CAP).subquery()
    count = await db.scalar(select(func.count()).select_from(sub)) or 0
    return UnseenOut(count=count, seen_at=seen_at, now=utcnow())


@router.get("/alerts/unseen-count", response_model=UnseenOut)
async def unseen_count(auth: AuthDep, db: DbDep) -> UnseenOut:
    seen = await db.scalar(select(User.alerts_seen_at).where(User.id == auth.user.id))
    return await _unseen(db, seen or auth.user.created_at)


@router.post("/alerts/seen", response_model=UnseenOut)
async def mark_seen(auth: AuthDep, db: DbDep, body: SeenIn | None = None) -> UnseenOut:
    """Все события до until (по умолчанию - до сейчас) прочитаны. Отметка только растет."""
    now = utcnow()
    until = min(body.until, now) if body and body.until else now
    await db.execute(update(User).where(User.id == auth.user.id, User.alerts_seen_at < until)
                     .values(alerts_seen_at=until))
    await db.commit()
    seen = await db.scalar(select(User.alerts_seen_at).where(User.id == auth.user.id))
    return await _unseen(db, seen or until)


class HotOut(BaseModel):
    id: str
    title: str
    product: str
    software: str
    cvss_score: float | None
    severity: str
    kev: bool
    kev_added: datetime | None
    kev_ransomware: bool
    epss: float | None
    exploit_count: int
    published: datetime | None
    assets: int
    reasons: list[str]


class HotListOut(BaseModel):
    items: list[HotOut]
    hidden: int
    window_days: int


@router.get("/alerts/hot", response_model=HotListOut)
async def hot_list(auth: AuthDep, db: DbDep) -> HotListOut:
    hidden = await db.scalar(select(User.hot_hidden).where(User.id == auth.user.id)) or []
    items, n_hidden = await hot_mod.hot(db, hidden)
    return HotListOut(items=[HotOut.model_validate(h, from_attributes=True) for h in items], hidden=n_hidden,
                      window_days=hot_mod.WINDOW_DAYS)


@router.post("/alerts/hot/{cve_id}/hide", status_code=status.HTTP_204_NO_CONTENT)
async def hot_hide(auth: AuthDep, db: DbDep,
                   cve_id: str = Path(pattern=r"^[A-Za-z0-9-]{5,32}$")) -> None:
    cve_id = cve_id.upper()
    hidden = list(await db.scalar(select(User.hot_hidden).where(User.id == auth.user.id)) or [])
    if cve_id not in hidden:
        hidden = (hidden + [cve_id])[-hot_mod.HIDDEN_MAX:]
        await db.execute(update(User).where(User.id == auth.user.id).values(hot_hidden=hidden))
        await db.commit()


@router.post("/alerts/hot/unhide", status_code=status.HTTP_204_NO_CONTENT)
async def hot_unhide(auth: AuthDep, db: DbDep) -> None:
    """Вернуть все скрытые карточки."""
    await db.execute(update(User).where(User.id == auth.user.id).values(hot_hidden=[]))
    await db.commit()
