"""Сроки хранения истории (app/retention.py): просмотр - админ, изменение - админ с подтверждением
пароля, как другие настройки, после которых данные пропадают безвозвратно."""

from datetime import datetime

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from app import audit, errors, retention
from app.clientip import client_ip
from app.deps import AdminDep, AdminElevatedDep, DbDep

router = APIRouter(prefix="/settings/retention", tags=["retention"])


class CategoryOut(BaseModel):
    key: str
    days: int
    default: int
    choices: list[int]
    rows: int
    size: int
    expired: int
    deleted: int | None  # сколько удалила последняя чистка; None - категорию не чистили


class ReferenceOut(BaseModel):
    table: str
    rows: int
    size: int


class RetentionOut(BaseModel):
    categories: list[CategoryOut]
    last_run_at: datetime | None
    unfinished: list[str]
    references: list[ReferenceOut]


class RetentionIn(BaseModel):
    days: dict[str, int] = Field(min_length=1, max_length=len(retention.CATEGORIES))


async def _out(db) -> RetentionOut:
    days = await retention.get_days(db)
    state = await retention.get_state(db)
    deleted = state.get("deleted") if isinstance(state.get("deleted"), dict) else {}
    try:
        last = datetime.fromisoformat(str(state["at"])) if state.get("at") else None
    except ValueError:
        last = None
    cats = [CategoryOut(**u, deleted=deleted.get(u["key"])) for u in await retention.usage(db, days)]
    return RetentionOut(categories=cats, last_run_at=last, unfinished=list(state.get("unfinished") or []),
                        references=[ReferenceOut(**r) for r in await retention.references(db)])


@router.get("", response_model=RetentionOut)
async def get_retention(_: AdminDep, db: DbDep) -> RetentionOut:
    return await _out(db)


@router.put("", response_model=RetentionOut)
async def set_retention(body: RetentionIn, request: Request, auth: AdminElevatedDep, db: DbDep) -> RetentionOut:
    for key, value in body.days.items():
        cat = retention.BY_KEY.get(key)
        if cat is None or value not in cat.choices:
            raise errors.fail(errors.BAD_RETENTION, reason=key[:32])
    before = await retention.get_days(db)
    after = await retention.set_days(db, body.days)
    await db.commit()
    changed = [f"{k}: {before[k]}->{after[k]}" for k in after if before[k] != after[k]]
    if changed:
        await audit.record(db, auth.user.username, "retention_set", "settings", ", ".join(changed),
                           client_ip(request))
    return await _out(db)
