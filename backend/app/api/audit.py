from fastapi import APIRouter, Query
from sqlalchemy import select

from app.deps import AdminDep, DbDep
from app.models import AuditLog
from app.schemas import AuditOut

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=list[AuditOut])
async def list_audit(
    _: AdminDep,
    db: DbDep,
    limit: int = Query(100, ge=1, le=500),
    before_id: int | None = Query(None, ge=1),
    username: str | None = Query(None, max_length=64),
    action: str | None = Query(None, max_length=48),
) -> list[AuditLog]:
    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if before_id is not None:
        stmt = stmt.where(AuditLog.id < before_id)
    if username:
        stmt = stmt.where(AuditLog.username == username)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    return list((await db.scalars(stmt)).all())
