"""Состояние панели для админа: сводка «Система» и бэкапы базы."""

from datetime import datetime

from fastapi import APIRouter
from pydantic import BaseModel

from app import backup, system
from app.deps import AdminDep, DbDep

router = APIRouter(tags=["system"])


class BackupFileOut(BaseModel):
    name: str
    size: int
    mtime: datetime


class BackupStatusOut(BaseModel):
    configured: bool
    at: datetime | None
    ok: bool
    file: str
    size: int
    detail: str
    keep: int
    offsite: str
    stale: bool
    max_age_hours: int
    files: list[BackupFileOut]


@router.get("/system/backup", response_model=BackupStatusOut)
async def backup_status(_: AdminDep) -> BackupStatusOut:
    st = backup.read_status()
    return BackupStatusOut(
        configured=st.configured, at=st.at, ok=st.ok, file=st.file, size=st.size, detail=st.detail, keep=st.keep,
        offsite=st.offsite, stale=st.stale, max_age_hours=st.max_age_hours,
        files=[BackupFileOut(name=f.name, size=f.size, mtime=f.mtime) for f in st.files],
    )


@router.get("/system/status")
async def system_status(_: AdminDep, db: DbDep) -> dict:
    return await system.status(db)
