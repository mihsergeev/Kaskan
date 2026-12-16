"""Журнал действий."""

import logging

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog

log = logging.getLogger("kaskan.audit")


def stage(session: AsyncSession, username: str, action: str, target: str = "", detail: str = "",
          ip: str = "") -> None:
    """Добавляет запись в текущую транзакцию без коммита: она сохранится вместе с операцией."""
    session.add(AuditLog(username=str(username or "")[:64], action=action[:48], target=str(target)[:255],
                         detail=str(detail)[:2000], ip=str(ip)[:64]))


async def record(
    session: AsyncSession,
    username: str,
    action: str,
    target: str = "",
    detail: str = "",
    ip: str = "",
) -> None:
    """Пишет запись и коммитит. Сбой журнала не роняет основную операцию."""
    try:
        session.add(
            AuditLog(
                username=str(username or "")[:64],
                action=action[:48],
                target=str(target)[:255],
                detail=str(detail)[:2000],
                ip=str(ip)[:64],
            )
        )
        await session.commit()
    except Exception:  # noqa: BLE001
        log.exception("audit record failed: %s", action)
        await session.rollback()
