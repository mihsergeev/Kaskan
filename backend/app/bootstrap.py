import logging

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import audit, sessions, tokens
from app.config import Settings
from app.models import User
from app.security import MIN_PASSWORD, hash_password

log = logging.getLogger("kaskan.bootstrap")

_WEAK = {"admin", "changeme", "password", "kaskan"}


def password_problem(settings: Settings) -> str | None:
    pw = settings.admin_password
    if len(pw) < MIN_PASSWORD or pw.lower() in _WEAK or pw.lower() == settings.admin_user.lower():
        return (
            f"KASKAN_ADMIN_PASSWORD пустой, слабый или короче {MIN_PASSWORD} символов. "
            "Задайте надежный пароль, панель не запущена."
        )
    return None


async def ensure_admin(factory: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    """Заводит администратора при первом старте и выполняет аварийный сброс.

    Пароль из окружения нужен только пока пользователей нет: потом он меняется
    в интерфейсе и при рестарте не откатывается к значению из .env.
    """
    async with factory() as db:
        users = await db.scalar(select(func.count()).select_from(User))
        if not users:
            problem = password_problem(settings)
            if problem:
                raise RuntimeError(problem)
            db.add(User(username=settings.admin_user, role="admin",
                        password_hash=hash_password(settings.admin_password)))
            await db.commit()
            log.info("создан начальный администратор %s", settings.admin_user)
            return
        if not settings.admin_password_reset:
            return
        problem = password_problem(settings)
        if problem:
            raise RuntimeError(problem)
        user = await db.scalar(select(User).where(User.username == settings.admin_user))
        if user is None:
            db.add(User(username=settings.admin_user, role="admin",
                        password_hash=hash_password(settings.admin_password)))
        else:
            await db.execute(
                update(User).where(User.id == user.id).values(
                    role="admin", disabled=False,
                    password_hash=hash_password(settings.admin_password),
                    totp_enabled=False, totp_secret="", totp_last_counter=0,
                    credentials_version=user.credentials_version + 1,
                )
            )
            await sessions.revoke_user(db, user.id)
            await tokens.revoke_user(db, user.id)
        await db.commit()
        # Сброс снимает 2FA и выдает права администратора: в журнал действий, а не только в лог
        # контейнера, чтобы его было видно в панели и он хранился вместе с остальным аудитом.
        await audit.record(db, "system", "admin_reset", settings.admin_user,
                           "KASKAN_ADMIN_PASSWORD_RESET: password, 2FA, sessions and tokens reset")
        log.warning(
            "АВАРИЙНЫЙ СБРОС администратора %s выполнен. Уберите "
            "KASKAN_ADMIN_PASSWORD_RESET из .env и перезапустите панель.",
            settings.admin_user,
        )
