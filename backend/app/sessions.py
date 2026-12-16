"""Серверные сессии входа.

В браузере лежит случайный токен в httpOnly-куке: скрипт на странице его не
прочитает, даже если в данных скана окажется внедренный HTML. В базе только
sha256 от токена, поэтому дамп базы не дает войти. Выход, смена пароля и
отключение пользователя удаляют строки, и сессия перестает работать сразу.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

from fastapi import Request, Response
from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models import Session, User
from app.security import new_session_token, token_hash

COOKIE_NAME = "kaskan_session"
COOKIE_PATH = "/api"
ELEVATION_MINUTES = 10
# last_seen_at двигаем не чаще раза в минуту, чтобы каждый запрос не писал в базу
_TOUCH_EVERY = timedelta(seconds=60)
# Фоновый запрос интерфейса (опрос очереди, счетчика событий, сводки системы): сессию
# проверяет, но простой не сбрасывает. Иначе открытая вкладка держала сессию до
# абсолютного срока, и выход по бездействию не срабатывал.
BACKGROUND_HEADER = "x-kaskan-background"


@dataclass
class Auth:
    user: User
    session: Session | None
    # вход по токену API (session тогда None, подтверждение пароля недоступно)
    token: object | None = None

    def elevated(self, now: datetime | None = None) -> bool:
        if self.session is None:
            return False
        until = self.session.elevated_until
        return until is not None and until > (now or utcnow())


def utcnow() -> datetime:
    return datetime.now(UTC)


def _secure(request: Request) -> bool:
    """Secure, если панель отдается по HTTPS. Явный адрес http:// (стенд, локальный запуск
    без TLS) - без Secure. Без адреса решает схема запроса: за Caddy ее передает nginx
    фронтенда от своего прокси (X-Forwarded-Proto, frontend/nginx.conf)."""
    scheme = urlparse(get_settings().panel_url).scheme
    if scheme in ("https", "http"):
        return scheme == "https"
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return (proto or request.url.scheme) == "https"


def set_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=get_settings().session_ttl_hours * 3600,
        path=COOKIE_PATH,
        httponly=True,
        samesite="strict",
        secure=_secure(request),
    )


def clear_cookie(request: Request, response: Response) -> None:
    response.delete_cookie(
        COOKIE_NAME, path=COOKIE_PATH, httponly=True, samesite="strict",
        secure=_secure(request),
    )


async def create(
    db: AsyncSession, user: User, ip: str, user_agent: str
) -> str:
    """Создает сессию (без commit) и возвращает токен для куки."""
    token = new_session_token()
    now = utcnow()
    db.add(
        Session(
            user_id=user.id,
            token_hash=token_hash(token),
            ip=ip[:64],
            user_agent=user_agent[:255],
            created_at=now,
            last_seen_at=now,
            expires_at=now + timedelta(hours=get_settings().session_ttl_hours),
        )
    )
    return token


async def resolve(db: AsyncSession, token: str | None, *, touch: bool = True) -> Auth | None:
    """Сессия по токену куки. touch=False - фоновый запрос: срок простоя проверяется,
    но не продлевается."""
    if not token or len(token) > 128:
        return None
    settings = get_settings()
    now = utcnow()
    row = await db.execute(
        select(Session, User)
        .join(User, User.id == Session.user_id)
        .where(Session.token_hash == token_hash(token))
    )
    found = row.first()
    if found is None:
        return None
    sess, user = found
    idle_limit = now - timedelta(minutes=settings.session_idle_minutes)
    if sess.expires_at <= now or sess.last_seen_at <= idle_limit or user.disabled:
        await db.execute(delete(Session).where(Session.id == sess.id))
        await db.commit()
        return None
    if touch and now - sess.last_seen_at >= _TOUCH_EVERY:
        await db.execute(
            update(Session).where(Session.id == sess.id).values(last_seen_at=now)
        )
        await db.commit()
        sess.last_seen_at = now
    return Auth(user=user, session=sess)


async def elevate(db: AsyncSession, sess: Session) -> datetime:
    until = utcnow() + timedelta(minutes=ELEVATION_MINUTES)
    await db.execute(update(Session).where(Session.id == sess.id).values(elevated_until=until))
    sess.elevated_until = until
    return until


async def revoke(db: AsyncSession, session_id: int) -> None:
    await db.execute(delete(Session).where(Session.id == session_id))


async def revoke_user(db: AsyncSession, user_id: int, *, keep_id: int | None = None) -> int:
    stmt = delete(Session).where(Session.user_id == user_id)
    if keep_id is not None:
        stmt = stmt.where(Session.id != keep_id)
    result = await db.execute(stmt)
    return result.rowcount or 0


async def purge_expired(db: AsyncSession) -> int:
    settings = get_settings()
    now = utcnow()
    result = await db.execute(
        delete(Session).where(
            or_(
                Session.expires_at <= now,
                Session.last_seen_at <= now - timedelta(minutes=settings.session_idle_minutes),
            )
        )
    )
    await db.commit()
    return result.rowcount or 0
