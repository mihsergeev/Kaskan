"""Токены API: узкие права для скриптов и CI.

Токен вида kat_<32 символа> передается в заголовке Authorization: Bearer.
В базе хранится только sha256. Права:

  read - только чтение (GET) отчетов, выгрузок, активов, находок, уязвимостей,
         событий, задач и оценки защищенности;
  ci   - загрузка SBOM на проверку и чтение результата.

Токен не открывает настройки, пользователей, журнал, каналы оповещений,
подтверждение пароля и любые изменения, кроме проверки SBOM. Роль владельца
тоже действует: токен зрителя не получит больше, чем зритель.
"""

import secrets
from datetime import datetime

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import ApiToken, User
from app.security import token_hash
from app.sessions import utcnow

PREFIX = "kat_"
SCOPES = ("read", "ci")
# что можно читать токеном с правом read (GET)
READ_PREFIXES = ("/api/health", "/api/assets", "/api/groups", "/api/findings", "/api/vulns", "/api/jobs",
                 "/api/alerts", "/api/hardening", "/api/reports", "/api/exports", "/api/ci/checks")
# закрыто даже на чтение: здесь секреты подключений или доступ к кластеру
READ_DENY = ("/connections", "/cluster-access", "/snapshots/")
CI_PATHS = ("/api/ci/sbom", "/api/ci/checks")


def new_token() -> str:
    return PREFIX + secrets.token_urlsafe(24).replace("-", "a").replace("_", "b")[:32]


def allowed(scopes: list[str], method: str, path: str) -> bool:
    """Можно ли этим токеном выполнить запрос."""
    if "ci" in scopes and path.startswith(CI_PATHS) and (method == "POST" and path == "/api/ci/sbom"
                                                         or method in ("GET", "HEAD")):
        return True
    if "read" in scopes and method in ("GET", "HEAD") and path.startswith(READ_PREFIXES):
        return not any(d in path for d in READ_DENY)
    return False


async def revoke_user(db: AsyncSession, user_id: int) -> int:
    """Удаляет токены пользователя: после сброса пароля или 2FA, смены роли.
    Токен, выпущенный тем, кто успел войти под чужой учеткой, не должен ее пережить."""
    result = await db.execute(delete(ApiToken).where(ApiToken.user_id == user_id))
    return result.rowcount or 0


async def resolve(db: AsyncSession, raw: str, now: datetime | None = None,
                  ip: str = "") -> tuple[ApiToken, User] | None:
    if not raw.startswith(PREFIX) or len(raw) > 64:
        return None
    row = (await db.execute(select(ApiToken, User).join(User, User.id == ApiToken.user_id)
                            .where(ApiToken.token_hash == token_hash(raw)))).first()
    if row is None:
        return None
    tok, user = row
    now = now or utcnow()
    if user.disabled or (tok.expires_at is not None and tok.expires_at <= now):
        return None
    ip = ip[:64]
    if tok.last_used_at is None or (now - tok.last_used_at).total_seconds() > 60 or (ip and ip != tok.last_used_ip):
        await db.execute(update(ApiToken).where(ApiToken.id == tok.id).values(last_used_at=now,
                                                                               last_used_ip=ip or tok.last_used_ip))
        await db.commit()
    return tok, user
