"""Пароли и токены сессий."""

import asyncio
import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# Параметры argon2id по умолчанию из argon2-cffi (RFC 9106, low-memory профиль).
_hasher = PasswordHasher()

MIN_PASSWORD = 10
MAX_PASSWORD = 256
# argon2id берет на проверку 64 МиБ памяти. Без ограничения пачка параллельных входов шла в пул
# потоков (до 32 потоков) и съедала гигабайты при лимите бэкенда 1 ГБ. Одновременно - не больше
# ARGON2_PARALLEL проверок, остальные ждут очереди.
ARGON2_PARALLEL = 4
_limit: tuple[asyncio.AbstractEventLoop, asyncio.Semaphore] | None = None


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def _argon2_slot() -> asyncio.Semaphore:
    # семафор на цикл событий: у тестов цикл свой на каждый тест
    global _limit
    loop = asyncio.get_running_loop()
    if _limit is None or _limit[0] is not loop:
        _limit = (loop, asyncio.Semaphore(ARGON2_PARALLEL))
    return _limit[1]


async def ahash_password(password: str) -> str:
    """argon2 занимает процессор на десятки миллисекунд: в API - через поток,
    чтобы перебор паролей не останавливал остальные запросы."""
    async with _argon2_slot():
        return await asyncio.to_thread(hash_password, password)


async def averify_password(password: str, password_hash: str) -> bool:
    async with _argon2_slot():
        return await asyncio.to_thread(verify_password, password, password_hash)


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# Фиктивный хэш: проверяем пароль и для несуществующего логина, чтобы по
# времени ответа нельзя было перечислять пользователей.
DUMMY_HASH = hash_password(secrets.token_hex(16))
