"""Метка браузера, из которого учетка уже входила (кука kaskan_device).

Счетчик неудач по учетке (ratelimit, ключ user:) собирает попытки со всех адресов, и чужой перебор с
нескольких адресов держал учетку (например, единственного админа) заблокированной: его собственный вход
тоже получал 429. Удачный вход ставит браузеру подписанную метку - HMAC-SHA256 от id учетки, версии ее
учетных данных и времени выдачи на ключе, выведенном из KASKAN_SECRET_KEY. Вход и подтверждение пароля
с действующей меткой этой учетки не упираются в блок по учетке, но остаются под лимитом по адресу
(ratelimit.MAX_FAILURES неудач), так что подбор пароля из такого браузера все равно ограничен, а угадать
или подделать метку без ключа нельзя. Смена пароля (credentials_version) гасит прежние метки.

Метки нет (новый браузер, панель без KASKAN_SECRET_KEY) - все как раньше.
"""

import base64
import hashlib
import hmac
import os
import time

from fastapi import Request, Response

from app import sessions

COOKIE = "kaskan_device"
COOKIE_PATH = "/api/auth"
TTL = 30 * 24 * 3600  # сек
_cache: dict[str, bytes] = {}


def _key() -> bytes | None:
    raw = os.environ.get("KASKAN_SECRET_KEY", "")
    if len(raw) < 32:
        return None
    if raw not in _cache:
        _cache.clear()
        _cache[raw] = hmac.new(raw.encode(), b"kaskan-device-mark-v1", hashlib.sha256).digest()
    return _cache[raw]


def _sign(key: bytes, user_id: int, version: int, issued: int) -> str:
    mac = hmac.new(key, f"{user_id}:{version}:{issued}".encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode().rstrip("=")


def issue(user_id: int, version: int, now: float | None = None) -> str | None:
    key = _key()
    if key is None:
        return None
    issued = int(time.time() if now is None else now)
    return f"{user_id}.{version}.{issued}.{_sign(key, user_id, version, issued)}"


def valid(value: str | None, user_id: int, version: int, now: float | None = None) -> bool:
    """Метка выдана этой учетке с теми же учетными данными и не старше TTL."""
    key = _key()
    if key is None or not value or len(value) > 200:
        return False
    parts = value.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts[:3]):
        return False
    uid, ver, issued = (int(p) for p in parts[:3])
    t = time.time() if now is None else now
    if uid != user_id or ver != version or not (t - TTL < issued <= t + 60):
        return False
    return hmac.compare_digest(parts[3], _sign(key, uid, ver, issued))


def trusted(request: Request, user_id: int, version: int) -> bool:
    return valid(request.cookies.get(COOKIE), user_id, version)


def set_cookie(request: Request, response: Response, user_id: int, version: int) -> None:
    value = issue(user_id, version)
    if value is None:
        return
    response.set_cookie(COOKIE, value, max_age=TTL, path=COOKIE_PATH, httponly=True, samesite="strict",
                        secure=sessions._secure(request))
