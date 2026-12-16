"""Ошибки API.

В detail уходит машинный код, а не текст: интерфейс сам переводит его на язык
пользователя. Список кодов - контракт с frontend/src/errors.ts.
"""

from fastapi import HTTPException, status


def fail(code: str, http_status: int = status.HTTP_400_BAD_REQUEST, reason: str = "") -> HTTPException:
    """detail - код, а при наличии причины - {"code": ..., "reason": ...}."""
    return HTTPException(http_status, {"code": code, "reason": reason} if reason else code)


UNAUTHORIZED = "unauthorized"
FORBIDDEN = "forbidden"
ELEVATION_REQUIRED = "elevation_required"
INVALID_CREDENTIALS = "invalid_credentials"
TWOFA_REQUIRED = "2fa_required"
TWOFA_INVALID = "2fa_invalid"
RATE_LIMITED = "rate_limited"
WRONG_PASSWORD = "wrong_password"  # noqa: S105 - код ошибки, не пароль
WRONG_CODE = "wrong_code"
CONFLICT = "conflict"
NOT_FOUND = "not_found"
BAD_REQUEST = "bad_request"
USER_EXISTS = "user_exists"
LAST_ADMIN = "last_admin"
SELF_ACTION = "self_action"
WEAK_PASSWORD = "weak_password"  # noqa: S105 - код ошибки, не пароль
TWOFA_ALREADY_ENABLED = "2fa_already_enabled"
TWOFA_NOT_ENABLED = "2fa_not_enabled"
TWOFA_SETUP_MISSING = "2fa_setup_missing"
BAD_TARGET = "bad_target"  # reason - конкретная ошибка разбора (bad_hostname, ...)
ASSET_EXISTS = "asset_exists"
GROUP_EXISTS = "group_exists"
GROUP_CYCLE = "group_cycle"
OUT_OF_SCOPE = "out_of_scope"  # reason - почему (not_verified, private_not_in_scope, ...)
ALREADY_ACTIVE = "already_active"
SCANS_PAUSED = "scans_paused"
NOT_ACTIVE = "not_active"
NOT_WAITING = "not_waiting"  # запуск вне окна: задача не глубокая или уже не в очереди
RUN_NOW_ADMIN_ONLY = "run_now_admin_only"  # глубокий скан вне ночного окна запускает только админ
VERIFY_FAILED = "verify_failed"  # reason - что именно не так
BAD_RULE = "bad_rule"
RULE_EXISTS = "rule_exists"
SCANNER_DISABLED = "scanner_disabled"
NOTE_REQUIRED = "note_required"
BAD_DATE = "bad_date"
BAD_RETENTION = "bad_retention"  # reason - категория, для которой такой срок не предусмотрен
SYSTEM_ASSET = "system_asset"  # объект самой панели: удалить, сменить адрес или сканировать нельзя
ACTIVE_TESTS_DENIED = "active_tests_denied"  # reason - почему DAST нельзя включить (kind_not_supported, not_approved)
BAD_BRANDING = "bad_branding"  # reason - что не так с логотипом или названием (app/branding.py)
BAD_EVIDENCE = "bad_evidence"  # reason - почему «исправлено поставщиком» не принято (app/vendor_fix.py)


def _out_of_range(exc: Exception) -> bool:
    """Число из запроса не влезает в столбец (id вида 2**63): asyncpg отвергает параметр до запроса."""
    msg = str(getattr(exc, "orig", None) or exc)
    return "invalid input for query argument" in msg and "out of int" in msg


def _sqlstate(exc: Exception) -> str:
    orig = getattr(exc, "orig", None)
    return str(getattr(orig, "sqlstate", None) or getattr(getattr(orig, "__cause__", None), "sqlstate", None) or "")


# Значения, которые база отвергла как данные: нулевой байт в тексте (22021 character_not_in_repertoire),
# \u0000 или одиночный суррогат в JSONB (22P05 untranslatable_character)
BAD_VALUE_SQLSTATES = ("22021", "22P05")


def bad_value(exc: Exception) -> bool:
    """База отвергла значение из недоверенного ввода (а не сбой панели)."""
    return _sqlstate(exc) in BAD_VALUE_SQLSTATES


async def db_value_error(request, exc: Exception):
    """Значение из запроса, которое база не примет, - ошибка запроса, а не сбой панели (500 и запись
    в журнал ошибок, без входа - с /auth/login). id больше любого возможного - такого объекта нет
    (404), нулевой байт в тексте или JSONB (22021, 22P05) - некорректный запрос (400). Остальное - как раньше."""
    from fastapi.responses import JSONResponse

    if _out_of_range(exc):
        return JSONResponse({"detail": NOT_FOUND}, status.HTTP_404_NOT_FOUND)
    if bad_value(exc):
        return JSONResponse({"detail": BAD_REQUEST}, status.HTTP_400_BAD_REQUEST)
    raise exc
