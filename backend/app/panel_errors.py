"""Журнал ошибок самой панели: то, что сломалось у нас, а не на проверяемых системах.

Что сюда попадает:

  * необработанное исключение бэкенда и ответ 5xx на запрос к API (PanelErrorMiddleware):
    маршрут, кто, короткий traceback кода панели;
  * 422 на запрос из интерфейса панели (заголовок X-Kaskan-Request и вход по сессии): форма
    прислала то, чего бэкенд не принимает. Пишутся поля и сообщения проверки, без значений.
    422 от скриптов с токеном - их ошибка, не панели;
  * ошибки фоновых циклов: бэкенда (планировщик, чистка сессий), источников уязвимостей,
    сопоставления и оповещений. Их ловит LogHandler: все, что эти процессы пишут в лог с уровнем
    ERROR (log.exception). Ожидаемые сбои (источник недоступен) идут в лог предупреждением и
    сюда не попадают: они видны в разделе «Система»;
  * ошибки интерфейса (window.onerror, unhandledrejection, сбой отрисовки) - POST /api/panel-errors/front;
  * сбои сканера (отдельный процесс без доступа к базе): исключение при выполнении задачи, упавший
    инструмент, недоставленный результат - POST /internal/panel-error с токеном сканера. Цель
    недоступна, таймаут, отказ по области - итог проверки, сюда не идут (scanner/kaskan_scanner/
    panel_errors.py).

Одинаковая ошибка - одна строка: счетчик и время последней (fp - отпечаток без чисел и id).
Разобранная и повторившаяся снова становится неразобранной с пометкой reopened. Хранится KEEP
и не больше MAX_ROWS строк (prune из цикла чистки бэкенда). Секреты маскируются: токены панели,
Bearer, пароль в адресе, поля вроде password/token/secret, приватные ключи. Тела запросов не
хранятся. Наружу (Telegram, почта) журнал не уходит: админ видит счетчик у шестеренки.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sysconfig
import time
import traceback
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select

from app.buildinfo import build_id
from app.config import VERSION
from app.models import PanelError

log = logging.getLogger("kaskan.panel_errors")

KEEP = timedelta(days=30)
MAX_ROWS = 5000
SOURCES = ("api", "backend", "feeds", "matcher", "notifier", "scanner", "interface")

_MSG_MAX = 2000
_DETAIL_MAX = 8000
_RESP_KEPT = 65536  # ответ 422 читаем целиком до этого предела: в нем список полей
_ERR_KEPT = 4096  # у ответа 5xx - только начало: код отказа (detail) в нем первым
_TB_LINES = 30
# одинаковая ошибка чаще раза в _THROTTLE_S из процесса - только счетчик в памяти, без записи
_THROTTLE_S = 5.0

_tasks: set[asyncio.Task] = set()
_recent: dict[str, list[float]] = {}  # fp -> [время последней записи, сколько накопилось]

# --- секреты ----------------------------------------------------------------------------------

_KEY_WORD = (r"(?:pass|secret|token|api_?key|apikey|private_?key|access_?key|creds?|credential|otp|cookie|auth"
             r"|session|signature)")
_MASK_RES = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), "***"),
    # токены панели: API (kat_), подключение и агент коллектора (kse_, ksa_)
    (re.compile(r"\bk(?:at|se|sa)_[A-Za-z0-9_-]{6,}"), "***"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 ***"),
    (re.compile(r"([a-z][a-z0-9+.-]*://[^/\s:@]+):[^@\s/]+@", re.I), r"\1:***@"),
    (re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b"), "***"),
    (re.compile(
        rf"""(?i)(["']?[A-Za-z0-9_.-]*{_KEY_WORD}[A-Za-z0-9_.-]*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}}\]]+)"""),
     r"\1***"),
)


def mask_text(s: Any, limit: int = _MSG_MAX) -> str:
    out = "" if s is None else str(s)
    for rx, rep in _MASK_RES:
        out = rx.sub(rep, out)
    if len(out) > limit:
        out = out[:limit] + " ..."
    return out


# --- отпечаток ----------------------------------------------------------------------------------

_NUMS = re.compile(r"\b[0-9a-f]{8,}\b|\d+", re.I)


def fingerprint(source: str, action: str, message: str, status: int | None = None, extra: str = "") -> str:
    """Одинаковая ошибка - один отпечаток: числа, id и хеши в тексте не различают ошибки."""
    norm = _NUMS.sub("#", (message or "").strip().lower())[:300]
    raw = "\x1f".join((source, _NUMS.sub("#", action or ""), str(status or ""), norm, extra))
    return hashlib.sha1(raw.encode("utf-8", "replace"), usedforsecurity=False).hexdigest()


def short_tb(exc: BaseException) -> str:
    """Короткий traceback: кадры кода панели (без библиотек) и сама ошибка."""
    frames = traceback.extract_tb(exc.__traceback__)
    std = os.path.normcase(sysconfig.get_paths().get("stdlib") or "\0")
    mine = [f for f in frames if "site-packages" not in f.filename
            and not os.path.normcase(f.filename).startswith(std)]
    shown = (mine or frames[-3:])[-_TB_LINES // 2:]
    text = "Traceback (код панели):\n" + "".join(traceback.format_list(shown))
    text += "".join(traceback.format_exception_only(type(exc), exc))
    return mask_text(text, _DETAIL_MAX)


def _now() -> datetime:
    return datetime.now(UTC)


# --- запись -------------------------------------------------------------------------------------

async def record(
    factory,
    *,
    source: str,
    action: str = "",
    message: str = "",
    detail: str = "",
    status: int | None = None,
    username: str = "",
    page: str = "",
    fp_key: str | None = None,
    build: str | None = None,
    stale: bool = False,
) -> int | None:
    """Записать ошибку или прибавить счетчик у такой же. Никогда не бросает: журнал не должен
    ронять то, что и так закончилось ошибкой. Возвращает id строки (None - не записано).
    fp_key - по чему складывать одинаковые ошибки вместо текста (у формы - набор полей).
    build - сборка, где случилась ошибка (None - этого процесса), stale - из вкладки до выката."""
    if factory is None:
        return None
    try:
        message = mask_text(message, _MSG_MAX)
        detail = mask_text(detail, _DETAIL_MAX)
        fp = fingerprint(source, action, message if fp_key is None else fp_key, status)
        add = 1
        mono = time.monotonic()
        cur = _recent.get(fp)
        if cur is not None and mono - cur[0] < _THROTTLE_S:
            cur[1] += 1
            return None
        if cur is not None:
            add += int(cur[1])
        _recent[fp] = [mono, 0]
        if len(_recent) > 2000:
            _recent.clear()
        now = _now()
        async with factory() as s:
            row = await s.scalar(select(PanelError).where(PanelError.fp == fp).order_by(PanelError.id.desc()).limit(1))
            if row is None:
                row = PanelError(fp=fp, source=source, first_at=now, count=add, resolved=False, reopened=False)
                s.add(row)
            elif row.resolved:
                # разобрали, а оно снова: заново неразобранная, счет с нуля
                row.resolved, row.resolved_at, row.resolved_by, row.reopened = False, None, "", True
                row.first_at, row.count = now, add
            else:
                row.count = (row.count or 0) + add
            row.last_at = now
            row.action = (action or "")[:200]
            row.message = message
            row.detail = detail
            row.status = status
            row.username = (username or row.username or "")[:64]
            row.page = (page or "")[:300]
            row.version = VERSION[:32]
            row.build = (build_id() if build is None else build)[:32]
            row.stale = bool(stale)
            await s.commit()
            return row.id
    except Exception:  # noqa: BLE001
        log.warning("ошибка панели не записана в журнал", exc_info=True)
        return None


def record_soon(factory, **fields) -> None:
    """record в фоне: ответ не ждет записи (база может как раз и лежать)."""
    try:
        t = asyncio.get_running_loop().create_task(record(factory, **fields))
    except RuntimeError:
        return
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


async def drain() -> None:
    """Дождаться фоновых записей (тесты)."""
    while _tasks:
        pending = list(_tasks)
        await asyncio.gather(*pending, return_exceptions=True)
        # discard из add_done_callback зовет цикл самой задачи: у задачи из уже остановленного цикла
        # (запись из потока со своим циклом) он не придет, и while крутился бы вечно
        _tasks.difference_update(t for t in pending if t.done())


def reset() -> None:
    _recent.clear()


# --- фоновые процессы: обработчик лога ----------------------------------------------------------

class LogHandler(logging.Handler):
    """Пишет в журнал записи лога уровня ERROR и выше. Ставится в каждом процессе панели
    (install): так ловится любой log.exception в циклах, без правки каждого места."""

    def __init__(self, factory, source: str) -> None:
        super().__init__(level=logging.ERROR)
        self.factory = factory
        self.source = source

    def emit(self, rec: logging.LogRecord) -> None:
        # исключения запросов пишет middleware (с маршрутом и учеткой); uvicorn повторяет их в лог
        if rec.name.startswith(("uvicorn", log.name)) or not getattr(rec, "panel_error", True):
            return
        try:
            message = rec.getMessage()
            detail = ""
            if rec.exc_info and rec.exc_info[1] is not None:
                exc = rec.exc_info[1]
                detail = short_tb(exc)
                message = f"{message}: {type(exc).__name__}: {exc}" if message else f"{type(exc).__name__}: {exc}"
            # отпечаток - по месту в коде и типу ошибки: «feed nvd failed» и «feed kev failed» разные
            record_soon(self.factory, source=self.source, action=rec.name, message=message, detail=detail,
                        fp_key=f"{rec.pathname}:{rec.lineno}|{_NUMS.sub('#', message)[:300]}")
        except Exception:  # noqa: BLE001, S110 - лог не должен падать из-за журнала
            pass


def uninstall() -> None:
    root = logging.getLogger()
    for h in list(root.handlers):
        if isinstance(h, LogHandler):
            root.removeHandler(h)


def install(factory, source: str) -> LogHandler:
    """Подключить журнал к логу процесса. Повторный вызов заменяет прежний обработчик."""
    uninstall()
    handler = LogHandler(factory, source)
    logging.getLogger().addHandler(handler)
    return handler


# --- API: middleware ----------------------------------------------------------------------------

INVALID = 422
QUIET_PREFIX = ("/api/auth/", "/api/panel-errors", "/api/health")


def _header(scope, name: bytes) -> str:
    for k, v in scope.get("headers") or []:
        if k == name:
            return v.decode("latin-1", "replace")
    return ""


def _route(scope, path: str) -> str:
    """Шаблон маршрута (/api/assets/{asset_id}): одинаковые запросы к разным id складываются."""
    tpl = getattr(scope.get("route"), "path", None)
    if isinstance(tpl, str) and tpl.startswith("/"):
        # шаблон у подключенного роутера бывает без префикса (/assets/{asset_id}): добираем его из адреса
        cut = path.rstrip("/").count("/") - tpl.rstrip("/").count("/")
        if cut <= 0:
            return tpl
        return "/" + "/".join(path.strip("/").split("/")[:cut]) + tpl
    return _NUMS.sub("#", path)


def _who(scope) -> str:
    # get_auth (app/deps.py) кладет учетку в request.state, это scope["state"]
    return str((scope.get("state") or {}).get("panel_user") or "")


def _from_ui(scope) -> bool:
    """Запрос из интерфейса панели: заголовок защиты от CSRF ставит только api() фронта, и вход
    по сессии, а не токеном API."""
    return _header(scope, b"x-kaskan-request") == "1" and not _header(scope, b"authorization")


def invalid_fields(raw: bytes) -> tuple[list[dict], str]:
    """Что не прошло проверку: [{field, type, msg}] без значений, или текст отказа."""
    try:
        data = json.loads(raw.decode("utf-8", "replace")) if raw else None
    except ValueError:
        data = None
    d = data.get("detail") if isinstance(data, dict) else None
    if isinstance(d, str):
        return [], mask_text(d, 500)
    out: list[dict] = []
    seen: set[tuple] = set()
    for e in d if isinstance(d, list) else []:
        if not isinstance(e, dict):
            continue
        loc = [str(x) for x in (e.get("loc") or [])]
        if len(loc) > 1 and loc[0] in ("body", "query", "path", "header", "cookie"):
            loc = loc[1:]
        item = {"field": ".".join(loc)[:120], "type": str(e.get("type") or "")[:60],
                "msg": mask_text(e.get("msg") or "", 300)}
        if (item["field"], item["type"]) not in seen:
            seen.add((item["field"], item["type"]))
            out.append(item)
    return out[:20], ""


_REASON_WORD = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def error_reason(raw: bytes) -> str:
    """Код отказа из тела ответа 5xx: detail «код» или {"code": ..., "reason": ...} (errors.fail), например
    «collector_unavailable (bad_signature)». Без него в журнале было только «HTTP 503», и причину (нет сборок,
    чужой ключ) приходилось искать по журналам контейнера. Тело ответа - недоверенный текст: берутся только
    короткие слова из букв, цифр и _.-, остальное отбрасывается."""
    try:
        data = json.loads(raw.decode("utf-8", "replace")) if raw else None
    except (ValueError, RecursionError):
        return ""
    d = data.get("detail") if isinstance(data, dict) else None
    code, reason = (d, "") if isinstance(d, str) else (
        (d.get("code"), d.get("reason")) if isinstance(d, dict) else ("", ""))
    if not (isinstance(code, str) and _REASON_WORD.fullmatch(code)):
        return ""
    return f"{code} ({reason})" if isinstance(reason, str) and _REASON_WORD.fullmatch(reason) else code


class PanelErrorMiddleware:
    """Исключения и 5xx на /api/, 422 на запрос из интерфейса панели."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        path = scope.get("path", "") if scope["type"] == "http" else ""
        if not path.startswith("/api/") or path.startswith(QUIET_PREFIX):
            await self.app(scope, receive, send)
            return
        method = scope.get("method", "")
        resp = bytearray()
        code = 0

        async def _send(msg) -> None:
            nonlocal code
            if msg["type"] == "http.response.start":
                code = msg["status"]
            elif msg["type"] == "http.response.body" and (code == INVALID or code >= 500):
                kept = _RESP_KEPT if code == INVALID else _ERR_KEPT
                if len(resp) < kept:
                    resp.extend(msg.get("body", b"")[: kept - len(resp)])
            await send(msg)

        try:
            await self.app(scope, receive, _send)
        except Exception as exc:
            self._note(scope, path, method, 500, exc)
            raise
        if code >= 500:
            self._note(scope, path, method, code, None, bytes(resp))
        elif code == INVALID and _from_ui(scope) and _who(scope):
            self._invalid(scope, path, method, bytes(resp))

    @staticmethod
    def _factory(scope):
        return getattr(getattr(scope.get("app"), "state", None), "session_factory", None)

    def _note(self, scope, path, method, code, exc, resp: bytes = b"") -> None:
        try:
            if exc is not None:
                message, detail = f"{type(exc).__name__}: {exc}", short_tb(exc)
            else:
                reason = error_reason(resp)
                message, detail = (f"HTTP {code}: {reason}" if reason else f"HTTP {code}"), ""
            record_soon(self._factory(scope), source="api", action=f"{method} {_route(scope, path)}",
                        message=message, detail=detail, status=code, username=_who(scope),
                        page=_header(scope, b"x-kaskan-page")[:300])
        except Exception:  # noqa: BLE001
            log.debug("журнал ошибок панели", exc_info=True)

    def _invalid(self, scope, path, method, resp) -> None:
        """Форма панели не прошла проверку. Одна строка на маршрут и набор полей: сломанная форма
        копит счетчик, сколько бы раз ее ни отправили. Значения полей не пишутся."""
        try:
            fields, text = invalid_fields(resp)
            if fields:
                message = "форма не прошла проверку: " + "; ".join(f"{x['field'] or '?'}: {x['msg']}" for x in fields)
                detail = "\n".join(f"поле {x['field'] or '?'} ({x['type']}): {x['msg']}" for x in fields)
                key = "|".join(sorted(f"{_NUMS.sub('#', x['field'])}:{x['type']}" for x in fields))
            else:
                message, detail, key = "форма не прошла проверку: " + (text or "без подробностей"), "", text
            record_soon(self._factory(scope), source="api", action=f"{method} {_route(scope, path)}",
                        message=message, detail=detail, status=INVALID, username=_who(scope),
                        page=_header(scope, b"x-kaskan-page")[:300], fp_key=f"invalid|{key}")
        except Exception:  # noqa: BLE001
            log.debug("журнал ошибок панели: 422", exc_info=True)


# --- чтение и чистка ----------------------------------------------------------------------------

def _iso(ts: datetime | None) -> str | None:
    if ts is None:
        return None
    return (ts if ts.tzinfo else ts.replace(tzinfo=UTC)).isoformat()


def row_out(r: PanelError) -> dict:
    return {
        "id": r.id, "source": r.source, "action": r.action or "", "message": r.message or "",
        "detail": r.detail or "", "status": r.status, "username": r.username or "", "page": r.page or "",
        "version": r.version or "", "count": r.count or 1, "first_at": _iso(r.first_at), "last_at": _iso(r.last_at),
        "resolved": bool(r.resolved), "resolved_at": _iso(r.resolved_at), "resolved_by": r.resolved_by or "",
        "reopened": bool(r.reopened), "build": r.build or "", "stale": bool(r.stale),
    }


async def counts(db) -> dict:
    """Неразобранные всего и по источникам, и сколько ошибок было за сутки."""
    by = {k: int(n) for k, n in (await db.execute(
        select(PanelError.source, func.count()).where(PanelError.resolved.is_(False))
        .group_by(PanelError.source))).all()}
    day = await db.scalar(select(func.count()).select_from(PanelError).where(
        PanelError.last_at >= _now() - timedelta(days=1))) or 0
    return {"open": sum(by.values()), "by_source": by, "day": int(day)}


async def prune(db, now: datetime | None = None) -> None:
    """Срок KEEP и потолок MAX_ROWS (лишнее - самое старое по last_at). Без commit."""
    now = now or _now()
    await db.execute(delete(PanelError).where(PanelError.last_at < now - KEEP))
    total = await db.scalar(select(func.count()).select_from(PanelError)) or 0
    if total > MAX_ROWS:
        edge = await db.scalar(
            select(PanelError.last_at).order_by(PanelError.last_at.desc()).offset(MAX_ROWS - 1).limit(1))
        if edge is not None:
            await db.execute(delete(PanelError).where(PanelError.last_at < edge))
