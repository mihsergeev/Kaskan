"""Ошибки самого сканера - в журнал ошибок панели (POST /internal/panel-error).

Что туда идет: исключение в коде сканера при выполнении задачи, упавший инструмент (Nuclei,
testssl.sh, ssh-audit завершился без результата или выдал не то), результат, не дошедший до
бэкенда, и все, что сканер пишет в лог с уровнем ERROR.

Что не идет: ожидаемые итоги проверки - цель недоступна или не ответила (TargetError), таймаут
проверки, отказ сторожа области (Refused), отмена задачи. Они и так видны в самой задаче.

Отправка не мешает работе: обработчик лога только кладет запись в очередь (с потолком),
отдельная задача отправляет ее бэкенду. Бэкенд недоступен - запись ждет и отправляется позже,
очередь полна - новая запись молча отбрасывается. Ошибки самой отправки в журнал не идут (иначе
недоступный бэкенд порождал бы записи о своей недоступности) и пишутся в лог предупреждением.
Одинаковая ошибка уходит не чаще раза в THROTTLE_S. Секреты маскируются до отправки.
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import logging
import os
import re
import sysconfig
import time
import traceback
from collections.abc import Awaitable, Callable
from typing import Any

log = logging.getLogger("kaskan.scanner.panel_errors")

MSG_MAX = 2000  # пределы полей маршрута бэкенда
DETAIL_MAX = 8000
ACTION_MAX = 200
QUEUE_MAX = 100
THROTTLE_S = 60.0
_TB_LINES = 30
_RETRY_MAX_S = 60.0


class TargetError(Exception):
    """Ожидаемый итог проверки: цель недоступна, отказала, ответила не то. Задача падает с этим
    текстом, но это не ошибка панели."""


# --- секреты: минимальный набор из backend/app/panel_errors.py ---------------------------------

_KEY_WORD = (r"(?:pass|secret|token|api_?key|apikey|private_?key|access_?key|creds?|credential|otp|cookie|auth"
             r"|session|signature)")
_MASK_RES = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), "***"),
    (re.compile(r"\bk(?:at|se|sa)_[A-Za-z0-9_-]{6,}"), "***"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 ***"),
    (re.compile(r"([a-z][a-z0-9+.-]*://[^/\s:@]+):[^@\s/]+@", re.I), r"\1:***@"),
    (re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b"), "***"),
    (re.compile(
        rf"""(?i)(["']?[A-Za-z0-9_.-]*{_KEY_WORD}[A-Za-z0-9_.-]*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}}\]]+)"""),
     r"\1***"),
)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_NUMS = re.compile(r"\b[0-9a-f]{8,}\b|\d+", re.I)


def mask_text(s: Any, limit: int = MSG_MAX) -> str:
    """Маскирует секреты и обрезает так, чтобы с пометкой обрезки влезть в limit."""
    out = _CONTROL.sub("", "" if s is None else str(s))
    for rx, rep in _MASK_RES:
        out = rx.sub(rep, out)
    if len(out) > limit:
        out = out[: limit - 4] + " ..."
    return out


def short_tb(exc: BaseException) -> str:
    """Короткий traceback: кадры кода сканера (без библиотек) и сама ошибка."""
    frames = traceback.extract_tb(exc.__traceback__)
    std = os.path.normcase(sysconfig.get_paths().get("stdlib") or "\0")
    mine = [f for f in frames if "site-packages" not in f.filename
            and not os.path.normcase(f.filename).startswith(std)]
    shown = (mine or frames[-3:])[-_TB_LINES // 2:]
    text = "Traceback (код сканера):\n" + "".join(traceback.format_list(shown))
    text += "".join(traceback.format_exception_only(type(exc), exc))
    return mask_text(text, DETAIL_MAX)


# --- очередь и отправка -------------------------------------------------------------------------

Post = Callable[[dict], Awaitable[int]]  # отправить запись, вернуть код ответа (сеть - исключение)


class Sender:
    def __init__(self, post: Post, *, queue_max: int = QUEUE_MAX, throttle_s: float = THROTTLE_S) -> None:
        self.post = post
        self.queue: collections.deque[dict] = collections.deque()
        self.queue_max = queue_max
        self.throttle_s = throttle_s
        self.dropped = 0
        self._recent: dict[str, float] = {}
        self._wake: asyncio.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._failing = False

    def submit(self, *, action: str, message: str, detail: str = "", job_id: int | None = None,
               key: str | None = None) -> bool:
        """Поставить ошибку в очередь. Никогда не бросает и не ждет. False - не поставлена
        (такая же была недавно или очередь полна)."""
        try:
            message = mask_text(message or "(без текста)", MSG_MAX)
            fp = key or f"{_NUMS.sub('#', action)}|{_NUMS.sub('#', message)[:300]}"
            now = time.monotonic()
            last = self._recent.get(fp)
            if last is not None and now - last < self.throttle_s:
                return False
            if len(self.queue) >= self.queue_max:
                self.dropped += 1
                return False
            self._recent[fp] = now
            if len(self._recent) > 1000:
                self._recent.clear()
            item: dict[str, Any] = {"action": mask_text(action, ACTION_MAX), "message": message,
                                    "detail": mask_text(detail, DETAIL_MAX)}
            if isinstance(job_id, int) and job_id > 0:
                item["job_id"] = job_id
            self.queue.append(item)
            self._notify()
            return True
        except Exception:  # noqa: BLE001 - журнал не должен ронять сканер
            return False

    def submit_resolve(self, action: str) -> bool:
        """Поставить в очередь закрытие своих открытых ошибок с этим действием (проверка снова проходит):
        запись {"resolve": True, "action": ...}, ее отправляет тот же post. Никогда не бросает."""
        try:
            item = {"resolve": True, "action": mask_text(action, ACTION_MAX)}
            if item in self.queue or len(self.queue) >= self.queue_max:
                return False
            self.queue.append(item)
            self._notify()
            return True
        except Exception:  # noqa: BLE001
            return False

    def _notify(self) -> None:
        if self._wake is None or self._loop is None:
            return
        with contextlib.suppress(RuntimeError):  # цикл уже закрыт
            self._loop.call_soon_threadsafe(self._wake.set)

    async def send_one(self) -> bool | None:
        """Отправить первую запись. True - отправлена или отвергнута насовсем (4xx), None - бэкенд
        недоступен, повторить позже, False - очередь пуста."""
        if not self.queue:
            return False
        try:
            code = await self.post(self.queue[0])
        except Exception as exc:  # noqa: BLE001 - сеть, таймаут, что угодно: тихо, повторим
            self._note_failure(f"{type(exc).__name__}: {exc}")
            return None
        if code >= 500 or code == 429:
            self._note_failure(f"HTTP {code}")
            return None
        if code >= 400:
            log.warning("ошибка сканера отвергнута бэкендом: HTTP %s", code)
        self.queue.popleft()
        self._failing = False
        return True

    def _note_failure(self, why: str) -> None:
        if not self._failing:
            # предупреждение, не ERROR: иначе обработчик снова поставил бы это в очередь
            log.warning("журнал ошибок панели недоступен, %s в очереди: %s", len(self.queue), why[:200])
        self._failing = True

    async def flush(self) -> None:
        """Отправить все, что есть, без ожидания между попытками (тесты, завершение)."""
        while self.queue and await self.send_one():
            pass

    async def run(self) -> None:
        """Фоновая отправка: ждет записей, при недоступном бэкенде повторяет с паузой."""
        self._loop = asyncio.get_running_loop()
        self._wake = asyncio.Event()
        pause = 2.0
        while True:
            if not self.queue:
                self._wake.clear()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._wake.wait(), 30)
                continue
            res = await self.send_one()
            if res is None:
                await asyncio.sleep(pause)
                pause = min(pause * 2, _RETRY_MAX_S)
            else:
                pause = 2.0


# --- обработчик лога ----------------------------------------------------------------------------

class LogHandler(logging.Handler):
    """Записи уровня ERROR и выше - в очередь. extra: panel_action (что делал сканер), job_id;
    panel_error=False - запись уже отправлена явно (report_exception) и второй раз не нужна."""

    def __init__(self, sender: Sender) -> None:
        super().__init__(level=logging.ERROR)
        self.sender = sender

    def emit(self, rec: logging.LogRecord) -> None:
        if rec.name.startswith(log.name) or not getattr(rec, "panel_error", True):
            return
        try:
            message = rec.getMessage()
            detail = ""
            if rec.exc_info and rec.exc_info[1] is not None:
                exc = rec.exc_info[1]
                detail = short_tb(exc)
                message = f"{message}: {type(exc).__name__}: {exc}" if message else f"{type(exc).__name__}: {exc}"
            action = str(getattr(rec, "panel_action", "") or rec.name)
            job_id = getattr(rec, "job_id", None)
            self.sender.submit(action=action, message=message, detail=detail, job_id=job_id,
                               key=f"{rec.pathname}:{rec.lineno}|{_NUMS.sub('#', message)[:300]}")
        except Exception:  # noqa: BLE001, S110 - лог не должен падать из-за журнала
            pass


_sender: Sender | None = None


def report_exception(exc: BaseException, *, action: str, message: str, job_id: int | None = None,
                     stage: str = "") -> bool:
    """Явная отправка неожиданного исключения задачи (с этапом, на котором оно случилось)."""
    if _sender is None:
        return False
    try:
        detail = (f"Этап: {stage}\n" if stage else "") + short_tb(exc)
        return _sender.submit(action=action, message=f"{message}: {type(exc).__name__}: {exc}",
                              detail=detail, job_id=job_id)
    except Exception:  # noqa: BLE001
        return False


def resolve(action: str) -> bool:
    """Закрыть в журнале панели открытые ошибки этого сканера с действием action: проверка снова проходит
    (самопроверка фаервола выхода). Без журнала - ничего."""
    return _sender.submit_resolve(action) if _sender is not None else False


def uninstall() -> None:
    global _sender
    root = logging.getLogger()
    for h in list(root.handlers):
        if isinstance(h, LogHandler):
            root.removeHandler(h)
    _sender = None


def install(post: Post, **kw: Any) -> Sender:
    """Подключить журнал: обработчик в корневой лог. Фоновую отправку запускает вызывающий
    (asyncio.create_task(sender.run()))."""
    global _sender
    uninstall()
    _sender = Sender(post, **kw)
    logging.getLogger().addHandler(LogHandler(_sender))
    return _sender
