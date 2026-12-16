"""Адреса API из JS-файлов сайта: внешний скан, источник jsapi.

Фронтенд сайта сам называет пути своего API в коде ("/api/v1/orders", `/rest/users`). Здесь проверяется, отдает ли
такой путь данные без входа.

Откуда пути (Paths, extract) - без своих запросов: из JS-файлов того же веб-порта, которые уже скачал обход сайта для
поиска секретов (webleaks.scan, обратный вызов on_js), не больше MAX_JS_FILES файлов (глубокий профиль -
DEEP_MAX_JS_FILES) и SCAN_BYTES байт на файл. Берутся строки в кавычках, которые начинаются с "/" или с адреса того же
хоста и порта; чужие домены и адреса без хоста ("//cdn...") не берутся. В пути должен быть сегмент API (api, rest,
ajax, json, rpc, v1...) и что-то после него. Отбрасываются: шаблоны с подстановкой (${id}, {id}, :id, *, %s),
статика, документация API и GraphQL (их разбирает apidocs.py), админки и REST CMS (wp-json - шаблоны nuclei), адреса,
похожие на действия (logout, delete, send, sms, callback, sync...). Строка запроса отрезается: значения не
подставляются никогда. Уникальные пути (числовые и шестнадцатеричные идентификаторы склеиваются), не больше MAX_PATHS на
порт, на проверку - первые MAX_CANDIDATES по алфавиту (глубокий профиль - DEEP_MAX_CANDIDATES).

Проверка (scan_port) - по одному GET на путь через Guard (fingerprint.http_get_raw в external.py), без учетных данных,
cookie и тела, к своему хосту, схеме и порту; читается начало ответа (READ байт). Никаких POST/PUT/DELETE. Базовый ответ
на случайный путь того же каталога (wayback.baseline_key): ответ, похожий на него, - заглушка, не находка. Время порта -
BUDGET секунд (глубокий профиль - DEEP_BUDGET), дальше порт не проверен.

Находка - путь без входа отвечает 200 и JSON с данными: wayback.json_answer (не HTML-заглушка SPA, не пустой ответ,
не короткая ошибка), а разобранный JSON - не пустой объект или список, не только служебные поля (status, message,
version...) и не ошибка (success: false, error). Уровни:
- jsapi.open.secret - в ответе поля с именами паролей, ключей и токенов со значениями: high;
- jsapi.open.personal - поля персональных данных (email, телефон, паспорт, дата рождения...) с двумя и более
  значениями (список людей, а не контакт компании): medium;
- jsapi.open.data - остальные данные: info (публичное API сайта бывает открыто намеренно).
Место - адрес пути на веб-порту. В доказательстве - число записей, имена полей и форма первой записи, где вместо
значений только тип и длина: значения из ответа не сохраняются. Плюс адрес JS-файла, в котором путь упомянут.
"""

import asyncio
import json
import logging
import re
import secrets
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from kaskan_scanner import crawl, wayback
from kaskan_scanner.findings import make
from kaskan_scanner.text import clean

log = logging.getLogger("kaskan.scanner.jsapi")

SOURCE = "jsapi"
MAX_JS_FILES = 20  # своих JS-файлов на порт: столько же скачивает обход (webleaks.MAX_JS_FILES)
DEEP_MAX_JS_FILES = 60
SCAN_BYTES = 2 * 1024 * 1024  # байт одного JS-файла в разборе (webleaks.MAX_JS)
MAX_PATHS = 200  # уникальных путей на порт до отбора
MAX_CANDIDATES = 15  # путей на проверку на порт
DEEP_MAX_CANDIDATES = 40
MAX_BASELINES = 4  # базовых ответов на порт
READ = 64 * 1024  # байт ответа вместе с заголовками
BUDGET = 40.0  # секунд на запросы порта
DEEP_BUDGET = 120.0
MAX_ITEMS = 40  # проверенных путей в сводке
MAX_FIELDS = 12  # имен полей в доказательстве
MAX_SHAPE = 8  # полей в форме первой записи
MAX_NODES = 5000  # узлов JSON в разборе
MAX_DEPTH = 8

# строка в кавычках: путь от корня или адрес с хостом
_QUOTED = re.compile(r"""["'`]((?:https?://[A-Za-z0-9.:\[\]-]{1,100})?/[^"'`\s<>\\]{1,300})["'`]""")
_TEMPLATE = re.compile(r"\$\{|[{}*<>|^$]|%[sd]|/:")
_PATH = re.compile(r"^/[A-Za-z0-9._~/-]{1,200}$")  # без %: закодированный выход из каталога не пройдет
_API_SEG = re.compile(r"^(?:api|rest|ajax|json|rpc|jsonrpc|v\d{1,2}(?:\.\d{1,2})?)$", re.I)
# документация API и GraphQL - этап apidocs
_DOCS = re.compile(r"swagger|openapi|api-docs|apidocs|redoc|graphql|graphiql|/gql(?:/|$)", re.I)
# GET, который может что-то сделать: выход, удаление, отправка писем и SMS, оплата, задания, синхронизация
_RISKY = re.compile(r"log[-_]?out|sign[-_]?out|delete|remove|destroy|reset|send|sms|otp|resend|notif|callback|webhook|"
                    r"subscri|confirm|verify|activat|pay|charge|checkout|cron|exec|trigger|import|sync|flush|purge|"
                    r"clear|restart|shutdown|upload|captcha|unlock|lock|approve|cancel", re.I)
_ID_SEG = re.compile(r"^(?:\d+|[0-9a-f]{8,}|[0-9a-f-]{36})$", re.I)


def _hosts(host_header: str, ip: str) -> set[str]:
    return {host_header.strip("[]").lower(), ip.lower()}


def endpoint_key(path: str) -> str:
    """Ключ пути: без завершающего /, идентификаторы - {id}."""
    return "/".join("{id}" if _ID_SEG.match(s) else s for s in path.lower().rstrip("/").split("/"))


def api_path(raw: str, hosts: set[str], port: int, tls: bool) -> str | None:
    """Путь API того же хоста и порта из строки JS или None."""
    if _TEMPLATE.search(raw) or raw.startswith("//"):
        return None
    scheme = "https" if tls else "http"
    try:
        u = urlsplit(urljoin(f"{scheme}://kaskan-origin.invalid:{port}/", raw))
        uport = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return None
    host = (u.hostname or "").lower()
    if u.scheme != scheme or uport != port or (host != "kaskan-origin.invalid" and host not in hosts):
        return None
    path = u.path
    if not _PATH.match(path) or "//" in path or "/." in path:
        return None
    low = path.lower()
    if (crawl.STATIC.search(low) or crawl.SKIP.search(low) or wayback.ACTION.search(low) or _RISKY.search(low)
            or _DOCS.search(low) or wayback.CMS_ADMIN.search(low)):
        return None
    segs = [s for s in path.split("/") if s]
    for n, seg in enumerate(segs[:3]):
        if _API_SEG.match(seg):
            return path if n < len(segs) - 1 else None
    return None


def extract(text: str, hosts: set[str], port: int, tls: bool, limit: int = MAX_PATHS) -> list[str]:
    """Пути API из кода JS-файла: без повторов (по endpoint_key), в порядке появления."""
    out: dict[str, str] = {}
    for m in _QUOTED.finditer(text[:SCAN_BYTES]):
        path = api_path(m.group(1), hosts, port, tls)
        if path and (key := endpoint_key(path)) not in out:
            out[key] = path
            if len(out) >= limit:
                break
    return list(out.values())


@dataclass
class Paths:
    """Пути API из JS-файлов одного веб-порта: add() - обратный вызов webleaks.scan(on_js) для каждого скачанного
    JS-файла."""
    hosts: set[str]
    port: int
    tls: bool
    max_files: int = MAX_JS_FILES
    found: dict[str, tuple[str, str]] = field(default_factory=dict)  # ключ -> (путь, адрес JS-файла)
    files: int = 0

    @classmethod
    def of(cls, host_header: str, ip: str, port: int, tls: bool, max_files: int = MAX_JS_FILES) -> "Paths":
        return cls(_hosts(host_header, ip), port, tls, max_files)

    def add(self, body: str, where: str) -> None:
        if self.files >= self.max_files:
            return
        self.files += 1
        for path in extract(body, self.hosts, self.port, self.tls):
            if len(self.found) >= MAX_PATHS:
                return
            self.found.setdefault(endpoint_key(path), (path, where))

    def pick(self, limit: int = MAX_CANDIDATES) -> list[tuple[str, str]]:
        """(путь, где упомянут) на проверку: по алфавиту, чтобы от скана к скану брались те же."""
        return sorted(self.found.values())[:limit]


# ---------------------------------------------------------------- оценка ответа
_META = {"error", "errors", "message", "msg", "detail", "details", "status", "code", "success", "ok", "timestamp",
         "path", "trace", "traceid", "requestid", "version", "time", "title", "type", "instance"}
_PERSONAL = {"email", "emailaddress", "mail", "phone", "phonenumber", "mobile", "mobilephone", "tel", "telephone",
             "msisdn", "passport", "passportnumber", "snils", "inn", "birthdate", "birthday", "dateofbirth", "dob",
             "cardnumber", "iban", "firstname", "lastname", "surname", "patronymic", "middlename", "fullname", "fio"}
_SECRET = re.compile(r"(?:password|passwd|^pwd$|secret|apikey|privatekey|accesskey|accesstoken|refreshtoken|"
                     r"authtoken|sessionid|sessiontoken|passwordhash)$")
_KEY = re.compile(r'"([A-Za-z_][A-Za-z0-9_-]{0,63})"\s*:\s*("(?:[^"\\]|\\.)+"|-?\d|true|false|\{|\[)')
_MISSING = object()


def _norm(name: str) -> str:
    return name.lower().replace("_", "").replace("-", "")


def _filled(v: object) -> bool:
    """Значение с содержимым: не null, не пустая строка, список или объект, не 0 и не false."""
    return v not in (None, "", [], {}, 0)


def has_data(doc: object) -> bool:
    """Разобранный JSON - данные, а не пустой ответ, служебные поля или ошибка."""
    if isinstance(doc, list):
        return any(_filled(x) for x in doc[:100])
    if not isinstance(doc, dict):
        return False
    low = {_norm(str(k)): v for k, v in doc.items()}
    if low.get("success") is False or low.get("ok") is False or _filled(low.get("error")) or _filled(low.get("errors")):
        return False
    return any(_filled(v) for k, v in low.items() if k not in _META)


@dataclass
class Shape:
    records: int = 0
    fields: list[str] = field(default_factory=list)
    personal: dict[str, int] = field(default_factory=dict)  # поле -> число непустых значений
    secret: list[str] = field(default_factory=list)
    sample: str = ""


def _kind(v: object) -> str:
    if isinstance(v, bool):
        return "<bool>"
    if isinstance(v, int | float):
        return "<number>"
    if isinstance(v, str):
        return f"<string {len(v)}>"
    if isinstance(v, list):
        return f"<list {len(v)}>"
    if isinstance(v, dict):
        return "<object>"
    return "null"


def _first_record(doc: object) -> dict | None:
    """Первая запись: сам объект, первый объект списка или списка внутри объекта (data, items, results...)."""
    if isinstance(doc, list):
        return next((x for x in doc[:50] if isinstance(x, dict)), None)
    if isinstance(doc, dict):
        for v in doc.values():
            if isinstance(v, list) and (rec := _first_record(v)) is not None:
                return rec
        return doc
    return None


def _records(doc: object) -> int:
    if isinstance(doc, list):
        return len(doc)
    if isinstance(doc, dict):
        lists = [len(v) for v in doc.values() if isinstance(v, list)]
        return max(lists) if lists else 1
    return 0


def shape(doc: object) -> Shape:
    """Число записей, имена полей и поля с персональными данными и секретами (только имена и число значений), форма
    первой записи: вместо значений - тип и длина."""
    out = Shape(records=_records(doc))
    stack: deque[tuple[object, int]] = deque([(doc, 0)])
    nodes = 0
    while stack and nodes < MAX_NODES:
        node, depth = stack.popleft()
        nodes += 1
        if depth > MAX_DEPTH:
            continue
        if isinstance(node, list):
            stack.extend((x, depth + 1) for x in node[:200])
            continue
        if not isinstance(node, dict):
            continue
        for k, v in list(node.items())[:200]:
            name = clean(str(k), 40)
            if name and name not in out.fields and len(out.fields) < 100:
                out.fields.append(name)
            n = _norm(name)
            if isinstance(v, str) and v.strip():
                if n in _PERSONAL:
                    out.personal[name] = out.personal.get(name, 0) + 1
                elif _SECRET.search(n) and len(v) >= 4 and v.strip("*•x ") and name not in out.secret:
                    out.secret.append(name)
            if isinstance(v, dict | list):
                stack.append((v, depth + 1))
    rec = _first_record(doc)
    if rec is not None:
        parts = [f'"{clean(str(k), 40)}": {_kind(v)}' for k, v in list(rec.items())[:MAX_SHAPE]]
        more = ", …" if len(rec) > MAX_SHAPE else ""
        out.sample = "{" + ", ".join(parts) + more + "}"
    return out


def shape_text(text: str) -> Shape:
    """То же по обрезанному ответу (JSON не разобрать): имена полей и значения по регулярному выражению."""
    out = Shape()
    for m in _KEY.finditer(text[:READ]):
        name = clean(m.group(1), 40)
        value = m.group(2)
        if name not in out.fields and len(out.fields) < 100:
            out.fields.append(name)
        if not value.startswith('"') or len(value) <= 2:
            continue
        n = _norm(name)
        if n in _PERSONAL:
            out.personal[name] = out.personal.get(name, 0) + 1
        elif _SECRET.search(n) and len(value) >= 6 and value[1:-1].strip("*•x ") and name not in out.secret:
            out.secret.append(name)
    return out


Verdict = tuple[str, str, str, str]  # правило, название, уровень, улика


def judge(headers: dict[str, str], body: bytes, cut: bool = False) -> Verdict | None:
    """Находка по ответу 200 (статус и сходство с заглушкой проверены раньше). cut - ответ обрезан по READ."""
    if not wayback.json_answer(headers, body):
        return None
    text = body.decode("utf-8", "replace")
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        doc = _MISSING
    if doc is _MISSING:
        if not cut:
            return None  # не JSON
        sh = shape_text(text)
        if not sh.fields:
            return None
    else:
        if not has_data(doc):
            return None
        sh = shape(doc)
    parts = ["JSON answer without login"]
    if sh.records > 1:
        parts.append(f"{sh.records} records")
    if sh.fields:
        more = f" and {len(sh.fields) - MAX_FIELDS} more" if len(sh.fields) > MAX_FIELDS else ""
        parts.append(f"fields: {', '.join(sh.fields[:MAX_FIELDS])}{more}")
    personal = sh.personal
    if sh.secret:
        parts.append(f"secret-like fields with values: {', '.join(sh.secret[:5])}")
    if sum(personal.values()) >= 2:
        named = ", ".join(f"{k} ({n})" for k, n in list(personal.items())[:5])
        parts.append(f"personal data fields with values: {named}")
    if sh.sample:
        parts.append(f"first record: {sh.sample}")
    parts.append("values are not stored")
    evidence = "; ".join(parts)
    if sh.secret:
        return ("jsapi.open.secret", "Site API gives out secret-like fields without login", "high", evidence)
    if sum(personal.values()) >= 2:
        return ("jsapi.open.personal", "Site API gives out personal data without login", "medium", evidence)
    return ("jsapi.open.data", "Site API gives out data without login", "info", evidence)


DESCRIPTION = ("The front-end code of the site names this API path, and the API answers a plain GET without login with "
               "JSON data. The scanner sent no credentials, no parameters and no body.")
REMEDIATION = ("Require authentication for the API path or make sure it gives out only public data; close internal and "
               "old API paths on the proxy.")


# ---------------------------------------------------------------- проверка веб-порта
Get = Callable[[str, int], Awaitable[tuple[int | None, dict[str, str], bytes]]]


@dataclass
class PortResult:
    findings: list[dict] = field(default_factory=list)
    checked: int = 0
    auth: int = 0  # ответили 401/403: путь закрыт входом
    found: int = 0
    requests: int = 0
    items: list[dict] = field(default_factory=list)
    complete: bool = True


def _size(headers: dict[str, str], body: bytes) -> str:
    length = headers.get("content-length", "")
    total = f", size {int(length)} bytes" if length.isdigit() and len(length) < 16 else ""
    return f"{len(body)} bytes read{total}"


async def scan_port(get: Get, web_loc: str, cands: list[tuple[str, str]], *, budget_s: float = BUDGET,
                    seed: str | None = None) -> PortResult:
    """GET путей (с базовыми ответами против заглушек). cands - (путь, адрес JS-файла, где он упомянут)."""
    res = PortResult()
    seed = seed or secrets.token_hex(6)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_s

    async def ask(path: str) -> tuple[int | None, dict[str, str], bytes] | None:
        left = deadline - loop.time()
        if left <= 0:
            res.complete = False
            return None
        res.requests += 1
        try:
            return await asyncio.wait_for(get(path, READ), left)
        except TimeoutError:
            res.complete = False
            return None

    def item(path: str, state: str, status: int | None) -> None:
        if len(res.items) < MAX_ITEMS:
            res.items.append({"url": clean(web_loc + path, 300), "state": state, "status": status})

    bases: dict[tuple[str, str, bool], tuple[int | None, dict[str, str], bytes]] = {}
    for path, where in cands:
        key = wayback.baseline_key(path)
        if key not in bases and len(bases) >= MAX_BASELINES:
            key = ("", key[1], key[2])
        if key not in bases:
            got = await ask(wayback.baseline_path(key, seed))
            if got is None:
                break
            bases[key] = got
        got = await ask(path)
        if got is None:
            break
        res.checked += 1
        status, headers, body = got
        if status is None or status == 429:
            res.complete = False  # нет соединения, ответ не HTTP или ограничение частоты: путь не проверен
            item(path, "other", status)
            continue
        if status in (401, 403):
            res.auth += 1
            item(path, "auth", status)
            continue
        if status != 200:
            item(path, "other", status)
            continue
        b_status, _b_headers, b_body = bases[key]
        if b_status == 200 and wayback.similar(body, b_body):
            item(path, "empty", status)  # заглушка на любой адрес
            continue
        length = headers.get("content-length", "")
        cut = len(body) >= READ - 16 * 1024 or (length.isdigit() and len(length) < 16 and int(length) > len(body))
        verdict = judge(headers, body, cut=cut)
        if verdict is None:
            item(path, "empty", status)
            continue
        rule, title, severity, evidence = verdict
        res.found += 1
        res.findings.append(make(SOURCE, rule, title, severity, web_loc + path,
                                 evidence=f"{evidence}; {_size(headers, body)}; the path is in {clean(where, 300)}",
                                 description=DESCRIPTION, remediation=REMEDIATION))
        item(path, "found", status)
    return res


# ---------------------------------------------------------------- этап скана
@dataclass
class WebPort:
    """Веб-порт объекта: адрес находок (web_loc) и пути из его JS-файлов."""
    ip: str
    port: int
    https: bool
    web_loc: str
    paths: Paths


@dataclass
class Stage:
    findings: list[dict] = field(default_factory=list)
    info: dict = field(default_factory=dict)
    ok: bool = False


async def stage(ports: list[WebPort], get_for: Callable[[WebPort], Get], *, deep: bool = False,
                sem: asyncio.Semaphore | None = None, all_ports: bool = True) -> Stage:
    """Проверка путей API на веб-портах: один раз на адрес находок (у сайта с несколькими IP - первый IP). ok - источник
    в coverage: все веб-порты проверены (all_ports) и каждый уложился в бюджет."""
    out = Stage(ok=all_ports, info={"ports": 0, "files": 0, "paths": 0, "candidates": 0, "checked": 0, "auth": 0,
                                    "found": 0, "requests": 0, "items": []})
    by_loc: dict[str, WebPort] = {}
    for wp in ports:
        by_loc.setdefault(wp.web_loc, wp)
    sem = sem or asyncio.Semaphore(4)
    limit = DEEP_MAX_CANDIDATES if deep else MAX_CANDIDATES

    async def one(wp: WebPort) -> PortResult:
        cands = wp.paths.pick(limit)
        if not cands:
            return PortResult()
        async with sem:
            return await scan_port(get_for(wp), wp.web_loc, cands, budget_s=DEEP_BUDGET if deep else BUDGET)

    done = await asyncio.gather(*(one(wp) for wp in by_loc.values()), return_exceptions=True)
    for wp, got in zip(by_loc.values(), done, strict=True):
        out.info["ports"] += 1
        out.info["files"] += wp.paths.files
        out.info["paths"] += len(wp.paths.found)
        out.info["candidates"] += min(len(wp.paths.found), limit)
        if not isinstance(got, PortResult):
            log.warning("jsapi %s:%s: %s", wp.ip, wp.port, got)
            out.ok = False  # сбой проверки порта: пути не проверены
            continue
        out.findings += got.findings
        out.ok = out.ok and got.complete
        for key in ("checked", "auth", "found", "requests"):
            out.info[key] += getattr(got, key)
        out.info["items"] += got.items[:MAX_ITEMS - len(out.info["items"])]
    return out
