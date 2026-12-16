"""Старые адреса сайта из веб-архива (Wayback Machine): внешний скан, источник wayback.

Цель - то, до чего обход по текущим ссылкам не доходит: забытые резервные копии и дампы, конфиги, ключи, логи,
служебные страницы, старые админки и API, которые все еще отвечают.

Запрос к архиву (fetch) - к web.archive.org, не к цели: один запрос CDX API на имя хоста за скан (только сам хост,
без поддоменов: их сканирует админ, добавив объектами), уникальные адреса (collapse=urlkey), статика и ответы 4xx/5xx
отсекаются на стороне архива. В архив уходит только имя хоста. Не больше MAX_ROWS строк и CDX_MAX_BYTES байт, на
все - CDX_BUDGET секунд; до двух повторов с паузой после 429/5xx, таймаута или обрыва. Успешный ответ (только список
адресов) бэкенд хранит 7 дней по имени хоста (Store, /internal/jobs/{id}/wayback): пока он свежий, архив не
спрашивается. Архив не ответил и кэша нет - запасной источник Common Crawl (CDX API последнего индекса, тоже только
имя хоста, те же лимиты); по его списку находки добавляются, но источник не в coverage. Не ответил никто - источник
не в coverage (прошлые находки не закрываются), строка в errors. Откуда список - info.origin (archive, cache,
commoncrawl). Ответ архива - недоверенные данные: адреса проверяются по форме, берутся только адреса того же хоста,
схема и порт сопоставляются с веб-портом.

Отбор кандидатов (pick) - без запросов: дампы баз и архивы резервных копий, .env, ключи, копии конфигов и исходников
(.php.bak и т.п.), метаданные .git/.svn/.hg, логи, служебные страницы (phpinfo, Adminer, phpMyAdmin, server-status,
ELMAH), старые админки и API (обычные админки CMS - wp-admin, administrator, bitrix/admin - нет, их находят панели
nuclei). Статика отбрасывается. На веб-порт не больше MAX_CANDIDATES (глубокий профиль - DEEP_MAX_CANDIDATES),
сначала дампы, ключи и .env, потом резервные копии и конфиги, админки и API - последними и не больше MAX_ENDPOINTS.

Проверка (scan_port) - только стандартный и глубокий профиль: по одному GET на кандидата к своему хосту, схеме и порту
через Guard (fingerprint.http_get_raw), читается только начало ответа (READ байт), архивы целиком не скачиваются.
Ложные срабатывания отсекаются так:
- базовый ответ на случайный несуществующий путь того же вида (тот же каталог первого уровня и расширение): ответ
  кандидата, похожий на него, - заглушка (soft-404), не находка;
- нужен статус 200: редирект (на вход или главную), 401/403/404 - не находка;
- файл не должен быть HTML-страницей, а его содержимое - совпасть с сигнатурой вида: магические байты zip, gzip, 7z,
  rar, bzip2, xz, tar, SQLite, pg_dump; «-- MySQL dump», «PostgreSQL database dump», CREATE TABLE для SQL; строки
  KEY=value для .env; «-----BEGIN ... PRIVATE KEY-----» с телом ключа; <?php в копии исходника; [core] в .git/config;
  строки журнала с датами для логов; <title>phpinfo() и т.п. для служебных страниц. Внутрь gzip и zip заглядываем по
  уже прочитанному началу: SQL внутри - дамп.

Находки (location - адрес на веб-порту, правила wayback.<группа>.<вид>):
- wayback.backup.dump - дамп базы (SQL, SQLite, pg_dump, в том числе внутри gzip/zip): critical;
- wayback.backup.archive - архив резервной копии (zip, tar.gz, 7z...): high, содержимое не видно;
- wayback.secret.env - .env: critical, если есть переменные с паролями и ключами (видны только имена), иначе medium;
- wayback.secret.key - закрытый ключ PEM/PuTTY: critical, контейнер PKCS#12/JKS (под паролем): high;
- wayback.secret.config - копия исходника или конфиг: critical с паролями, high - исходный код, medium - конфиг без
  паролей; .htpasswd - critical;
- wayback.secret.vcs - метаданные .git/.svn/.hg: high (по ним восстанавливают исходники);
- wayback.secret.js-<вид ключа> - ключ в старом JS-файле сайта (поиск webleaks.find_secrets), уровень вида ключа;
- wayback.debug.log - лог: medium; wayback.debug.<страница> - phpinfo, Adminer, phpMyAdmin, server-status и т.п.:
  medium (nginx stub_status - low);
- wayback.endpoint.admin - старая страница входа в админку, на которую сайт не ссылается: low;
- wayback.endpoint.api - старый API отвечает JSON: info.
Значения секретов в результат не попадают: только вид, имена переменных, размер и адрес.

Подача найденного другим этапам: старые JS-файлы того же хоста (до MAX_JS на порт) читаются и проверяются поиском
секретов webleaks; адреса с параметрами (до MAX_PARAMS на порт), которые отвечают 200, при включенных активных проверках
идут в DAST.
"""

import asyncio
import difflib
import json
import logging
import re
import secrets
import time
import zlib
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote, urlsplit

import httpx

from kaskan_scanner import crawl, webleaks
from kaskan_scanner.findings import make
from kaskan_scanner.text import clean

log = logging.getLogger("kaskan.scanner.wayback")

SOURCE = "wayback"
CDX_URL = "https://web.archive.org/cdx/search/cdx"
CDX_TIMEOUT = 90.0  # на соединение и паузу между порциями: запрос по префиксу архив готовит десятки секунд
CDX_BUDGET = 200.0  # на весь запрос с повторами и запасным источником (идет фоном, пока сканируются порты)
CDX_RETRY_PAUSES = (5.0, 15.0)  # паузы перед повторами: не больше двух повторов
CDX_MAX_BYTES = 4 * 1024 * 1024  # строка ~100 байт: 15000 строк - около 1.5 МБ
MAX_ROWS = 5000
DEEP_MAX_ROWS = 15000
# статика и адреса, которых уже тогда не было, отсекаются на стороне архива
CDX_FILTERS = ("!mimetype:(image|font|video|audio)/.*", "!mimetype:text/css", "!statuscode:[45]..")
# Common Crawl - запасной источник, если web.archive.org не ответил и кэша нет: CDX API последнего индекса
CC_INFO_URL = "https://index.commoncrawl.org/collinfo.json"
CC_BASE = "https://index.commoncrawl.org/"
CC_ID = re.compile(r"^CC-MAIN-\d{4}-\d{2}$")
CC_INFO_MAX = 1024 * 1024
CC_RESERVE = 50.0  # секунд из CDX_BUDGET, которые архив оставляет Common Crawl
CC_FILTERS = ("!mime:(image|font|video|audio)/.*", "!mime:text/css", "!status:[45]..")
CACHE_TIMEOUT = 30.0  # на чтение или запись кэша в бэкенде
CACHE_TTL = timedelta(days=7)  # свежий кэш - вместо запроса к архиву (бэкенд тоже не отдает старше)


def _retry(status: int) -> bool:
    return status == 429 or 500 <= status <= 599


MAX_CANDIDATES = 30  # кандидатов на веб-порт
DEEP_MAX_CANDIDATES = 80
MAX_ENDPOINTS = 8  # из них старых админок и API
DEEP_MAX_ENDPOINTS = 20
MAX_JS = 10  # старых JS-файлов на порт для поиска секретов
DEEP_MAX_JS = 30
MAX_PARAMS = 10  # адресов с параметрами на порт для DAST
DEEP_MAX_PARAMS = 30
MAX_BASELINES = 12  # базовых ответов на порт
READ = 16 * 1024  # байт ответа кандидата вместе с заголовками
JS_READ = 512 * 1024
PARAM_READ = 4 * 1024
BUDGET = 60.0  # секунд на веб-порт
DEEP_BUDGET = 150.0
MAX_ITEMS = 40  # живых адресов в сводке
MAX_PATH = 500

# ---------------------------------------------------------------- архив


@dataclass(frozen=True)
class Row:
    """Адрес из архива: port None - порт по умолчанию своей схемы (80 у http, 443 у https)."""
    since: str  # первая запись в архиве, ГГГГММДД
    scheme: str
    port: int | None
    path: str
    query: str


@dataclass
class Archive:
    rows: list[Row] | None = None  # None - ни архив, ни запасной источник не ответили
    total: int = 0  # строк в ответе источника (с чужими хостами)
    truncated: bool = False  # строк столько, сколько запрошено, или ответ больше лимита
    error: str = ""
    seconds: float = 0.0
    origin: str = ""  # откуда список: archive (web.archive.org), cache (прошлый ответ архива), commoncrawl
    cached_at: str = ""  # cache: когда архив ответил (ISO 8601)
    archive_error: str = ""  # commoncrawl: почему не архив
    index: str = ""  # commoncrawl: индекс CC-MAIN-ГГГГ-НН


_SAFE = re.compile(r"^/[!-~]*$")
# мусор из архива: обрывки ссылок из текста и JS (кавычки, скобки, запятая в конце), двойной слеш, «;» - адрес
# с такими знаками кандидатом не берем, запрос по нему - лишний
_JUNK = re.compile(r"[\"'<>`{}|;]|//|[,.)\]:]$")


def _safe(path: str) -> bool:
    """Путь годится для строки запроса: печатный ASCII без пробелов, без обратных слешей и выхода из каталога."""
    if len(path) > MAX_PATH or not _SAFE.match(path) or "\\" in path:
        return False
    plain = unquote(path).replace("\\", "/")
    return ("/../" not in plain + "/" and "/./" not in plain + "/" and plain.isprintable()
            and not _JUNK.search(plain))


def _query_ok(query: str) -> bool:
    return len(query) <= MAX_PATH and bool(_SAFE.match("/" + query))


def _rows(records: Iterable[tuple[str, str, str]], host: str) -> list[Row]:
    """(timestamp, адрес, статус) -> адреса этого хоста без повторов."""
    rows: dict[tuple[str, int | None, str, str], Row] = {}
    for ts, original, status in records:
        if not (ts.isdigit() and len(ts) >= 8) or status[:1] in ("4", "5"):
            continue
        try:
            u = urlsplit(original)
            port = u.port
        except ValueError:
            continue
        name = (u.hostname or "").lower().rstrip(".")
        if u.scheme not in ("http", "https") or name != host:
            continue
        eff = port or (443 if u.scheme == "https" else 80)
        default = (u.scheme, eff) in (("http", 80), ("https", 443))
        path = u.path or "/"
        query = u.query if _query_ok(u.query) else ""
        if not _safe(path):
            continue
        key = (u.scheme, None if default else eff, path, query)
        if key not in rows:
            rows[key] = Row(ts[:8], u.scheme, None if default else eff, path, query)
    return list(rows.values())


def parse(body: bytes, host: str) -> tuple[list[Row], int]:
    """Строки CDX «timestamp original mimetype statuscode» -> адреса этого хоста (без повторов) и число строк."""
    records = []
    for line in body.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) == 4:
            records.append((parts[0], parts[1], parts[3]))
    return _rows(records, host), len(records)


def parse_cc(body: bytes, host: str) -> tuple[list[Row], int]:
    """Строки JSON Common Crawl {"timestamp", "url", "mime", "status"} -> адреса этого хоста и число строк."""
    records = []
    for line in body.decode("utf-8", "replace").splitlines():
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(item, dict):
            continue
        got = (item.get("timestamp"), item.get("url"), item.get("status", ""))
        if all(isinstance(x, str) for x in got):
            records.append(got)
    return _rows(records, host), len(records)


# ---------------------------------------------------------------- кэш списка в бэкенде


@dataclass(frozen=True)
class Store:
    """Кэш списка адресов в бэкенде (main.py, /internal/jobs/{id}/wayback): хост берет бэкенд из задачи.
    load(job_id) -> запись (fetched_at, max_rows, total, truncated, rows) или None; save(job_id, запись)."""
    load: Callable[[int], Awaitable[dict | None]]
    save: Callable[[int, dict], Awaitable[bool]]


_store: Store | None = None


def install_store(store: Store | None) -> None:
    global _store
    _store = store


def rows_to_cache(rows: Sequence[Row]) -> list[list]:
    return [[r.since, r.scheme, r.port, r.path, r.query] for r in rows]


def rows_from_cache(raw: object) -> list[Row] | None:
    """Строки кэша -> адреса; что-то не так - None (кэш не берется)."""
    if not isinstance(raw, list):
        return None
    out = []
    for item in raw:
        if not isinstance(item, list) or len(item) != 5:
            return None
        since, scheme, port, path, query = item
        if not (isinstance(since, str) and len(since) == 8 and since.isdigit()) or scheme not in ("http", "https"):
            return None
        if port is not None and (type(port) is not int or not 0 < port < 65536):
            return None
        if not (isinstance(path, str) and _safe(path) and isinstance(query, str) and _query_ok(query)):
            return None
        out.append(Row(since, scheme, port, path, query))
    return out


async def _cached(job_id: int | None, max_rows: int) -> Archive | None:
    """Свежий список из кэша, которого хватает этому профилю, или None."""
    if _store is None or job_id is None:
        return None
    try:
        async with asyncio.timeout(CACHE_TIMEOUT):
            data = await _store.load(job_id)
    except Exception as exc:  # noqa: BLE001 - кэш не должен ронять скан: тогда спрашиваем архив
        log.warning("wayback cache load: %s", type(exc).__name__)
        return None
    if not isinstance(data, dict):
        return None
    try:
        fetched = datetime.fromisoformat(str(data.get("fetched_at")))
    except ValueError:
        return None
    # часы бэкенда и сканера могут немного расходиться
    if fetched.tzinfo is None or not -timedelta(hours=1) <= datetime.now(UTC) - fetched < CACHE_TTL:
        return None
    rows, cached_max, total = rows_from_cache(data.get("rows")), data.get("max_rows"), data.get("total")
    truncated = data.get("truncated") is True
    if rows is None or type(cached_max) is not int or type(total) is not int:
        return None
    if truncated and cached_max < max_rows:
        return None  # список обрезан по меньшему лимиту (стандартный профиль), глубокому его мало
    return Archive(rows=rows, total=total, truncated=truncated, origin="cache",
                   cached_at=fetched.astimezone(UTC).isoformat(timespec="seconds"))


async def _save(job_id: int | None, out: Archive, max_rows: int) -> None:
    if _store is None or job_id is None or out.rows is None:
        return
    data = {"max_rows": max_rows, "total": out.total, "truncated": out.truncated, "rows": rows_to_cache(out.rows)}
    try:
        async with asyncio.timeout(CACHE_TIMEOUT):
            await _store.save(job_id, data)
    except Exception as exc:  # noqa: BLE001 - не записали - следующий скан спросит архив
        log.warning("wayback cache save: %s", type(exc).__name__)


# ---------------------------------------------------------------- запрос к архиву


async def _get(client: httpx.AsyncClient, url: str, params: list[tuple[str, str]],
               limit: int) -> tuple[int, bytes, bool]:
    """(статус, тело, обрезан ли ответ по limit)."""
    async with client.stream("GET", url, params=params, headers={"User-Agent": "Kaskan"}) as r:
        if r.status_code != 200:
            return r.status_code, b"", False
        body = bytearray()
        async for chunk in r.aiter_bytes():
            body += chunk
            if len(body) > limit:
                # лишнее - на последней неполной строке
                return 200, bytes(body[:limit]).rsplit(b"\n", 1)[0], True
        return 200, bytes(body), False


async def _cdx(client: httpx.AsyncClient, url: str, params: list[tuple[str, str]], deadline: float, limit: int,
               label: str, ok: tuple[int, ...] = (200,)) -> tuple[int, bytes, bool] | str:
    """Ответ со статусом из ok (статус, тело, обрезан ли) или текст ошибки. Повторы - после 429/5xx, таймаута и
    сбоя соединения, не больше len(CDX_RETRY_PAUSES), с паузами и только пока не вышел срок deadline (loop.time)."""
    loop = asyncio.get_running_loop()
    error = f"{label} time limit"
    for n, pause in enumerate((0.0, *CDX_RETRY_PAUSES)):
        if n:
            if loop.time() + pause >= deadline:
                break  # на повтор времени не осталось
            await asyncio.sleep(pause)
        try:
            async with asyncio.timeout_at(deadline):
                status, body, cut = await _get(client, url, params, limit)
        except TimeoutError:
            return f"{label} time limit"
        except httpx.TransportError as exc:  # таймаут httpx, обрыв, нет соединения - повтор
            error = f"{label} unavailable: {clean(type(exc).__name__, 60)}"
            continue
        except httpx.HTTPError as exc:
            return f"{label} unavailable: {clean(type(exc).__name__, 60)}"
        if status in ok:
            return status, body, cut
        error = f"{label} answered {status}"
        if not _retry(status):
            return error
    return error


def _latest_index(body: bytes) -> str:
    """Последний индекс Common Crawl из collinfo.json (имена CC-MAIN-ГГГГ-НН сравниваются как строки)."""
    try:
        items = json.loads(body)
    except (ValueError, RecursionError):
        return ""
    if not isinstance(items, list):
        return ""
    ids = [i["id"] for i in items if isinstance(i, dict) and isinstance(i.get("id"), str) and CC_ID.match(i["id"])]
    return max(ids, default="")


async def _common_crawl(client: httpx.AsyncClient, host: str, max_rows: int, deadline: float) -> Archive:
    """Адреса хоста из последнего индекса Common Crawl: тот же вид запроса (только имя хоста), те же лимиты.
    Повторы адресов индекс не склеивает (collapse он не знает): их склеивает разбор."""
    out = Archive()
    got = await _cdx(client, CC_INFO_URL, [], deadline, CC_INFO_MAX, "common crawl")
    if isinstance(got, str):
        out.error = got
        return out
    index = "" if got[2] else _latest_index(got[1])
    if not index:
        out.error = "common crawl: no index"
        return out
    params = [("url", f"{host}/"), ("matchType", "prefix"), ("output", "json"), ("fl", "timestamp,url,mime,status"),
              ("limit", str(max_rows)), *(("filter", f) for f in CC_FILTERS)]
    # 404 - в индексе нет ни одного адреса хоста: это ответ, а не сбой
    got = await _cdx(client, f"{CC_BASE}{index}-index", params, deadline, CDX_MAX_BYTES, "common crawl",
                     ok=(200, 404))
    if isinstance(got, str):
        out.error = got
        return out
    status, body, cut = got
    out.rows, out.total = parse_cc(body, host) if status == 200 else ([], 0)
    out.truncated = cut or out.total >= max_rows
    out.origin, out.index = "commoncrawl", index
    return out


async def fetch(host: str, max_rows: int = MAX_ROWS, job_id: int | None = None) -> Archive:
    """Адреса хоста: свежий кэш (job_id - задача, по которой бэкенд отдает кэш ее хоста), иначе web.archive.org с
    повторами, а он не ответил - Common Crawl. Запросы идут к архивам, не к цели; в них только имя хоста. Успешный
    ответ web.archive.org уходит в кэш."""
    host = host.lower().rstrip(".")
    t0 = time.monotonic()
    cached = await _cached(job_id, max_rows)
    if cached is not None:
        cached.seconds = round(time.monotonic() - t0, 1)
        return cached
    params = [("url", f"{host}/"), ("matchType", "prefix"), ("collapse", "urlkey"),
              ("fl", "timestamp,original,mimetype,statuscode"), ("limit", str(max_rows)),
              *(("filter", f) for f in CDX_FILTERS)]
    start = asyncio.get_running_loop().time()
    out = Archive()
    async with httpx.AsyncClient(timeout=CDX_TIMEOUT, follow_redirects=False) as client:
        # архиву - бюджет без запаса на Common Crawl
        got = await _cdx(client, CDX_URL, params, start + max(CDX_BUDGET - CC_RESERVE, CDX_BUDGET / 2),
                         CDX_MAX_BYTES, "archive")
        if isinstance(got, tuple):
            _, body, cut = got
            out.rows, out.total = parse(body, host)
            out.truncated = cut or out.total >= max_rows
            out.origin = "archive"
        else:
            cc = await _common_crawl(client, host, max_rows, start + CDX_BUDGET)
            if cc.rows is not None:
                out = cc
                out.archive_error = got
            else:
                out.error = f"{got}; {cc.error}"
    out.seconds = round(time.monotonic() - t0, 1)
    if out.origin == "archive":
        await _save(job_id, out, max_rows)
    return out


# ---------------------------------------------------------------- отбор кандидатов


@dataclass(frozen=True)
class Candidate:
    path: str
    kind: str  # dump, archive, env, key, config, vcs, log, service, admin, api
    name: str = ""  # служебная страница: phpinfo, adminer...; у прочих - пусто
    since: str = ""


PRIORITY = {"dump": 0, "key": 0, "env": 0, "archive": 1, "config": 1, "vcs": 1, "log": 2, "service": 2,
            "admin": 3, "api": 3}
_ARCHIVE = r"(?:zip|tar|tar\.gz|tgz|gz|7z|rar|bz2|tar\.bz2|tbz2?|xz|tar\.xz|txz)"
DUMP_NAME = re.compile(rf"\.(?:sql|sql\.{_ARCHIVE}|dump|mysql|pgsql|psql|sqlite3?|db|db\.{_ARCHIVE})$")
ARCHIVE_NAME = re.compile(rf"\.{_ARCHIVE}$")
BACKUP_WORD = re.compile(r"backup|bak|dump|db|database|export|site|www|htdocs|public_html|html|old|full|archive|"
                         r"data|sql|copy|files|web")
COPY_EXT = re.compile(r"(?:\.(?:bak|backup|old|orig|original|save|sav|swp|tmp|copy|dist|\d)|~)$")
SOURCE_NAME = re.compile(r"\.(?:php\d?|phtml|inc|asp|aspx|jsp|py|rb|pl|cgi|config|conf|cnf|ini|env|ya?ml|json|xml|"
                         r"properties|toml)$|^(?:config|settings|configuration|database|db|local|wp-config|"
                         r"parameters|secrets|credentials)\b")
KEY_FILES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
KEY_NAME = re.compile(r"\.(?:pem|key|p12|pfx|jks|keystore|ppk)$")
CONFIG_FILES = {".htpasswd", ".npmrc", ".pgpass", ".my.cnf", ".netrc", ".git-credentials", "docker-compose.yml",
                "docker-compose.yaml", "appsettings.json", "parameters.yml", "database.yml", "secrets.yml",
                "credentials.json", "config.json", "settings.json", "web.config", "sftp-config.json"}
CONFIG_NAME = re.compile(r"\.(?:ini|ya?ml|conf|cfg|cnf|toml|properties)$")
STATIC_DIR = re.compile(r"/(?:static|assets|dist|build|media|images?|img|css|js|fonts?|themes?|skins?|wp-content|"
                        r"wp-includes|node_modules|bower_components|vendor|uploads?)/")
VCS = re.compile(r"^(.*?/\.(?:git|svn|hg))/(.+)$")
VCS_FILES = {"config", "HEAD", "index", "ORIG_HEAD", "FETCH_HEAD", "packed-refs", "logs/HEAD", "entries", "wc.db",
             "hgrc", "requires"}
LOG_NAME = re.compile(r"(?:\.log(?:\.\d{1,3})?|^error_log|^access_log)$")
SERVICE_NAMES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"^(?:php_?info|info|pi|phpversion|test_?info)\.php\d?$"), "phpinfo"),
    (re.compile(r"^adminer[\w.-]*\.php$"), "adminer"),
    (re.compile(r"^php-?my-?admin[\w.-]*$"), "phpmyadmin"),
    (re.compile(r"^server-status$"), "server-status"),
    (re.compile(r"^server-info$"), "server-info"),
    (re.compile(r"^elmah\.axd$"), "elmah"),
    (re.compile(r"^trace\.axd$"), "trace"),
]
ADMIN_SEG = re.compile(r"^admin[\w-]*(?:\.(?:php\d?|aspx?|jsp|html?|cgi))?$")
API_SEG = re.compile(r"^(?:api|v[1-3])$")
# обычные админки CMS и REST WordPress: их находят шаблоны панелей nuclei и проверки 1С-Битрикс
CMS_ADMIN = re.compile(r"/(?:wp-admin|wp-json|administrator|bitrix/admin)(?:/|$)|/xmlrpc\.php$")
STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|bmp|tiff?|avif|css|less|scss|woff2?|ttf|otf|eot|mp[34]|m4[av]|"
                    r"webm|ogg|wav|flac|avi|mov|wmv|flv|swf|pdf|docx?|xlsx?|pptx?|odt|rtf|map)$")
JS_NAME = re.compile(r"\.m?js$")
JS_LIBRARY = re.compile(r"jquery|bootstrap|wp-includes|wp-content/plugins|/vendor/|node_modules|polyfill|modernizr|"
                        r"recaptcha|gtag|analytics|swiper|slick|fancybox|lightbox|owl\.carousel|select2|moment|lodash")
_ID_SEG = re.compile(r"^(?:\d+|[0-9a-f]{8,}|[0-9a-f-]{36})$")


def classify(path: str) -> Candidate | None:
    """Вид адреса по пути (без запросов). Путь кандидата - этот же путь, у служебного каталога - сам каталог."""
    low = unquote(path).lower()
    if CMS_ADMIN.search(low):
        return None
    if m := VCS.match(path):
        rest = m.group(2).rstrip("/")
        return Candidate(f"{m.group(1)}/{rest}", "vcs") if rest in VCS_FILES else None
    segs = low.split("/")
    name = segs[-1]
    if name:
        if DUMP_NAME.search(name) and name != "thumbs.db":
            return Candidate(path, "dump")
        if name in KEY_FILES or KEY_NAME.search(name):
            return Candidate(path, "key")
        if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
            return Candidate(path, "env")
        if ARCHIVE_NAME.search(name):
            stem = ARCHIVE_NAME.sub("", name)
            return Candidate(path, "archive") if BACKUP_WORD.search(stem) or len(segs) == 2 else None
        if LOG_NAME.search(name):
            return Candidate(path, "log")
        if m := COPY_EXT.search(name):
            base = COPY_EXT.sub("", name)
            if SOURCE_NAME.search(base):
                return Candidate(path, "config")
            if m.group(0)[1:].isdigit():
                return None  # «.1» у не-исходника - номер версии (httpd_3.0), а не копия
            return Candidate(path, "archive") if BACKUP_WORD.search(base) or len(segs) == 2 else None
        if name in CONFIG_FILES or (CONFIG_NAME.search(name) and not STATIC_DIR.search(low)):
            return Candidate(path, "config")
    for n, seg in enumerate(segs[1:], 1):
        for rx, label in SERVICE_NAMES:
            if rx.match(seg):
                # каталог (phpMyAdmin) - сам каталог, страница - как есть
                tail = "/" if label == "phpmyadmin" else ""
                return Candidate("/".join(path.split("/")[:n + 1]) + tail, "service", label)
    if STATIC.search(low) or JS_NAME.search(low):
        return None
    for n, seg in enumerate(segs[1:], 1):
        if ADMIN_SEG.match(seg):
            prefix = "/".join(path.split("/")[:n + 1])
            return Candidate(prefix if "." in seg else prefix + "/", "admin")
        if API_SEG.match(seg) and n < len(segs) - 1 and segs[-1]:
            return Candidate(path, "api")
    return None


def _endpoint_key(path: str) -> str:
    return "/".join("{id}" if _ID_SEG.match(s) else s for s in path.lower().split("/"))


# Адреса из архива, в отличие от ссылок сайта, бывают вызовами действий (/api/lights/turn_off, /cron/run): такие
# старые эндпоинты и адреса с параметрами не запрашиваем вовсе - панель ничего не меняет на объекте
ACTION = re.compile(r"(?:^|[/_.=&?-])(?:turn[-_]?(?:on|off)|start|stop|restart|kill|exec(?:ute)?|run|send|create|"
                    r"update|set|add|insert|write|save|upload|import|cancel|approve|confirm|pay|transfer|"
                    r"unsubscribe|subscribe|activate|deactivate|install|flush|clear|wipe|toggle|trigger|sync|"
                    r"cron|edit|move|copy|rename|post|submit|order|checkout)(?:$|[/_.=&?-])", re.I)


def pick(rows: list[Row], on_port: Callable[[Row], bool], *, limit: int = MAX_CANDIDATES,
         max_endpoints: int = MAX_ENDPOINTS,
         linked: set[str] | frozenset[str] = frozenset()) -> tuple[list[Candidate], int]:
    """Кандидаты веб-порта: интересные адреса без повторов, важные первыми. Возвращает (выбранные, всего интересных).
    linked - пути, на которые ссылается сайт сейчас (страницы обхода): старые админки и API среди них не нужны."""
    found: dict[str, Candidate] = {}
    endpoints: set[str] = set()
    for row in rows:
        if not on_port(row) or crawl.SKIP.search(row.path):
            continue
        c = classify(row.path)
        if c is None or c.path in found:
            continue
        if c.kind in ("admin", "api"):
            if ACTION.search(c.path):
                continue
            key = _endpoint_key(c.path)
            if c.path in linked or c.path.rstrip("/") in linked or key in endpoints:
                continue
            endpoints.add(key)
        found[c.path] = Candidate(c.path, c.kind, c.name, row.since)
    ordered = sorted(found.values(), key=lambda c: (PRIORITY[c.kind], c.path))
    out: list[Candidate] = []
    n_end = 0
    for c in ordered:
        if len(out) >= limit:
            break
        if c.kind in ("admin", "api"):
            if n_end >= max_endpoints:
                continue
            n_end += 1
        out.append(c)
    return out, len(ordered)


def scripts(rows: list[Row], on_port: Callable[[Row], bool], *, limit: int = MAX_JS,
            known: set[str] | frozenset[str] = frozenset()) -> list[str]:
    """Старые свои JS-файлы порта (без библиотек и тех, что уже скачал обход сайта)."""
    out: list[str] = []
    for row in rows:
        low = row.path.lower()
        if (on_port(row) and JS_NAME.search(low) and not JS_LIBRARY.search(low) and row.path not in known
                and row.path not in out):
            out.append(row.path)
    return sorted(out)[:limit]


def params(rows: list[Row], on_port: Callable[[Row], bool], *, limit: int = MAX_PARAMS) -> list[str]:
    """Адреса с параметрами для DAST: путь?запрос, один на эндпоинт (путь и имена параметров), без статики и ссылок,
    которые могут что-то изменить (crawl.SKIP)."""
    out: dict[tuple, str] = {}
    for row in rows:
        if not on_port(row) or not row.query or STATIC.search(row.path.lower()) or JS_NAME.search(row.path.lower()):
            continue
        url = f"{row.path}?{row.query}"
        if crawl.SKIP.search(url) or ACTION.search(url) or CMS_ADMIN.search(row.path.lower()):
            continue
        out.setdefault(crawl.endpoint_key("http://h" + url), url)
    return sorted(out.values())[:limit]


# ---------------------------------------------------------------- сигнатуры содержимого

MAGIC: list[tuple[bytes, int, str]] = [
    (b"PK\x03\x04", 0, "zip"), (b"PK\x05\x06", 0, "zip"), (b"\x1f\x8b", 0, "gzip"), (b"7z\xbc\xaf\x27\x1c", 0, "7z"),
    (b"Rar!\x1a\x07", 0, "rar"), (b"BZh", 0, "bzip2"), (b"\xfd7zXZ\x00", 0, "xz"), (b"ustar", 257, "tar"),
]
SQLITE = b"SQLite format 3\x00"
PGDMP = b"PGDMP"
SQL_MARKS = re.compile(r"-- (?:MySQL|MariaDB) dump|PostgreSQL database dump|-- phpMyAdmin SQL Dump|-- Adminer [\d.]+ "
                       r"(?:MySQL|PostgreSQL)|^\s*(?:CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS|LOCK TABLES) |"
                       r"^COPY [\w.\"]+ \(.*\) FROM stdin;", re.M | re.I)
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]{0,63})\s*=\s*(.*)$")
SECRET_NAME = re.compile(r"(?i)pass|pwd|secret|token|key|dsn|database_url|credential|auth|private|salt")
PLACEHOLDER = re.compile(r"(?i)^(?:|null|none|false|true|\"\"|''|changeme|change_me|secret|password|example|xxx+|\*+|"
                         r"your[_-].*|<.*>|\$\{.*\}|\{\{.*\}\}|todo|tbd)$")
PEM_KEY = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----\s+"
                     r"(?:[A-Za-z-]+: ?\S*\s+)*[A-Za-z0-9+/]{40}")
PPK = re.compile(r"^PuTTY-User-Key-File-\d: ")
CREDS = re.compile(r"(?im)(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|token|private[_-]?key|auth[_-]?key)\w*[\"']?"
                   r"\s*(?:=>|=|:|,)\s*(?:[\"']([^\"'\n]{1,200})[\"']|([^\s\"',;)#]{1,200}))")
NOT_VALUE = ("$", "%", "getenv", "env(", "process.env", "os.environ", "<", "{{", "${")
PHP_SOURCE = re.compile(r"<\?php|<\?=|<%@|<%\s|<jsp:")
HTPASSWD = re.compile(r"^[^:\s]{1,64}:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$|[A-Za-z0-9./]{13}$)")
INI_SECTION = re.compile(r"^\s*\[[^\]\n]{1,80}\]\s*$", re.M)
KV_LINE = re.compile(r"^\s*[\"']?[A-Za-z_][\w.-]{0,63}[\"']?\s*(?:=|:\s|:$)", re.M)
SERVER_CONF = re.compile(r"<VirtualHost|<configuration|<Directory|^\s*server\s*\{|^\s*listen\s+\d+|<connectionStrings",
                         re.M | re.I)
LOG_LINE = re.compile(r"^\[?\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}|^\[\d{2}/\w{3}/\d{4}:\d{2}:\d{2}|"
                      r"^\[\w{3} \w{3} \d{1,2} \d{2}:\d{2}|^\d{1,3}(?:\.\d{1,3}){3} \S+ \S+ \[|"
                      r"PHP (?:Fatal error|Warning|Notice|Parse error|Deprecated)|^\w{3} +\d{1,2} \d{2}:\d{2}:\d{2} |"
                      r"^\s*#\d+ /\S+\(\d+\)|^Stack trace:", re.M)
VCS_SIGNS: list[tuple[re.Pattern, re.Pattern]] = [
    (re.compile(r"\.git/config$"), re.compile(r"^\s*\[core\]", re.M)),
    (re.compile(r"\.git/(?:HEAD|ORIG_HEAD|FETCH_HEAD)$"), re.compile(r"^(?:ref: refs/|[0-9a-f]{40}\b)")),
    (re.compile(r"\.git/index$"), re.compile(r"^DIRC")),
    (re.compile(r"\.git/logs/HEAD$"), re.compile(r"^[0-9a-f]{40} [0-9a-f]{40} ", re.M)),
    (re.compile(r"\.git/packed-refs$"), re.compile(r"^(?:# pack-refs|[0-9a-f]{40} refs/)", re.M)),
    (re.compile(r"\.svn/entries$"), re.compile(r"^(?:\d{1,2}\s*$|<\?xml[^>]*>\s*<wc-entries)")),
    (re.compile(r"\.svn/wc\.db$"), re.compile(r"^SQLite format 3")),
    (re.compile(r"\.hg/(?:hgrc|requires)$"), re.compile(r"^\s*\[(?:paths|ui)\]|^(?:revlogv1|store|fncache|dotencode)$",
                                                         re.M)),
]
SERVICE_SIGNS: dict[str, list[tuple[re.Pattern, str, str]]] = {
    "phpinfo": [(re.compile(r"<title>phpinfo\(\)</title>|<h1 class=\"p\">PHP Version", re.I), "phpinfo()", "medium")],
    "adminer": [(re.compile(r"<title>[^<]{0,80}Adminer|name=[\"']auth\[driver\]", re.I), "Adminer", "medium")],
    "phpmyadmin": [(re.compile(r"name=[\"']pma_username|<title>phpMyAdmin|phpmyadmin\.css", re.I), "phpMyAdmin",
                    "medium")],
    "server-status": [(re.compile(r"Apache Server Status for"), "Apache server-status", "medium"),
                      (re.compile(r"^Active connections: \d+", re.M), "nginx stub_status", "low")],
    "server-info": [(re.compile(r"Apache Server Information"), "Apache server-info", "medium")],
    "elmah": [(re.compile(r"Error Log for .{0,200}ELMAH|ELMAH.{0,200}Error Log for", re.S | re.I), "ELMAH error log",
               "medium")],
    "trace": [(re.compile(r"<title>\s*(?:Application )?Trace\b|Application Trace", re.I), "ASP.NET trace.axd",
               "medium")],
}
ADMIN_PAGE = re.compile(r"<input[^>]+type=[\"']?password|<title>[^<]{0,120}(?:admin|administr|login|sign in|вход|"
                        r"панел|управлен)", re.I)
JSON_ERROR = re.compile(r"\"(?:error|errors|message|detail|status)\"\s*:", re.I)
_TITLE = re.compile(r"<title[^>]*>([^<]{0,200})", re.I)


def _text(body: bytes) -> str:
    return body.decode("utf-8", "replace")


def _is_html(headers: dict[str, str], body: bytes) -> bool:
    head = body.lstrip()[:64].lower()
    return "html" in headers.get("content-type", "").lower() or head.startswith((b"<!doctype html", b"<html"))


def magic(body: bytes) -> str:
    for sig, at, fmt in MAGIC:
        if body[at:at + len(sig)] == sig:
            return fmt
    return ""


def peek(body: bytes, fmt: str) -> tuple[bytes, str]:
    """Начало первого файла архива по уже прочитанным байтам: (данные, имя в zip). Не вышло - (b"", имя)."""
    try:
        if fmt == "gzip":
            return zlib.decompressobj(31).decompress(body, 8192), ""
        if fmt == "zip" and body[:4] == b"PK\x03\x04" and len(body) >= 30:
            method = int.from_bytes(body[8:10], "little")
            nlen, xlen = int.from_bytes(body[26:28], "little"), int.from_bytes(body[28:30], "little")
            name = clean(body[30:30 + nlen].decode("utf-8", "replace"), 120)
            data = body[30 + nlen + xlen:]
            if method == 0:
                return data[:8192], name
            if method == 8:
                return zlib.decompressobj(-15).decompress(data, 8192), name
            return b"", name
    except zlib.error:
        pass
    return b"", ""


def sql_dump(body: bytes) -> str:
    """Какой это дамп базы ("" - не дамп)."""
    if body.startswith(SQLITE):
        return "SQLite database"
    if body.startswith(PGDMP):
        return "pg_dump custom format"
    m = SQL_MARKS.search(_text(body[:READ]))
    return clean(m.group(0).strip(), 60) if m else ""


def similar(a: bytes, b: bytes) -> bool:
    """Ответ похож на базовый (заглушка на любой адрес): совпадает или почти совпадает начало и размер."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if not la or not lb or min(la, lb) / max(la, lb) < 0.8:
        return False
    return difflib.SequenceMatcher(None, a[:2048], b[:2048], autojunk=False).ratio() >= 0.85


def _size(headers: dict[str, str], body: bytes) -> str:
    length = headers.get("content-length", "")
    total = f", size {int(length)} bytes" if length.isdigit() and len(length) < 16 else ""
    return f"{len(body)} bytes read{total}"


def _since(c: Candidate) -> str:
    s = c.since
    return f"; in the archive since {s[:4]}-{s[4:6]}-{s[6:8]}" if len(s) == 8 else ""


def creds(text: str) -> bool:
    """Есть ли в конфиге или исходнике пароль, ключ или токен со значением (не заглушка и не ссылка на переменную)."""
    for m in CREDS.finditer(text[:READ]):
        value = (m.group(1) or m.group(2) or "").strip()
        if len(value) >= 3 and not PLACEHOLDER.match(value) and not value.lower().startswith(NOT_VALUE):
            return True
    return False


def _env_names(text: str) -> tuple[int, list[str]] | None:
    """(переменных, имена похожих на секреты с непустым значением) или None - это не .env."""
    lines = [x for x in text.splitlines()[:200] if x.strip() and not x.lstrip().startswith("#")]
    found = [m for x in lines if (m := ENV_LINE.match(x))]
    if len(found) < 2 or len(found) < 0.6 * len(lines):
        return None
    names = []
    for m in found:
        value = m.group(2).strip().strip("\"'")
        if SECRET_NAME.search(m.group(1)) and not PLACEHOLDER.match(value) and m.group(1) not in names:
            names.append(clean(m.group(1), 40))
    return len(found), names


def json_answer(headers: dict[str, str], body: bytes) -> bool:
    """Ответ API похож на данные: JSON (по типу или началу тела), не HTML-страница, не пустой ({} или []) и не короткая
    ошибка ({"error": ...}). Тем же судит jsapi.py о путях API из JS-файлов сайта."""
    if _is_html(headers, body):
        return False
    text = _text(body)
    start = text.lstrip()[:1]
    is_json = "json" in headers.get("content-type", "").lower() or start in ("{", "[")
    return is_json and len(text.strip()) > 2 and not (len(text) < 300 and JSON_ERROR.search(text[:200]))


Verdict = tuple[str, str, str, str]  # правило, название, уровень, улика


def judge(c: Candidate, headers: dict[str, str], body: bytes) -> Verdict | None:
    """Находка по содержимому ответа 200 (статус и сходство с заглушкой проверены раньше)."""
    html = _is_html(headers, body)
    size = _size(headers, body)
    text = _text(body)
    if c.kind in ("dump", "archive"):
        if html:
            return None
        if dump := sql_dump(body):
            return ("wayback.backup.dump", "Database dump from the web archive is still available", "critical",
                    f"{dump}; {size}")
        fmt = magic(body)
        if not fmt:
            return None
        inner, first = peek(body, fmt)
        where = f", first file {first}" if first else ""
        if inner and (dump := sql_dump(inner)):
            return ("wayback.backup.dump", "Database dump from the web archive is still available", "critical",
                    f"{fmt} archive with {dump}{where}; {size}")
        return ("wayback.backup.archive", "Backup archive from the web archive is still available", "high",
                f"{fmt} archive{where}; {size}")
    if c.kind == "env":
        if html or not (env := _env_names(text)):
            return None
        n, names = env
        if names:
            return ("wayback.secret.env", "Environment file (.env) from the web archive is still available", "critical",
                    f"{n} variables, secret-like with values: {', '.join(names[:5])}"
                    f"{' and more' if len(names) > 5 else ''}; values are not stored; {size}")
        return ("wayback.secret.env", "Environment file (.env) from the web archive is still available", "medium",
                f"{n} variables, no secret-like values; {size}")
    if c.kind == "key":
        if html:
            return None
        if m := PEM_KEY.search(text):
            return ("wayback.secret.key", "Private key from the web archive is still available", "critical",
                    f"PEM {m.group(1).lower()}; the key is not stored; {size}")
        if PPK.match(text):
            return ("wayback.secret.key", "Private key from the web archive is still available", "critical",
                    f"PuTTY private key; the key is not stored; {size}")
        low = c.path.lower()
        if body[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce") or (
                re.search(r"\.(?:p12|pfx)$", low) and body[:1] == b"\x30" and body[1:2] in (b"\x80", b"\x82", b"\x83")):
            kind = "Java keystore" if body[:1] != b"\x30" else "PKCS#12 container"
            return ("wayback.secret.key", "Key container from the web archive is still available", "high",
                    f"{kind} (password-protected by format); {size}")
        return None
    if c.kind == "config":
        if html:
            return None
        title = "Configuration or source file from the web archive is still available"
        name = unquote(c.path.rsplit("/", 1)[-1]).lower()
        lines = [x for x in text.splitlines()[:200] if x.strip()]
        if name == ".htpasswd":
            if lines and all(HTPASSWD.match(x) for x in lines):
                return ("wayback.secret.config", title, "critical", f"{len(lines)} password hashes; {size}")
            return None
        has = creds(text)
        if PHP_SOURCE.search(text):
            return ("wayback.secret.config", title, "critical" if has else "high",
                    f"server-side source code{', with passwords or keys' if has else ''}; {size}")
        kv = len(KV_LINE.findall(text))
        structured = SERVER_CONF.search(text) or (INI_SECTION.search(text) and kv >= 2) or kv >= 3
        if not structured or text.lstrip()[:1] == "<" and not SERVER_CONF.search(text):
            return None
        return ("wayback.secret.config", title, "high" if has else "medium",
                f"configuration{', with passwords or keys' if has else ''}; {size}")
    if c.kind == "vcs":
        if html:
            return None
        for path_rx, sign in VCS_SIGNS:
            if path_rx.search(c.path) and sign.search(text[:READ]):
                return ("wayback.secret.vcs", "Version control metadata from the web archive is still available",
                        "high", f"{c.path.rsplit('/.', 1)[-1].split('/', 1)[0]} metadata; {size}")
        return None
    if c.kind == "log":
        n = len(LOG_LINE.findall(text))
        if html or n < 2:
            return None
        return ("wayback.debug.log", "Log file from the web archive is still available", "medium",
                f"{n} log lines in the first {len(body)} bytes; contents are not stored; {size}")
    if c.kind == "service":
        for rx, label, severity in SERVICE_SIGNS.get(c.name, []):
            if rx.search(text):
                return (f"wayback.debug.{c.name}", f"{label} page from the web archive is still available", severity,
                        f"{label}; {size}")
        return None
    if c.kind == "admin":
        if not html or not ADMIN_PAGE.search(text):
            return None
        m = _TITLE.search(text)
        title = f"title: {clean(m.group(1), 80)}; " if m and clean(m.group(1), 80) else ""
        return ("wayback.endpoint.admin", "Old admin page from the web archive still answers", "low",
                f"{title}login form{'' if 'password' in text.lower() else ' or admin title'}; not linked from the site "
                f"now; {size}")
    if c.kind == "api":
        if not json_answer(headers, body):
            return None
        return ("wayback.endpoint.api", "Old API endpoint from the web archive still answers", "info",
                f"JSON answer; not linked from the site now; {size}")
    return None


DESCRIPTION = {
    "backup": "The web archive (Wayback Machine) remembers this address, and the file is still served: anyone can find "
              "it in the archive and download it.",
    "secret": "The web archive (Wayback Machine) remembers this address, and the file with settings, keys or source "
              "code is still served.",
    "debug": "The web archive (Wayback Machine) remembers this address, and the log or service page still answers.",
    "endpoint": "The web archive (Wayback Machine) remembers this address: the site does not link to it any more, "
                "but it still answers.",
}
REMEDIATION = {
    "backup": "Remove backups and dumps from the web root, keep them outside the site, and change the passwords and "
              "keys that were in them.",
    "secret": "Remove the file from the web root or deny it in the web server, and change the passwords and keys from "
              "it: they are public.",
    "debug": "Remove the log or service page from the site or allow it only from the admin network.",
    "endpoint": "Remove the old admin page or API, or allow it only from the admin network.",
}


# ---------------------------------------------------------------- проверка веб-порта

Get = Callable[[str, int], Awaitable[tuple[int | None, dict[str, str], bytes]]]


@dataclass
class PortResult:
    findings: list[dict] = field(default_factory=list)
    checked: int = 0
    live: int = 0
    requests: int = 0
    js: int = 0
    params: list[str] = field(default_factory=list)  # живые адреса с параметрами (путь?запрос) для DAST
    items: list[dict] = field(default_factory=list)
    complete: bool = True


def baseline_key(path: str) -> tuple[str, str, bool]:
    """(каталог первого уровня, расширение, каталог ли) - вид адреса для базового ответа."""
    segs = path.split("/")
    top = segs[1] if len(segs) > 2 else ""
    name = segs[-1]
    if not name:
        return top, "", True
    if name.startswith("."):
        return top, ".", False
    ext = name[name.find("."):] if "." in name else ""
    return top, ext[:20], False


def baseline_path(key: tuple[str, str, bool], seed: str) -> str:
    top, ext, is_dir = key
    prefix = f"/{top}" if top else ""
    if is_dir:
        return f"{prefix}/kaskan-{seed}/"
    if ext == ".":
        return f"{prefix}/.kaskan-{seed}"
    return f"{prefix}/kaskan-{seed}{ext}"


async def scan_port(get: Get, web_loc: str, cands: Sequence[Candidate], js: Sequence[str] = (),
                    urls: Sequence[str] = (), *,
                    budget_s: float = BUDGET, seed: str | None = None) -> PortResult:
    """GET кандидатов порта (с базовыми ответами), старых JS-файлов (поиск секретов) и адресов с параметрами (DAST)."""
    res = PortResult()
    seed = seed or secrets.token_hex(6)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_s

    async def ask(path: str, limit: int = READ) -> tuple[int | None, dict[str, str], bytes] | None:
        left = deadline - loop.time()
        if left <= 0:
            res.complete = False
            return None
        res.requests += 1
        try:
            return await asyncio.wait_for(get(path, limit), left)
        except TimeoutError:
            res.complete = False
            return None

    def item(path: str, kind: str, state: str, status: int | None) -> None:
        if len(res.items) < MAX_ITEMS:
            res.items.append({"url": clean(web_loc + path, 300), "kind": kind, "state": state, "status": status})

    bases: dict[tuple[str, str, bool], tuple[int | None, dict[str, str], bytes]] = {}
    for c in cands:
        key = baseline_key(c.path)
        if key not in bases and len(bases) >= MAX_BASELINES:
            key = ("", key[1], key[2])  # базовых ответов на порт не больше MAX_BASELINES: дальше - от корня
        if key not in bases:
            got = await ask(baseline_path(key, seed))
            if got is None:
                break
            bases[key] = got
        got = await ask(c.path)
        if got is None:
            break
        res.checked += 1
        status, headers, body = got
        if status is None:
            res.complete = False  # нет соединения или ответ не HTTP: адрес не проверен
            continue
        if status != 200:
            continue
        b_status, _b_headers, b_body = bases[key]
        if b_status == 200 and similar(body, b_body):
            continue  # заглушка на любой адрес (soft-404)
        res.live += 1
        verdict = judge(c, headers, body)
        if verdict is None:
            item(c.path, c.kind, "live", status)
            continue
        rule, title, severity, evidence = verdict
        group = rule.split(".")[1]
        res.findings.append(make(SOURCE, rule, title, severity, web_loc + c.path, evidence=evidence + _since(c),
                                 description=DESCRIPTION[group], remediation=REMEDIATION[group]))
        item(c.path, c.kind, "found", status)
    leaks = webleaks.Leaks()
    for path in js if res.complete else ():
        got = await ask(path, JS_READ)
        if got is None:
            break
        status, headers, body = got
        if status != 200 or _is_html(headers, body) or not body:
            continue
        res.js += 1
        leaks.add_secrets(_text(body), web_loc + path)
    for kind, (sec, places) in leaks.secrets.items():
        res.findings.append(make(
            SOURCE, f"wayback.secret.js-{kind}", f"{sec.title} in an old JavaScript file from the web archive",
            sec.severity, web_loc, evidence="; ".join(places),
            description=f"{sec.title} is in an old JavaScript file of the site: the web archive remembers the file, "
                        "and the site still serves it.",
            remediation="Revoke the key at its provider and issue a new one, then remove the old file from the site."))
    for url in urls if res.complete else ():
        got = await ask(url, PARAM_READ)
        if got is None:
            break
        if got[0] == 200:
            res.params.append(url)
    return res


# ---------------------------------------------------------------- этап скана


@dataclass
class WebPort:
    """Веб-порт объекта для проверки адресов архива."""
    ip: str
    port: int
    https: bool
    linked: set[str] = field(default_factory=set)  # страницы, на которые сайт ссылается сейчас (обход)
    known_js: set[str] = field(default_factory=set)  # JS-файлы, которые обход уже проверил
    dast: bool = False  # адреса с параметрами нужны активным проверкам


@dataclass
class Stage:
    findings: list[dict] = field(default_factory=list)
    info: dict = field(default_factory=dict)
    ok: bool = False
    params: dict[tuple[str, int, bool], list[str]] = field(default_factory=dict)  # живые адреса с параметрами


async def stage(archive: Archive, hostname: str, ports: list[WebPort], get_for: Callable[[WebPort], Get], *,
                deep: bool = False, sem: asyncio.Semaphore | None = None, all_ports: bool = True) -> Stage:
    """Проверка адресов архива на веб-портах. Адрес один на всех IP: на (порт, схему) - первый адрес. Адреса архива
    без порта (80 у http, 443 у https) - на HTTPS-порт 443, если он есть, иначе на 80. ok - источник в coverage:
    список из веб-архива (ответ или кэш), все веб-порты проверены (all_ports) и каждый уложился в бюджет. Список
    Common Crawl беднее архивного: по нему находки добавляются, но прошлые не закрываются (не в coverage)."""
    out = Stage(info={"host": hostname, "origin": archive.origin, "archived": len(archive.rows or []),
                      "rows": archive.total, "truncated": archive.truncated, "seconds": archive.seconds,
                      "candidates": 0, "checked": 0, "live": 0, "js": 0, "params": 0, "requests": 0, "items": []})
    if archive.cached_at:
        out.info["cached_at"] = archive.cached_at
    if archive.archive_error:
        out.info["archive_error"] = archive.archive_error
    if archive.index:
        out.info["index"] = archive.index
    if archive.rows is None:
        out.info["error"] = archive.error
        return out
    out.ok = all_ports and archive.origin != "commoncrawl"
    by_port: dict[tuple[int, bool], WebPort] = {}
    for wp in ports:
        by_port.setdefault((wp.port, wp.https), wp)
    default = 443 if (443, True) in by_port else 80 if (80, False) in by_port else None
    rows = archive.rows
    sem = sem or asyncio.Semaphore(4)

    async def one(wp: WebPort) -> tuple[int, PortResult] | None:
        def on_port(row: Row) -> bool:
            return row.port == wp.port if row.port is not None else wp.port == default

        cands, total = pick(rows, on_port, limit=DEEP_MAX_CANDIDATES if deep else MAX_CANDIDATES,
                            max_endpoints=DEEP_MAX_ENDPOINTS if deep else MAX_ENDPOINTS, linked=wp.linked)
        js = scripts(rows, on_port, limit=DEEP_MAX_JS if deep else MAX_JS, known=wp.known_js)
        urls = params(rows, on_port, limit=DEEP_MAX_PARAMS if deep else MAX_PARAMS) if wp.dast else []
        if not (cands or js or urls):
            return total, PortResult()
        web_loc = f"{'https' if wp.https else 'http'}://{hostname}:{wp.port}"
        async with sem:
            return total, await scan_port(get_for(wp), web_loc, cands, js, urls,
                                          budget_s=DEEP_BUDGET if deep else BUDGET)

    done = await asyncio.gather(*(one(wp) for wp in by_port.values()), return_exceptions=True)
    for wp, got in zip(by_port.values(), done, strict=True):
        if not isinstance(got, tuple):
            log.warning("wayback %s:%s: %s", wp.ip, wp.port, got)
            out.ok = False  # сбой проверки порта: адреса не проверены
            continue
        total, res = got
        out.findings += res.findings
        out.ok = out.ok and res.complete
        out.info["candidates"] += total
        for key in ("checked", "live", "js", "requests"):
            out.info[key] += getattr(res, key)
        out.info["params"] += len(res.params)
        out.info["items"] += res.items[:MAX_ITEMS - len(out.info["items"])]
        if res.params:
            out.params[(wp.ip, wp.port, wp.https)] = res.params
    return out


# ---------------------------------------------------------------- дубли


def _where(loc: str) -> tuple[str, int, str, str]:
    """(схема, порт, путь без завершающего /, хост) адреса находки."""
    try:
        u = urlsplit(loc)
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return "", 0, "", ""
    return u.scheme, port, (u.path or "/").rstrip("/") or "/", (u.hostname or "").lower()


OWN_CHECKS = ("bitrix", "onec", "apidocs", "storage", "edge", "jsapi")
NUCLEI_SOURCES = ("nuclei", "nuclei_expose", "nuclei_panels")


def drop_dups(found: list[dict], hostname: str | None, ips: set[str] | frozenset[str] = frozenset()) -> None:
    """Один адрес - одна находка. Свои проверки модулей (1С-Битрикс, apidocs...) точнее: такая же находка архива
    уходит. Шаблон nuclei на том же адресе (схема, порт, путь) - вторая задача о том же, уходит он (как в apidocs и
    storage). Ключ из старого JS того же вида, что уже нашел обход сайта на этом порту, - тоже уходит."""
    own_hosts = {h.lower() for h in [hostname, *ips] if h}

    def key(f: dict) -> tuple[str, int, str] | None:
        scheme, port, path, host = _where(f.get("location", ""))
        return (scheme, port, path) if scheme and host in own_hosts else None

    others = {k for f in found if f.get("source") in OWN_CHECKS and (k := key(f))}
    crawl_secrets = {(k[0], k[1], f["rule_id"].removeprefix("web.secret.")) for f in found
                     if f.get("source") == webleaks.SOURCE and f["rule_id"].startswith("web.secret.") and (k := key(f))}
    keep = []
    for f in found:
        if f.get("source") != SOURCE:
            keep.append(f)
            continue
        k = key(f)
        if f["rule_id"].startswith("wayback.secret.js-"):
            if k and (k[0], k[1], f["rule_id"].removeprefix("wayback.secret.js-")) in crawl_secrets:
                continue
        elif k in others:
            continue
        keep.append(f)
    ours = {k for f in keep if f.get("source") == SOURCE and not f["rule_id"].startswith("wayback.secret.js-")
            and (k := key(f))}
    found[:] = [f for f in keep if not (f.get("source") in NUCLEI_SOURCES and key(f) in ours)]
