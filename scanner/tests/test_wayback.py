"""Старые адреса из веб-архива (wayback.py): запрос CDX к архиву (только имя хоста, лимиты, повторы после 429/5xx,
таймаута и обрыва, ошибки), кэш списка в бэкенде (свежий, протухший, битый), запасной Common Crawl, разбор ответа,
отбор кандидатов без запросов, проверка содержимого и заглушек (soft-404), бюджет, coverage, подача старых JS в поиск
секретов и адресов с параметрами в DAST, дубли nuclei и своих проверок. Сеть не используется: архивы и бэкенд -
httpx.MockTransport, сайт - подставной GET или локальный сервер на 127.0.0.1. Данные синтетические, ключи
собираются из частей."""

import asyncio
import gzip
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from kaskan_scanner import external, fingerprint, wayback
from kaskan_scanner import main as scanner_main
from kaskan_scanner.guard import Guard

HOST = "www.example.invalid"
LOC = f"https://{HOST}:443"
REAL_CLIENT = httpx.AsyncClient
HTML = {"content-type": "text/html; charset=utf-8"}
TEXT = {"content-type": "text/plain"}
BIN = {"content-type": "application/octet-stream"}
AWS = "AK" + "IA" + "Q3EGRZ7TNB5WLKP4"
PEM = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow" + "Ab3+" * 12 + "\n-----END RSA PRIVATE KEY-----\n"
DUMP = b"-- MySQL dump 10.13  Distrib 8.0.36\n--\n-- Host: localhost\nCREATE TABLE `users` (\n  `id` int\n);\n"
NOT_FOUND = (404, HTML, b"<html><body>Not found</body></html>")
SPA = b"<!doctype html><html><head><title>Shop</title></head><body><div id=app></div></body></html>"


def cdx(*lines: str) -> bytes:
    return ("\n".join(lines) + "\n").encode()


def mock_archive(monkeypatch, handler) -> list[httpx.Request]:
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    monkeypatch.setattr(wayback.httpx, "AsyncClient",
                        lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(wrapped), **kw))
    monkeypatch.setattr(wayback, "CDX_RETRY_PAUSES", (0.0, 0.0))
    return seen


# ---------------------------------------------------------------- архив
ROWS = cdx(
    "20190301000000 http://www.example.invalid:80/ text/html 200",
    "20190302000000 http://example.invalid:80/backup.sql text/plain 200",  # другой хост (архив склеивает www)
    "20190303000000 https://www.example.invalid/backup.sql application/octet-stream 200",
    "20190304000000 http://www.example.invalid:8080/old.sql text/plain 200",
    "20190305000000 http://WWW.Example.Invalid./.env text/plain 200",
    "20190306000000 https://www.example.invalid/gone.zip text/html 404",
    "20190307000000 https://www.example.invalid/a%20b/../../etc/passwd text/html 200",
    "20190308000000 https://www.example.invalid/search?q=1&page=2 text/html 200",
    "garbage line",
    "20190309000000 ftp://www.example.invalid/x.sql text/plain 200",
    "20190310000000 https://attacker.invalid/www.example.invalid/x.sql text/plain 200",
)


def test_parse_drops_junk_paths():
    """Обрывки ссылок из текста и JS в архиве (кавычки, скобки, «//», «;») кандидатами не становятся."""
    body = "\n".join(f"20200101000000 https://www.example.invalid{p} text/html 200" for p in (
        "/',", "/)", "/api/x%22,", "/anything//api/v4/list", "/api/list;.json", "/a<b>", "/ok/backup.sql",
    )).encode()
    rows, total = wayback.parse(body, HOST)
    assert total == 7 and [r.path for r in rows] == ["/ok/backup.sql"]


def test_parse_keeps_own_host_and_ports():
    rows, total = wayback.parse(ROWS, HOST)
    assert total == 10  # строка без 4 полей не считается
    got = {(r.scheme, r.port, r.path, r.query, r.since) for r in rows}
    assert got == {
        ("http", None, "/", "", "20190301"),
        ("https", None, "/backup.sql", "", "20190303"),
        ("http", 8080, "/old.sql", "", "20190304"),
        ("http", None, "/.env", "", "20190305"),
        ("https", None, "/search", "q=1&page=2", "20190308"),
    }


async def test_fetch_one_request_only_hostname(monkeypatch):
    seen = mock_archive(monkeypatch, lambda r: httpx.Response(200, content=ROWS))
    got = await wayback.fetch("WWW.example.invalid.")
    assert len(seen) == 1 and got.rows is not None and not got.error and got.total == 10
    assert got.origin == "archive" and not got.archive_error
    url = seen[0].url
    assert url.host == "web.archive.org" and url.path == "/cdx/search/cdx"
    params = dict(url.params.multi_items())
    # только сам хост: префикс адреса, без matchType=domain (поддомены не берем)
    assert params["url"] == "www.example.invalid/" and params["matchType"] == "prefix"
    assert params["collapse"] == "urlkey" and params["limit"] == str(wayback.MAX_ROWS)
    assert url.params.get_list("filter") == list(wayback.CDX_FILTERS)
    # в архив уходит только имя хоста: ни адресов, ни путей объекта
    assert "192.0.2" not in str(url) and seen[0].method == "GET"


def archive_hits(seen: list[httpx.Request]) -> int:
    return sum(r.url.host == "web.archive.org" for r in seen)


async def test_fetch_retries_then_succeeds(monkeypatch):
    """429 и 5xx, таймаут и обрыв - до двух повторов с паузой."""
    answers = iter([httpx.Response(503), httpx.Response(429), httpx.Response(200, content=ROWS)])
    seen = mock_archive(monkeypatch, lambda r: next(answers))
    got = await wayback.fetch(HOST)
    assert len(seen) == 3 and got.rows and got.origin == "archive"

    calls = []

    def flaky(request):
        calls.append(request)
        if len(calls) < 3:
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(200, content=ROWS)

    mock_archive(monkeypatch, flaky)
    got = await wayback.fetch(HOST)
    assert len(calls) == 3 and got.rows and got.origin == "archive"


async def test_fetch_retry_limits(monkeypatch):
    # 5xx все три раза: на третьей попытке архив оставлен, дальше - запасной источник
    seen = mock_archive(monkeypatch, lambda r: httpx.Response(503 if r.url.host == "web.archive.org" else 500))
    got = await wayback.fetch(HOST)
    assert archive_hits(seen) == 3 and got.rows is None
    assert got.error.startswith("archive answered 503; common crawl answered 500")

    # не 429 и не 5xx - без повтора
    seen = mock_archive(monkeypatch, lambda r: httpx.Response(403, content=b"Blocked"))
    got = await wayback.fetch(HOST)
    assert archive_hits(seen) == 1 and got.rows is None and got.error.startswith("archive answered 403;")

    def broken(request):
        raise httpx.ConnectError("no route")

    seen = mock_archive(monkeypatch, broken)
    got = await wayback.fetch(HOST)
    assert archive_hits(seen) == 3 and got.rows is None
    assert got.error == "archive unavailable: ConnectError; common crawl unavailable: ConnectError"


async def test_fetch_retry_fits_budget(monkeypatch):
    """Пауза перед повтором не выходит за бюджет архива: повтора нет, сразу запасной источник."""
    seen = mock_archive(monkeypatch, lambda r: httpx.Response(503))
    monkeypatch.setattr(wayback, "CDX_RETRY_PAUSES", (5.0, 15.0))
    monkeypatch.setattr(wayback, "CDX_BUDGET", 2.0)
    monkeypatch.setattr(wayback, "CC_RESERVE", 1.0)
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    got = await wayback.fetch(HOST)
    assert loop.time() - t0 < 1.5 and archive_hits(seen) == 1 and got.rows is None


async def test_fetch_time_limit(monkeypatch):
    async def slow(request):
        await asyncio.sleep(5)
        return httpx.Response(200, content=ROWS)

    monkeypatch.setattr(wayback.httpx, "AsyncClient",
                        lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(slow), **kw))
    monkeypatch.setattr(wayback, "CDX_BUDGET", 0.4)
    monkeypatch.setattr(wayback, "CC_RESERVE", 0.2)
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    got = await wayback.fetch(HOST)
    # весь запрос с запасным источником укладывается в CDX_BUDGET
    assert got.rows is None and got.error == "archive time limit; common crawl time limit"
    assert loop.time() - t0 < 1.0


async def test_fetch_size_and_row_limits(monkeypatch):
    many = cdx(*(f"20200101000000 https://www.example.invalid/f{i}.sql text/plain 200" for i in range(400)))
    monkeypatch.setattr(wayback, "CDX_MAX_BYTES", 5000)
    mock_archive(monkeypatch, lambda r: httpx.Response(200, content=many))
    got = await wayback.fetch(HOST)
    # ответ больше лимита: берутся целые строки до лимита, проход отмечен как обрезанный
    assert got.rows is not None and 0 < len(got.rows) < 400 and got.truncated
    assert all(r.path.endswith(".sql") for r in got.rows)

    monkeypatch.setattr(wayback, "CDX_MAX_BYTES", 4 * 1024 * 1024)
    mock_archive(monkeypatch, lambda r: httpx.Response(200, content=many))
    got = await wayback.fetch(HOST, max_rows=400)
    assert len(got.rows) == 400 and got.truncated


# ---------------------------------------------------------------- запасной источник: Common Crawl
CC_INFO = json.dumps([
    {"id": "CC-MAIN-2026-43", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-43-index"},
    # адрес API из ответа не берется: только имя индекса нужного вида
    {"id": "CC-MAIN-2026-47", "cdx-api": "https://attacker.invalid/steal"},
    {"id": "CC-MAIN-2099-01/../x"}, "junk",
]).encode()
CC_ROWS = b"\n".join(json.dumps(x).encode() for x in (
    {"timestamp": "20261106154953", "url": "https://www.example.invalid/backup.sql", "mime": "text/plain",
     "status": "200"},
    {"timestamp": "20261107154953", "url": "https://www.example.invalid/backup.sql", "mime": "text/plain",
     "status": "200"},  # повтор того же адреса: индекс collapse не знает
    {"timestamp": "20261106160855", "url": "http://www.example.invalid:8080/.env", "mime": "text/plain",
     "status": "200"},
    {"timestamp": "20261106160855", "url": "https://other.example.invalid/x.sql", "mime": "text/plain",
     "status": "200"},
    {"timestamp": "20261106160855", "url": "https://www.example.invalid/gone.zip", "mime": "text/html",
     "status": "404"},
)) + b"\nnot json\n[1]\n"


def common_crawl(archive_status: int = 503, cc: httpx.Response | None = None, info: bytes = CC_INFO):
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.host == "web.archive.org":
            return httpx.Response(archive_status)
        assert request.url.host == "index.commoncrawl.org"
        if request.url.path == "/collinfo.json":
            return httpx.Response(200, content=info)
        return cc if cc is not None else httpx.Response(200, content=CC_ROWS)
    return handle


async def test_fallback_common_crawl(monkeypatch):
    seen = mock_archive(monkeypatch, common_crawl())
    got = await wayback.fetch("WWW.example.invalid.", max_rows=wayback.DEEP_MAX_ROWS)
    assert got.origin == "commoncrawl" and got.archive_error == "archive answered 503" and not got.error
    assert got.index == "CC-MAIN-2026-47" and got.total == 5 and not got.truncated
    assert {(r.scheme, r.port, r.path, r.since) for r in got.rows} == {
        ("https", None, "/backup.sql", "20261106"), ("http", 8080, "/.env", "20261106")}
    query = seen[-1].url
    assert (query.host, query.path) == ("index.commoncrawl.org", "/CC-MAIN-2026-47-index")
    params = dict(query.params.multi_items())
    assert params["url"] == "www.example.invalid/" and params["matchType"] == "prefix"
    assert params["output"] == "json" and params["limit"] == str(wayback.DEEP_MAX_ROWS)
    assert query.params.get_list("filter") == list(wayback.CC_FILTERS)
    # и туда уходит только имя хоста
    assert all("192.0.2" not in str(r.url) and r.method == "GET" for r in seen)
    assert archive_hits(seen) == 3 and len(seen) == 5


async def test_fallback_common_crawl_answers(monkeypatch):
    # 404 - в индексе нет адресов хоста: ответ, список пуст
    mock_archive(monkeypatch, common_crawl(cc=httpx.Response(404, content=b'{"message": "No Captures found"}')))
    got = await wayback.fetch(HOST)
    assert got.rows == [] and got.origin == "commoncrawl" and not got.error

    # нет индекса нужного вида - сбой источника
    mock_archive(monkeypatch, common_crawl(info=b'[{"id": "bad"}]'))
    got = await wayback.fetch(HOST)
    assert got.rows is None and got.error == "archive answered 503; common crawl: no index"

    # Common Crawl тоже с повторами
    answers = iter([httpx.Response(502), httpx.Response(200, content=CC_ROWS)])
    base = common_crawl()
    mock_archive(monkeypatch, lambda r: next(answers) if r.url.path.endswith("-index") else base(r))
    got = await wayback.fetch(HOST)
    assert got.origin == "commoncrawl" and len(got.rows) == 2


# ---------------------------------------------------------------- кэш списка в бэкенде
class FakeStore:
    def __init__(self, data: dict | None = None, fail: bool = False):
        self.data, self.fail = data, fail
        self.loaded: list[int] = []
        self.saved: list[tuple[int, dict]] = []

    async def load(self, job_id):
        self.loaded.append(job_id)
        if self.fail:
            raise httpx.ConnectError("backend down")
        return self.data

    async def save(self, job_id, data):
        self.saved.append((job_id, data))
        return True


def cached(days: float = 1, **kw) -> dict:
    at = datetime.now(UTC) - timedelta(days=days)
    return {"fetched_at": at.isoformat(), "max_rows": wayback.MAX_ROWS, "total": 2, "truncated": False,
            "rows": [["20190303", "https", None, "/backup.sql", ""], ["20190304", "http", 8080, "/old.sql", "a=1"]],
            **kw}


def use_store(monkeypatch, store: FakeStore) -> FakeStore:
    monkeypatch.setattr(wayback, "_store", wayback.Store(store.load, store.save))
    return store


def no_network(request):
    raise AssertionError(f"unexpected request to {request.url.host}")


async def test_cache_fresh_skips_archive(monkeypatch):
    store = use_store(monkeypatch, FakeStore(cached(days=6.9)))
    seen = mock_archive(monkeypatch, no_network)
    got = await wayback.fetch(HOST, job_id=7)
    assert not seen and store.loaded == [7] and not store.saved
    assert got.origin == "cache" and got.cached_at and not got.error and got.total == 2
    assert got.rows == [wayback.Row("20190303", "https", None, "/backup.sql", ""),
                        wayback.Row("20190304", "http", 8080, "/old.sql", "a=1")]
    # кэш без задачи не спрашивается
    mock_archive(monkeypatch, lambda r: httpx.Response(200, content=ROWS))
    got = await wayback.fetch(HOST)
    assert got.origin == "archive" and store.loaded == [7] and not store.saved


@pytest.mark.parametrize("data", [
    cached(days=7.1),  # протух
    cached(days=-2),  # из будущего
    cached(truncated=True),  # обрезан по лимиту стандартного профиля, а нужен глубокий
    cached(rows=[["20190303", "https", None, "/a/../../etc/passwd", ""]]),  # строка не той формы
    cached(rows=[["20190303", "ftp", None, "/x.sql", ""]]),
    cached(rows=[["2019", "https", None, "/x.sql", ""]]),
    cached(rows=[["20190303", "https", 70000, "/x.sql", ""]]),
    cached(rows="nope"),
    {**cached(), "fetched_at": "yesterday"},
    {**cached(), "fetched_at": "2026-12-01T00:00:00"},  # без пояса
    None,
])
async def test_cache_stale_or_bad_asks_archive(monkeypatch, data):
    store = use_store(monkeypatch, FakeStore(data))
    seen = mock_archive(monkeypatch, lambda r: httpx.Response(200, content=ROWS))
    got = await wayback.fetch(HOST, max_rows=wayback.DEEP_MAX_ROWS, job_id=7)
    assert len(seen) == 1 and got.origin == "archive"
    # новый ответ архива - в кэш: только список адресов
    assert len(store.saved) == 1
    job_id, saved = store.saved[0]
    assert job_id == 7 and saved["max_rows"] == wayback.DEEP_MAX_ROWS and saved["total"] == 10
    assert saved["truncated"] is False and saved["rows"] == wayback.rows_to_cache(got.rows)
    assert wayback.rows_from_cache(json.loads(json.dumps(saved["rows"]))) == got.rows


async def test_cache_deep_list_serves_standard(monkeypatch):
    use_store(monkeypatch, FakeStore(cached(truncated=True, max_rows=wayback.DEEP_MAX_ROWS)))
    mock_archive(monkeypatch, no_network)
    got = await wayback.fetch(HOST, job_id=7)
    assert got.origin == "cache" and got.truncated


async def test_cache_not_saved_on_failure_or_fallback(monkeypatch):
    store = use_store(monkeypatch, FakeStore())
    mock_archive(monkeypatch, lambda r: httpx.Response(503))
    got = await wayback.fetch(HOST, job_id=7)
    assert got.rows is None and not store.saved
    mock_archive(monkeypatch, common_crawl())
    got = await wayback.fetch(HOST, job_id=7)
    assert got.origin == "commoncrawl" and not store.saved


async def test_cache_backend_down_does_not_break(monkeypatch):
    store = use_store(monkeypatch, FakeStore(fail=True))
    mock_archive(monkeypatch, lambda r: httpx.Response(200, content=ROWS))
    got = await wayback.fetch(HOST, job_id=7)
    assert got.origin == "archive" and got.rows and store.loaded == [7]


async def test_store_talks_to_backend():
    """Сканер передает бэкенду только номер задачи и свое имя: хост бэкенд берет из задачи."""
    seen: list[httpx.Request] = []

    def backend(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(200, json=cached()) if request.url.path.endswith("/7/wayback") else \
                httpx.Response(204)
        return httpx.Response(200, json={"stored": 2})

    async with REAL_CLIENT(transport=httpx.MockTransport(backend), base_url="http://backend") as api:
        store = scanner_main.wayback_store(api, "s1")
        assert (await store.load(7))["total"] == 2
        assert await store.load(8) is None
        assert await store.save(7, {"rows": []})
    assert [(r.method, r.url.path) for r in seen] == [
        ("GET", "/internal/jobs/7/wayback"), ("GET", "/internal/jobs/8/wayback"), ("PUT", "/internal/jobs/7/wayback")]
    assert all(r.headers["x-kaskan-runner"] == "s1" for r in seen)
    assert json.loads(seen[2].content) == {"rows": []}


# ---------------------------------------------------------------- отбор кандидатов
@pytest.mark.parametrize(("path", "kind", "cand"), [
    ("/backup.sql", "dump", "/backup.sql"),
    ("/db/shop.sql.gz", "dump", "/db/shop.sql.gz"),
    ("/old/site-backup.tar.gz", "archive", "/old/site-backup.tar.gz"),
    ("/site.zip", "archive", "/site.zip"),  # архив в корне
    ("/.env", "env", "/.env"),
    ("/.env.production", "env", "/.env.production"),
    ("/wp-config.php.bak", "config", "/wp-config.php.bak"),
    ("/inc/config.php~", "config", "/inc/config.php~"),
    ("/conf/app.yml", "config", "/conf/app.yml"),
    ("/.htpasswd", "config", "/.htpasswd"),
    ("/keys/server.key", "key", "/keys/server.key"),
    ("/id_rsa", "key", "/id_rsa"),
    ("/.git/config", "vcs", "/.git/config"),
    ("/logs/error.log", "log", "/logs/error.log"),
    ("/error_log", "log", "/error_log"),
    ("/debug.log.1", "log", "/debug.log.1"),
    ("/phpinfo.php", "service", "/phpinfo.php"),
    ("/tools/adminer-4.8.1.php", "service", "/tools/adminer-4.8.1.php"),
    ("/phpMyAdmin/index.php", "service", "/phpMyAdmin/"),
    ("/server-status", "service", "/server-status"),
    ("/admin/edit.php", "admin", "/admin/"),
    ("/old/admin.php", "admin", "/old/admin.php"),
    ("/api/v1/orders/17", "api", "/api/v1/orders/17"),
])
def test_classify(path, kind, cand):
    c = wayback.classify(path)
    assert c is not None and (c.kind, c.path) == (kind, cand)


@pytest.mark.parametrize("path", [
    "/", "/about", "/img/logo.png", "/static/app.css", "/fonts/a.woff2", "/media/photo.zip",  # статика и медиа
    "/static/config.yml", "/assets/i18n.yml",  # конфиги в каталогах статики
    "/wp-admin/options.php", "/administrator/index.php", "/bitrix/admin/", "/wp-json/wp/v2/users",  # обычные CMS
    "/.git/objects/ab/cdef", "/api/", "/static/app.js", "/Thumbs.db", "/report.pdf",
    "/httpd_3.0", "/docs/v2.1",  # номер версии, а не копия файла
])
def test_classify_skips_ordinary(path):
    assert wayback.classify(path) is None


def _rows(*paths: str, port: int | None = None) -> list[wayback.Row]:
    return [wayback.Row("20190101", "https", port, p.split("?", 1)[0], p.split("?", 1)[1] if "?" in p else "")
            for p in paths]


def any_port(row: wayback.Row) -> bool:
    return row.port is None


def test_pick_priority_limits_and_ports():
    rows = (_rows(*(f"/api/v2/item{i}" for i in range(15)), "/admin/", "/admin/users.php", "/logs/a.log",
                  "/site.zip", "/.env", "/backup.sql", "/phpinfo.php", "/logout/admin/", "/api/v1/user/delete/5")
            + _rows("/other-port.sql", port=8443))
    cands, total = wayback.pick(rows, any_port, limit=8, max_endpoints=3)
    # сначала дампы и .env, потом архивы, логи и служебные страницы, админки и API - последними и не больше лимита
    assert [c.path for c in cands] == ["/.env", "/backup.sql", "/site.zip", "/logs/a.log", "/phpinfo.php",
                                       "/admin/", "/api/v2/item0", "/api/v2/item1"]
    # одна админка на каталог, ссылки выхода и удаления - мимо, адрес другого порта - мимо
    assert total == 5 + 1 + 15
    assert all(c.since == "20190101" for c in cands)


def test_pick_skips_linked_endpoints_and_id_duplicates():
    rows = _rows("/api/v1/orders/1", "/api/v1/orders/2", "/api/v1/orders/abcdef0123", "/admin/")
    cands, _ = wayback.pick(rows, any_port, linked={"/admin"})
    assert [c.path for c in cands] == ["/api/v1/orders/1"]


def test_action_endpoints_are_never_requested():
    """Старые API и адреса с параметрами, похожие на вызов действия, не берутся ни в проверку, ни в DAST."""
    rows = _rows("/api/services/light/turn_off", "/api/v1/cron/run", "/api/v2/orders/create", "/admin/edit.php",
                 "/api/v1/users/7", "/api/sync?all=1", "/cart?action=add&id=1", "/item?id=5")
    cands, _ = wayback.pick(rows, any_port)
    assert [c.path for c in cands] == ["/admin/", "/api/v1/users/7"]  # у админки - сам каталог
    assert wayback.params(rows, any_port) == ["/item?id=5"]


def test_scripts_and_params():
    rows = _rows("/static/app.3f2a.js", "/js/jquery-1.8.min.js", "/static/old.js", "/wp-includes/js/x.js",
                 "/search?q=1", "/search?q=2", "/search?q=1&page=3", "/logout?next=/", "/img/a.png?v=2",
                 "/item?id=5&action=delete", "/static/app.3f2a.js")
    assert wayback.scripts(rows, any_port, known={"/static/old.js"}) == ["/static/app.3f2a.js"]
    assert wayback.params(rows, any_port) == ["/search?q=1", "/search?q=1&page=3"]


# ---------------------------------------------------------------- содержимое
def cand(path: str) -> wayback.Candidate:
    c = wayback.classify(path)
    assert c is not None
    return c


def gz(data: bytes) -> bytes:
    return gzip.compress(data)


def zipped(name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return buf.getvalue()


def test_judge_backups_and_dumps():
    rule, _t, sev, ev = wayback.judge(cand("/backup.sql"), TEXT, DUMP)
    assert (rule, sev) == ("wayback.backup.dump", "critical") and "MySQL dump" in ev
    rule, _t, sev, ev = wayback.judge(cand("/db/shop.sql.gz"), BIN, gz(DUMP)[:4000])
    assert (rule, sev) == ("wayback.backup.dump", "critical") and ev.startswith("gzip archive with")
    rule, _t, sev, ev = wayback.judge(cand("/site.zip"), BIN, zipped("dump/site.sql", DUMP))
    assert (rule, sev) == ("wayback.backup.dump", "critical") and "first file dump/site.sql" in ev
    rule, _t, sev, ev = wayback.judge(cand("/site.zip"), BIN, zipped("index.php", b"<?php echo 1;"))
    assert (rule, sev) == ("wayback.backup.archive", "high") and ev.startswith("zip archive, first file index.php")
    assert wayback.judge(cand("/old/site-backup.tar.gz"), BIN, b"7z\xbc\xaf\x27\x1c" + b"\x00" * 30)[0] == \
        "wayback.backup.archive"
    # страница блога о mysqldump, HTML-заглушка и файл без сигнатуры - не находки
    assert wayback.judge(cand("/backup.sql"), HTML, b"<html><pre>" + DUMP + b"</pre></html>") is None
    assert wayback.judge(cand("/site.zip"), TEXT, b"not an archive") is None
    assert wayback.judge(cand("/site.zip"), BIN, b"<!DOCTYPE html><html>PK\x03\x04</html>") is None


def test_judge_env_names_only():
    body = (b"# app\nAPP_ENV=production\nDB_HOST=db1.example.invalid\nDB_PASSWORD=Tr0ub4dor3x\n"
            b"export AWS_SECRET_ACCESS_KEY='" + AWS.encode() + b"'\nMAIL_PASSWORD=\n")
    rule, _t, sev, ev = wayback.judge(cand("/.env"), TEXT, body)
    assert (rule, sev) == ("wayback.secret.env", "critical")
    assert "DB_PASSWORD, AWS_SECRET_ACCESS_KEY" in ev and "MAIL_PASSWORD" not in ev
    assert "Tr0ub4dor3x" not in ev and AWS not in ev
    rule, _t, sev, ev = wayback.judge(cand("/.env.production"), TEXT,
                                      b"APP_NAME=shop\nDB_PASSWORD=changeme\nAPI_KEY=<your key>\n")
    assert (rule, sev) == ("wayback.secret.env", "medium")
    assert wayback.judge(cand("/.env"), TEXT, b"Hello world\nThis is a page\nKEY=1\n") is None
    assert wayback.judge(cand("/.env"), HTML, body) is None


def test_judge_keys_configs_vcs_logs():
    rule, _t, sev, ev = wayback.judge(cand("/id_rsa"), TEXT, PEM.encode())
    assert (rule, sev) == ("wayback.secret.key", "critical") and "MIIEow" not in ev
    assert wayback.judge(cand("/keys/server.key"), TEXT, b"-----BEGIN CERTIFICATE-----\nMIIB") is None
    assert wayback.judge(cand("/keys/client.p12"), BIN, b"\x30\x82\x0a\x10" + b"\x00" * 40)[2] == "high"

    php = b"<?php\ndefine('DB_NAME', 'shop');\ndefine('DB_PASSWORD', 'Tr0ub4dor3x');\n"
    rule, _t, sev, ev = wayback.judge(cand("/wp-config.php.bak"), TEXT, php)
    assert (rule, sev) == ("wayback.secret.config", "critical") and "Tr0ub4dor3x" not in ev
    php_env = b"<?php\n$password = getenv('DB_PASSWORD');\n$x = 1;\n"
    assert wayback.judge(cand("/inc/config.php~"), TEXT, php_env)[2] == "high"
    yml = b"server:\n  port: 8080\nlogging:\n  level: info\ncache: redis\n"
    assert wayback.judge(cand("/conf/app.yml"), TEXT, yml)[2] == "medium"
    yml_pw = yml + b"database:\n  password: s3cr3tValue\n"
    assert wayback.judge(cand("/conf/app.yml"), TEXT, yml_pw)[2] == "high"
    assert wayback.judge(cand("/conf/app.yml"), TEXT, b"<rss><channel>news</channel></rss>") is None
    assert wayback.judge(cand("/.htpasswd"), TEXT, b"admin:$apr1$abc$defghijklmnop\n")[2] == "critical"
    assert wayback.judge(cand("/.htpasswd"), TEXT, b"Forbidden\n") is None

    assert wayback.judge(cand("/.git/config"), TEXT, b"[core]\n\trepositoryformatversion = 0\n")[0] == \
        "wayback.secret.vcs"
    assert wayback.judge(cand("/.git/config"), TEXT, b"Not found") is None

    log = (b"[2019-03-01 10:00:01] production.ERROR: SQLSTATE[HY000]\n#0 /var/www/app/x.php(12): q()\n"
           b"[2019-03-01 10:00:02] production.INFO: ok\n")
    rule, _t, sev, ev = wayback.judge(cand("/logs/error.log"), TEXT, log)
    assert (rule, sev) == ("wayback.debug.log", "medium") and "SQLSTATE" not in ev
    assert wayback.judge(cand("/logs/error.log"), TEXT, b"empty") is None


def test_judge_service_pages_and_endpoints():
    info = b"<html><head><title>phpinfo()</title></head><body><h1 class=\"p\">PHP Version 7.2.1</h1>"
    assert wayback.judge(cand("/phpinfo.php"), HTML, info)[:3] == (
        "wayback.debug.phpinfo", "phpinfo() page from the web archive is still available", "medium")
    assert wayback.judge(cand("/phpinfo.php"), HTML, SPA) is None
    stub = b"Active connections: 3 \nserver accepts handled requests\n 1 1 1 \n"
    assert wayback.judge(cand("/server-status"), TEXT, stub)[2] == "low"

    login = b"<html><title>Admin panel</title><form><input type=\"password\" name=p></form></html>"
    rule, _t, sev, _ev = wayback.judge(cand("/admin/edit.php"), HTML, login)
    assert (rule, sev) == ("wayback.endpoint.admin", "low")
    assert wayback.judge(cand("/admin/edit.php"), HTML, SPA) is None
    rule, _t, sev, _ev = wayback.judge(cand("/api/v1/orders/17"), {"content-type": "application/json"},
                                       b'{"id": 17, "items": [1, 2]}')
    assert (rule, sev) == ("wayback.endpoint.api", "info")
    assert wayback.judge(cand("/api/v1/orders/17"), {"content-type": "application/json"},
                         b'{"error": "not found"}') is None


# ---------------------------------------------------------------- проверка порта
class Site:
    """Ответы по путям; остальное - fallback (404 или заглушка SPA)."""

    def __init__(self, files: dict, fallback=NOT_FOUND, delay: float = 0):
        self.files, self.fallback, self.delay = files, fallback, delay
        self.asked: list[tuple[str, int]] = []

    async def get(self, path: str, limit: int):
        self.asked.append((path, limit))
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.files.get(path, self.fallback)


async def test_scan_port_findings_and_soft404():
    site = Site({"/backup.sql": (200, TEXT, DUMP), "/.env": (302, {"location": "/login"}, b""),
                 "/admin/": (200, HTML, SPA)}, fallback=(200, HTML, SPA))
    cands = [cand("/backup.sql"), cand("/.env"), cand("/admin/edit.php"), cand("/phpinfo.php")]
    res = await wayback.scan_port(site.get, LOC, cands, seed="t0")
    assert [f["rule_id"] for f in res.findings] == ["wayback.backup.dump"]
    f = res.findings[0]
    assert f["source"] == "wayback" and f["location"] == f"{LOC}/backup.sql" and f["severity"] == "critical"
    # редирект на вход и заглушка SPA на любой адрес - не находки; база - случайный путь того же вида
    assert res.checked == 4 and res.live == 1 and res.complete
    paths = [p for p, _ in site.asked]
    assert "/kaskan-t0.sql" in paths and "/.kaskan-t0" in paths and "/admin/kaskan-t0/" in paths
    assert all(limit == wayback.READ for _, limit in site.asked)
    assert res.items == [{"url": f"{LOC}/backup.sql", "kind": "dump", "state": "found", "status": 200}]


async def test_scan_port_baseline_limit_and_budget(monkeypatch):
    monkeypatch.setattr(wayback, "MAX_BASELINES", 2)
    cands = [cand(f"/d{i}/x{i}.sql") for i in range(5)]
    site = Site({})
    res = await wayback.scan_port(site.get, LOC, cands, seed="t1")
    bases = [p for p, _ in site.asked if "kaskan-" in p]
    assert bases == ["/d0/kaskan-t1.sql", "/d1/kaskan-t1.sql", "/kaskan-t1.sql"] and res.complete

    slow = Site({}, delay=0.05)
    res = await wayback.scan_port(slow.get, LOC, cands, budget_s=0.12, seed="t2")
    assert not res.complete and res.checked < 5


async def test_scan_port_no_connection_is_incomplete():
    res = await wayback.scan_port(Site({}, fallback=(None, {}, b"")).get, LOC, [cand("/backup.sql")])
    assert not res.complete and not res.findings


async def test_scan_port_js_secrets_and_params():
    site = Site({"/static/old.js": (200, {"content-type": "application/javascript"}, f'k="{AWS}"'.encode()),
                 "/static/gone.js": (200, HTML, SPA), "/search?q=1": (200, HTML, b"<html>results</html>")})
    res = await wayback.scan_port(site.get, LOC, [], ["/static/old.js", "/static/gone.js"], ["/search?q=1", "/x?y=1"])
    assert res.js == 1 and res.params == ["/search?q=1"]
    [f] = res.findings
    assert f["rule_id"] == "wayback.secret.js-aws-access-key" and f["location"] == LOC
    assert AWS not in json.dumps(f) and f"{LOC}/static/old.js (AKIA…" in f["evidence"]
    assert ("/static/old.js", wayback.JS_READ) in site.asked and ("/search?q=1", wayback.PARAM_READ) in site.asked


# ---------------------------------------------------------------- этап и coverage
def archive(*lines: str) -> wayback.Archive:
    rows, total = wayback.parse(cdx(*lines), HOST)
    return wayback.Archive(rows=rows, total=total)


async def test_stage_maps_ports_and_coverage():
    arch = archive("20190101000000 http://www.example.invalid:80/backup.sql text/plain 200",
                   "20190101000000 http://www.example.invalid:8080/dev.sql text/plain 200",
                   "20190101000000 https://www.example.invalid/search?q=1 text/html 200")
    sites = {443: Site({"/backup.sql": (200, TEXT, DUMP), "/search?q=1": (200, HTML, b"ok")}),
             80: Site({"/backup.sql": (200, TEXT, DUMP)}), 8080: Site({})}
    ports = [wayback.WebPort("192.0.2.10", 80, False), wayback.WebPort("192.0.2.10", 443, True, dast=True),
             wayback.WebPort("192.0.2.11", 443, True, dast=True), wayback.WebPort("192.0.2.10", 8080, False)]
    got = await wayback.stage(arch, HOST, ports, lambda wp: sites[wp.port].get, all_ports=True)
    assert got.ok and [f["location"] for f in got.findings] == [f"{LOC}/backup.sql"]
    # адрес без порта - на HTTPS 443 (не на 80), один раз на порт, хотя IP два; адрес :8080 - только на 8080
    asked = {port: [p for p, _ in site.asked] for port, site in sites.items()}
    assert not asked[80] and "/dev.sql" in asked[8080] and "/dev.sql" not in asked[443]
    assert asked[443].count("/backup.sql") == 1
    assert got.params == {("192.0.2.10", 443, True): ["/search?q=1"]}
    assert got.info["archived"] == 3 and got.info["candidates"] == 2 and got.info["params"] == 1

    # порты сверх лимита сканера или бюджет порта - не в coverage
    got = await wayback.stage(arch, HOST, ports, lambda wp: sites[wp.port].get, all_ports=False)
    assert not got.ok


async def test_stage_archive_failed_is_not_covered():
    got = await wayback.stage(wayback.Archive(error="archive answered 429"), HOST,
                              [wayback.WebPort("192.0.2.10", 443, True)], lambda wp: Site({}).get)
    assert not got.ok and got.info["error"] == "archive answered 429" and not got.findings


async def test_stage_origin_and_coverage():
    """Откуда список - в сводке этапа; список Common Crawl прошлые находки не закрывает."""
    ports = [wayback.WebPort("192.0.2.10", 443, True)]
    rows = archive("20190101000000 https://www.example.invalid/ text/html 200").rows
    got = await wayback.stage(wayback.Archive(rows=rows, origin="cache", cached_at="2026-12-08T10:00:00+00:00"),
                              HOST, ports, lambda wp: Site({}).get)
    assert got.ok and got.info["origin"] == "cache" and got.info["cached_at"] == "2026-12-08T10:00:00+00:00"
    got = await wayback.stage(wayback.Archive(rows=rows, origin="commoncrawl", archive_error="archive answered 504",
                                              index="CC-MAIN-2026-47"), HOST, ports, lambda wp: Site({}).get)
    assert not got.ok and got.info["origin"] == "commoncrawl" and "error" not in got.info
    assert got.info["archive_error"] == "archive answered 504" and got.info["index"] == "CC-MAIN-2026-47"
    got = await wayback.stage(wayback.Archive(error="archive answered 503; common crawl answered 503"), HOST, ports,
                              lambda wp: Site({}).get)
    assert not got.ok and got.info["origin"] == "" and got.info["error"].startswith("archive answered 503")


async def test_stage_port_failure_is_not_covered():
    async def boom(path, limit):
        raise RuntimeError("socket")

    got = await wayback.stage(archive("20190101000000 https://www.example.invalid/backup.sql text/plain 200"), HOST,
                              [wayback.WebPort("192.0.2.10", 443, True)], lambda wp: boom)
    assert not got.ok


async def test_stage_empty_archive_is_covered():
    got = await wayback.stage(archive("20190101000000 https://www.example.invalid/ text/html 200"), HOST,
                              [wayback.WebPort("192.0.2.10", 443, True)], lambda wp: Site({}).get)
    assert got.ok and got.info["requests"] == 0


# ---------------------------------------------------------------- дубли
def test_drop_dups():
    ours = {"source": "wayback", "rule_id": "wayback.secret.env", "location": f"{LOC}/.env"}
    ours_bx = {"source": "wayback", "rule_id": "wayback.debug.log", "location": f"{LOC}/bitrix/x.log"}
    ours_js = {"source": "wayback", "rule_id": "wayback.secret.js-aws-access-key", "location": LOC}
    ours_js2 = {"source": "wayback", "rule_id": "wayback.secret.js-github-token", "location": LOC}
    nuc = {"source": "nuclei_expose", "rule_id": "web.config.generic-env", "location": "https://192.0.2.10:443/.env"}
    nuc_other = {"source": "nuclei_expose", "rule_id": "web.config.x", "location": "https://192.0.2.10:8443/.env"}
    bx = {"source": "bitrix", "rule_id": "bitrix.log_exposed", "location": f"{LOC}/bitrix/x.log"}
    crawl_js = {"source": "webcrawl", "rule_id": "web.secret.aws-access-key", "location": LOC}
    found = [nuc, nuc_other, bx, crawl_js, ours, ours_bx, ours_js, ours_js2]
    wayback.drop_dups(found, HOST, {"192.0.2.10"})
    assert found == [nuc_other, bx, crawl_js, ours, ours_js2]


# ---------------------------------------------------------------- локальный сервер: только GET, свой Host
async def test_local_server_end_to_end():
    seen: list[bytes] = []
    files = {"/backup.sql": ("text/plain", DUMP), "/site.zip": ("application/zip", zipped("db.sql", DUMP)),
             "/.env": ("text/plain", b"APP_KEY=base64:Zm9vYmFyYmF6\nDB_PASSWORD=Tr0ub4dor3x\n")}

    async def handler(reader, writer):
        head = await reader.read(4096)
        seen.append(head)
        path = head.split(b" ", 2)[1].decode()
        ctype, body = files.get(path, ("text/html", SPA))  # SPA: 200 на любой адрес
        writer.write(f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
                     "Connection: close\r\n\r\n".encode() + body)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    guard = Guard(["127.0.0.1"], allow_loopback=True)
    arch = archive(*(f"20190101000000 http://www.example.invalid:{port}{p} text/plain 200"
                     for p in ("/backup.sql", "/site.zip", "/.env", "/admin/", "/logs/app.log")))

    def get_for(wp):
        async def get(path, limit):
            return await fingerprint.http_get_raw(guard, wp.ip, wp.port, path, HOST, False, HOST, limit)
        return get

    async with server:
        got = await wayback.stage(arch, HOST, [wayback.WebPort("127.0.0.1", port, False)], get_for)
    loc = f"http://{HOST}:{port}"
    assert [(f["rule_id"], f["location"], f["severity"]) for f in got.findings] == [
        ("wayback.secret.env", f"{loc}/.env", "critical"),
        ("wayback.backup.dump", f"{loc}/backup.sql", "critical"),
        ("wayback.backup.dump", f"{loc}/site.zip", "critical"),  # в zip - дамп базы
    ]
    assert "Tr0ub4dor3x" not in json.dumps(got.findings)
    assert got.ok and len(seen) == got.info["requests"] == 10  # 5 адресов и 5 базовых ответов
    assert all(h.startswith(b"GET ") and f"\r\nHost: {HOST}\r\n".encode() in h for h in seen)
    # админка и лог отвечают заглушкой SPA, как случайный адрес того же вида: не находки
    assert [i["url"].rsplit("/", 1)[1] for i in got.info["items"]] == [".env", "backup.sql", "site.zip"]


def test_stage_name():
    assert external.stage_of("web wayback") == "web wayback"
