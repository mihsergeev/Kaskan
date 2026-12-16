"""Фронтенд-библиотеки сайта (weblibs): имя и версия из адреса и баннера, только свои файлы и только GET,
лимиты на число файлов и время. Адреса синтетические (192.0.2.0/24, example.invalid), сеть - моки и локальный
сервер на 127.0.0.1."""

import asyncio
import json

import pytest

from kaskan_scanner import external, weblibs
from kaskan_scanner.guard import Guard, Refused

GUARD = Guard(["192.0.2.10"])
SITE = "https://www.example.invalid"


@pytest.mark.parametrize(("url", "expect"), [
    ("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js", ("jquery", "3.4.1", "filename")),
    ("https://ajax.googleapis.com/ajax/libs/angularjs/1.7.8/angular.min.js", ("angular", "1.7.8", "filename")),
    ("https://cdn.jsdelivr.net/npm/vue@2.6.10/dist/vue.js", ("vue", "2.6.10", "filename")),
    ("https://cdn.jsdelivr.net/npm/vue@2.6.10", ("vue", "2.6.10", "filename")),
    ("https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.3.1/js/bootstrap.bundle.min.js",
     ("bootstrap", "4.3.1", "filename")),
    ("https://cdnjs.cloudflare.com/ajax/libs/jqueryui/1.12.1/jquery-ui.min.js", ("jquery-ui", "1.12.1", "filename")),
    ("https://cdnjs.cloudflare.com/ajax/libs/Chart.js/2.9.3/Chart.min.js", ("chart.js", "2.9.3", "filename")),
    ("https://cdnjs.cloudflare.com/ajax/libs/datatables/1.10.19/js/jquery.dataTables.min.js",
     ("datatables.net", "1.10.19", "filename")),
    ("https://cdn.jsdelivr.net/npm/dompurify@2.0.8/dist/purify.min.js", ("dompurify", "2.0.8", "filename")),
    (f"{SITE}/js/jquery-3.4.1.min.js", ("jquery", "3.4.1", "filename")),
    (f"{SITE}/js/jquery-3.4.1.slim.min.js", ("jquery", "3.4.1", "filename")),
    (f"{SITE}/js/jquery-ui-1.12.1.min.js", ("jquery-ui", "1.12.1", "filename")),  # не jquery 1.12.1
    (f"{SITE}/js/lodash-4.17.15.js", ("lodash", "4.17.15", "filename")),
    (f"{SITE}/wp-includes/js/jquery/jquery.min.js?ver=3.6.0", ("jquery", "3.6.0", "query")),
    (f"{SITE}/wp-includes/js/jquery/jquery.js?ver=1.12.4-wp", ("jquery", "1.12.4", "query")),
    (f"{SITE}/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.3.2", ("jquery-migrate", "3.3.2", "query")),
    # плагины и чужие файлы - не сама библиотека
    (f"{SITE}/js/jquery.cookie.js?ver=1.4.1", None),
    (f"{SITE}/js/jquery.fancybox-3.5.7.min.js", None),
    ("https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.7.8/angular-route.min.js", None),
    (f"{SITE}/js/moment-timezone-with-data.min.js?v=0.5.1", None),
    (f"{SITE}/js/bootstrap-datepicker-1.9.0.min.js", None),
    (f"{SITE}/js/main.js?v=1.2.3", None),
    (f"{SITE}/js/jquery-3.4.1.2.js", None),  # не версия x.y.z
    (f"{SITE}/js/jquery.min.js?v=1699999999", None),  # метка сборки, не версия
    (f"{SITE}/js/jquery.min.js", None),
])
def test_from_url(url, expect):
    assert weblibs.from_url(url) == expect


def test_from_banner():
    vendor = ("/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */\n"
              "/*! jQuery UI - v1.12.1 - 2016-09-14 */\n"
              "/*!\n * Bootstrap v4.3.1 (https://getbootstrap.com/)\n */\n"
              "/** @license AngularJS v1.7.8 (c) 2010-2018 Google, Inc. */\n")
    assert weblibs.from_banner(vendor) == [("jquery", "3.4.1"), ("jquery-ui", "1.12.1"), ("bootstrap", "4.3.1"),
                                           ("angular", "1.7.8")]
    # версия lodash - первая строковая константа после лицензии; Underscore.js 1.8.3 в лицензии - не underscore
    lodash = ("/**\n * @license\n * Lodash lodash.com/license | Underscore.js 1.8.3 underscorejs.org/LICENSE\n */\n"
              ';(function(){function n(n,t){return n} var t,r="4.17.15",e=200;')
    assert weblibs.from_banner(lodash) == [("lodash", "4.17.15")]
    underscore = "//     Underscore.js 1.9.1\n//     http://underscorejs.org\n"
    assert weblibs.from_banner(underscore) == [("underscore", "1.9.1")]
    assert weblibs.from_banner("//! moment.js\n//! version : 2.24.0\n") == [("moment", "2.24.0")]
    assert weblibs.from_banner("/*!\n * Vue.js v2.6.10\n */") == [("vue", "2.6.10")]
    assert weblibs.from_banner("/**\n* vue v3.2.0\n* (c) 2018-present Yuxi (Evan) You\n*/") == [("vue", "3.2.0")]
    assert weblibs.from_banner("/**!\n\n @license\n handlebars v4.0.11\n") == [("handlebars", "4.0.11")]
    assert weblibs.from_banner("/*! @license DOMPurify 2.0.8 | (c) Cure53 */") == [("dompurify", "2.0.8")]
    # «requires jQuery version 1.9.1» - не версия jQuery
    assert weblibs.from_banner("Bootstrap's JavaScript requires jQuery version 1.9.1 or higher") == []
    assert weblibs.from_banner("console.log('no banners here')") == []


def test_scripts_parsing_and_limit():
    page = ('<script src="/a.js"></script><SCRIPT type=text/javascript src=/b.js?x=1&amp;y=2></SCRIPT>'
            "<script defer src='c.js'></script><script src=\"/a.js\"></script><script>var x=1</script>")
    assert weblibs.scripts(page) == ["/a.js", "/b.js?x=1&y=2", "c.js"]
    many = "".join(f'<script src="/s{n}.js"></script>' for n in range(500))
    assert len(weblibs.scripts(many)) == weblibs.MAX_SCRIPTS


def test_shown_url_drops_query_and_credentials():
    assert weblibs.shown_url("https://user:pw@WWW.Example.invalid:8443/js/x.js?token=abc#frag") == \
        "https://www.example.invalid:8443/js/x.js"
    assert weblibs.shown_url("javascript:alert(1)") == ""


PAGE = """<html><head>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js"></script>
<script src="https://other.example.invalid/js/app.js"></script>
<script src="/static/js/bootstrap-4.3.1.min.js"></script>
<script src="/static/js/vendor.js?h=9f8e"></script>
<script src="/wp-content/plugins/x/bootstrap.min.js?ver=5.2.1"></script>
<script src="/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.3.2"></script>
<script src="/spa/route.js"></script>
<script src="https://www.example.invalid:8443/js/other-port.js"></script>
<script src="data:text/javascript,alert(1)"></script>
</head></html>"""

FILES = {
    "/static/js/vendor.js?h=9f8e": "/*! jQuery UI - v1.12.1 */\n/** @license AngularJS v1.7.8 */",
    "/wp-content/plugins/x/bootstrap.min.js?ver=5.2.1": "/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n */",
}


def _fake_get(asked: list[str], delay: float = 0):
    async def fake_get(guard, ip, port, path, host, tls, server_name=None):
        guard.check(ip)
        asked.append(path)
        if delay:
            await asyncio.sleep(delay)
        if path == "/spa/route.js":  # SPA: на любой путь - index.html
            return 200, {"content-type": "text/html"}, "<html>jQuery v9.9.9</html>"
        if path in FILES:
            return 200, {"content-type": "application/javascript"}, FILES[path]
        return 404, {"content-type": "text/plain"}, ""
    return fake_get


async def test_find_reads_only_own_js_and_prefers_banner(monkeypatch):
    asked: list[str] = []
    monkeypatch.setattr(weblibs.fingerprint, "http_get", _fake_get(asked))
    libs = await weblibs.find(GUARD, "192.0.2.10", 443, "www.example.invalid", True, "www.example.invalid", PAGE)
    got = {(x["name"], x["version"], x["how"]): x["url"] for x in libs}
    assert got == {
        # CDN - по адресу, без запроса к нему
        ("jquery", "1.12.4", "filename"): "https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js",
        ("bootstrap", "4.3.1", "filename"): "https://www.example.invalid/static/js/bootstrap-4.3.1.min.js",
        # своя сборка без версии в имени - по баннерам, адрес без запроса
        ("jquery-ui", "1.12.1", "banner"): "https://www.example.invalid/static/js/vendor.js",
        ("angular", "1.7.8", "banner"): "https://www.example.invalid/static/js/vendor.js",
        # ?ver= у плагина - версия плагина: баннер файла важнее
        ("bootstrap", "3.3.7", "banner"): "https://www.example.invalid/wp-content/plugins/x/bootstrap.min.js",
        # баннера нет - версия из параметра
        ("jquery-migrate", "3.3.2", "query"): "https://www.example.invalid/wp-includes/js/jquery/jquery-migrate.min.js",
    }
    # только свои файлы .js без версии в имени; чужой хост, другой порт, data: и CDN не запрашиваются
    assert asked == ["/static/js/vendor.js?h=9f8e", "/wp-content/plugins/x/bootstrap.min.js?ver=5.2.1",
                     "/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.3.2", "/spa/route.js"]
    assert all(set(x) == {"name", "version", "url", "how"} for x in libs)


async def test_find_limits_files_records_and_time(monkeypatch):
    asked: list[str] = []
    monkeypatch.setattr(weblibs.fingerprint, "http_get", _fake_get(asked))
    page = "".join(f'<script src="/js/s{n}.js"></script>' for n in range(40))
    await weblibs.find(GUARD, "192.0.2.10", 80, "www.example.invalid", False, None, page)
    assert len(asked) == weblibs.MAX_FETCH
    # записей не больше MAX_LIBS
    page = "".join(f'<script src="https://cdn.example.invalid/npm/jquery@3.{n}.0/dist/jquery.js"></script>'
                   for n in range(60))
    assert len(await weblibs.find(GUARD, "192.0.2.10", 80, "www.example.invalid", False, None, page)) == \
        weblibs.MAX_LIBS
    # общий бюджет времени на порт: медленный сервер не держит скан
    asked.clear()
    monkeypatch.setattr(weblibs.fingerprint, "http_get", _fake_get(asked, delay=5))
    monkeypatch.setattr(weblibs, "BUDGET", 0.3)
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    page = "".join(f'<script src="/js/s{n}.js"></script>' for n in range(10))
    assert await weblibs.find(GUARD, "192.0.2.10", 80, "www.example.invalid", False, None, page) == []
    assert loop.time() - t0 < 2 and len(asked) == 1


async def test_find_respects_guard(monkeypatch):
    asked: list[str] = []
    monkeypatch.setattr(weblibs.fingerprint, "http_get", _fake_get(asked))
    with pytest.raises(Refused):  # адрес вне разрешенных: Guard не пускает
        await weblibs.find(Guard(["192.0.2.11"]), "192.0.2.10", 80, "www.example.invalid", False, None,
                           '<script src="/js/app.js"></script>')
    assert asked == []


# ---------------------------------------------------------------- inspect_port: тело страницы не в результате
async def test_inspect_port_adds_libs_without_page_body():
    seen: list[bytes] = []
    page = (b'<html><title>shop</title><script src="/js/vendor.js"></script>'
            b'<script src="/js/jquery-1.12.4.min.js"></script><p>SECRET-PAGE-TEXT</p></html>')

    async def handler(reader, writer):
        head = await reader.read(4096)
        seen.append(head)
        if head.startswith(b"GET /js/vendor.js "):
            body, ctype = b"/*! jQuery UI - v1.11.4 */", "application/javascript"
        else:
            body, ctype = page, "text/html"
        writer.write(f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
                     "Connection: close\r\n\r\n".encode() + body)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    guard = Guard(["127.0.0.1"], allow_loopback=True)
    async with server:
        item, _found = await external.inspect_port(guard, "127.0.0.1", port, "www.example.invalid", port, "http")
    assert item["libs"] == [
        {"name": "jquery", "version": "1.12.4", "url": f"http://www.example.invalid:{port}/js/jquery-1.12.4.min.js",
         "how": "filename"},
        {"name": "jquery-ui", "version": "1.11.4", "url": f"http://www.example.invalid:{port}/js/vendor.js",
         "how": "banner"},
    ]
    assert "body" not in item["http"] and "SECRET-PAGE-TEXT" not in json.dumps(item)
    # только безопасные методы, файл библиотеки - один GET
    assert {h.split(b" ", 1)[0] for h in seen} <= {b"GET", b"TRACE", b"HEAD", b"OPTIONS"}
    assert sum(h.startswith(b"GET /js/") for h in seen) == 1
