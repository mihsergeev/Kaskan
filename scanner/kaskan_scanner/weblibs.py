"""Фронтенд-библиотеки сайта: имя и версия JS-библиотек главной страницы (jQuery, Bootstrap, AngularJS...).

Из тела главной страницы (GET / discovery.http_probe; в результат тело не попадает) берутся <script src>.
Имя и версия - из адреса, без запроса к нему: путь CDN (/ajax/libs/jquery/3.4.1/jquery.min.js,
/npm/vue@2.6.10/dist/vue.js), имя файла (jquery-3.4.1.min.js), параметр ver (WordPress:
jquery.min.js?ver=3.6.0). Свои файлы (тот же хост, схема и порт, что у страницы) без версии в адресе или с
версией только в параметре читаются GET-ом (первые 64 КБ через fingerprint.http_get: Guard, белый список
методов) и узнаются по баннеру (/*! jQuery v3.4.1). Версия из баннера точнее параметра: ?ver= у плагинов
WordPress - версия плагина, а не библиотеки. Сторонние адреса (CDN) не запрашиваются.

Лимиты на веб-порт: MAX_SCRIPTS тегов, MAX_FETCH файлов, BUDGET секунд, MAX_LIBS записей. Страница и файлы -
недоверенный ввод: имя только из своей таблицы (LIBS), версия по строгому шаблону, адрес без запроса,
учетных данных и фрагмента.

Результат - item["libs"] порта: [{"name": npm-имя, "version", "url", "how": filename | banner | query}].
Бэкенд сопоставляет их с уязвимостями npm (app/match/services.py, правило weblib.<CVE>).
"""

import asyncio
import re
from urllib.parse import parse_qsl, urljoin, urlsplit

from kaskan_scanner import fingerprint
from kaskan_scanner.guard import Guard
from kaskan_scanner.text import clean

MAX_SCRIPTS = 100  # тегов <script src> со страницы
MAX_FETCH = 15  # своих файлов на порт
MAX_FILE = 64 * 1024  # байт файла (fingerprint.http_get читает не больше)
BUDGET = 20.0  # секунд на все файлы порта
MAX_LIBS = 20
MAX_URL = 300

_V = r"\d{1,4}\.\d{1,4}\.\d{1,5}(?:-(?:alpha|beta|rc)\.?\d{0,3})?"
# версия целиком: 3.4.1, но не начало 3.4.1.2
VERSION = re.compile(rf"^v?({_V})(?!\d|\.\d)", re.I)


def _b(pattern: str) -> re.Pattern:
    return re.compile(pattern.replace("@V", f"({_V})"))


# npm-имя: (имена в адресах и файлах, баннеры с версией). Имена - в нижнем регистре; баннер ищется в первых
# 64 КБ файла. Underscore.js 1.8.3 в лицензии lodash - не underscore: у underscore имя в начале строки.
LIBS: dict[str, tuple[tuple[str, ...], tuple[re.Pattern, ...]]] = {
    "jquery": (("jquery",), (_b(r"jQuery (?:JavaScript Library )?v@V"),)),
    "jquery-ui": (("jquery-ui", "jqueryui"), (_b(r"jQuery UI - v@V"),)),
    "jquery-migrate": (("jquery-migrate",), (_b(r"jQuery Migrate (?:- )?v@V"),)),
    "jquery-validation": (("jquery-validation", "jquery-validate", "jquery.validate"),
                          (_b(r"jQuery Validation Plugin (?:- )?v@V"),)),
    "bootstrap": (("bootstrap", "twitter-bootstrap"), (_b(r"Bootstrap v@V"),)),
    "angular": (("angular", "angular.js", "angularjs"), (_b(r"AngularJS v@V"),)),
    # у lodash версия не в баннере, а в первой строковой константе после него (VERSION = '4.17.15'): from_banner
    "lodash": (("lodash", "lodash.js"), (_b(r"(?:VERSION\s*=\s*|=)[\"']@V[\"']"),)),
    "moment": (("moment", "moment.js"), (_b(r"//! moment\.js\s+//! version : @V"),)),
    "vue": (("vue",), (_b(r"Vue\.js v@V"), _b(r"\* vue v@V"))),
    "handlebars": (("handlebars", "handlebars.js"), (_b(r"handlebars v@V"),)),
    "dompurify": (("dompurify", "purify"), (_b(r"@license DOMPurify @V"),)),
    "underscore": (("underscore", "underscore.js"), (_b(r"(?m)^\s*(?://|/\*!?|\*)\s*Underscore\.js @V"),)),
    "knockout": (("knockout",), (_b(r"Knockout JavaScript library v@V"),)),
    "chart.js": (("chart.js", "chart"), (_b(r"Chart\.js v@V"),)),
    "tinymce": (("tinymce",), (_b(r"TinyMCE version @V"),)),
    "select2": (("select2",), (_b(r"Select2 @V"),)),
    "datatables.net": (("datatables", "datatables.net", "jquery.datatables"), (_b(r"DataTables @V"),)),
    "axios": (("axios",), (_b(r"[Aa]xios v@V"),)),
}
ALIAS = {a: name for name, (aliases, _) in LIBS.items() for a in aliases}
# длинные имена первыми: jquery-ui-1.12.1.js - это jquery-ui, а не jquery
_ALIASES = sorted(ALIAS, key=len, reverse=True)
# после имени или версии в имени файла: .slim, .min, -min и т.п., затем .js. Другое слово - это плагин
# (jquery.cookie.js?ver=1.4.1 - не jQuery 1.4.1)
_FILE_TAIL = re.compile(r"^(?:[.-](?:min|slim|bundle|full|umd|esm|prod|production|dev|development|core|browser|"
                        r"global|runtime|common|pack|packed|latest)){0,4}\.m?js$")
LODASH_MARK = "Lodash"  # в лицензии в начале файла (@license Lodash lodash.com/license)
_SEP = "-._@"
SCRIPT = re.compile(r"""<script\b[^>]{0,1000}?\bsrc\s*=\s*(?:"([^"]{0,2000})"|'([^']{0,2000})'|([^\s"'>]{1,2000}))""",
                    re.I)
QUERY_KEYS = ("ver", "v", "version")
_TARGET = re.compile(r"/[\x21-\x7e]{0,2000}")


def scripts(page: str) -> list[str]:
    """Адреса <script src> страницы в порядке появления, без повторов (не больше MAX_SCRIPTS)."""
    out: list[str] = []
    for m in SCRIPT.finditer(page):
        src = (m.group(1) or m.group(2) or m.group(3) or "").strip().replace("&amp;", "&")
        if src and src not in out:
            out.append(src)
            if len(out) >= MAX_SCRIPTS:
                break
    return out


def lib_of_file(base: str) -> tuple[str, str]:
    """(npm-имя, остаток имени файла после имени библиотеки) по началу имени файла; ("", "") - не наша."""
    for alias in _ALIASES:
        if base == alias or (base.startswith(alias) and base[len(alias)] in _SEP):
            return ALIAS[alias], base[len(alias):]
    return "", ""


def from_url(url: str) -> tuple[str, str, str] | None:
    """(npm-имя, версия, how) из адреса скрипта без запроса к нему; None - не узнан.

    filename - путь CDN (/jquery/3.4.1/jquery.min.js, /vue@2.6.10/...) или имя файла (jquery-3.4.1.min.js),
    query - параметр ver/v/version у файла библиотеки без версии в имени (jquery.min.js?ver=3.6.0)."""
    try:
        s = urlsplit(url)
    except ValueError:
        return None
    segs = [p for p in s.path.lower().split("/") if p]
    if not segs:
        return None
    base = segs[-1]
    name, rest = lib_of_file(base)
    plain = rest == "" or _FILE_TAIL.match(rest) is not None  # сам файл библиотеки, а не плагин (angular-route)
    # путь CDN: /<имя>/<версия>/.../<файл той же библиотеки> или /<имя>@<версия>/...
    for i, seg in enumerate(segs):
        lib, ver = "", ""
        if "@" in seg:
            alias, _, v = seg.rpartition("@")
            lib, ver = ALIAS.get(alias, ""), v
        elif seg in ALIAS and i + 1 < len(segs) - 1:
            lib, ver = ALIAS[seg], segs[i + 1]
        m = VERSION.match(ver) if lib else None
        if m and m.group(1) == ver.removeprefix("v") and ((name == lib and plain) or i == len(segs) - 1):
            return lib, m.group(1), "filename"
    if not name:
        return None
    # имя файла: jquery-3.4.1.min.js, jquery.ui-1.12.1, angular-1.7.8.js
    if rest[:1] in _SEP and (m := VERSION.match(rest[1:])) and _FILE_TAIL.match(rest[1 + m.end():]):
        return name, m.group(1), "filename"
    # параметр версии у файла без версии в имени: jquery.min.js?ver=3.6.0 (1.12.4-wp - сборка WordPress 1.12.4)
    if plain:
        for key, value in parse_qsl(s.query, keep_blank_values=False)[:20]:
            if key.lower() in QUERY_KEYS and (m := VERSION.match(value.strip())):
                return name, m.group(1), "query"
    return None


def from_banner(text: str) -> list[tuple[str, str]]:
    """(npm-имя, версия) по баннерам библиотек в начале файла; в сборке (vendor.js) их бывает несколько."""
    out: list[tuple[str, str]] = []
    head = text[:MAX_FILE]
    for name, (_aliases, banners) in LIBS.items():
        start = 0
        if name == "lodash":
            # один поиск от лицензии в начале файла, а не от каждого слова «Lodash»
            if (start := head.find(LODASH_MARK, 0, 4096)) < 0:
                continue
        for rx in banners:
            if m := rx.search(head, start):
                out.append((name, m.group(1)))
                break
    return out


def shown_url(url: str) -> str:
    """Адрес файла для результата: схема, хост, порт и путь - без запроса, фрагмента и учетных данных."""
    try:
        s = urlsplit(url)
        port = s.port
    except ValueError:
        return ""
    host = (s.hostname or "").lower()
    if s.scheme not in ("http", "https") or not host:
        return ""
    host = f"[{host}]" if ":" in host else host
    return clean(f"{s.scheme}://{host}{f':{port}' if port else ''}{s.path}", MAX_URL)


def same_origin(url: str, scheme: str, host: str, port: int) -> bool:
    try:
        s = urlsplit(url)
        p = s.port or (443 if s.scheme == "https" else 80)
    except ValueError:
        return False
    return s.scheme == scheme and (s.hostname or "").lower() == host.lower() and p == port


async def find(guard: Guard, ip: str, port: int, host_header: str, tls: bool, server_name: str | None,
               page: str) -> list[dict]:
    """Библиотеки главной страницы порта (page - тело ответа GET /). Свои файлы - GET через Guard."""
    scheme = "https" if tls else "http"
    host = host_header.strip("[]")
    default = port == (443 if tls else 80)
    base = f"{scheme}://{host_header}{'' if default else f':{port}'}/"
    found: dict[tuple[str, str], dict] = {}

    def add(name: str, version: str, url: str, how: str) -> None:
        shown = shown_url(url)
        if shown and (name, version) not in found and len(found) < MAX_LIBS:
            found[(name, version)] = {"name": name, "version": clean(version, 40), "url": shown, "how": how}

    fetch: list[tuple[str, str, tuple[str, str, str] | None]] = []
    for src in scripts(page):
        if src.lower().startswith(("data:", "javascript:", "blob:")):
            continue
        try:
            url = urljoin(base, src)
            s = urlsplit(url)
        except ValueError:
            continue
        hit = from_url(url)
        target = s.path + (f"?{s.query}" if s.query else "")
        # свой файл .js без версии в имени: версия по баннеру (или из параметра, если баннера нет)
        own = (same_origin(url, scheme, host, port) and s.path.lower().endswith((".js", ".mjs"))
               and _TARGET.fullmatch(target) is not None and len(fetch) < MAX_FETCH)
        if own and (hit is None or hit[2] == "query"):
            fetch.append((url, target, hit))
        elif hit:
            add(*hit[:2], url, hit[2])
    loop = asyncio.get_running_loop()
    deadline = loop.time() + BUDGET
    expired = False
    for url, target, hit in fetch:
        body = ""
        if not expired and (left := deadline - loop.time()) > 0:
            try:
                status, headers, text = await asyncio.wait_for(
                    fingerprint.http_get(guard, ip, port, target, host_header, tls, server_name), left)
            except TimeoutError:
                status, headers, text, expired = None, {}, "", True
            # SPA отдает index.html на любой путь: это не файл скрипта
            if status == 200 and "html" not in headers.get("content-type", ""):
                body = text[:MAX_FILE]
        banners = from_banner(body) if body else []
        for name, version in banners:
            add(name, version, url, "banner")
        if hit and not any(name == hit[0] for name, _ in banners):
            add(*hit[:2], url, hit[2])
    return list(found.values())
