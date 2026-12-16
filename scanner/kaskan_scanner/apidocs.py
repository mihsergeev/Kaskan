"""Документация API и служебные эндпоинты на веб-портах (внешний скан, источник apidocs).

Nuclei только отмечает, что документация или служебная страница есть (swagger-api, openapi, springboot-env...,
уровень info или low). Здесь разбирается содержимое: что именно API показывает наружу, - и находки nuclei о том же
месте убираются (drop_nuclei_dups), чтобы не было двух задач.

Что проверяется - только GET через fingerprint.http_request (Guard, белый список методов), без параметров эксплуатации,
без входа, не больше MAX_REQUESTS (глубокий профиль - DEEP_MAX_REQUESTS) запросов и BUDGET секунд на порт:
- базовый запрос к заведомо несуществующему пути: страница 404 в режиме отладки Django (DEBUG = True, список
  URL-шаблонов) или Rails (Routing Error со списком маршрутов), признаки Spring Boot (JSON-ошибка, Whitelabel);
- OpenAPI/Swagger: короткий список типовых путей спецификации (SPEC_PATHS); если спецификации там нет - страницы
  Swagger UI, ReDoc, FastAPI /docs (UI_PATHS), страницы обхода, которые сами - UI документации (корень / у
  API-сервиса; разбираются из прочитанного тела без запроса), и ссылки из страниц обхода, из них - адреса
  спецификации (url, configUrl, urls[], spec-url, Redoc.init, swagger-initializer.js) того же хоста и порта.
  Спецификация JSON или YAML (только безопасный загрузчик), не больше SPEC_READ байт; $ref не разворачиваются,
  обход ограничен числом путей. Разбор:
  число путей и операций, изменяющие операции (POST, PUT, PATCH, DELETE) и те из них, у которых нет требования
  security (свое или общее; security: [] и {} - вход не нужен), схемы безопасности, серверы (servers, host) -
  внутренние адреса и имена стендов (dev, stage...). Сами операции API не вызываются;
- GraphQL (/graphql, /api/graphql и ссылки из страниц): интроспекция только GET-запросом ?query= с заголовком
  apollo-require-preflight (защита Apollo от CSRF пропускает такой GET); в ответе - число типов, запросов и мутаций,
  имена мутаций. Мутации не вызываются;
- Spring Boot Actuator - только на портах с признаками Java/Spring (hints, ответ на базовый запрос) или в глубоком
  профиле: /actuator (список открытых эндпоинтов), /actuator/env (имена свойств, значения не сохраняются - только
  длина у похожих на секреты) и /actuator/mappings (маршруты приложения), если они есть в списке. heapdump
  не запрашивается никогда: снятие дампа останавливает JVM и пишет файл на сервере, его подтверждает шаблон nuclei.

Остальное из служебного (Laravel Ignition/Telescope/Horizon, Symfony profiler, elmah.axd, trace.axd, phpinfo,
/debug/pprof, Jolokia, метрики Prometheus) находят шаблоны безопасного набора nuclei: своих проб для них нет.

Находки apidocs.<проверка>, место - адрес спецификации или эндпоинта. Тела ответов в результат не попадают, строки
из ответов чистятся и обрезаются, значения свойств и переменных окружения не попадают никуда.
"""

import asyncio
import hashlib
import html
import ipaddress
import json
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin, urlsplit

import yaml

from kaskan_scanner import crawl, fingerprint
from kaskan_scanner.findings import make
from kaskan_scanner.guard import Guard, ip_class
from kaskan_scanner.text import clean

try:  # libyaml в колесах PyYAML; без него - тот же безопасный загрузчик на Python
    from yaml import CSafeLoader as _SafeLoader
except ImportError:  # pragma: no cover
    from yaml import SafeLoader as _SafeLoader

SOURCE = "apidocs"
READ = 64 * 1024  # страницы UI, индекс actuator
BASE_READ = 512 * 1024  # страница 404: список маршрутов Rails бывает длинным
SPEC_READ = 2 * 1024 * 1024  # спецификация, /actuator/env и /actuator/mappings
GQL_READ = 1024 * 1024  # ответ интроспекции
YAML_MAX = 1024 * 1024  # YAML разбирается медленнее JSON: больше - только признак спецификации
MAX_YAML_DEPTH = 100  # скобок flow-стиля
MAX_YAML_INDENT = 400  # пробелов отступа
BUDGET = 45.0  # секунд на все запросы порта
DEEP_BUDGET = 120.0
# запросов на порт: базовый 1, спецификации 8, GraphQL 2, actuator 3, страницы UI 5 и что из них следует, ссылки
# из обхода (MAX_LINKS). Сайт без API - 16 запросов (17 с признаками Java); глубокий профиль: 1 + 19 + 7 + 3 + 11 + 10
MAX_REQUESTS = 30
DEEP_MAX_REQUESTS = 80
MAX_SPECS = 3  # разных спецификаций на порт
MAX_FOLLOW = 4  # адресов из одной страницы UI или конфигурации
MAX_LINKS = 4  # путей из страниц обхода сайта
DEEP_MAX_LINKS = 10
MAX_UI_PAGES = 2  # страниц обхода, которые сами - UI документации (корень /), разбираются без запроса
MAX_PATH_ITEMS = 5000  # путей спецификации в разборе
MAX_PROPS = 5000  # свойств /actuator/env
MAX_ROUTES = 5000  # маршрутов /actuator/mappings
EXAMPLES = 8

SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/swagger/v1/swagger.json",
              "/api-docs", "/api/swagger.json", "/openapi.yaml")
DEEP_SPEC_PATHS = ("/api/openapi.json", "/swagger.yaml", "/openapi.yml", "/api-docs/swagger.json",
                   "/api/v1/swagger.json", "/api/v1/openapi.json", "/api/v2/api-docs", "/v1/api-docs",
                   "/swagger-resources", "/api/swagger.yaml", "/api/api-docs")
UI_PATHS = ("/docs", "/swagger-ui.html", "/swagger-ui/index.html", "/swagger/index.html", "/redoc")
DEEP_UI_PATHS = ("/api/docs", "/api/swagger-ui.html", "/swagger/", "/swagger-ui/", "/apidocs/", "/api/swagger/")
GRAPHQL_PATHS = ("/graphql", "/api/graphql")
DEEP_GRAPHQL_PATHS = ("/v1/graphql", "/graphql/v1", "/api/v1/graphql", "/query", "/gql")
# минимальная интроспекция: корневые поля запросов и мутаций и список типов - без полей всех типов
INTROSPECTION = ("query{__schema{queryType{name fields{name}}mutationType{name fields{name}}"
                 "subscriptionType{name}types{name kind}}}")

_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_WRITE = {"post", "put", "patch", "delete"}
_DOC_LINK = re.compile(r"swagger|openapi|api-docs|apidocs|redoc|/docs/?$|graphql|graphiql", re.I)
_QUOTED_PATH = re.compile(
    r"""["'](/[A-Za-z0-9_./~-]{0,120}(?:graphql|swagger|openapi|api-docs)[A-Za-z0-9_./~-]{0,80})["']""", re.I)
_UI_PAGE = re.compile(
    r"swagger-ui|swaggeruibundle|<redoc\b|redoc\.standalone|<rapi-doc\b|@scalar/api-reference|swagger ui", re.I)
_UI_URL = re.compile(r"""["']?\b(?:url|configUrl|specUrl|spec-url|spec_url|openapiUrl|swaggerUrl|schemaUrl)["']?"""
                     r"""\s*[:=]\s*["']([^"'<>\s]{1,300})["']""", re.I)
_REDOC_INIT = re.compile(r"""\bRedoc\.init\(\s*["']([^"'<>\s]{1,300})["']""")  # ReDoc standalone: init(spec, ...)
_UI_SCRIPT = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"'<>\s]*(?:swagger-initializer|swagger-config|"""
                        r"""index)\.js(?:\?[^"'<>\s]*)?)["']""", re.I)
_YAML_SPEC = re.compile(r"^(?:openapi|swagger)\s*:\s*['\"]?\d", re.M)
_JSON_SPEC = re.compile(r"""["'](?:openapi|swagger)["']\s*:\s*["']?\d""")

# признаки Java/Spring на порту: повод спросить /actuator в стандартном профиле
_JAVA_SERVER = re.compile(r"tomcat|coyote|jetty|undertow|jboss|wildfly|weblogic|websphere|glassfish|payara|"
                          r"netty|spring", re.I)
_JAVA_POWERED = re.compile(r"servlet|jsp|undertow|spring|jboss", re.I)
_SPRING_ERROR = re.compile(r'"timestamp"\s*:.{0,200}"status"\s*:\s*404.{0,200}"(?:error|path)"\s*:', re.S)
_WHITELABEL = re.compile(r"Whitelabel Error Page", re.I)

# Django: страница 404 в режиме отладки; Rails: Routing Error в режиме разработки со списком маршрутов
_DJANGO_DEBUG = re.compile(r"Django tried these URL patterns|DEBUG\s*=\s*True", re.I)
_DJANGO_LIST = re.compile(r"tried these URL patterns[^<]{0,200}.{0,400}?<ol[^>]*>(.*?)</ol>", re.I | re.S)
_LI = re.compile(r"<li[^>]*>(.*?)</li>", re.I | re.S)
_RAILS_DEBUG = re.compile(r"Routing Error.{0,2000}No route matches", re.I | re.S)
_RAILS_ROW = re.compile(r"""<tr\b[^>]*class\s*=\s*["']route_row["'][^>]*>(.*?)</tr>""", re.I | re.S)
_RAILS_PATH = re.compile(r"""data-route-path\s*=\s*["']([^"']{1,200})["']""", re.I)
_RAILS_VERB = re.compile(r"<td[^>]*>\s*((?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)(?:\s*\|\s*[A-Z]+)*)\s*</td>")
_TAG = re.compile(r"<[^>]{0,500}>")
_SPACE = re.compile(r"\s+")

# Actuator: какие эндпоинты раскрывают данные или меняют состояние приложения
ACTUATOR_HARMLESS = {"health", "info", "ping"}
ACTUATOR_DANGEROUS = {"heapdump", "env", "configprops", "threaddump", "dump", "jolokia", "logfile", "httptrace",
                      "httpexchanges", "trace", "gateway", "shutdown", "sessions", "auditevents", "loggers",
                      "restart", "refresh", "pause", "resume", "quartz"}
_SECRET_NAME = re.compile(r"pass(?:word|wd)?\b|passw|pwd|secret|token|api[-_.]?key|private[-_.]?key|access[-_.]?key|"
                          r"credential|auth|jdbc|dsn|connection[-_.]?string|\bkey\b|_key$|\.key$", re.I)
_URL_USERINFO = re.compile(r"://[^/\s:@]+:[^/\s@]+@")
_MASKED = re.compile(r"^\*+$")

# имена стендов в адресах серверов спецификации
_STAGE_WORDS = {"dev", "develop", "development", "stage", "staging", "stg", "test", "testing", "qa", "uat", "preprod",
                "sandbox", "int", "integration"}
_INTERNAL_SUFFIX = (".local", ".internal", ".intranet", ".corp", ".lan", ".home.arpa", ".localdomain", ".intra",
                    ".private", ".svc", ".cluster.local")


# ---------------------------------------------------------------- признаки без запросов
def hints(headers: dict[str, str], cookies: list[dict], page: str, services: list[dict]) -> dict | None:
    """Признаки Java/Spring по ответу на GET / (заголовки - все, в нижнем регистре; cookies - имена; services -
    определение службы): {"java": [признаки]} или None."""
    signs: list[str] = []
    products = {str(s.get("product") or "") for s in services or [] if isinstance(s, dict)}
    if products & {"tomcat", "jetty"}:
        signs.append("server " + "/".join(sorted(products & {"tomcat", "jetty"})))
    if _JAVA_SERVER.search(headers.get("server", "")):
        signs.append("Server header")
    if _JAVA_POWERED.search(headers.get("x-powered-by", "")):
        signs.append("X-Powered-By header")
    if "x-application-context" in headers:
        signs.append("X-Application-Context header")
    if any(str(c.get("name", "")).upper() == "JSESSIONID" for c in cookies or [] if isinstance(c, dict)):
        signs.append("cookie JSESSIONID")
    if _WHITELABEL.search(page[:READ]):
        signs.append("Whitelabel Error Page")
    return {"java": signs[:4]} if signs else None


def _hosts(host_header: str, ip: str) -> set[str]:
    return {host_header.strip("[]").lower(), ip.lower()}


def same_origin(ref: str, page_path: str, hosts: set[str], port: int, tls: bool) -> str | None:
    """Путь ссылки, если она ведет на тот же хост и порт (относительная - от page_path); иначе None."""
    ref = html.unescape(ref or "").strip()
    if not ref or len(ref) > 500 or ref.lower().startswith(crawl.SKIP_SCHEMES):
        return None
    scheme = "https" if tls else "http"
    try:
        u = urlsplit(urljoin(f"{scheme}://kaskan-origin.invalid:{port}{page_path}", ref))
        uport = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return None
    host = (u.hostname or "").lower()
    if u.scheme not in ("http", "https") or uport != port or (host != "kaskan-origin.invalid" and host not in hosts):
        return None
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if len(path) > 300 or not path.isprintable() or " " in path:
        return None
    return path


def links(bodies: dict[str, str], host_header: str, ip: str, port: int, tls: bool,
          limit: int = DEEP_MAX_LINKS) -> list[str]:
    """Пути документации и GraphQL из прочитанных страниц обхода (href, src и строки с путем в коде страницы)."""
    hosts = _hosts(host_header, ip)
    out: list[str] = []
    for page_path, body in bodies.items():
        refs = [m.group(1) or m.group(2) or m.group(3) or "" for m in crawl.LINK.finditer(body)]
        refs += [m.group(1) for m in _QUOTED_PATH.finditer(body)]
        for raw in refs:
            if not _DOC_LINK.search(raw):
                continue
            path = same_origin(raw, page_path, hosts, port, tls)
            bare = path.split("?", 1)[0] if path else ""
            if path and _DOC_LINK.search(bare) and not crawl.STATIC.search(bare) and path not in out \
                    and not crawl.SKIP.search(path):
                out.append(path)
                if len(out) >= limit:
                    return out
    return out


# ---------------------------------------------------------------- разбор документов
@dataclass
class Spec:
    path: str
    kind: str  # openapi (3.x) или swagger (2.0)
    version: str = ""
    title: str = ""
    api_version: str = ""
    paths: int = 0
    operations: int = 0
    write: int = 0
    noauth: int = 0  # изменяющих операций без требования security
    noauth_examples: list[str] = field(default_factory=list)
    schemes: list[str] = field(default_factory=list)  # типы схем безопасности
    global_security: bool = False
    servers: list[str] = field(default_factory=list)
    internal: list[str] = field(default_factory=list)  # «адрес (почему)»
    stages: list[str] = field(default_factory=list)
    parsed: bool = True  # False - не разобрана (слишком большая или битая), известно только, что это спецификация
    truncated: bool = False  # путей больше MAX_PATH_ITEMS: разобрана часть
    digest: str = ""


_BRACKETS = re.compile(r"[^\[\]{}]+")


def _too_deep(text: str) -> bool:
    """YAML вложен глубже MAX_YAML_DEPTH скобок или MAX_YAML_INDENT пробелов отступа: построитель libyaml
    рекурсивен, такой документ не разбираем (кавычки не учитываются - лишний отказ лучше переполнения стека)."""
    depth = top = 0
    for ch in _BRACKETS.sub("", text):
        depth = depth + 1 if ch in "[{" else max(0, depth - 1)
        top = max(top, depth)
        if top > MAX_YAML_DEPTH:
            return True
    return any(len(line) - len(line.lstrip(" ")) > MAX_YAML_INDENT for line in text.splitlines())


def load_doc(body: str) -> object:
    """JSON или YAML (безопасный загрузчик) из тела ответа; None - не разобрать. Ошибки разбора, глубокая
    вложенность и теги YAML не выходят наружу."""
    text = body.lstrip("﻿ \t\r\n")
    if not text:
        return None
    try:
        if text[0] in "{[":
            return json.loads(text)
        if len(text) <= YAML_MAX and _YAML_SPEC.search(text[:4096]) and not _too_deep(text):
            return yaml.load(text, Loader=_SafeLoader)  # noqa: S506 - только безопасный загрузчик
    except Exception:  # ValueError, RecursionError, YAMLError...: недоверенный документ не должен ронять скан
        return None
    return None


def looks_like_spec(body: str) -> bool:
    """Начало тела похоже на спецификацию, даже если ее не разобрать (обрезана, битая)."""
    head = body[:4096]
    return bool(_JSON_SPEC.search(head) or _YAML_SPEC.search(head)) and "paths" in body[:SPEC_READ]


def _text(v: object, n: int = 80) -> str:
    return clean(v, n) if isinstance(v, str) else (clean(str(v), n) if isinstance(v, int | float) else "")


def _secured(requirement: object) -> bool:
    """Требование security операции: список альтернатив; пустой список или пустой объект среди них - вход не нужен."""
    if not isinstance(requirement, list) or not requirement:
        return False
    return all(isinstance(x, dict) and len(x) > 0 for x in requirement)


def classify_host(host: str, own: set[str]) -> tuple[str, str]:
    """(почему адрес внутренний, имя стенда) для хоста из servers/host: "" - нет."""
    host = host.strip("[]").lower().rstrip(".")
    if not host or host in own or "{" in host:
        return "", ""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    if addr is not None:
        return ("private address" if ip_class(addr) == "private" else ""), ""
    if host == "localhost" or host.endswith(".localhost"):
        return "", ""
    internal = ""
    if host.endswith(_INTERNAL_SUFFIX):
        internal = "internal domain"
    elif "." not in host:
        internal = "internal name"
    labels = set(re.split(r"[.\-_]", host))
    stage = next((w for w in sorted(_STAGE_WORDS) if w in labels), "")
    return internal, stage


def _server_urls(doc: dict) -> list[str]:
    out: list[str] = []
    if "openapi" in doc:
        for s in (doc.get("servers") if isinstance(doc.get("servers"), list) else [])[:20]:
            if isinstance(s, dict) and isinstance(s.get("url"), str):
                out.append(s["url"])
    elif isinstance(doc.get("host"), str):
        schemes = doc.get("schemes") if isinstance(doc.get("schemes"), list) else []
        scheme = next((x for x in schemes if isinstance(x, str)), "https")
        base = doc.get("basePath") if isinstance(doc.get("basePath"), str) else ""
        out.append(f"{scheme}://{doc['host']}{base}")
    return out


def analyze_spec(doc: object, path: str, own: set[str]) -> Spec | None:
    """Разбор спецификации OpenAPI 3 / Swagger 2 без разворачивания $ref; None - это не спецификация."""
    if not isinstance(doc, dict):
        return None
    kind = "openapi" if "openapi" in doc else "swagger" if "swagger" in doc else ""
    paths = doc.get("paths")
    if not kind or not isinstance(paths, dict):
        return None
    spec = Spec(path=path, kind=kind, version=_text(doc.get(kind), 20))
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    spec.title, spec.api_version = _text(info.get("title"), 60), _text(info.get("version"), 30)
    if kind == "openapi":
        comps = doc.get("components") if isinstance(doc.get("components"), dict) else {}
        schemes = comps.get("securitySchemes")
    else:
        schemes = doc.get("securityDefinitions")
    types: list[str] = []
    for item in list(schemes.values())[:20] if isinstance(schemes, dict) else []:
        if not isinstance(item, dict):
            continue
        t = _text(item.get("type"), 20)
        extra = _text(item.get("scheme") or item.get("in"), 20)
        label = f"{t} ({extra})" if t and extra else t
        if label and label not in types:
            types.append(label)
    spec.schemes = types
    global_sec = doc.get("security")
    spec.global_security = _secured(global_sec)
    keys: list[str] = []
    for n, (p, item) in enumerate(paths.items()):
        if n >= MAX_PATH_ITEMS:
            spec.truncated = True
            break
        spec.paths += 1
        keys.append(str(p)[:200])
        if not isinstance(item, dict):
            continue
        for m in _METHODS:
            op = item.get(m)
            if not isinstance(op, dict):
                continue
            spec.operations += 1
            if m not in _WRITE:
                continue
            spec.write += 1
            if not _secured(op["security"] if "security" in op else global_sec):
                spec.noauth += 1
                if len(spec.noauth_examples) < EXAMPLES:
                    spec.noauth_examples.append(f"{m.upper()} {clean(str(p), 100)}")
    for url in _server_urls(doc):
        shown = clean(url, 120)
        if shown and shown not in spec.servers and len(spec.servers) < 5:
            spec.servers.append(shown)
        ref = url if "://" in url else (f"http://{url}" if not url.startswith("/") else "")
        try:
            host = (urlsplit(ref).hostname or "") if ref else ""
        except ValueError:
            host = ""
        internal, stage = classify_host(host, own)
        if internal and len(spec.internal) < 5:
            spec.internal.append(f"{clean(host, 80)} ({internal})")
        if stage and len(spec.stages) < 5:
            spec.stages.append(clean(host, 80))
    digest = hashlib.sha256(("\n".join(sorted(keys)) + "\0" + spec.title).encode("utf-8", "replace"))
    spec.digest = digest.hexdigest()[:16]
    return spec


def config_urls(doc: object) -> list[str]:
    """Адреса спецификаций из конфигурации Swagger UI (/swagger-config: url, urls[], configUrl) или списка групп
    springfox (/swagger-resources: [{url}])."""
    out: list[str] = []
    items: list = []
    if isinstance(doc, dict):
        for key in ("configUrl", "url"):
            if isinstance(doc.get(key), str):
                out.append(doc[key])
        items = doc.get("urls") if isinstance(doc.get("urls"), list) else []
    elif isinstance(doc, list):
        items = doc
    for x in items[:20]:
        if isinstance(x, dict) and isinstance(x.get("url"), str):
            out.append(x["url"])
        elif isinstance(x, dict) and isinstance(x.get("location"), str):
            out.append(x["location"])
    return out


def ui_urls(body: str) -> tuple[list[str], list[str]]:
    """(адреса спецификаций, скрипты с настройками) со страницы Swagger UI, ReDoc, RapiDoc, Scalar."""
    page = body[:READ]
    if not _UI_PAGE.search(page):
        return [], []
    refs = [m.group(1) for m in _UI_URL.finditer(page)] + [m.group(1) for m in _REDOC_INIT.finditer(page)]
    return refs[:20], [m.group(1) for m in _UI_SCRIPT.finditer(page)][:3]


def ui_pages(bodies: dict[str, str], limit: int = MAX_UI_PAGES) -> dict[str, str]:
    """Страницы обхода, которые сами - Swagger UI, ReDoc, RapiDoc или Scalar со ссылкой на спецификацию (у API-сервиса
    так часто устроен корень /): путь -> начало тела. Адреса спецификации берутся из уже прочитанной страницы, без
    повторного запроса; links() такую страницу не дает - ссылки на скрипты UI (swagger-initializer.js) там отсеяны
    как статика, а адрес спецификации без слов swagger/openapi не отличить от других строк."""
    out: dict[str, str] = {}
    for path, body in bodies.items():
        refs, scripts = ui_urls(body)
        if refs or scripts:
            out[path] = body[:READ]
            if len(out) >= limit:
                break
    return out


# адрес спецификации в строке скрипта, даже если в url: передана переменная (const defaultUrl = "/v2/swagger.json")
_JS_SPEC = re.compile(r"""["'`=]((?:https?://[^"'`\s,<>/]{1,100})?/[A-Za-z0-9_./~-]{0,200}"""
                      r"""(?:swagger|openapi|api-docs)[A-Za-z0-9_./~-]{0,80}\.(?:json|ya?ml))\b""", re.I)


def _js_urls(body: str) -> list[str]:
    """Ссылки на конфигурацию и спецификацию из swagger-initializer.js: url/configUrl, затем строки с путем
    спецификации. Чужие хосты отсеивает same_origin."""
    text = body[:READ]
    out: list[str] = []
    for ref in [*(m.group(1) for m in _UI_URL.finditer(text)), *(m.group(1) for m in _JS_SPEC.finditer(text))]:
        if ref not in out:
            out.append(ref)
    return out[:20]


@dataclass
class GraphQL:
    path: str
    introspection: bool = False
    types: int = 0
    queries: int = 0
    mutations: int = 0
    mutation_names: list[str] = field(default_factory=list)
    subscriptions: bool = False
    error: str = ""  # почему интроспекция не прошла (сообщение сервера)


_GQL_ERROR = re.compile(r"introspection|graphql|query|operation|__schema|preflight|csrf|\bget\b|must provide|"
                        r"syntax", re.I)


def analyze_graphql(path: str, body: str) -> GraphQL | None:
    """Ответ GraphQL на интроспекцию; None - это не GraphQL (страница SPA, другой JSON)."""
    try:
        doc = json.loads(body.lstrip("﻿ \t\r\n")) if body.lstrip()[:1] == "{" else None
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    data = doc.get("data") if isinstance(doc.get("data"), dict) else None
    schema = data.get("__schema") if data else None
    if isinstance(schema, dict):
        g = GraphQL(path, introspection=True)
        types = schema.get("types") if isinstance(schema.get("types"), list) else []
        g.types = sum(1 for t in types[:20000] if isinstance(t, dict) and not str(t.get("name") or "").startswith("__"))
        for key, attr in (("queryType", "queries"), ("mutationType", "mutations")):
            root = schema.get(key) if isinstance(schema.get(key), dict) else {}
            fields = root.get("fields") if isinstance(root.get("fields"), list) else []
            setattr(g, attr, len(fields))
            if attr == "mutations":
                g.mutation_names = [clean(str(f.get("name")), 60) for f in fields[:EXAMPLES]
                                    if isinstance(f, dict) and f.get("name")]
        g.subscriptions = isinstance(schema.get("subscriptionType"), dict)
        return g
    errors = doc.get("errors")
    if isinstance(errors, list) and errors and isinstance(errors[0], dict):
        message = str(errors[0].get("message") or "")
        if _GQL_ERROR.search(message):
            return GraphQL(path, error=clean(message, 120))
    return None


@dataclass
class Actuator:
    path: str
    endpoints: list[str] = field(default_factory=list)
    internal: list[str] = field(default_factory=list)  # внутренние адреса в ссылках индекса
    env: dict | None = None  # properties, sources, shown, secrets [(имя, длина)], profiles
    mappings: dict | None = None  # routes, write, examples


def analyze_actuator(path: str, body: str, own: set[str]) -> Actuator | None:
    """Индекс /actuator: {"_links": {имя: {href, templated}}} (Boot 2/3) или {"links": [{rel, href}]} (Boot 1)."""
    try:
        doc = json.loads(body) if body.lstrip()[:1] == "{" else None
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    entries: list[tuple[str, str, bool]] = []
    if isinstance(doc.get("_links"), dict):
        for name, v in list(doc["_links"].items())[:200]:
            if isinstance(v, dict):
                entries.append((str(name), str(v.get("href") or ""), bool(v.get("templated"))))
    elif isinstance(doc.get("links"), list):
        for v in doc["links"][:200]:
            if isinstance(v, dict):
                entries.append((str(v.get("rel") or ""), str(v.get("href") or ""), False))
    if not entries:
        return None
    act = Actuator(path)
    for name, href, templated in entries:
        name = clean(name, 40)
        if templated or not name or name == "self" or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", name, re.I):
            continue
        if name not in act.endpoints:
            act.endpoints.append(name)
        try:
            host = urlsplit(href).hostname or ""
        except ValueError:
            host = ""
        internal, _stage = classify_host(host, own)
        if internal and len(act.internal) < 3 and (shown := f"{clean(host, 80)} ({internal})") not in act.internal:
            act.internal.append(shown)
    if not act.endpoints:
        return None
    return act


def _env_pairs(doc: dict) -> tuple[list[tuple[str, object]], int, list[str]]:
    """(имя, значение) свойств /actuator/env, число источников, профили. Boot 2/3: propertySources[].properties
    {имя: {value}}; Boot 1: {источник: {имя: значение}}."""
    pairs: list[tuple[str, object]] = []
    profiles = doc.get("activeProfiles") or doc.get("profiles")
    shown_profiles = [clean(str(p), 30) for p in profiles[:5]] if isinstance(profiles, list) else []
    sources = 0
    if isinstance(doc.get("propertySources"), list):
        for src in doc["propertySources"][:200]:
            props = src.get("properties") if isinstance(src, dict) else None
            if not isinstance(props, dict):
                continue
            sources += 1
            for name, v in props.items():
                if len(pairs) >= MAX_PROPS:
                    break
                pairs.append((str(name), v.get("value") if isinstance(v, dict) else v))
    else:
        for key, props in list(doc.items())[:200]:
            if key in ("profiles", "activeProfiles") or not isinstance(props, dict):
                continue
            sources += 1
            for name, v in props.items():
                if len(pairs) >= MAX_PROPS:
                    break
                pairs.append((str(name), v))
    return pairs, sources, shown_profiles


def analyze_env(body: str) -> dict | None:
    """Сводка /actuator/env без значений: сколько свойств и источников, у скольких значения видны, имена свойств,
    похожих на секреты, с открытым значением (только длина значения)."""
    try:
        doc = json.loads(body) if body.lstrip()[:1] == "{" else None
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    pairs, sources, profiles = _env_pairs(doc)
    if not pairs:
        return None
    shown = 0
    leaked: list[tuple[str, int]] = []
    for name, value in pairs:
        if value is None or isinstance(value, dict | list):
            continue
        text = str(value)
        if _MASKED.match(text) or text == "":
            continue
        shown += 1
        if (_SECRET_NAME.search(name) or _URL_USERINFO.search(text)) and len(leaked) < EXAMPLES:
            leaked.append((clean(name, 80), len(text)))
    return {"properties": len(pairs), "sources": sources, "shown": shown, "secrets": leaked, "profiles": profiles}


_PREDICATE = re.compile(r"\{\s*(?:([A-Z,\s]+?)\s+)?\[([^\]]{1,200})\]")
_BOOT1_KEY = re.compile(r"^\{\[([^\]]{1,200})\](?:.*?methods=\[([A-Z,\s]*)\])?")


def analyze_mappings(body: str) -> dict | None:
    """Маршруты приложения из /actuator/mappings (Boot 2/3: contexts.*.mappings.dispatcherServlets|Handlers;
    Boot 1: ключи вида {[/путь],methods=[POST]}): число маршрутов, изменяющих и примеры. Обработчики самого
    Spring (actuator, /error, статика) не считаются."""
    try:
        doc = json.loads(body) if body.lstrip()[:1] == "{" else None
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    routes: list[tuple[list[str], str]] = []

    def add(methods: list[str], pattern: str, handler: str) -> None:
        if len(routes) >= MAX_ROUTES or not pattern:
            return
        if handler.startswith(("org.springframework.boot", "ResourceHttpRequestHandler")) or "Actuator" in handler:
            return
        routes.append(([m.upper() for m in methods if isinstance(m, str)][:8], clean(pattern, 100)))

    contexts = doc.get("contexts") if isinstance(doc.get("contexts"), dict) else {}
    for ctx in list(contexts.values())[:10]:
        mappings = ctx.get("mappings") if isinstance(ctx, dict) and isinstance(ctx.get("mappings"), dict) else {}
        for kind in ("dispatcherServlets", "dispatcherHandlers"):
            groups = mappings.get(kind) if isinstance(mappings.get(kind), dict) else {}
            for entries in list(groups.values())[:10]:
                for e in entries[:MAX_ROUTES] if isinstance(entries, list) else []:
                    if not isinstance(e, dict):
                        continue
                    handler = str(e.get("handler") or "")
                    details = e.get("details") if isinstance(e.get("details"), dict) else {}
                    cond = details.get("requestMappingConditions") if isinstance(
                        details.get("requestMappingConditions"), dict) else None
                    if cond is not None:
                        methods = cond.get("methods") if isinstance(cond.get("methods"), list) else []
                        for pattern in (cond.get("patterns") if isinstance(cond.get("patterns"), list) else [])[:3]:
                            add(methods, str(pattern), handler)
                    elif m := _PREDICATE.match(str(e.get("predicate") or "")):
                        add((m.group(1) or "").replace(",", " ").split(), m.group(2).split(",")[0].strip(), handler)
    if not contexts:  # Boot 1
        for key, v in list(doc.items())[:MAX_ROUTES]:
            if m := _BOOT1_KEY.match(str(key)):
                handler = str(v.get("method") or "") if isinstance(v, dict) else ""
                add((m.group(2) or "").replace(",", " ").split(), m.group(1).split("||")[0].strip(), handler)
    if not routes:
        return None
    write = [r for r in routes if set(r[0]) & {"POST", "PUT", "PATCH", "DELETE"}]
    return {"routes": len(routes), "write": len(write),
            "examples": [f"{'|'.join(m)} {p}" for m, p in write[:EXAMPLES]]}


@dataclass
class Debug:
    framework: str  # django, rails
    patterns: int = 0
    write: int = 0
    examples: list[str] = field(default_factory=list)


def _strip(fragment: str, n: int = 80) -> str:
    return clean(_SPACE.sub(" ", html.unescape(_TAG.sub(" ", fragment))), n)


def analyze_debug(status: int | None, body: str) -> Debug | None:
    """Страница 404 в режиме отладки: Django (DEBUG = True и список URL-шаблонов) или Rails (Routing Error со
    списком маршрутов)."""
    if status != 404 or not body:
        return None
    page = body[:READ]
    if _DJANGO_DEBUG.search(page) and "URLconf" in page:
        d = Debug("django")
        if m := _DJANGO_LIST.search(body[:BASE_READ]):
            items = [_strip(x) for x in _LI.findall(m.group(1))]
            items = [x for x in items if x]
            d.patterns, d.examples = len(items), items[:EXAMPLES]
        return d
    if _RAILS_DEBUG.search(page):
        d = Debug("rails")
        for row in _RAILS_ROW.findall(body[:BASE_READ])[:MAX_ROUTES]:
            path = _RAILS_PATH.search(row)
            verb = _RAILS_VERB.search(row)
            if not path:
                continue
            d.patterns += 1
            verbs = _SPACE.sub("", verb.group(1)) if verb else ""
            if set(verbs.split("|")) & {"POST", "PUT", "PATCH", "DELETE"}:
                d.write += 1
                if len(d.examples) < EXAMPLES:
                    d.examples.append(f"{verbs} {clean(html.unescape(path.group(1)), 100)}")
        if d.patterns == 0:
            return None
        return d
    return None


# ---------------------------------------------------------------- пробы
@dataclass
class Result:
    """Что нашли на одном веб-порту."""
    specs: list[Spec] = field(default_factory=list)
    graphql: list[GraphQL] = field(default_factory=list)
    actuator: Actuator | None = None
    debug: Debug | None = None
    requests: int = 0
    complete: bool = True
    web_loc: str = ""


async def scan(guard: Guard, ip: str, port: int, host_header: str, tls: bool, server_name: str | None,
               web_loc: str, found: dict | None = None, page_links: list[str] | None = None, *, deep: bool = False,
               own: set[str] | None = None, budget_s: float | None = None,
               pages: dict[str, str] | None = None) -> Result:
    """Документация API, GraphQL, Actuator и страница отладки на веб-порту. found - hints() главной, page_links -
    links() страниц обхода, pages - ui_pages() страниц обхода (UI документации, уже прочитанные), own - имена и
    адреса самого объекта (они не считаются внутренними)."""
    res = Result(web_loc=web_loc)
    found = found or {}
    own = {x.lower() for x in (own or set())} | _hosts(host_header, ip)
    hosts = _hosts(host_header, ip)
    max_requests = DEEP_MAX_REQUESTS if deep else MAX_REQUESTS
    loop = asyncio.get_running_loop()
    deadline = loop.time() + (budget_s if budget_s is not None else DEEP_BUDGET if deep else BUDGET)
    seen: set[str] = set()
    base_status: list[int | None] = [None]

    async def get(path: str, limit: int = READ, extra: dict[str, str] | None = None, *,
                  base: bool = False) -> tuple | None:
        left = deadline - loop.time()
        if left <= 0 or res.requests >= max_requests:
            res.complete = False
            return None
        res.requests += 1
        try:
            status, headers, body = await asyncio.wait_for(fingerprint.http_request(
                guard, ip, port, "GET", path, host_header, tls, server_name, extra, limit=limit), left)
        except TimeoutError:
            res.complete = False
            return None
        if base:
            base_status[0] = status
        # сбой, 429 или ошибка сервера: что на этом пути, не определить. Сайт, который и на несуществующий путь
        # отвечает той же 5xx, так отвечает на все - это не сбой
        if status is None or status == 429 or (status >= 500 and status != base_status[0]):
            res.complete = False
        return status, headers, body

    async def doc_page(path: str, depth: int = 0, page: str | None = None) -> None:
        """Спецификация, конфигурация Swagger UI или страница UI по пути; из UI и конфигурации - дальше по ссылкам.
        page - тело уже прочитанной страницы (обход сайта): без запроса."""
        if path in seen or len(res.specs) >= MAX_SPECS:
            return
        seen.add(path)
        if page is None:
            got = await get(path, SPEC_READ)
            if got is None:
                return
            status, _headers, body = got
            if status != 200 or not body:
                return
        else:
            body = page
        doc = await asyncio.to_thread(load_doc, body) if len(body) > 256 * 1024 else load_doc(body)
        if (spec := analyze_spec(doc, path, own)) is not None:
            if all(s.digest != spec.digest for s in res.specs):
                res.specs.append(spec)
            return
        if doc is None and looks_like_spec(body):
            if all(s.path != path for s in res.specs) and not any(not s.parsed for s in res.specs):
                res.specs.append(Spec(path=path, kind="openapi" if "openapi" in body[:4096] else "swagger",
                                      parsed=False, digest=f"raw:{path}"))
            return
        if depth >= 3:
            return
        refs = config_urls(doc) if doc is not None else []
        scripts: list[str] = []
        if not refs and doc is None:
            refs, scripts = ui_urls(body)
            if path.split("?", 1)[0].endswith(".js"):
                refs = _js_urls(body)
        follow: list[str] = []
        for ref in [*refs, *scripts]:
            sub = same_origin(ref, path, hosts, port, tls)
            if sub and sub not in seen and sub not in follow and not crawl.SKIP.search(sub):
                follow.append(sub)
        for sub in follow[:MAX_FOLLOW]:
            await doc_page(sub, depth + 1)

    token = secrets.token_hex(6)
    base = await get(f"/kaskan-{token}/", BASE_READ, base=True)
    if base is None:
        return res
    status, _headers, body = base
    res.debug = analyze_debug(status, body)
    java = bool(found.get("java")) or bool(_SPRING_ERROR.search(body[:READ]) or _WHITELABEL.search(body[:READ]))

    # OpenAPI: типовые пути - до первой спецификации
    for path in (*SPEC_PATHS, *(DEEP_SPEC_PATHS if deep else ())):
        if res.specs or res.requests >= max_requests:
            break
        await doc_page(path)

    # GraphQL: интроспекция GET-запросом
    link_paths = list(page_links or [])[:DEEP_MAX_LINKS if deep else MAX_LINKS]
    gql_paths = [*GRAPHQL_PATHS, *(DEEP_GRAPHQL_PATHS if deep else ())]
    gql_paths += [p.split("?", 1)[0] for p in link_paths if re.search(r"graphql", p, re.I)
                  and not re.search(r"graphiql|playground|voyager|altair|\.(?:js|css|html?)$", p, re.I)]
    query = "?query=" + quote(INTROSPECTION, safe="")
    for path in dict.fromkeys(gql_paths):
        if any(g.introspection for g in res.graphql):
            break
        got = await get(path + query, GQL_READ, {"apollo-require-preflight": "true"})
        if got is None:
            break
        if got[0] in (200, 400, 401, 403, 405) and (g := analyze_graphql(path, got[2])):
            res.graphql.append(g)

    # Spring Boot Actuator: по признакам Java/Spring, в глубоком профиле - всегда
    if java or deep:
        got = await get("/actuator")
        if got is not None and got[0] == 200 and (act := analyze_actuator("/actuator", got[2], own)):
            res.actuator = act
            if "env" in act.endpoints and (r := await get("/actuator/env", SPEC_READ)) is not None and r[0] == 200:
                act.env = await asyncio.to_thread(analyze_env, r[2])
            if "mappings" in act.endpoints and (r := await get("/actuator/mappings", SPEC_READ)) is not None \
                    and r[0] == 200:
                act.mappings = await asyncio.to_thread(analyze_mappings, r[2])

    # страницы UI и ссылки из обхода - если типовые пути спецификации не дали; сначала UI, уже прочитанный обходом
    # (корень / у API-сервиса), - без запроса
    for path, page in list((pages or {}).items())[:MAX_UI_PAGES]:
        if res.specs:
            break
        await doc_page(path, page=page)
    if not res.specs:
        for path in (*UI_PATHS, *(DEEP_UI_PATHS if deep else ())):
            if res.specs:
                break
            await doc_page(path)
    for path in link_paths:
        if res.specs or re.search(r"graphql|graphiql", path, re.I):
            continue
        await doc_page(path)
    return res


# ---------------------------------------------------------------- результат: инвентарь и находки
def inventory(res: Result) -> list[dict]:
    """Что видно на порту (hosts[].open_ports[].apidocs): без тел ответов, строки чищены."""
    out: list[dict] = []
    for s in res.specs:
        item: dict = {"kind": "openapi", "path": clean(s.path, 200), "spec": s.kind, "version": s.version}
        if s.parsed:
            item |= {"paths": s.paths, "operations": s.operations, "write": s.write, "noauth": s.noauth,
                     "schemes": s.schemes[:5]}
        out.append(item)
    for g in res.graphql:
        out.append({"kind": "graphql", "path": clean(g.path, 200), "introspection": g.introspection,
                    "types": g.types, "mutations": g.mutations})
    if res.actuator:
        a = res.actuator
        item = {"kind": "actuator", "path": a.path, "endpoints": a.endpoints[:30]}
        if a.mappings:
            item |= {"routes": a.mappings["routes"], "write": a.mappings["write"]}
        out.append(item)
    if res.debug:
        out.append({"kind": "debug", "framework": res.debug.framework, "patterns": res.debug.patterns})
    return out


# правило, название, описание, как исправить
RULES: dict[str, tuple[str, str, str]] = {
    "openapi": (
        "API documentation (OpenAPI/Swagger) is reachable from the internet",
        "The API description opens without login: every endpoint, parameter and data model of the API is listed, so "
        "an attacker does not have to guess the API surface and goes straight to the operations that change data or "
        "lack checks.",
        "Serve the documentation only inside the company network or behind login (turn it off in production: "
        "springdoc.api-docs.enabled=false, FastAPI openapi_url=None, Swashbuckle only in Development), or deny its "
        "paths in the web server."),
    "openapi_noauth": (
        "API documentation lists data-changing operations without authentication",
        "The API description has POST, PUT, PATCH or DELETE operations with no security requirement (no security "
        "scheme in the document, or security: [] on the operation). Either the API really accepts them without login, "
        "or the documentation is wrong; the scanner did not call any operation to check.",
        "Check that each listed operation requires authentication in the API itself, describe the security scheme "
        "in the document (securitySchemes and security) and close the documentation from the internet."),
    "openapi_internal": (
        "API documentation reveals internal server addresses",
        "The servers section (or host in Swagger 2) of the API description names private addresses or internal "
        "names: they show the internal network layout and test stands, which are usually protected weaker.",
        "Put only the public API address into servers (or a relative path), build the documentation without the "
        "internal stands, and close it from the internet."),
    "graphql_introspection": (
        "GraphQL introspection is open",
        "The GraphQL endpoint answers the introspection query without login: it returns the whole schema - every "
        "query, mutation and type, including internal and admin operations. The query was sent with GET, so the "
        "endpoint also accepts GET requests (CSRF). The scanner did not run any mutation.",
        "Turn off introspection in production (Apollo Server introspection: false, graphql-java, Hasura, "
        "Strawberry and others have the same option), require login for the endpoint, accept only POST with "
        "application/json and limit query depth and cost."),
    "actuator": (
        "Spring Boot Actuator endpoints are reachable from the internet",
        "The /actuator index opens without login and lists management endpoints of the application: env and "
        "configprops show its configuration with passwords, heapdump gives the memory with keys and sessions, "
        "loggers, refresh, restart and shutdown change the application, mappings lists every route.",
        "Expose over HTTP only health (management.endpoints.web.exposure.include=health), move the management "
        "endpoints to a separate internal port (management.server.port) and require login for them with Spring "
        "Security."),
    "actuator_env": (
        "Spring Boot Actuator env shows the application configuration",
        "/actuator/env answers without login with the application properties and environment variables: database "
        "addresses, passwords and keys that Spring does not mask by name, the active profiles. The scanner keeps only "
        "property names and value lengths.",
        "Close /actuator/env from the internet (management.endpoints.web.exposure.include=health), keep "
        "management.endpoint.env.show-values=NEVER and change every password and key that was shown."),
    "debug_django": (
        "Django debug mode is on",
        "The site runs with DEBUG = True: the 404 page lists the URL patterns of the application, and error pages "
        "show code, settings and request data.",
        "Set DEBUG = False in the production settings (and ALLOWED_HOSTS), restart the application and change the "
        "keys and passwords that could have been shown on error pages."),
    "debug_rails": (
        "Rails development mode is on",
        "The site answers with the Routing Error page of the development mode: it lists every route of the "
        "application with methods, and exception pages show code and request data.",
        "Run the application with RAILS_ENV=production (config.consider_all_requests_local = false) and restart it."),
}


def _rule(check: str, severity: str, location: str, evidence: str) -> dict:
    title, description, remediation = RULES[check]
    return make(SOURCE, f"apidocs.{check}", title, severity, location, evidence=evidence, description=description,
                remediation=remediation)


def _list(items: list[str], total: int | None = None) -> str:
    more = f" and {total - len(items)} more" if total is not None and total > len(items) else ""
    return ", ".join(items) + more


def findings(res: Result) -> list[dict]:
    out = []
    for s in res.specs:
        loc = res.web_loc + s.path
        name = f"{'OpenAPI' if s.kind == 'openapi' else 'Swagger'} {s.version}".strip()
        if not s.parsed:
            out.append(_rule("openapi", "low", loc, f"{name}: the document is too large or invalid, not analyzed"))
            continue
        if s.paths == 0:
            continue
        what = f"{name}" + (f" \"{s.title}\"" if s.title else "") + (f" {s.api_version}" if s.api_version else "")
        parts = [f"{what}: {s.paths} paths, {s.operations} operations, {s.write} change data (POST/PUT/PATCH/DELETE)"]
        parts.append(f"security schemes: {', '.join(s.schemes)}" if s.schemes else "no security schemes")
        if s.servers:
            parts.append(f"servers: {', '.join(s.servers)}")
        if s.stages:
            parts.append(f"stand names: {', '.join(s.stages)}")
        if s.truncated:
            parts.append(f"only the first {MAX_PATH_ITEMS} paths analyzed")
        out.append(_rule("openapi", "low", loc, "; ".join(parts)))
        if s.noauth:
            why = ("the document has no security schemes" if not s.schemes else
                   "no global security requirement" if not s.global_security else "security: [] on the operations")
            out.append(_rule("openapi_noauth", "medium", loc,
                             f"{s.noauth} of {s.write} data-changing operations have no security requirement ({why}): "
                             f"{_list(s.noauth_examples, s.noauth)}; the operations were not called"))
        if s.internal:
            out.append(_rule("openapi_internal", "low", loc, f"servers: {', '.join(s.internal)}"))
    for g in res.graphql:
        if not g.introspection:
            continue
        parts = [f"introspection over GET: {g.types} types, {g.queries} queries, {g.mutations} mutations"]
        if g.mutation_names:
            parts.append(f"mutations: {_list(g.mutation_names, g.mutations)}")
        if g.subscriptions:
            parts.append("subscriptions: yes")
        parts.append("no mutation was run")
        out.append(_rule("graphql_introspection", "medium", res.web_loc + g.path, "; ".join(parts)))
    if (a := res.actuator) is not None:
        exposed = [e for e in a.endpoints if e not in ACTUATOR_HARMLESS]
        if exposed:
            severity = "high" if set(exposed) & ACTUATOR_DANGEROUS else "medium"
            parts = [f"/actuator lists {len(a.endpoints)} endpoints: {', '.join(a.endpoints[:30])}"]
            if "heapdump" in a.endpoints:
                parts.append("heapdump is listed - not requested by the scanner (a heap dump stops the JVM)")
            if a.mappings:
                m = a.mappings
                parts.append(f"mappings: {m['routes']} routes, {m['write']} change data"
                             + (f" ({_list(m['examples'], m['write'])})" if m["examples"] else ""))
            if a.internal:
                parts.append(f"links name internal hosts: {', '.join(a.internal)}")
            out.append(_rule("actuator", severity, res.web_loc + a.path, "; ".join(parts)))
        if a.env:
            e = a.env
            parts = [f"{e['properties']} properties in {e['sources']} source{'' if e['sources'] == 1 else 's'}, "
                     f"values shown for {e['shown']}"]
            if e["secrets"]:
                parts.append("secret-like with values: " + ", ".join(f"{n} ({ln} chars)" for n, ln in e["secrets"]))
            if e["profiles"]:
                parts.append(f"profiles: {', '.join(e['profiles'])}")
            parts.append("values are not stored by the scanner")
            out.append(_rule("actuator_env", "high" if e["shown"] else "medium", res.web_loc + a.path + "/env",
                             "; ".join(parts)))
    if (d := res.debug) is not None:
        if d.framework == "django":
            ev = "DEBUG = True: the 404 page lists " + (
                f"{d.patterns} URL patterns: {_list(d.examples, d.patterns)}" if d.patterns else "the URL patterns")
            out.append(_rule("debug_django", "medium", res.web_loc + "/", ev))
        else:
            ev = (f"the Routing Error page lists {d.patterns} routes, {d.write} change data"
                  + (f": {_list(d.examples, d.write)}" if d.examples else ""))
            out.append(_rule("debug_rails", "medium", res.web_loc + "/", ev))
    return out


# ---------------------------------------------------------------- дубли nuclei
# шаблоны nuclei (их rule_id без префикса и без «:матчер»), которые находят то же, что свои находки: при своей
# находке на том же адресе и порту находка nuclei убирается. Actuator - отдельно (по списку эндпоинтов)
NUCLEI_DUPS: dict[str, tuple[str, ...]] = {
    "openapi": ("web.api.swagger-api", "web.api.openapi", "web.api.redoc-api-docs", "panel.fastapi-docs"),
    "graphql_introspection": ("web.graphql.graphql-get-method", "web.graphql.graphql-field-suggestion"),
    "debug_django": ("nuclei.django-debug-config-enabled",),
}
# шаблон springboot-<имя> -> эндпоинт actuator; heapdump nuclei подтверждает сам (critical), он остается
_SPRING_ALIAS = {"liquidbase": "liquibase", "autoconfig": "conditions", "trace": "httptrace", "dump": "threaddump"}


def _origin(url: str) -> tuple[str, str, int]:
    try:
        u = urlsplit(url)
        return u.scheme, (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return "", "", 0


def drop_nuclei_dups(found: list[dict], hostname: str | None = None) -> None:
    """Убирает находки nuclei (main, expose, panels) о том же, что уже разобрали свои: документация, GraphQL GET,
    Django DEBUG, эндпоинты actuator из списка. Nuclei ходит по адресам IP, а место своей находки - имя сайта: при
    имени сайта совпадают схема и порт."""
    own: list[tuple[str, tuple[str, str, int], set[str]]] = []
    for f in found:
        if f.get("source") != SOURCE:
            continue
        check = f["rule_id"].removeprefix("apidocs.")
        endpoints: set[str] = set()
        if check == "actuator":
            m = re.search(r"endpoints: ([a-z0-9, -]+)", f.get("evidence", ""))
            endpoints = {x.strip() for x in m.group(1).split(",")} if m else set()
        elif check == "actuator_env":
            check, endpoints = "actuator", {"env"}
        own.append((check, _origin(f["location"]), endpoints))
    if not own:
        return
    name = (hostname or "").lower()

    def same(ours: tuple[str, str, int], theirs: tuple[str, str, int]) -> bool:
        return (ours[0], ours[2]) == (theirs[0], theirs[2]) and (ours[1] == theirs[1] or bool(name and ours[1] == name))

    def dup(f: dict) -> bool:
        if f.get("source") == SOURCE:
            return False
        rid = f["rule_id"].split(":", 1)[0]
        where = _origin(f["location"])
        for check, origin, endpoints in own:
            if not same(origin, where):
                continue
            if rid in NUCLEI_DUPS.get(check, ()):
                return True
            if check == "actuator":
                tid = rid.removeprefix("nuclei.").removeprefix("web.metrics.")
                if tid.startswith("springboot-") and tid != "springboot-heapdump":
                    ep = tid.removeprefix("springboot-")
                    if _SPRING_ALIAS.get(ep, ep) in endpoints:
                        return True
        return False

    found[:] = [f for f in found if not dup(f)]
