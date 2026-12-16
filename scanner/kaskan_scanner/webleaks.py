"""Секреты и source maps в коде сайта: страницы и свои JS-файлы, найденные обходом (crawl.py).

Только чтение, как у всего внешнего скана: GET через fingerprint.http_get (Guard, белый список методов),
тот же хост, схема и порт, что у веб-порта. Найденный ключ НЕ проверяется у его сервиса (никаких запросов
к api.github.com и т.п. с чужим ключом): панель не пользуется чужими учетными данными. Поэтому шаблоны
nuclei с такой проверкой исключены (tools.external_host_templates), а ключи ищет этот модуль по своим
шаблонам с малым числом ложных срабатываний.

Секреты (web.secret.<вид>): в страницах (начала HTML из обхода) и JS-файлах (до MAX_JS байт). Значение
в результат не попадает: только маска (первые 4 символа и длина) и где найдено. Примеры из документации
(AKIAIOSFODNN7EXAMPLE, your_api_key, xxxx) отбрасываются.

Source maps (web.sourcemap): для JS-файла - адрес из комментария sourceMappingURL или заголовка SourceMap,
иначе <файл>.map. Карта засчитывается, если это JSON с полями sources и mappings; с sourcesContent в ней
лежат исходники целиком (medium), без них - только пути и имена (low).

Находки - одна на вид ключа и одна на source maps на веб-порт (location - адрес порта), чтобы смена имени
сборки (main.3f2a.js) не превращала находку в «исправлено + новая». Источник - webcrawl.
"""

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from kaskan_scanner import fingerprint
from kaskan_scanner.findings import make, mask
from kaskan_scanner.guard import Guard
from kaskan_scanner.text import clean

SOURCE = "webcrawl"
MAX_JS_FILES = 20  # своих JS-файлов на порт (глубокий профиль - DEEP_MAX_JS_FILES)
DEEP_MAX_JS_FILES = 60
MAX_JS = 2 * 1024 * 1024  # байт одного JS-файла
MAX_MAP = 256 * 1024  # байт карты: для проверки формата и примеров путей хватает начала
MAX_MAPS = 10  # карт на порт
BUDGET = 60.0  # секунд на все файлы порта
MAX_PLACES = 3  # мест в доказательстве одной находки


@dataclass(frozen=True)
class Secret:
    kind: str
    title: str
    severity: str
    rx: re.Pattern
    group: int = 0  # группа со значением ключа (0 - все совпадение)


def _s(kind: str, title: str, severity: str, pattern: str, group: int = 0, flags: int = 0) -> Secret:
    return Secret(kind, title, severity, re.compile(pattern, flags), group)


# Только форматы с явным префиксом или контекстом: длинная случайная строка сама по себе не ключ.
SECRETS: tuple[Secret, ...] = (
    _s("aws-access-key", "AWS access key ID", "medium", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", 1),
    _s("aws-secret-key", "AWS secret access key", "high",
       r"(?i)(?:aws_?secret_?access_?key|secretAccessKey)[\"'\s]*[:=]\s*[\"']([A-Za-z0-9/+]{40})[\"']", 1),
    _s("github-token", "GitHub token", "high", r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b", 1),
    _s("gitlab-token", "GitLab token", "high", r"\b(gl(?:pat|rt|dt|ptt|ft|cbt|oas)-[A-Za-z0-9_-]{20,})\b", 1),
    _s("slack-token", "Slack token", "high", r"\b(xox[baprse]-[0-9A-Za-z-]{10,})\b", 1),
    _s("slack-webhook", "Slack webhook URL", "medium",
       r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/_-]{20,})", 1),
    _s("discord-webhook", "Discord webhook URL", "medium",
       r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{5,30}/[A-Za-z0-9_-]{60,})", 1),
    _s("stripe-secret-key", "Stripe secret key", "high", r"\b([sr]k_live_[0-9A-Za-z]{20,})\b", 1),
    _s("private-key", "Private key", "high",
       # только с телом ключа: голый заголовок бывает в коде библиотек (проверка формата PEM, справка)
       r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)"
       r"(?:\s|\\[rn])+(?:[A-Za-z-]+: ?[^\s\\]*(?:\s|\\[rn])+)*[A-Za-z0-9+/]{40}", 1),
    _s("google-oauth-secret", "Google OAuth client secret", "high", r"\b(GOCSPX-[A-Za-z0-9_-]{28})\b", 1),
    # ключ Google в коде страницы бывает нужен (Карты), опасен без ограничений по сайту и API
    _s("google-api-key", "Google API key", "low", r"\b(AIza[0-9A-Za-z_-]{35})\b", 1),
    _s("telegram-bot-token", "Telegram bot token", "high", r"\b(\d{8,10}:AA[0-9A-Za-z_-]{33})\b", 1),
    _s("sendgrid-key", "SendGrid API key", "high", r"\b(SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43})\b", 1),
    _s("mailgun-key", "Mailgun API key", "medium", r"\b(key-[0-9a-f]{32})\b", 1),
    _s("twilio-key", "Twilio API key", "medium", r"\b(SK[0-9a-f]{32})\b", 1),
    _s("openai-key", "OpenAI API key", "high",
       r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})\b", 1),
    _s("anthropic-key", "Anthropic API key", "high", r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})\b", 1),
    _s("npm-token", "npm access token", "high", r"\b(npm_[A-Za-z0-9]{36})\b", 1),
    _s("shopify-token", "Shopify access token", "high", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b", 1),
    _s("digitalocean-token", "DigitalOcean token", "high", r"\b(do[opr]_v1_[a-f0-9]{64})\b", 1),
    _s("vault-token", "HashiCorp Vault token", "high", r"\b(hvs\.[A-Za-z0-9_-]{90,})\b", 1),
    _s("sentry-token", "Sentry auth token", "high", r"\b(sntry[su]_[A-Za-z0-9+/=_-]{50,})", 1),
    _s("yandex-cloud-key", "Yandex Cloud API key", "high", r"\b(AQVN[A-Za-z0-9_-]{35,38})\b", 1),
    _s("yandex-oauth-token", "Yandex OAuth token", "high", r"\b(y[0-3]_[A-Za-z0-9_-]{55,})\b", 1),
    _s("bitrix24-webhook", "Bitrix24 inbound webhook", "high",
       r"(https://[A-Za-z0-9.-]{3,100}/rest/\d{1,9}/[a-z0-9]{16})/", 1),
    _s("azure-storage-key", "Azure Storage connection string", "high",
       r"(DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]{3,24};AccountKey=[A-Za-z0-9+/=]{40,})", 1),
    _s("db-password", "Database connection string with password", "high",
       r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://"
       r"[^\s:/@\"'<>]{1,64}:([^\s@/\"'<>]{3,128})@([^\s\"'<>/:]{1,255}))", 1),
)
# примеры из документации и заглушки
PLACEHOLDER = re.compile(r"(?i)example|dummy|placeholder|sample|xxxxx|your[_-]?|<[^>]*>|\$\{|\{\{|changeme|"
                         r"password|secret|redacted|0{8}|1234567")
# хост из примера или локальный: db, localhost, 127.0.0.1 (но не db1.example.com)
LOCAL_DB_HOST = re.compile(r"(?i)^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|db|database|host|example|\[?::1\]?)"
                           r"(?:$|\.(?:local|localdomain|internal)$)")


def find_secrets(text: str) -> list[tuple[Secret, str]]:
    """(вид, значение) найденных ключей без повторов; заглушки и примеры отброшены."""
    out: list[tuple[Secret, str]] = []
    seen: set[str] = set()
    for sec in SECRETS:
        for m in sec.rx.finditer(text):
            value = m.group(sec.group)
            if sec.kind == "db-password":
                if PLACEHOLDER.search(m.group(2)) or LOCAL_DB_HOST.match(m.group(3)):
                    continue
            elif sec.kind != "private-key" and PLACEHOLDER.search(value):
                continue
            if value in seen:
                continue
            seen.add(value)
            out.append((sec, value))
            if len(out) >= 50:
                return out
    return out


def shown(value: str, sec: Secret) -> str:
    """Что показать вместо ключа: маска; у адресов с ключом - адрес без ключа."""
    if sec.kind == "private-key":
        return value
    if sec.kind == "db-password":
        scheme, _, rest = value.partition("://")
        return f"{scheme}://…@{clean(rest.rpartition('@')[2], 80)}"
    if sec.kind == "bitrix24-webhook":
        return clean(value.rsplit("/", 1)[0], 120) + "/…"
    if value.startswith("https://"):
        return clean(value.split("/", 3)[2], 80) + "/… " + f"({len(value)})"
    return mask(value)


# комментарий в конце сборки и заголовки ответа
MAP_COMMENT = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"*]{1,500})\s*(?:\*/)?\s*$")
_MAP_JSON = re.compile(r'^\s*\{.{0,2000}?"(?:version|sources|mappings|file|names|sections)"\s*:', re.S)
_SOURCES = re.compile(r'"sources"\s*:\s*\[(.{0,20000}?)\]', re.S)
_SOURCE_NAME = re.compile(r'"((?:[^"\\]|\\.){1,300})"')


def map_url(js_path: str, headers: dict[str, str], body: str) -> str:
    """Путь карты для JS-файла (без запроса): из заголовка, комментария или <файл>.map. "" - карта
    встроена в файл (data:) или ведет на другой сайт."""
    ref = headers.get("sourcemap") or headers.get("x-sourcemap") or ""
    if not ref:
        tail = body[-2000:].rstrip()
        if m := MAP_COMMENT.search(tail):
            ref = m.group(1)
    path = js_path.split("?", 1)[0]
    if not ref:
        return path + ".map"
    if ref.lower().startswith("data:"):
        return ""
    s = urlsplit(urljoin("http://h" + path, ref))
    if s.netloc != "h":
        return ""  # карта на другом хосте: не запрашиваем
    return s.path


def parse_map(headers: dict[str, str], body: str) -> tuple[int, list[str], bool] | None:
    """(число исходников, примеры путей, есть ли исходники целиком) или None - это не source map."""
    if "html" in headers.get("content-type", "") or not _MAP_JSON.match(body) or '"mappings"' not in body:
        return None
    m = _SOURCES.search(body)
    if not m:
        return None
    names = [n.replace("\\/", "/") for n in _SOURCE_NAME.findall(m.group(1))]
    sample = []
    for n in names:
        n = re.sub(r"^(?:webpack|vite|rollup|ng)?:/{2,3}(?:\.?/)?", "", n)
        if n and "node_modules" not in n and len(sample) < 3:
            sample.append(clean(n, 100))
    return len(names), sample, '"sourcesContent"' in body


@dataclass
class Leaks:
    """Что нашли на одном веб-порту."""
    secrets: dict[str, tuple[Secret, list[str]]] = field(default_factory=dict)  # вид -> (шаблон, места)
    maps: list[tuple[str, int, list[str], bool]] = field(default_factory=list)  # адрес, исходников, примеры, код
    js_files: int = 0
    complete: bool = True

    def add_secrets(self, text: str, where: str) -> None:
        for sec, value in find_secrets(text):
            _, places = self.secrets.setdefault(sec.kind, (sec, []))
            place = f"{where} ({shown(value, sec)})"
            if place not in places and len(places) < MAX_PLACES:
                places.append(place)


def findings(leaks: Leaks, web_loc: str) -> list[dict]:
    out = []
    for kind, (sec, places) in leaks.secrets.items():
        out.append(make(
            SOURCE, f"web.secret.{kind}", f"{sec.title} in page code", sec.severity, web_loc,
            evidence="; ".join(places),
            description=f"{sec.title} is visible in the code of public pages or JavaScript files of the site.",
            remediation="Revoke the key at its provider and issue a new one; keep it on the server, not in the "
                        "front-end code."))
    if leaks.maps:
        with_code = any(m[3] for m in leaks.maps)
        parts = []
        for url, n, sample, code in leaks.maps[:MAX_PLACES]:
            more = f": {', '.join(sample)}" if sample else ""
            parts.append(f"{url} ({n} sources{', with source code' if code else ''}{more})")
        out.append(make(
            SOURCE, "web.sourcemap", "Source maps are publicly available", "medium" if with_code else "low",
            web_loc, evidence=f"{len(leaks.maps)} maps; " + "; ".join(parts),
            description="Source maps of the site's JavaScript are served publicly: they reveal the original "
                        "source tree" + (" and the full source code." if with_code else "."),
            remediation="Do not deploy .map files to production, or deny access to them on the web server."))
    return out


async def scan(guard: Guard, ip: str, port: int, host_header: str, tls: bool, server_name: str | None,
               web_loc: str, pages: dict[str, str], scripts: list[str], *, max_js: int = MAX_JS_FILES,
               budget_s: float = BUDGET, on_js: Callable[[str, str], None] | None = None) -> Leaks:
    """Секреты в страницах (pages: путь -> начало HTML из обхода) и своих JS-файлах, source maps к ним.
    on_js(тело, адрес) - кому еще отдать скачанный JS-файл (ссылки на облачные хранилища, storage.py)."""
    leaks = Leaks()
    for path, body in pages.items():
        leaks.add_secrets(body, web_loc + path.split("?", 1)[0])
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_s

    async def get(path: str, limit: int) -> tuple[int | None, dict[str, str], str] | None:
        left = deadline - loop.time()
        if left <= 0:
            leaks.complete = False
            return None
        try:
            return await asyncio.wait_for(
                fingerprint.http_get(guard, ip, port, path, host_header, tls, server_name, limit=limit), left)
        except TimeoutError:
            leaks.complete = False
            return None

    # больше max_js файлов - берутся первые по порядку на страницах (порядок от скана к скану тот же);
    # неполным проход считается только по таймауту
    asked_maps: set[str] = set()
    for js in scripts[:max_js]:
        got = await get(js, MAX_JS)
        if got is None:
            break
        status, headers, body = got
        if status != 200 or "html" in headers.get("content-type", "") or not body:
            continue
        leaks.js_files += 1
        shown_js = web_loc + js.split("?", 1)[0]
        leaks.add_secrets(body, shown_js)
        if on_js is not None:
            on_js(body, shown_js)
        mpath = map_url(js, headers, body)
        if not mpath or mpath in asked_maps or len(asked_maps) >= MAX_MAPS:
            continue
        asked_maps.add(mpath)
        got = await get(mpath, MAX_MAP)
        if got is None:
            break
        status, headers, body = got
        if status == 200 and (parsed := parse_map(headers, body)):
            leaks.maps.append((web_loc + clean(mpath, 200), *parsed))
    return leaks
