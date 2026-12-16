"""Проверки 1С-Битрикс на веб-портах (внешний скан, источник bitrix).

Определение (detect) - без запросов: по уже полученному ответу на GET / (discovery.http_probe): заголовки
X-Powered-CMS: Bitrix Site Manager и X-Bitrix-Composite, cookie BITRIX_SM_*, свои пути /bitrix/js/,
/bitrix/templates/, /bitrix/cache/... в HTML главной, вызовы ядра BX.setJSList / BX.message с bitrix_sessid.
Ссылка на виджет облачного Битрикс24 (cdn-ru.bitrix24.ru) признаком не считается: это чужой сервис.
Версию продукта без входа надежно не узнать (?v= у core.js - время файла, а не версия; NVD описывает CVE
версиями отдельных модулей), поэтому версии нет и в item["tech"] Битрикс не попадает.

Проверки (scan) - только если Битрикс найден на порту, только GET через fingerprint.http_get (Guard, белый
список методов), без параметров и без полезной нагрузки, не больше MAX_REQUESTS запросов и BUDGET секунд на
порт. Ничего не загружаем и не отправляем: признак «файл или скрипт доступен», а не эксплуатация.
- служебные скрипты: restore.php (восстановление из резервной копии), bitrixsetup.php (загрузчик
  дистрибутива) - кто угодно заливает свой архив или ставит продукт поверх сайта;
- файлы: исходник dbconn.php и .settings.php (PHP не выполнился или осталась копия .bak / ~) - пароль базы
  только маской (длина); листинг /bitrix/backup/ (архивы резервных копий - число и расширения, имена не
  показываем: в них случайная часть от подбора), листинг /upload/, логи /bitrix/modules/error.log и
  /__bx_log.log (размер, без содержимого);
- админка /bitrix/admin/ из интернета (как panel.*);
- скрипты модулей с известными уязвимостями: vote (/bitrix/tools/vote/uf.php, CVE-2022-27228) и fileman
  (/bitrix/tools/html_editor_action.php) - «на разбор»: доступен ли скрипт; уязвимость зависит от версии
  модуля, ее проверяют в админке.

Ложные срабатывания: многие сайты на любой путь отдают 200 со страницей шаблона (своя 404 с неверным кодом)
или SPA. Поэтому сначала два запроса к заведомо несуществующим путям (базовые ответы), а находка
засчитывается по характерному содержимому, которого нет в базовом ответе (запрошенный путь из тела
вырезается: страница 404 часто его повторяет), а не по одному статусу 200.

Находки bitrix.<проверка>, место - адрес первого совпадения, в доказательстве - пути, статусы и короткий признак.
Тела ответов в результат не попадают.
"""

import asyncio
import re
import secrets
from dataclasses import dataclass, field

from kaskan_scanner import fingerprint
from kaskan_scanner.findings import make
from kaskan_scanner.guard import Guard
from kaskan_scanner.text import clean

SOURCE = "bitrix"
READ = 16 * 1024  # байт ответа: на признаки хватает начала
LIST_READ = 64 * 1024  # листинг каталога читается длиннее (число архивов)
BUDGET = 40.0  # секунд на все запросы порта
MAX_REQUESTS = 24  # запросов на порт (сейчас их 17: 2 базовых и 15 проверок)
MAX_SIGNS = 6

# ---------------------------------------------------------------- определение
_PATH_DIRS = r"(?:js|templates|cache|components|panel|tools|css|images|themes|managed_cache|resize_cache)"
# свой путь /bitrix/<каталог>/ в src/href: относительный или с тем же хостом (cdn-ru.bitrix24.ru - не свой)
_OWN_PATH = re.compile(r"""(?:src|href)\s*=\s*["']?(?:(?:https?:)?//([^/"'\s>]{1,255}))?/bitrix/""" + _PATH_DIRS
                       + r"/", re.I)
_CORE = (("BX.setJSList(", "BX.setJSList"), ("BX.setCSSList(", "BX.setCSSList"),
         ("'bitrix_sessid'", "bitrix_sessid"), ('"bitrix_sessid"', "bitrix_sessid"),
         ("BX.message({", "BX.message"), ("window.BX", "window.BX"))
MAX_PAGE = 512 * 1024


def detect(headers: dict[str, str], cookies: list[dict], page: str, host: str = "") -> dict | None:
    """Признаки 1С-Битрикс по ответу на GET / (заголовки - все, в нижнем регистре; cookies - имена из
    discovery.parse_cookie). None - не Битрикс. Сильный признак - заголовок, cookie или свой путь /bitrix/;
    вызовы ядра (BX.*) засчитываются только вдвоем."""
    signs: list[str] = []
    demo = False
    cms = headers.get("x-powered-cms", "")
    if "bitrix" in cms.lower():
        # в скобках - хэш лицензии или DEMO: хэш не показываем
        demo = "demo" in cms.lower()
        signs.append("header X-Powered-CMS: Bitrix Site Manager" + (" (DEMO)" if demo else ""))
    if "x-bitrix-composite" in headers:
        signs.append("header X-Bitrix-Composite")
    names = [str(c.get("name", "")) for c in cookies or [] if isinstance(c, dict)]
    if any(n.upper().startswith("BITRIX_SM_") for n in names):
        signs.append("cookie BITRIX_SM_*")
    head = page[:MAX_PAGE]
    own = 0
    host = host.strip("[]").lower()
    for m in _OWN_PATH.finditer(head):
        ref_host = (m.group(1) or "").lower().split(":", 1)[0]
        if not ref_host or (host and ref_host == host):
            own += 1
            if own >= 50:
                break
    if own:
        signs.append(f"/bitrix/ paths in the page ({own})")
    core = sorted({label for needle, label in _CORE if needle in head})
    strong = bool(signs)
    if len(core) >= 2 or (strong and core):
        signs.append("core scripts " + ", ".join(core))
    if not strong and len(core) < 2:
        return None
    out: dict = {"detected": True, "signs": [clean(s, 120) for s in signs[:MAX_SIGNS]]}
    if demo:
        out["license"] = "demo"
    return out


# ---------------------------------------------------------------- проверки
@dataclass(frozen=True)
class Probe:
    path: str
    check: str  # что за проверка: restore, setup, backup, upload, dbconn, settings, log, admin, vote, editor
    base: str = "php"  # с каким базовым ответом сравнивать: php или log


PROBES: tuple[Probe, ...] = (
    Probe("/restore.php", "restore"),
    Probe("/bitrixsetup.php", "setup"),
    Probe("/bitrix/php_interface/dbconn.php", "dbconn"),
    Probe("/bitrix/php_interface/dbconn.php.bak", "dbconn", "log"),
    Probe("/bitrix/php_interface/dbconn.php~", "dbconn", "log"),
    Probe("/bitrix/.settings.php", "settings"),
    Probe("/bitrix/.settings.php.bak", "settings", "log"),
    Probe("/bitrix/.settings.php~", "settings", "log"),
    Probe("/bitrix/backup/", "backup", "log"),
    Probe("/upload/", "upload", "log"),
    Probe("/bitrix/modules/error.log", "log", "log"),
    Probe("/__bx_log.log", "log", "log"),
    Probe("/bitrix/admin/", "admin"),
    Probe("/bitrix/tools/vote/uf.php", "vote"),
    Probe("/bitrix/tools/html_editor_action.php", "editor"),
)

_INDEX = re.compile(r"<title>\s*index of\s+/|<h1>\s*index of\s+/|\[to parent directory\]", re.I)
_ARCHIVE = re.compile(r"""href\s*=\s*["']?[^"'\s>]{1,300}?\.(tar\.gz|tar|tgz|gz|zip|7z|rar|enc|enc\.gz|sql|"""
                      r"""sql\.gz|bz2)(?:\.\d{1,4})?["'\s>]""", re.I)
_LISTING_ITEM = re.compile(r"""<a\s+href\s*=\s*["']?(?!\.\./|/|\?|#)[^"'\s>]{1,300}""", re.I)
_PHP_OPEN = re.compile(r"^\s*(?:﻿)?<\?(?:php|=|\s)", re.I)
_DB_VAR = re.compile(r"\$DB(Host|Login|Password|Name|Type)\s*=", re.I)
_DB_PASSWORD = re.compile(r"""\$DBPassword\s*=\s*(["'])(.{0,200}?)\1""", re.I | re.S)
_SETTINGS_PASSWORD = re.compile(r"""["']password["']\s*=>\s*(["'])(.{0,200}?)\1""", re.I | re.S)
_LOG_LINE = re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}|\b\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}|"
                       r"(?:Fatal error|Warning|Notice|Exception|Stack trace|SQL|Host:|-{10})", re.I)
RESTORE_WORDS = ("резервн", "восстановлен", "restor", "backup")
SETUP_WORDS = ("bitrixsetup", "дистрибутив", "distributive", "distribution", "установк", "install")
BRAND = ("bitrix", "битрикс")
ADMIN_WORDS = ("/bitrix/panel/", "bx-admin", "adm-", "login-popup", "/bitrix/admin/")


@dataclass
class Resp:
    status: int | None
    ctype: str
    body: str
    text: str  # тело в нижнем регистре без запрошенного пути (страница 404 часто его повторяет)
    length: int  # Content-Length, если есть, иначе прочитано

    @property
    def html(self) -> bool:
        start = self.body.lstrip()[:200].lower()
        return "html" in self.ctype or start.startswith(("<!doctype", "<html", "<head", "<body"))


def _resp(path: str, status: int | None, headers: dict[str, str], body: str) -> Resp:
    text = body.lower().replace(path.lower(), " ")
    try:
        length = int(headers.get("content-length", ""))
    except ValueError:
        length = len(body.encode("utf-8", "replace"))
    return Resp(status, headers.get("content-type", "").lower(), body, text, length)


def _new(words: tuple[str, ...], r: Resp, base: Resp | None) -> list[str]:
    """Слова, которые есть в ответе и которых нет в базовом (странице несуществующего пути)."""
    return [w for w in words if w in r.text and (base is None or w not in base.text)]


def _same(r: Resp, base: Resp | None) -> bool:
    """Ответ такой же, как на несуществующий путь (SPA, заглушка 200 на любой адрес)."""
    if base is None or r.status != base.status:
        return False
    a, b = r.text.strip(), base.text.strip()
    return a == b or (len(a) > 200 and abs(len(a) - len(b)) < max(64, len(b) // 20) and a[:200] == b[:200])


@dataclass
class Hit:
    path: str
    status: int | None
    note: str
    severity: str = ""
    url: str = ""


@dataclass
class Result:
    """Что нашли на одном веб-порту."""
    hits: dict[str, list[Hit]] = field(default_factory=dict)  # проверка -> совпадения по порядку PROBES
    requests: int = 0
    complete: bool = True


def judge(probe: Probe, r: Resp, base: Resp | None) -> Hit | None:
    """Находка по ответу на путь проверки или None. Только по характерному содержимому, которого нет на
    странице несуществующего пути."""
    if r.status is None or _same(r, base):
        return None
    st = r.status
    if probe.check == "restore":
        words = _new(RESTORE_WORDS, r, base)
        if st == 200 and r.html and words and any(b in r.text for b in BRAND + ("restore.php",)):
            return Hit("", st, f"restore script page ({', '.join(words[:2])})")
    elif probe.check == "setup":
        words = _new(SETUP_WORDS, r, base)
        if st == 200 and r.html and words and any(b in r.text for b in BRAND):
            return Hit("", st, f"BitrixSetup page ({', '.join(words[:2])})")
    elif probe.check in ("dbconn", "settings"):
        if st != 200 or not _PHP_OPEN.match(r.body):
            return None
        if probe.check == "dbconn":
            found = sorted({m.group(1) for m in _DB_VAR.finditer(r.body)})
            pw = _DB_PASSWORD.search(r.body)
            if not found:
                return None
            what = "$DB" + ", $DB".join(found)
        else:
            if "'connections'" not in r.text and '"connections"' not in r.text:
                return None
            pw = _SETTINGS_PASSWORD.search(r.body)
            what = "'connections'"
        secret = pw.group(2) if pw else ""
        # пароль не показываем совсем, даже маской: только длину
        note = f"PHP source is served ({r.ctype or 'no content-type'}): {what}" + (
            f", database password set ({len(secret)} chars, hidden)" if secret else "")
        return Hit("", st, note, "critical" if secret else "medium")
    elif probe.check in ("backup", "upload"):
        if st != 200 or not _INDEX.search(r.body):
            return None
        archives = [m.group(1).lower() for m in _ARCHIVE.finditer(r.body)]
        items = len(_LISTING_ITEM.findall(r.body))
        if probe.check == "backup":
            if archives:
                kinds = ", ".join(sorted({"." + a for a in archives}))
                return Hit("", st, f"directory listing, {len(archives)} backup archives ({kinds}); names hidden",
                           "high")
            return Hit("", st, f"directory listing, {items} entries, no archives seen", "medium")
        return Hit("", st, f"directory listing, {items} entries")
    elif probe.check == "log":
        if st != 200 or r.html or not r.body.strip() or not _LOG_LINE.search(r.body[:READ]):
            return None
        return Hit("", st, f"log file ({r.ctype or 'no content-type'}, {r.length} bytes)")
    elif probe.check == "admin":
        if st not in (200, 401) or "user_login" not in r.text:
            return None
        if "user_login" in (base.text if base else "") and not _new(ADMIN_WORDS, r, base):
            return None  # форма входа сайта на любой странице, а не вход в админку
        return Hit("", st, "admin login form")
    elif probe.check in ("vote", "editor"):
        # скрипт модуля без параметров отвечает коротко и не страницей сайта; страница шаблона (404 с кодом 200)
        # или 403/404 - скрипта нет или он закрыт
        short = r.body.strip()
        if st == 200 and len(short) < 2048 and "<html" not in short[:4096].lower() and "<body" not in short.lower():
            if base is not None and base.status == 200 and not base.html and len(base.body.strip()) < 2048:
                return None  # на любой путь короткий ответ 200 (API-заглушка): не отличить
            return Hit("", st, f"script responds ({len(short)} bytes)")
    return None


async def scan(guard: Guard, ip: str, port: int, host_header: str, tls: bool, server_name: str | None,
               web_loc: str, *, budget_s: float = BUDGET) -> Result:
    """Проверки на порту, где найден Битрикс: два базовых запроса и PROBES, по одному GET на путь."""
    res = Result()
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_s

    async def get(path: str, limit: int) -> Resp | None:
        left = deadline - loop.time()
        if left <= 0 or res.requests >= MAX_REQUESTS:
            res.complete = False
            return None
        res.requests += 1
        try:
            status, headers, body = await asyncio.wait_for(
                fingerprint.http_get(guard, ip, port, path, host_header, tls, server_name, limit=limit), left)
        except TimeoutError:
            res.complete = False
            return None
        return _resp(path, status, headers, body)

    token = secrets.token_hex(6)
    bases: dict[str, Resp | None] = {}
    for kind, path in (("php", f"/kaskan-{token}.php"), ("log", f"/bitrix/kaskan-{token}.log")):
        bases[kind] = await get(path, READ)
        if not res.complete:
            return res
    for probe in PROBES:
        r = await get(probe.path, LIST_READ if probe.check in ("backup", "upload") else READ)
        if r is None:
            break
        if hit := judge(probe, r, bases.get(probe.base)):
            hit.path, hit.url = probe.path, web_loc + probe.path
            res.hits.setdefault(probe.check, []).append(hit)
    return res


# правило, название, уровень по умолчанию, описание, как исправить
RULES: dict[str, tuple[str, str, str, str, str]] = {
    "restore": (
        "bitrix.restore_php", "1C-Bitrix restore.php is reachable", "critical",
        "The 1C-Bitrix backup restore script is left on the site: anyone can upload or download their own "
        "archive and overwrite the site files and database settings, which gives full control of the site.",
        "Delete restore.php from the site root right away, then check the site files and administrators."),
    "setup": (
        "bitrix.bitrixsetup", "1C-Bitrix BitrixSetup installer is reachable", "high",
        "The BitrixSetup distribution loader is left on the site: anyone can download and start an installation "
        "over the site with their own database and administrator.",
        "Delete bitrixsetup.php from the site root."),
    "dbconn": (
        "bitrix.dbconn_exposed", "1C-Bitrix dbconn.php source is served", "medium",
        "The source of /bitrix/php_interface/dbconn.php (or its copy) is served as text: it holds the database "
        "connection settings.",
        "Delete copies of the file (.bak, ~), make sure PHP handles .php files, and change the database password."),
    "settings": (
        "bitrix.settings_exposed", "1C-Bitrix .settings.php source is served", "medium",
        "The source of /bitrix/.settings.php (or its copy) is served as text: it holds the database connection "
        "settings and the kernel keys.",
        "Delete copies of the file (.bak, ~), deny /bitrix/.settings.php in the web server and change the "
        "database password."),
    "backup": (
        "bitrix.backup_listing", "1C-Bitrix backup directory listing", "medium",
        "The /bitrix/backup/ directory is listed: anyone can download full site backups with the database.",
        "Turn off directory listing, deny /bitrix/backup/ in the web server and keep backups outside the site "
        "or in cloud storage."),
    "upload": (
        "bitrix.upload_listing", "1C-Bitrix /upload/ directory listing", "medium",
        "The /upload/ directory is listed: every uploaded file is visible, including documents and 1C exchange "
        "files that are not linked from the site.",
        "Turn off directory listing (autoindex off, Options -Indexes)."),
    "log": (
        "bitrix.log_exposed", "1C-Bitrix log file is reachable", "medium",
        "A 1C-Bitrix log file is served from the site: logs hold errors with server paths, SQL queries and "
        "sometimes session data.",
        "Move logs out of the site directory (exception_handling in .settings.php, LOG_FILENAME) and deny .log "
        "files in the web server."),
    "admin": (
        "bitrix.admin_exposed", "1C-Bitrix admin area is reachable from the internet", "low",
        "The 1C-Bitrix admin login page /bitrix/admin/ is reachable from the internet: it is a target for password "
        "guessing and exploits.",
        "Allow /bitrix/admin/ only from the admin network or VPN, turn on two-step authentication and the "
        "proactive protection module."),
    "vote": (
        "bitrix.vote_module", "1C-Bitrix vote module script is reachable (CVE-2022-27228)", "medium",
        "The vote module script /bitrix/tools/vote/uf.php is reachable. In vote versions before 21.0.100 it allows "
        "remote code execution without login (CVE-2022-27228). The scanner does not test the vulnerability: check "
        "the module version.",
        "Check the vote module version in the admin area (Marketplace, Installed solutions) and update the platform; "
        "if polls are not used, remove the module or deny /bitrix/tools/vote/."),
    "editor": (
        "bitrix.html_editor", "1C-Bitrix html_editor_action.php is reachable", "medium",
        "The visual editor script /bitrix/tools/html_editor_action.php (fileman module) is reachable. Old fileman "
        "versions had server-side request forgery and file upload flaws in it. The scanner does not test them: "
        "check the module version.",
        "Update the platform and the fileman module; if the editor is not used on the public site, allow the "
        "script only from the admin network."),
}


def findings(res: Result) -> list[dict]:
    out = []
    for check, hits in res.hits.items():
        rule, title, severity, description, remediation = RULES[check]
        sev = max((h.severity for h in hits if h.severity), key=_rank, default=severity)
        out.append(make(
            SOURCE, rule, title, sev, hits[0].url,
            evidence="; ".join(f"{h.path} ({h.status}): {h.note}" for h in hits[:4]),
            description=description, remediation=remediation,
            references=["https://nvd.nist.gov/vuln/detail/CVE-2022-27228"] if check == "vote" else None))
    return out


_ORDER = ("info", "low", "medium", "high", "critical")


def _rank(severity: str) -> int:
    return _ORDER.index(severity) if severity in _ORDER else 0
