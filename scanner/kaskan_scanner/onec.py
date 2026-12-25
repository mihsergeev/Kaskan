"""Проверки опубликованной в интернет 1С:Предприятия (внешний скан, источник onec).

Публикация базы (webinst, расширение веб-сервера Apache или IIS) - виртуальный каталог /<база>/: веб-клиент
/<база>/ru_RU/ (или /ru/, /en_US/), стандартный интерфейс OData /<база>/odata/standard.odata/, веб-сервисы
/<база>/ws/<имя>, HTTP-сервисы /<база>/hs/<корень>, описание публикации default.vrd в каталоге публикации.

Главная сложность - имя базы неизвестно. Источники имен (hints): ссылки и редирект главной страницы (ее тело и
заголовки уже получены discovery.http_probe, отдельного запроса нет) и короткий список типовых имен (NAMES).
Если главная сама - веб-клиент, публикация в корне.

Проверки (scan) - только GET через fingerprint.http_get (Guard, белый список методов), без параметров эксплуатации,
без входа и подбора паролей, не больше MAX_REQUESTS запросов и BUDGET секунд на порт:
- базовый запрос к заведомо несуществующей базе (/kaskan-<случайно>/ru_RU/): soft-404 и SPA не дают находок;
- по одному GET /<имя>/ru_RU/ на имя: веб-клиент признается по характерному содержимому (e1cib, e1csys,
  mod_main_loader.js, sysver, var VERSION), которого нет в базовом ответе; версия платформы - из страницы;
- для найденной базы (не больше MAX_BASES): список пользователей для входа /<база>/<язык>/e1cib/users (только число
  имен, сами имена не показываем), сервисный документ OData (без входа - утечка данных базы, с паролем -
  интерфейс опубликован наружу), читаемый default.vrd (строка соединения только ключами, значения скрыты),
  веб- и HTTP-сервисы - только с именами из ссылок главной, без перебора;
- пароль по Basic без TLS (401 Basic на порту http).

Порты кластера (ragent 1540, rmngr 1541, RAS 1545, rphost 1560...) не опрашиваются: протокол кластера начинает
клиент, приветствия нет, а признать службу без обмена с кластером нельзя. Находка cluster_ports - только по
надежному признаку: открыт 1541 и еще один порт кластера, и ни один из них не ответил как другая служба.

Находки onec.<проверка>, место - адрес первого совпадения, в доказательстве - пути, статусы и короткий признак.
Тела ответов в результат не попадают.
"""

import asyncio
import html
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

from kaskan_scanner import fingerprint
from kaskan_scanner.findings import make
from kaskan_scanner.guard import Guard, bracket
from kaskan_scanner.text import clean

SOURCE = "onec"
READ = 32 * 1024  # байт ответа: признаки веб-клиента и сервисного документа - в начале
BUDGET = 40.0  # секунд на все запросы порта
# запросов на порт: базовый, имена со страницы (до MAX_HINTS) и NAMES, базовый OData, по 3 на базу (MAX_BASES),
# сервисы из ссылок (до MAX_SERVICES): 1 + 3 + 18 + 1 + 2 * 3 + 2 = 31
MAX_REQUESTS = 32
MAX_HINTS = 3
MAX_BASES = 2
MAX_SERVICES = 2
MAX_PAGE = 512 * 1024
# типовые имена баз: Бухгалтерия, ЗУП, УТ, УНФ, ERP, КА, УПП, Розница, ДО, БГУ, ЗКГУ и общие
NAMES = ("base", "buh", "bp", "bgu", "zup", "zkgu", "ut", "unf", "erp", "ka", "upp", "trade", "retail", "hrm",
         "doc", "do", "1c", "accounting")
LOCALES = ("ru_RU", "en_US", "ru", "en")
FIXED_VERSION = (8, 3, 17, 1851)  # CVE-2021-3131: до 8.3.17.1851 веб-сервер передавал учетные данные в адресе

# ---------------------------------------------------------------- признаки веб-клиента
# (подстрока в нижнем регистре, подпись, признак самой платформы)
_SIGNS = (("e1cib", "e1cib", True), ("e1csys", "e1csys", True), ("mod_main_loader", "mod_main_loader.js", True),
          ("sysver=", "sysver", True), ("1c:enterprise", "1C:Enterprise", False),
          ("1с:предприятие", "1C:Enterprise", False), ("1c:предприятие", "1C:Enterprise", False),
          ("v8.1c.ru", "v8.1c.ru", False))
_VERSION = re.compile(r"""(?:\bvar\s+version\s*=\s*["']|sysver=)(8\.\d\.\d{1,2}\.\d{1,5})\b""", re.I)
# имя базы в ссылке: /<имя>/<язык или служебный путь публикации>; абсолютная ссылка - только на тот же хост
_NAME = r"[\w.%\-]{1,64}"
_REF = re.compile(r"""(?:^|["'\s(=,])(?:(?:https?:)?//([^/"'\s>]{1,255}))?/(""" + _NAME
                  + r""")/(ru_RU|en_US|ru|en|e1cib|e1csys|odata/standard\.odata|ws|hs)(?=[/"'?#\s<]|$)""")
_SVC = re.compile(r"""(?:^|["'\s(=,])(?:(?:https?:)?//([^/"'\s>]{1,255}))?/(""" + _NAME + r""")/(ws|hs)/("""
                  + _NAME + r""")(?=[/"'?#\s<]|$)""")
_STRONG = ("ru_RU", "en_US", "e1cib", "e1csys", "odata/standard.odata")


def _signs(text: str, base_text: str = "") -> tuple[list[str], bool]:
    """Признаки веб-клиента, которых нет в базовом ответе: подписи и есть ли среди них признак платформы."""
    labels: list[str] = []
    platform = False
    for needle, label, own in _SIGNS:
        if needle in text and needle not in base_text and label not in labels:
            labels.append(label)
            platform = platform or own
    return labels, platform


def _version(body: str) -> str:
    m = _VERSION.search(body[:MAX_PAGE])
    return m.group(1) if m else ""


def _good_name(name: str) -> bool:
    low = name.lower()
    if name in (".", "..", *LOCALES) or low.startswith("kaskan-") or "%" in name and not re.fullmatch(
            r"(?:[^%]|%[0-9A-Fa-f]{2})+", name):
        return False
    return not low.endswith((".js", ".css", ".png", ".jpg", ".svg", ".ico", ".html", ".php"))


def _same_host(ref_host: str | None, host: str) -> bool:
    if not ref_host:
        return True
    return bool(host) and ref_host.lower().split(":", 1)[0] == host


def hints(headers: dict[str, str], page: str, host: str = "") -> dict | None:
    """Что о 1С видно по ответу на GET / (без запросов): главная - сам веб-клиент (публикация в корне), имена баз
    из ссылок и редиректа, имена веб- и HTTP-сервисов из ссылок. None - ничего."""
    host = host.strip("[]").lower()
    head = page[:MAX_PAGE]
    out: dict = {}
    labels, _platform = _signs(head.lower())
    # главная - сам веб-клиент: без базового ответа для сравнения нужны два признака платформы (статья о 1С со
    # словами «1С:Предприятие» и ссылкой #e1cib не в счет)
    if sum(1 for _n, label, own in _SIGNS if own and label in labels) >= 2:
        out["root"] = {"signs": labels[:6], "version": _version(head)}
    strong: list[tuple[str, str]] = []
    weak: list[tuple[str, str]] = []
    for m in _REF.finditer(head):
        name, what = m.group(2), m.group(3)
        if not _same_host(m.group(1), host) or not _good_name(name):
            continue
        locale = what if what in LOCALES else "ru_RU"
        (strong if what in _STRONG else weak).append((name, locale))
    location = headers.get("location", "")
    if location:
        try:
            u = urlsplit(location)
            parts = [p for p in u.path.split("/") if p]
            if parts and _same_host(u.hostname, host) and re.fullmatch(_NAME, parts[0]) and _good_name(parts[0]):
                # редирект на /<имя>/ru_RU/... или /<имя>/e1cib... - сильный признак, на /<имя>/ - слабый
                sure = len(parts) > 1 and (parts[1] in LOCALES or parts[1].startswith("e1c"))
                locale = parts[1] if len(parts) > 1 and parts[1] in LOCALES else "ru_RU"
                (strong if sure else weak).insert(0, (parts[0], locale))
        except ValueError:
            pass
    names: list[list[str]] = []
    for name, locale in strong + weak:
        if all(n[0] != name for n in names):
            names.append([name, locale])
    if names:
        out["names"] = names[:MAX_HINTS]
    services: list[list[str]] = []
    for m in _SVC.finditer(head):
        if _same_host(m.group(1), host) and _good_name(m.group(2)) and _good_name(m.group(4)):
            svc = [m.group(2), m.group(3), m.group(4)]
            if svc not in services:
                services.append(svc)
    if services:
        out["services"] = services[:MAX_SERVICES * 2]
    return out or None


# ---------------------------------------------------------------- проверки
@dataclass
class Resp:
    status: int | None
    headers: dict[str, str]
    body: str
    text: str  # тело в нижнем регистре без запрошенного пути (страница 404 часто его повторяет)

    @property
    def ctype(self) -> str:
        return self.headers.get("content-type", "").lower()

    @property
    def html(self) -> bool:
        start = self.body.lstrip()[:200].lower()
        return "html" in self.ctype or start.startswith(("<!doctype", "<html", "<head", "<body"))


def _resp(path: str, status: int | None, headers: dict[str, str], body: str) -> Resp:
    return Resp(status, headers, body, body.lower().replace(path.lower(), " "))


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
    hits: dict[str, list[Hit]] = field(default_factory=dict)  # проверка -> совпадения
    bases: list[str] = field(default_factory=list)  # найденные публикации: "/" или "/<имя>"
    requests: int = 0
    complete: bool = True


def judge_webclient(r: Resp, base: Resp | None) -> Hit | None:
    if r.status != 200 or not r.html or _same(r, base):
        return None
    labels, platform = _signs(r.text, base.text if base else "")
    if not platform or len(labels) < 2:
        return None
    return _webclient_hit(labels, _version(r.body), r.status)


def _webclient_hit(labels: list[str], version: str, status: int | None) -> Hit:
    note = f"web client page ({', '.join(labels[:4])})"
    severity = ""
    if version:
        note += f", platform {version}"
        if tuple(int(x) for x in version.split(".")) < FIXED_VERSION:
            note += " - older than 8.3.17.1851 (CVE-2021-3131)"
            severity = "medium"
    return Hit("", status, note, severity)


def judge_users(r: Resp, base: Resp | None) -> Hit | None:
    """Список пользователей для входа: text/plain, имя на строке. Сами имена не показываем."""
    if r.status != 200 or r.html or _same(r, base) or "<" in r.body[:200]:
        return None
    if r.ctype and not r.ctype.startswith("text/plain"):
        return None
    lines = [x.strip() for x in r.body.splitlines() if x.strip()]
    if not lines or len(lines) > 10000 or any(len(x) > 128 for x in lines):
        return None
    more = "+" if len(r.body.encode("utf-8", "replace")) >= READ else ""
    return Hit("", r.status, f"user list for login: {len(lines)}{more} names (hidden)")


_ODATA_SET = re.compile(r"""(?:href\s*=\s*|"(?:url|name)"\s*:\s*)["']((Catalog|Document|DocumentJournal|Constant|"""
                        r"""ExchangePlan|ChartOfAccounts|ChartOfCalculationTypes|ChartOfCharacteristicTypes|"""
                        r"""InformationRegister|AccumulationRegister|AccountingRegister|CalculationRegister|"""
                        r"""BusinessProcess|Task)_[^"'<>]{1,200})["']""")


def _auth(r: Resp) -> str:
    """Схема и область из WWW-Authenticate (коротко) или пусто."""
    value = r.headers.get("www-authenticate", "")
    return clean(value, 80) if value else ""


def judge_odata(r: Resp, base: Resp | None) -> tuple[str, Hit] | None:
    """Сервисный документ OData без входа (open) или запрос пароля (auth)."""
    if r.status == 401 and (scheme := _auth(r)) and not (base and base.status == 401):
        return "odata_auth", Hit("", r.status, f"asks for a password ({scheme})")
    if r.status != 200 or _same(r, base):
        return None
    atom = "<service" in r.text and "www.w3.org/2007/app" in r.text
    json_doc = '"odata.metadata"' in r.text or '"@odata.context"' in r.text
    # адрес сервиса (xml:base) содержит запрошенный путь, а его из text вырезали: ищем в теле
    if not (atom or json_doc) or ("standard.odata" not in r.body.lower() and not _ODATA_SET.search(r.body)):
        return None
    kinds: dict[str, int] = {}
    for name in {m.group(1) for m in _ODATA_SET.finditer(r.body)}:
        kind = name.split("_", 1)[0]
        kinds[kind] = kinds.get(kind, 0) + 1
    total = sum(kinds.values())
    if not total:
        return "odata_open", Hit("", r.status, "service document is readable without login, no entity sets", "medium")
    shown = ", ".join(f"{k} {n}" for k, n in sorted(kinds.items(), key=lambda x: -x[1])[:5])
    more = "+" if len(r.body.encode("utf-8", "replace")) >= READ else ""
    return "odata_open", Hit("", r.status, f"service document is readable without login: {total}{more} entity sets "
                                           f"({shown})", "critical")


_IB = re.compile(r"""\bib\s*=\s*(["'])(.{0,2000}?)\1""", re.I | re.S)
_IB_KEY = re.compile(r"""(?:^|;)\s*([A-Za-z]{1,16})\s*=\s*("[^"]*"|[^;]*)""")


def judge_vrd(r: Resp) -> Hit | None:
    """Читаемый default.vrd: строка соединения только ключами (значения скрыты), пароль - только длиной."""
    if r.status != 200 or "virtual-resource-system" not in r.text or "<point" not in r.text:
        return None
    parts = ["publication descriptor is served"]
    severity = "medium"
    if m := _IB.search(r.body):
        ib = html.unescape(m.group(2))
        keys: list[str] = []
        password = ""
        for k in _IB_KEY.finditer(ib):
            key = clean(k.group(1), 16)
            if key not in keys:
                keys.append(key)
            if key.lower() == "pwd":
                password = k.group(2).strip().strip('"')
        if keys:
            parts.append("connection string " + "; ".join(f"{k}=***" for k in keys[:8]))
        if password:
            parts.append(f"password set ({len(password)} chars, hidden)")
            severity = "critical"
        elif any(k.lower() == "usr" for k in keys):
            severity = "high"
    published = [label for needle, label in (('standardodata enable="true"', "OData"), ("<ws ", "web services"),
                                             ("<httpservices", "HTTP services")) if needle in r.text]
    if published:
        parts.append("publishes " + ", ".join(published))
    return Hit("", r.status, "; ".join(parts), severity)


def judge_service(kind: str, r: Resp, base: Resp | None) -> tuple[str, Hit] | None:
    """Веб-сервис (WSDL без входа или запрос пароля) или HTTP-сервис (запрос пароля или ответ без входа)."""
    if r.status == 401 and (scheme := _auth(r)):
        return "services", Hit("", r.status, f"asks for a password ({scheme})", "low")
    if r.status != 200 or _same(r, base):
        return None
    if kind == "ws":
        if "definitions" in r.text[:4096] and ("wsdl" in r.text or "schemas.xmlsoap.org" in r.text):
            return "services", Hit("", r.status, "WSDL is readable without login", "medium")
        return None
    return "services", Hit("", r.status, "responds without login", "low")


async def scan(guard: Guard, ip: str, port: int, host_header: str, tls: bool, server_name: str | None,
               web_loc: str, found: dict | None = None, *, budget_s: float = BUDGET) -> Result:
    """Поиск публикаций 1С на веб-порту и проверки найденных. found - hints() главной страницы."""
    res = Result()
    found = found or {}
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_s

    async def get(path: str) -> Resp | None:
        left = deadline - loop.time()
        if left <= 0 or res.requests >= MAX_REQUESTS:
            res.complete = False
            return None
        res.requests += 1
        try:
            status, headers, body = await asyncio.wait_for(
                fingerprint.http_get(guard, ip, port, path, host_header, tls, server_name, limit=READ), left)
        except TimeoutError:
            res.complete = False
            return None
        if status is None or status >= 500:
            res.complete = False  # сбой или ошибка сервера: публикацию на этом пути не определить
        return _resp(path, status, headers, body)

    def add(check: str, hit: Hit, path: str) -> None:
        hit.path, hit.url = path or "/", web_loc + (path or "/")
        res.hits.setdefault(check, []).append(hit)

    token = secrets.token_hex(6)
    base = await get(f"/kaskan-{token}/ru_RU/")
    if base is None:
        return res
    # публикации: (префикс "" для корня или "/<имя>", язык)
    bases: list[tuple[str, str]] = []
    if root := found.get("root"):
        bases.append(("", "ru_RU"))
        add("webclient", _webclient_hit(list(root.get("signs") or []), str(root.get("version") or ""), 200), "/")
    names: list[tuple[str, str]] = [(str(n), str(loc)) for n, loc in found.get("names") or []][:MAX_HINTS]
    names += [(n, "ru_RU") for n in NAMES if all(n != x[0] for x in names)]
    for name, locale in names:
        if len(bases) >= MAX_BASES:
            break
        prefix = "/" + quote(name, safe="%-._~")
        path = f"{prefix}/{locale}/"
        r = await get(path)
        if r is None:
            break
        if hit := judge_webclient(r, base):
            bases.append((prefix, locale))
            add("webclient", hit, path)
    res.bases = [p or "/" for p, _ in bases]
    if not bases:
        return res
    odata_base: Resp | None = None
    for prefix, locale in bases:
        path = f"{prefix}/{locale}/e1cib/users"
        if (r := await get(path)) is not None and (hit := judge_users(r, base)):
            add("users", hit, path)
        if odata_base is None:
            odata_base = await get(f"/kaskan-{token}/odata/standard.odata/")
        path = f"{prefix}/odata/standard.odata/"
        if (r := await get(path)) is not None and (got := judge_odata(r, odata_base)):
            add(*got, path)
        path = f"{prefix}/default.vrd"
        if (r := await get(path)) is not None and (hit := judge_vrd(r)):
            add("vrd", hit, path)
    # веб- и HTTP-сервисы: только имена из ссылок главной, у найденной публикации
    known = {p for p, _ in bases}
    for name, kind, svc in [s for s in found.get("services") or [] if "/" + quote(str(s[0]), safe="%-._~") in known
                            ][:MAX_SERVICES]:
        prefix = "/" + quote(str(name), safe="%-._~")
        path = f"{prefix}/{kind}/{quote(str(svc), safe='%-._~')}" + ("?wsdl" if kind == "ws" else "")
        if (r := await get(path)) is not None and (got := judge_service(kind, r, base)):
            check, hit = got
            hit.note = f"{kind}/{clean(svc, 64)}: {hit.note}"
            add(check, hit, path)
    # пароль по Basic без TLS: первый запрос пароля по http (одна находка на порт)
    asked = [h for check in ("odata_auth", "services") for h in res.hits.get(check, [])
             if h.status == 401 and "(basic" in h.note.lower()]
    if not tls and asked:
        add("basic_http", Hit("", 401, "Basic authentication over plain HTTP"), asked[0].path)
    return res


# ---------------------------------------------------------------- порты кластера
CLUSTER_PORTS = {1540: "ragent", 1541: "rmngr", 1545: "RAS", 1560: "rphost"}


def _silent(item: dict) -> bool:
    """Порт открыт, но не ответил как известная служба: нет приветствия, продукта и ответа HTTP."""
    http = item.get("http") or {}
    return (not item.get("svc") and not item.get("banner") and http.get("status") is None
            and not item.get("alpn") and item.get("scheme") != "https")


def cluster_findings(ip: str, items: list[dict], public: bool) -> list[dict]:
    """Открыт 1541 (менеджер кластера) и еще хотя бы один порт кластера, и все они молчат на приветствие, TLS и HTTP.
    С кластером не обмениваемся: служба не подтверждена протоколом, это типичная раскладка портов 1С."""
    if not public:
        return []
    silent = sorted(i["port"] for i in items if i.get("port") in CLUSTER_PORTS and _silent(i))
    if 1541 not in silent or len(silent) < 2:
        return []
    shown = ", ".join(f"{p} ({CLUSTER_PORTS[p]})" for p in silent)
    rule, title, severity, description, remediation = RULES["cluster"]
    return [make(SOURCE, rule, title, severity, f"{bracket(ip)}:1541",
                 evidence=f"ports {shown} accept connections and answer neither a greeting, TLS nor HTTP; "
                          "the cluster protocol was not used",
                 description=description, remediation=remediation)]


# правило, название, уровень по умолчанию, описание, как исправить
RULES: dict[str, tuple[str, str, str, str, str]] = {
    "webclient": (
        "onec.webclient", "1C:Enterprise web client is published to the internet", "low",
        "The 1C:Enterprise infobase is published on the web server and its web client opens from the internet: the "
        "login page is a target for password guessing, and every platform flaw is reachable before login.",
        "Allow the publication only from the office network or VPN, use HTTPS and strong passwords, update the "
        "platform."),
    "users": (
        "onec.users_list", "1C:Enterprise discloses the infobase user list", "medium",
        "The web client returns the list of user names for login without authentication (/e1cib/users): it gives "
        "ready logins for password guessing.",
        "Clear the \"Show in the choice list\" flag for users in Designer or Administration, and restrict access to "
        "the publication."),
    "odata_open": (
        "onec.odata_open", "1C:Enterprise OData interface is readable without login", "critical",
        "The standard OData interface of the infobase answers without authentication: catalogs, documents and "
        "registers of the base can be read (and changed) from the internet.",
        "Remove the user and password from the publication (default.vrd), turn on authentication, publish only the "
        "needed objects and allow /odata/ only from trusted addresses."),
    "odata_auth": (
        "onec.odata_published", "1C:Enterprise OData interface is published to the internet", "low",
        "The standard OData interface of the infobase is reachable from the internet behind a password: it is a "
        "target for password guessing and gives access to the base data with any valid login.",
        "Allow /odata/ only from the systems that use it (by address or VPN), use a dedicated user with minimal "
        "rights."),
    "vrd": (
        "onec.vrd_exposed", "1C:Enterprise publication file default.vrd is readable", "medium",
        "The publication descriptor default.vrd is served as a file: it reveals the infobase connection string "
        "(server and base name or file path) and sometimes the user and password for automatic login.",
        "Deny .vrd files in the web server, keep the descriptor outside the site directory and remove the user and "
        "password from the connection string; change the password if it was there."),
    "services": (
        "onec.services", "1C:Enterprise web or HTTP services are published to the internet", "low",
        "Web services (/ws/) or HTTP services (/hs/) of the infobase are reachable from the internet: they work with "
        "the base data, and a WSDL without login means the service is called without authentication.",
        "Allow the services only from the systems that call them, turn on authentication and use a dedicated user "
        "with minimal rights."),
    "basic_http": (
        "onec.basic_http", "1C:Enterprise publication asks for a password over plain HTTP", "medium",
        "The publication asks for a login and password with Basic authentication over HTTP without TLS: the "
        "password goes over the network in clear text.",
        "Serve the publication only over HTTPS and redirect HTTP to HTTPS."),
    "cluster": (
        "onec.cluster_ports", "1C:Enterprise server cluster ports are reachable from the internet", "medium",
        "Ports of a 1C:Enterprise server cluster (ragent 1540, rmngr 1541, RAS 1545, rphost 1560-1591) accept "
        "connections from the internet. A cluster without an administrator lets anyone manage infobases, and "
        "client connections are a target for password guessing.",
        "Close the cluster ports with a firewall: allow them only from the application servers and client "
        "networks or VPN; set a cluster administrator and a central server administrator."),
}
_ORDER = ("info", "low", "medium", "high", "critical")


def _rank(severity: str) -> int:
    return _ORDER.index(severity) if severity in _ORDER else 0


def findings(res: Result) -> list[dict]:
    out = []
    for check, hits in res.hits.items():
        rule, title, severity, description, remediation = RULES[check]
        sev = max((h.severity for h in hits if h.severity), key=_rank, default=severity)
        refs = ["https://nvd.nist.gov/vuln/detail/CVE-2021-3131"] if check == "webclient" and any(
            "CVE-2021-3131" in h.note for h in hits) else None
        out.append(make(
            SOURCE, rule, title, sev, hits[0].url,
            evidence="; ".join(f"{h.path} ({h.status}): {h.note}" for h in hits[:4]),
            description=description, remediation=remediation, references=refs))
    return out
