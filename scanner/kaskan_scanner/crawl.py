"""Легкий обход сайта только GET-запросами - сбор адресов для активных проверок (DAST).

Идем по ссылкам HTML (href, src, GET-формы) в пределах одного хоста и порта, через тот же
Guard и те же сокеты, что fingerprint. Ничего не отправляем: только GET с Connection: close.
Ссылки выхода из сессии и изменяющих действий (logout, delete и т.п.) не посещаем и не фаззим -
случайный GET по ним ничего не должен менять. Адреса с параметрами запроса идут первыми: их и
фаззит nuclei, у остального параметров нет.

Возвращает (адреса, сводка): сводка - pages (сколько страниц прочитали), urls (сколько адресов
к проверке), skipped (сколько ссылок пропустили как изменяющие), scripts (свои JS-файлы со страниц: путь
со строкой запроса, без повторов, не больше MAX_SCRIPTS). Если передан bodies, в него кладутся начала
прочитанных HTML-страниц по путям - для поиска секретов (webleaks.py) без повторных запросов.
"""

import ipaddress
import re
import time
from urllib.parse import unquote_plus, urljoin, urlsplit, urlunsplit

from kaskan_scanner import fingerprint
from kaskan_scanner.guard import Guard


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False

# Ссылки, которые могут что-то изменить даже обычным GET: не посещаем и не фаззим. Один фильтр на обход сайта
# (и пути для дальнейшего обхода, и адреса для DAST), адреса веб-архива (wayback), пути из JS (jsapi) и границу
# фаззера nuclei (tools.DAST_OUT_OF_SCOPE) - changes(). Лишний пропуск безопаснее: панель ничего не меняет на объекте.
SKIP = re.compile(r"(log[-_]?out|sign[-_]?out|log[-_]?off|/delete|/remove|/destroy|/drop|/purge|"
                  r"/terminate|/shutdown|/reboot|/reset|/revoke|/disable|/enable|/uninstall|/logoff|"
                  r"action=(?:delete|remove|logout|destroy)|do=logout)", re.I)
# Слова действий отдельным словом пути или параметра (/cart/add/15, /vote/up/7, /order/cancel, ?do=subscribe).
# Без lookaround: шаблон идет и в регулярное выражение Go (nuclei -cos, go_pattern)
_ACTION_WORDS = (r"turn[-_]?(?:on|off)|start|stop|restart|kill|exec(?:ute)?|run|send|create|update|set|add|insert|"
                 r"write|save|upload|import|cancel|approve|confirm|pay|transfer|unsubscribe|subscribe|activate|"
                 r"deactivate|install|flush|clear|wipe|toggle|trigger|sync|cron|edit|move|copy|rename|post|submit|"
                 r"order|checkout|vote|upvote|downvote|like|unlike|follow|unfollow|buy|purchase|wishlist|"
                 r"favou?rite|bookmark|del|rate|ban|unban|reject|publish|unpublish")
ACTION = re.compile(rf"(?:^|[/_.=&?-])(?:{_ACTION_WORDS})(?:$|[/_.=&?-])", re.I)
# Подстроки, которые выдают вызов действия где угодно в адресе (выход, отправка писем и SMS, оплата, задания)
RISKY = re.compile(r"log[-_]?out|sign[-_]?out|delete|remove|destroy|reset|send|sms|otp|resend|notif|callback|"
                   r"webhook|subscri|confirm|verify|activat|pay|charge|checkout|cron|exec|trigger|import|sync|"
                   r"flush|purge|clear|restart|shutdown|upload|captcha|unlock|lock|approve|cancel", re.I)
# Значение или имя параметра - действие (?action=ADD2BASKET, ?op=del, ?delete=5): граница слова - любой
# не-буквенный знак, цифра тоже
_VALUE_WORDS = (r"add|del|delete|remove|rm|drop|buy|basket|cart|vote|like|unlike|order|pay|subscribe|unsubscribe|"
                r"confirm|cancel|logout|toggle|ban|block|approve|reject|publish|unpublish|install|uninstall|enable|"
                r"disable|clear|flush|send|reset|save|update|edit|create|insert|move|copy|rename|follow|unfollow|"
                r"purchase|checkout")
ACTION_VALUE = re.compile(rf"(?:^|[^a-z])(?:{_VALUE_WORDS})(?:[^a-z]|$)", re.I)


def changes(url: str) -> bool:
    """Адрес (полный или путь со строкой запроса) похож на изменяющее действие: SKIP, ACTION, RISKY по пути и
    запросу (и после снятия URL-кодирования), ACTION_VALUE - по каждому имени и значению параметра."""
    try:
        s = urlsplit(url)
    except ValueError:
        return True
    raw = s.path + (f"?{s.query}" if s.query else "")
    for text in {raw, unquote_plus(raw)}:
        if SKIP.search(text) or ACTION.search(text) or RISKY.search(text):
            return True
    for pair in s.query.split("&"):
        name, _, value = pair.partition("=")
        if ACTION_VALUE.search(unquote_plus(name)) or ACTION_VALUE.search(unquote_plus(value)):
            return True
    return False


def go_pattern() -> str:
    """Тот же фильтр одной регулярной строкой для nuclei -cos (Go RE2, по всему адресу). Совпадение ищется только
    после имени хоста (первый /, ? или #): слова в имени хоста (pay.example) не выводят весь сайт из DAST."""
    after = r"^[a-z][a-z0-9+.-]*://[^/?#]*[/?#]"  # имя хоста не возвращается: в нем нет / ? #
    action = rf"(?:[^#]*?[/_.=&?-])?(?:{_ACTION_WORDS})(?:$|[/_.=&?#-])"
    # «/delete» сразу после хоста: первый / уже съеден, поэтому / в SKIP необязателен (пропуск шире - безопаснее)
    words = rf"[^#]*?(?:{SKIP.pattern.replace('/', '/?')}|{RISKY.pattern})"
    # имя или значение параметра строки запроса (?action=ADD2BASKET, ?op=del)
    value = (rf"^[a-z][a-z0-9+.-]*://[^?#]*\?(?:[^#]*&)?(?:[^&#=]*=)?(?:[^&#=]*[^a-z&#=])?(?:{_VALUE_WORDS})"
             r"(?:[^a-z&#][^&#]*)?(?:[&#=]|$)")
    return f"(?i)(?:{after}(?:{action}|{words})|{value})"


# href / src - без разбора всего HTML, чтобы не тянуть зависимости.
LINK = re.compile(r"""(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
# GET-формы: имена полей дают параметры для фаззинга (action?name=1&...). POST-формы не трогаем.
# Не регуляркой «<form ...>(.*?)</form>»: на странице из тысяч «<form» без закрывающего тега она
# перебирала бы остаток страницы от каждого (квадратично, секунды цикла событий на ответ) - forms().
FORM_OPEN = re.compile(r"<form\b([^>]{0,2000})>", re.I)
_FORM_START = re.compile(r"<form\b", re.I)
_FORM_END = re.compile(r"</form", re.I)
MAX_FORMS = 50
INPUT_NAME = re.compile(r"""<(?:input|select|textarea)\b[^>]{0,2000}?\bname\s*=\s*"""
                        r"""(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)


def forms(body: str, limit: int = MAX_FORMS) -> list[tuple[str, str]]:
    """(атрибуты тега, содержимое) форм страницы за линейное время: закрывающий тег ищется один раз
    от каждой формы; нет его - дальше форм с содержимым тоже не будет."""
    out: list[tuple[str, str]] = []
    pos = 0
    while len(out) < limit:
        start = _FORM_START.search(body, pos)
        if start is None:
            break
        m = FORM_OPEN.match(body, start.start())
        if m is None:
            pos = start.end()
            continue
        end = _FORM_END.search(body, m.end())
        if end is None:
            break
        out.append((m.group(1), body[m.end():end.start()]))
        pos = end.end()
    return out


def _attr(name: str, attrs: str) -> str:
    m = re.search(rf"""{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", attrs, re.I)
    return (m.group(1) or m.group(2) or m.group(3)).strip() if m else ""
# Статика без параметров: не скачиваем и по ней не ходим.
STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|bmp|css|js|mjs|woff2?|ttf|otf|eot|map|pdf|"
                    r"zip|t?gz|bz2|xz|7z|rar|mp[34]|webm|avif|woff)$", re.I)
SKIP_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "ftp:", "sms:", "#")
MAX_BODY = 512 * 1024  # сколько тела одной страницы разбираем на ссылки
MAX_SCRIPTS = 60  # своих JS-файлов на порт
SCRIPT_EXT = re.compile(r"\.m?js$", re.I)
REDIRECTS = frozenset({301, 302, 303, 307, 308})
_ATTR_UNSAFE = re.compile(r"[\"'<>\s]")


def _hostbr(ip: str) -> str:
    return f"[{ip}]" if ":" in ip else ip


def endpoint_key(url: str) -> tuple[str, frozenset]:
    """Ключ эндпоинта: путь и имена параметров. По нему дедуп, чтобы не фаззить один
    адрес с разными значениями по многу раз."""
    s = urlsplit(url)
    names = frozenset(p.split("=", 1)[0] for p in s.query.split("&") if p)
    return s.path, names


def aliases(scheme: str, ip: str, port: int, hostname: str | None) -> frozenset[str]:
    """Другие записи того же origin в абсолютных ссылках страницы: имя сайта с портом и без порта по умолчанию,
    адрес без порта по умолчанию. Сайт ссылается на себя по имени (https://www.example.invalid/catalog?page=2), а
    обход идет по адресу: без них такие ссылки считались чужими, и обход сайта на WordPress видел одну главную."""
    default = port == (443 if scheme == "https" else 80)
    out = {f"{scheme}://{_hostbr(ip)}"} if default else set()
    if hostname and not _is_ip(hostname):
        host = hostname.lower().rstrip(".")
        out |= {f"{scheme}://{host}:{port}"} | ({f"{scheme}://{host}"} if default else set())
    return frozenset(out)


def _same_origin(s, origin: str, alias: frozenset[str]):
    """Разобранная ссылка на тот же origin (по адресу или по имени из alias) - с netloc origin; чужая - None."""
    if s.scheme not in ("http", "https"):
        return None
    here = f"{s.scheme}://{s.netloc}"
    if here == origin:
        return s
    if here.lower() in alias:
        return s._replace(netloc=origin.split("://", 1)[1])
    return None


def extract(body: str, base: str, origin: str, alias: frozenset[str] = frozenset()) -> tuple[set[str], set[str], int]:
    """Из тела страницы: (адреса к проверке, пути для дальнейшего обхода, сколько пропущено).

    base - абсолютный URL самой страницы (для разбора относительных ссылок), origin -
    scheme://host:port цели. Берем только ссылки того же origin (и его записей alias - aliases())."""
    targets: set[str] = set()
    follow: set[str] = set()
    skipped = 0

    def consider(raw: str) -> None:
        nonlocal skipped
        raw = (raw or "").strip()
        if not raw or raw.lower().startswith(SKIP_SCHEMES):
            return
        try:
            s = _same_origin(urlsplit(urljoin(base, raw)), origin, alias)
        except ValueError:
            return
        if s is None:
            return  # только тот же хост и порт, что сканируем
        clean = urlunsplit((s.scheme, s.netloc, s.path or "/", s.query, ""))  # без фрагмента
        if changes(clean):  # и для обхода, и для DAST
            skipped += 1
            return
        if STATIC.search(s.path):  # статика (в т.ч. со строкой запроса ?v=2) - не цель и не обход
            return
        if s.query:
            targets.add(clean)
        else:
            follow.add(s.path or "/")

    for m in LINK.finditer(body):
        consider(m.group(1) or m.group(2) or m.group(3) or "")
    for attrs, inner in forms(body):
        if (_attr("method", attrs) or "get").lower() != "get":
            continue  # POST-формы не отправляем
        names = [n[0] or n[1] or n[2] for n in INPUT_NAME.findall(inner)][:12]
        if names:
            action = _attr("action", attrs) or base
            consider(f"{action}{'&' if '?' in action else '?'}" + "&".join(f"{n}=1" for n in names))
    return targets, follow, skipped


def scripts(body: str, base: str, origin: str, alias: frozenset[str] = frozenset()) -> list[str]:
    """Свои JS-файлы страницы (src и href на .js/.mjs того же origin): путь со строкой запроса, по порядку."""
    out: list[str] = []
    for m in LINK.finditer(body):
        raw = (m.group(1) or m.group(2) or m.group(3) or "").strip().replace("&amp;", "&")
        if not raw or raw.lower().startswith(SKIP_SCHEMES):
            continue
        try:
            s = _same_origin(urlsplit(urljoin(base, raw)), origin, alias)
        except ValueError:
            continue
        if s is None or not SCRIPT_EXT.search(s.path):
            continue
        path = s.path + (f"?{s.query}" if s.query else "")
        if path not in out and len(path) <= 1000 and path.isprintable() and " " not in path:
            out.append(path)
    return out


async def crawl(guard: Guard, ip: str, port: int, hostname: str | None, tls: bool, *,
                max_pages: int, budget_s: float, bodies: dict[str, str] | None = None) -> tuple[list[str], dict]:
    scheme = "https" if tls else "http"
    origin = f"{scheme}://{_hostbr(ip)}:{port}"
    alias = aliases(scheme, ip, port, hostname)
    host_header = hostname or _hostbr(ip)
    server_name = hostname if hostname and not _is_ip(hostname) else None
    seen: set[str] = set()
    queue: list[str] = ["/"]
    by_endpoint: dict[tuple[str, frozenset], str] = {}
    pages, skipped = 0, 0
    found_scripts: list[str] = []
    t0 = time.monotonic()
    while queue and pages < max_pages and time.monotonic() - t0 < budget_s:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        try:
            guard.check(ip)
        except Exception:
            break
        status, headers, body = await fingerprint.http_get(guard, ip, port, path, host_header, tls, server_name,
                                                         limit=MAX_BODY)
        pages += 1
        if status in REDIRECTS and (where := headers.get("location", "")):
            # главная часто только перенаправляет (/ -> /ru/): тот же origin - идем дальше тем же фильтром, что ссылки;
            # на другой хост, порт или схему не идем
            body = f'<a href="{_ATTR_UNSAFE.sub("", where[:2000])}">'
            headers = {**headers, "content-type": "text/html"}
            redirect = True
        else:
            redirect = False
        if status is None or not body or "html" not in headers.get("content-type", ""):
            continue
        targets, follow, sk = extract(body[:MAX_BODY], origin + path, origin, alias)
        if redirect:
            skipped += sk
            for p in follow:
                if p not in seen:
                    queue.insert(0, p)
            for url in targets:
                by_endpoint.setdefault(endpoint_key(url), url)
            continue
        skipped += sk
        if bodies is not None:
            bodies[path] = body[:MAX_BODY]
        for js in scripts(body[:MAX_BODY], origin + path, origin, alias):
            if js not in found_scripts and len(found_scripts) < MAX_SCRIPTS:
                found_scripts.append(js)
        for url in targets:
            by_endpoint.setdefault(endpoint_key(url), url)
        for p in follow:
            if p not in seen and len(seen) + len(queue) < max_pages * 3:
                queue.append(p)
    # адреса с параметрами - то, что фаззится; добавляем origin, чтобы прошли проверки пути и заголовков
    urls = list(by_endpoint.values())
    urls.append(origin + "/")
    return urls, {"pages": pages, "urls": len(by_endpoint), "skipped": skipped, "scripts": found_scripts}
