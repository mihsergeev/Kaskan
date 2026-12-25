"""Собственные безопасные проверки: только чтение, без подбора и без изменений.

- Сервисы без пароля: Redis (PING), Memcached (stats), Docker API (GET /version),
  Elasticsearch (GET /), etcd (GET /version), kubelet (GET /pods).
- HTTP: HSTS, защита от встраивания, CSP (нет или только Report-Only), nosniff, Referrer-Policy,
  раскрытие версии, листинг каталогов, открытый HTTP без перенаправления на HTTPS, флаги cookie,
  CORS с чужим Origin, метод TRACE.
- TLS: сертификат истек, скоро истечет, не проходит проверку.
- Публично доступные базы, кэши и панели управления.
- DNS: SPF (нет или разрешает всех), DMARC, CAA, DNSSEC.
- security.txt (RFC 9116): нет файла или истек срок Expires.
"""

import asyncio
import ipaddress
import re
import ssl
from datetime import UTC, datetime, timedelta

from kaskan_scanner import fingerprint
from kaskan_scanner.findings import make
from kaskan_scanner.guard import Guard, bracket, ip_class
from kaskan_scanner.text import clean, json_loads

TIMEOUT = 4.0

# порты, которые не должны торчать в интернет
SENSITIVE_PORTS = {
    1433: "MS SQL", 2375: "Docker API", 2379: "etcd", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 5984: "CouchDB", 6379: "Redis", 9200: "Elasticsearch", 10250: "kubelet", 11211: "Memcached",
    27017: "MongoDB", 15672: "RabbitMQ management", 8086: "InfluxDB",
}


async def _exchange(guard: Guard, ip: str, port: int, payload: bytes, limit: int = 4096, tls: bool = False) -> bytes:
    guard.check(ip)
    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # проверяем доступ к API, а не сертификат
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx), TIMEOUT)
    except (OSError, TimeoutError, ssl.SSLError):
        return b""
    try:
        if payload:
            writer.write(payload)
            await writer.drain()
        data = b""
        while len(data) < limit:
            chunk = await asyncio.wait_for(reader.read(limit), TIMEOUT)
            if not chunk:
                break
            data += chunk
            if payload and len(chunk) < limit:
                break
        return data[:limit]
    except (OSError, TimeoutError):
        return b""
    finally:
        writer.close()


def _http_get(path: str, host: str) -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Kaskan-scan\r\nConnection: close\r\n\r\n".encode()


def _body_json(raw: bytes) -> dict | list | None:
    head, _, body = raw.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/") or b" 200 " not in head.split(b"\r\n", 1)[0]:
        return None
    try:
        return json_loads(body.decode("utf-8", "replace"))
    except (ValueError, RecursionError):  # глубокая вложенность от цели - RecursionError, не ValueError
        return None


# служба по ответу (fingerprint) -> порт, проверку которого к ней применить
_KNOWN_KIND = {"redis": 6379, "memcached": 11211, "docker": 2375, "etcd": 2379, "elasticsearch": 9200}


async def service_checks(guard: Guard, ip: str, port: int, product: str = "") -> list[dict]:
    """Проверки доступа без пароля. product - служба, узнанная по ответу (fingerprint): Redis или
    Docker API на нестандартном порту проверяются так же, как на своем."""
    loc = f"{bracket(ip)}:{port}"
    out: list[dict] = []
    kind = _KNOWN_KIND[product] if product in _KNOWN_KIND and port not in (2376, 10250) else port
    if kind == 6379:
        reply = await _exchange(guard, ip, port, b"PING\r\n", 256)
        if reply.startswith(b"+PONG"):
            out.append(make("service", "service.redis_noauth", "Redis without authentication", "critical", loc,
                            evidence="PING -> +PONG",
                            remediation="Set requirepass or ACL users, bind Redis to localhost "
                                        "or a private interface."))
    elif kind == 11211:
        reply = await _exchange(guard, ip, port, b"stats\r\n", 2048)
        if reply.startswith(b"STAT "):
            out.append(make("service", "service.memcached_open", "Memcached open without authentication", "high", loc,
                            evidence=clean(reply.split(b"\r\n")[0], 120),
                            remediation="Bind Memcached to localhost, enable SASL or close the port with a firewall."))
    elif kind in (2375, 2379, 9200, 10250):
        path = {2375: "/version", 2379: "/version", 9200: "/", 10250: "/pods"}[kind]
        data = _body_json(await _exchange(guard, ip, port, _http_get(path, bracket(ip)), 16384, tls=kind == 10250))
        if isinstance(data, dict):
            if kind == 2375 and "ApiVersion" in data:
                out.append(make("service", "service.docker_api", "Docker API without authentication", "critical", loc,
                                evidence=f"Docker {clean(str(data.get('Version', '')), 40)}",
                                remediation="Never expose the Docker socket over TCP without TLS client certificates."))
            elif kind == 2379 and ("etcdserver" in data or "etcdcluster" in data):
                out.append(make("service", "service.etcd_open", "etcd without authentication", "high", loc,
                                evidence=f"etcd {clean(str(data.get('etcdserver', '')), 40)}",
                                remediation="Require client certificates for etcd and restrict network access."))
            elif kind == 9200 and ("cluster_name" in data or "tagline" in data):
                out.append(make("service", "service.elasticsearch_open", "Elasticsearch without authentication", "high",
                                loc, evidence=f"cluster {clean(str(data.get('cluster_name', '')), 60)}",
                                remediation="Enable Elasticsearch security (authentication) "
                                            "and restrict network access."))
            elif kind == 10250 and data.get("kind") == "PodList":
                out.append(make("service", "service.kubelet_open", "Kubelet API without authentication", "critical",
                                loc, evidence="GET /pods -> 200 PodList",
                                remediation="Set kubelet authentication.anonymous.enabled=false "
                                            "and authorization mode Webhook."))
    return out


def exposure_checks(ip: str, open_ports: list[int]) -> list[dict]:
    if ip_class(ipaddress.ip_address(ip)) != "public":
        return []
    return [
        make("ports", f"exposure.public_port.{port}", f"{SENSITIVE_PORTS[port]} reachable from the internet", "medium",
             f"{bracket(ip)}:{port}",
             remediation="Close the port with a firewall or allow it only from trusted addresses.")
        for port in open_ports if port in SENSITIVE_PORTS
    ]


_VERSION = re.compile(r"\d+\.\d+")


def version_disclosure(loc: str, headers: dict) -> list[dict]:
    """Заголовки, которые называют ПО с номером версии: Server, X-Powered-By, X-Puppet-Version,
    X-Jenkins, X-AspNet-Version и т.п. (fingerprint.DISCLOSURE_HEADERS)."""
    out: list[dict] = []
    for name in fingerprint.DISCLOSURE_HEADERS:
        value = headers.get(name, "")
        if _VERSION.search(value):
            out.append(make("http", f"http.version_disclosure.{name}", "Server software version is disclosed", "low",
                            loc, evidence=f"{name}: {value}",
                            remediation="Hide versions: server_tokens off (nginx), ServerTokens Prod (Apache), "
                                        "remove X-Powered-By and product version headers."))
    return out


def mgmt_checks(ip: str, port: int, service: dict | None) -> list[dict]:
    """Управляющая или инфраструктурная служба (Puppet, Salt, Consul, Vault, etcd, Docker API,
    Kubernetes API, Zabbix...) отвечает с публичного адреса. Только узнанная по ответу самой
    службы (уверенность high/medium): номер порта - не доказательство. Порты из SENSITIVE_PORTS
    уже дают exposure.public_port.*, второй находки на них нет."""
    if not service or service.get("confidence") not in ("high", "medium"):
        return []
    if ip_class(ipaddress.ip_address(ip)) != "public" or port in SENSITIVE_PORTS:
        return []
    product = str(service.get("product", ""))
    # Puppet Server с версией Puppet (продукт puppet) - та же служба и то же правило, что puppetserver
    owner = fingerprint.SERVICE_OF.get(product, product)
    name, level = fingerprint.PRODUCTS.get(owner, ("", ""))
    if not level:
        return []
    shown = fingerprint.PRODUCTS.get(product, (name, ""))[0]
    version = f" {service['version']}" if service.get("version") else ""
    return [make("service", f"exposure.mgmt_service.{owner}",
                 f"{name} is reachable from the internet", level, f"{bracket(ip)}:{port}",
                 evidence=f"{shown}{version}: {service.get('evidence', '')}",
                 remediation="Management and infrastructure services must not be reachable from the internet: "
                             "allow the port only from the admin network or VPN.")]


INTERNAL_SUFFIXES = (".local", ".lan", ".internal", ".corp", ".hq", ".intra", ".intranet", ".localdomain",
                     ".home", ".private", ".priv", ".loc", ".office", ".ad")


def internal_names(names: list[str]) -> list[str]:
    """Имена из сертификата, которые выдают внутреннюю зону: .local, .corp, .hq... и имена без точки."""
    out = []
    for raw in names:
        n = str(raw).strip().lower().rstrip(".")
        if not n or n in ("localhost", "*") or " " in n or "=" in n or _is_ip(n):
            continue
        if "." not in n or n.endswith(INTERNAL_SUFFIXES):
            out.append(n)
    return sorted(set(out))[:10]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def tls_checks(loc: str, tls: dict) -> list[dict]:
    """По нашему рукопожатию: нет TLS 1.3, сертификат раскрывает внутренние имена."""
    out: list[dict] = []
    if not tls:
        return out
    version = str(tls.get("version") or "")
    # клиент - OpenSSL с TLS 1.3: если сервер его умеет, договорились бы о нем
    if version.startswith("TLSv1") and version != "TLSv1.3":
        out.append(make("tls_cert", "tls.no_tls13", "TLS 1.3 is not supported", "low", loc,
                        evidence=f"negotiated {version}",
                        remediation="Enable TLS 1.3 (nginx: ssl_protocols TLSv1.2 TLSv1.3; needs OpenSSL 1.1.1+)."))
    names = internal_names([tls.get("subject", ""), *(tls.get("san") or [])])
    if names:
        out.append(make("tls_cert", "tls.cert_internal_names", "Certificate discloses internal host names", "low", loc,
                        evidence=", ".join(names),
                        remediation="Issue a separate certificate for the public name without internal names "
                                    "(internal zones belong to an internal CA certificate)."))
    return out


def http_checks(loc: str, http: dict, *, tls: bool, html_hint: bool = True) -> list[dict]:
    """Проверки по ответу главной страницы (http_probe)."""
    out: list[dict] = []
    if http.get("error") or http.get("status") is None:
        return out
    headers = http.get("headers", {})
    status = http["status"]
    if tls and status < 400 and "strict-transport-security" not in headers:
        out.append(make("http", "http.hsts_missing", "HSTS header is missing", "low", loc,
                        remediation="Send Strict-Transport-Security: max-age=31536000 on HTTPS responses."))
    ctype = headers.get("content-type", "")
    csp = headers.get("content-security-policy", "")
    # обе проверки - только для страницы HTML с ответом 200: заглушка 404 или редирект
    # не встраивается в чужой сайт и скриптов не исполняет, шум на них не нужен
    page = status == 200 and "html" in ctype
    # frame-ancestors мог остаться в обрезанном хвосте длинной CSP (discovery.CSP_LIMIT): тогда не судим
    if page and "x-frame-options" not in headers and "frame-ancestors" not in csp and not http.get("csp_cut"):
        out.append(make("http", "http.clickjacking", "No protection against framing (clickjacking)", "low", loc,
                        remediation="Send X-Frame-Options: DENY or CSP frame-ancestors 'none'."))
    if page and not csp.strip() and not http.get("meta_csp"):
        out += _csp_report_only(loc, headers.get("content-security-policy-report-only", ""))
    if status == 200 and headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        out.append(make("http", "http.nosniff_missing", "X-Content-Type-Options: nosniff is missing", "low", loc,
                        remediation="Send X-Content-Type-Options with the value nosniff on every response."))
    if page and "referrer-policy" not in headers:
        out.append(make("http", "http.referrer_policy_missing", "Referrer-Policy header is missing", "low", loc,
                        remediation="Send Referrer-Policy with the value strict-origin-when-cross-origin "
                                    "or no-referrer."))
    out += version_disclosure(loc, headers)
    if (http.get("title") or "").lower().startswith("index of /"):
        out.append(make("http", "http.dir_listing", "Directory listing is enabled", "medium", loc,
                        evidence=http.get("title", ""), remediation="Disable autoindex / Options -Indexes."))
    out += cookie_checks(loc, http.get("cookies") or [], tls=tls)
    out += cors_checks(loc, http.get("cors") or {})
    if http.get("trace") is not None:
        out.append(make("http", "http.trace_enabled", "HTTP TRACE method is enabled", "low", loc,
                        evidence=f"TRACE / -> {http['trace']}",
                        remediation="Disable the TRACE method "
                                    "(nginx rejects it by default, in Apache set TraceEnable off)."))
    return out


# report-uri мониторинга скриптов Cloudflare Page Shield: этот Report-Only ставит CDN сам на части ответов, чтобы
# собрать список скриптов страницы. Это не политика сайта - сайт с ним один считается сайтом без CSP
CDN_CSP_MONITOR = re.compile(r"/cdn-cgi/script[_-]monitor/", re.I)
CSP_LIMIT = 1024  # discovery.CSP_LIMIT: длиннее заголовки CSP обрезаются
_CSP_HASH = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")


def csp_policies(value: str) -> list[str]:
    """Политики из значения заголовка CSP: несколько заголовков склеены через «, » (discovery.parse_http)."""
    return [p.strip() for p in value.split(",") if p.strip().strip(";").strip()]


def csp_inline_scripts(policy: str) -> bool | None:
    """Разрешает ли политика встроенные скрипты: True - 'unsafe-inline' без nonce и хэша (с ними браузер
    'unsafe-inline' игнорирует), False - запрещает, None - скрипты политика не ограничивает вовсе."""
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        words = part.lower().split()
        if words and words[0] not in directives:  # повтор директивы браузер игнорирует
            directives[words[0]] = words[1:]
    for name in ("script-src-elem", "script-src", "default-src"):
        if name in directives:
            tokens = directives[name]
            return "'unsafe-inline'" in tokens and not any(t.startswith(_CSP_HASH) for t in tokens)
    return None


def _csp_report_only(loc: str, value: str) -> list[dict]:
    """Нет действующей CSP (ни заголовка, ни meta): http.csp_report_only, если сайт отдает только
    Content-Security-Policy-Report-Only, иначе http.csp_missing. Report-Only ничего не блокирует, браузер
    только сообщает о нарушениях. Report-Only мониторинга CDN политикой сайта не считается."""
    own = [p for p in csp_policies(value) if not CDN_CSP_MONITOR.search(p)]
    if not own:
        return [make("http", "http.csp_missing", "Content-Security-Policy header is missing", "low", loc,
                     evidence="only the CDN script monitoring Content-Security-Policy-Report-Only header" if value
                     else "",
                     remediation="Send a Content-Security-Policy that limits script sources "
                                 "(start with default-src 'self').")]
    evidence = "Content-Security-Policy-Report-Only: " + clean(", ".join(own), 200)
    # что было бы и в режиме enforce: встроенный скрипт проходит, если его разрешают все политики, которые
    # вообще ограничивают скрипты. Обрезанное значение (CSP_LIMIT) не разбираем: script-src мог не поместиться
    inline = [csp_inline_scripts(p) for p in own]
    if len(value) < CSP_LIMIT and any(x is not None for x in inline) and all(x is not False for x in inline):
        evidence += "; scripts: 'unsafe-inline' without nonce or hash"
    return [make("http", "http.csp_report_only", "Content-Security-Policy is in report-only mode", "low", loc,
                 evidence=evidence,
                 remediation="Enforce the policy: send it as Content-Security-Policy, not only "
                             "Content-Security-Policy-Report-Only, once its reports show nothing needed is blocked. "
                             "Allow inline scripts with nonces or hashes instead of 'unsafe-inline'.")]


# cookie, похожие на сессию или вход: без флагов они опаснее остальных
SESSION_COOKIE = re.compile(r"sess|sid$|^sid|auth|token|jwt|login|remember|jsessionid|phpsessid|connect\.sid", re.I)
# токен CSRF часто читает скрипт страницы: HttpOnly для него не требуем
CSRF_COOKIE = re.compile(r"csrf|xsrf", re.I)


def cookie_checks(loc: str, cookies: list[dict], *, tls: bool) -> list[dict]:
    """Флаги cookie из Set-Cookie главной страницы (значения cookie в результат не попадают).
    Secure требуем только на HTTPS; HttpOnly - только у cookie, похожих на сессию."""
    problems: list[str] = []
    session = False
    for c in cookies:
        name = str(c.get("name", ""))
        missing = []
        if tls and not c.get("secure"):
            missing.append("no Secure")
        if SESSION_COOKIE.search(name) and not CSRF_COOKIE.search(name) and not c.get("httponly"):
            missing.append("no HttpOnly")
        if str(c.get("samesite", "")) == "none" and not c.get("secure") and "no Secure" not in missing:
            missing.append("SameSite=None without Secure")
        if missing:
            problems.append(f"{name}: {', '.join(missing)}")
            session = session or bool(SESSION_COOKIE.search(name))
    if not problems:
        return []
    return [make("http", "http.cookie_flags", "Cookies are set without security flags",
                 "medium" if session else "low", loc, evidence=clean("; ".join(problems), 300),
                 remediation="Set the Secure flag on every cookie sent over HTTPS and HttpOnly on session cookies.")]


# Origin, которым проверяется CORS: чужой несуществующий сайт
CORS_PROBE_ORIGIN = "https://kaskan-cors-probe.example.invalid"


def cors_checks(loc: str, cors: dict) -> list[dict]:
    """Сервер отражает чужой Origin в Access-Control-Allow-Origin: любой сайт читает его ответы,
    с Allow-Credentials - от имени вошедшего пользователя."""
    acao = str(cors.get("acao", "")).strip()
    if acao.lower() != CORS_PROBE_ORIGIN:
        return []
    creds = str(cors.get("acac", "")).strip().lower() == "true"
    evidence = f"Access-Control-Allow-Origin: {acao}" + ("; Access-Control-Allow-Credentials: true" if creds else "")
    return [make("http", "http.cors_reflect", "CORS allows any origin", "high" if creds else "low", loc,
                 evidence=evidence,
                 remediation="Return Access-Control-Allow-Origin only for a fixed list of trusted origins "
                             "instead of echoing the request Origin.")]


def plain_http_check(loc: str, http: dict, https_available: bool) -> list[dict]:
    status = http.get("status")
    if not https_available or status is None or http.get("error"):
        return []
    location = http.get("headers", {}).get("location", "")
    if status in (301, 302, 307, 308) and location.lower().startswith("https://"):
        return []
    return [make("http", "http.no_https_redirect", "HTTP does not redirect to HTTPS", "low", loc,
                 remediation="Redirect all plain HTTP requests to HTTPS.")]


SECURITY_TXT = "/.well-known/security.txt"
_TXT_CONTACT = re.compile(r"^[ \t]*contact[ \t]*:[ \t]*\S", re.I | re.M)
_TXT_EXPIRES = re.compile(r"^[ \t]*expires[ \t]*:[ \t]*(\S+)", re.I | re.M)


def security_txt_check(loc: str, status: int | None, headers: dict, body: str,
                       now: datetime | None = None) -> list[dict] | None:
    """security.txt (RFC 9116) по ответу на GET /.well-known/security.txt. Есть - только ответ 200 с текстом,
    где есть строка Contact (SPA отвечает 200 своей страницей на любой путь). None - ответа нет или ошибка
    сервера (5xx, 429): вывода не делаем."""
    if status is None or status >= 500 or status == 429:
        return None
    if status in (301, 302, 303, 307, 308) and headers.get("location", "").split("?", 1)[0].endswith("security.txt"):
        return []  # перенаправление на security.txt другого адреса (RFC 9116 это допускает), туда не ходим
    text = body[:32768]
    if status == 200 and not text.lstrip().startswith("<") and _TXT_CONTACT.search(text):
        m = _TXT_EXPIRES.search(text)
        if not m:
            return []
        try:
            expires = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
        except ValueError:
            return []
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        if expires >= (now or datetime.now(UTC)):
            return []
        return [make("security_txt", "http.security_txt_missing", "security.txt has expired", "low", loc,
                     evidence=f"expired {expires.date().isoformat()}",
                     remediation="Update the Expires field in /.well-known/security.txt (no more than a year ahead) "
                                 "and check the contacts in it.")]
    return [make("security_txt", "http.security_txt_missing", "security.txt is missing", "low", loc,
                 evidence=f"GET {SECURITY_TXT} -> {status}",
                 remediation="Publish /.well-known/security.txt (RFC 9116) with Contact and Expires fields "
                             "so that researchers know where to report vulnerabilities.")]


def cert_checks(loc: str, tls: dict, has_hostname: bool, now: datetime | None = None) -> list[dict]:
    out: list[dict] = []
    if not tls or not tls.get("not_after"):
        return out
    now = now or datetime.now(UTC)
    not_after = datetime.fromisoformat(tls["not_after"])
    evidence = f"{tls.get('subject', '')} / {tls.get('issuer', '')} / {tls['not_after'][:10]}"
    if not_after < now:
        out.append(make("tls_cert", "tls.cert_expired", "TLS certificate has expired", "high", loc, evidence=evidence,
                        remediation="Renew the certificate (for example with Let's Encrypt and automatic renewal)."))
    elif expiring(tls, now):
        left = not_after - now
        out.append(make("tls_cert", "tls.cert_expiring", "TLS certificate expires soon", "medium", loc,
                        evidence=f"{evidence} / {left.days} d {left.seconds // 3600} h left",
                        remediation="Renew the certificate and check automatic renewal."))
    if has_hostname and tls.get("valid") is False:
        out.append(make("tls_cert", "tls.cert_invalid", "TLS certificate is not trusted for this name", "medium",
                        loc, evidence=f"{evidence} / {tls.get('error', '')}",
                        remediation="Use a certificate from a public CA that covers this hostname."))
    elif not has_hostname and tls.get("self_signed"):
        out.append(make("tls_cert", "tls.cert_self_signed", "Self-signed TLS certificate", "low", loc,
                        evidence=evidence, remediation="Use a certificate from a trusted CA."))
    return out


EXPIRING = timedelta(days=14)
EXPIRING_FLOOR = timedelta(days=2)


def expiring(tls: dict, now: datetime) -> bool:
    """Сертификат скоро истечет и, похоже, не продлевается.

    Порог - 14 дней, но не больше трети срока жизни: короткоживущий сертификат (Let's Encrypt
    shortlived ~6 дней, ACME с автопродлением) живет меньше 14 дней всегда, и «истекает через
    5 дней» для него - норма. Меньше двух суток - проблема при любом сроке."""
    not_after = datetime.fromisoformat(tls["not_after"])
    left = not_after - now
    if left < EXPIRING_FLOOR:
        return True
    try:
        lifetime = not_after - datetime.fromisoformat(tls["not_before"])
    except (KeyError, TypeError, ValueError):
        lifetime = None
    limit = min(EXPIRING, lifetime / 3) if lifetime and lifetime > timedelta(0) else EXPIRING
    return left < limit


def spf_records(txt: list[str]) -> list[str]:
    """Записи SPF из TXT: строки в кавычках склеиваются (длинная запись делится на части по 255)."""
    out = []
    for record in txt:
        value = re.sub(r'"\s*"', "", record).strip().strip('"').strip()
        if value.lower().startswith("v=spf1"):
            out.append(value)
    return out


_SPF_ALL = re.compile(r"(?:^|\s)([+?~-]?)all(?:\s|$)", re.I)


def spf_all(spf: str) -> str:
    """Квалификатор механизма all: "+" (и all без знака), "?", "~", "-"; "" - all нет."""
    m = _SPF_ALL.search(spf)
    if not m:
        return ""
    return m.group(1) or "+"


def dns_checks(host: str, dns: dict, caa: bool | None, zone: str, dnssec: bool | None) -> list[dict]:
    """CAA и DNSSEC для имени с адресом. None от DNS - ответа не было, вывода не делаем."""
    if not (dns.get("A") or dns.get("AAAA")):
        return []
    out: list[dict] = []
    if caa is False:
        out.append(make("dns", "dns.caa_missing", "CAA record is missing", "low", host,
                        remediation="Publish CAA records naming the certificate authorities allowed to issue "
                                    "certificates for the domain (for example 0 issue \"letsencrypt.org\")."))
    if zone and dnssec is False:
        out.append(make("dns", "dns.dnssec_missing", "DNSSEC is not enabled", "low", zone,
                        remediation="Sign the zone with DNSSEC at the DNS provider and publish the DS record "
                                    "at the registrar."))
    return out
