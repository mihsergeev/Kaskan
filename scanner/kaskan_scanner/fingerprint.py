"""Что за служба на порту: продукт и версия по ответу самой службы, а не по номеру порта.

Пробы безопасные, только чтение:
- приветствие службы (SSH, FTP, SMTP, POP3/IMAP, MySQL, VNC, ZeroMQ) - просто читаем, что она
  пишет сама после соединения;
- рукопожатие TLS с ALPN (h2, http/1.1): версия TLS, выбранный протокол, сертификат;
- GET / (и для узнанных продуктов один-два GET по известным путям только для чтения:
  /puppet/v3/environments, /version, /v1/sys/health и т.п.);
- Redis: INFO server (если сервер пускает без пароля), Memcached: version;
- веб-сервер не назван: до трех GET за стоковыми страницами ошибок (404, 414 на длинный URI,
  400 без Host) - сервер со скрытой версией узнается по ним и по формату ETag (error_probes).

Результат - запись инвентаря: продукт (slug из PRODUCTS), версия, как определено (доказательство)
и уверенность: high - имя и версия в заголовке или баннере, medium - сигнатура тела ответа,
выдавший сертификат УЦ, протокол приветствия, low - только номер порта или формат ETag.

X-Puppet-Version - версия Puppet (Puppet.version: ядро из пакета puppet-agent, на котором работает
Puppet Server), а не версия puppetserver: продукт puppet («Puppet Server, Puppet 8.10.0»), версия
самого Puppet Server неизвестна.

Версия принимается, только если похожа на номер версии (VERSION_RE): «9.4.z-SNAPSHOT»
Jetty или «2.4» без уверенности - не версия, и сопоставление с CVE по ней не пойдет.
Сборки дистрибутивов (Ubuntu, Debian, RHEL...) отмечаются полем distro: исправления
туда переносятся без смены версии, совпадения CVE по такой версии - на разбор.
Все строки - недоверенный ввод: чистятся и обрезаются.
"""

import asyncio
import re
import secrets
import ssl
from urllib.parse import quote

from kaskan_scanner.guard import Guard
from kaskan_scanner.text import clean, json_loads

CONNECT_TIMEOUT = 2.5
GREETING_TIMEOUT = 2.0
READ_TIMEOUT = 4.0
# весь ответ, а не пауза между порциями: сервер, отдающий по байту раз в 3 с (tarpit), иначе
# держал бы пробу часами, а с ней и всю задачу до общего срока
READ_BUDGET = 15.0
MAX_READ = 64 * 1024

# slug -> (название для людей, тип службы для находки «управляющая служба доступна из интернета»:
# "" - обычная, иначе важность находки)
PRODUCTS: dict[str, tuple[str, str]] = {
    "nginx": ("nginx", ""), "openresty": ("OpenResty", ""), "apache_httpd": ("Apache HTTP Server", ""),
    "tomcat": ("Apache Tomcat", ""), "jetty": ("Eclipse Jetty", ""), "iis": ("Microsoft IIS", ""),
    "lighttpd": ("lighttpd", ""), "caddy": ("Caddy", ""), "litespeed": ("LiteSpeed", ""),
    "openlitespeed": ("OpenLiteSpeed", ""), "gunicorn": ("Gunicorn", ""), "werkzeug": ("Werkzeug", ""),
    "envoy": ("Envoy", ""), "haproxy": ("HAProxy", ""), "squid": ("Squid", ""), "varnish": ("Varnish", ""),
    "php": ("PHP", ""), "openssl": ("OpenSSL", ""), "express": ("Express", ""), "aspnet": ("ASP.NET", ""),
    "couchdb": ("Apache CouchDB", "medium"), "minio": ("MinIO", ""),
    "openssh": ("OpenSSH", ""), "dropbear": ("Dropbear SSH", ""),
    "proftpd": ("ProFTPD", ""), "vsftpd": ("vsftpd", ""), "pure_ftpd": ("Pure-FTPd", ""),
    "postfix": ("Postfix", ""), "exim": ("Exim", ""), "sendmail": ("Sendmail", ""), "dovecot": ("Dovecot", ""),
    "exchange": ("Microsoft Exchange", ""),
    "mysql": ("MySQL", ""), "mariadb": ("MariaDB", ""), "redis": ("Redis", ""), "memcached": ("Memcached", ""),
    "elasticsearch": ("Elasticsearch", ""), "vnc": ("VNC", ""), "telnet": ("Telnet", ""),
    # управляющие и инфраструктурные службы: снаружи их быть не должно
    "puppetserver": ("Puppet Server", "high"), "salt": ("SaltStack master", "high"),
    # Puppet Server, который назвал версию Puppet (X-Puppet-Version): версия - Puppet (ядро, пакет
    # puppet-agent на сервере), а не самого puppetserver - у него своя нумерация, и снаружи ее не видно
    "puppet": ("Puppet Server, Puppet", "high"),
    "chef": ("Chef Infra Server", "high"), "consul": ("HashiCorp Consul", "high"),
    "nomad": ("HashiCorp Nomad", "high"), "vault": ("HashiCorp Vault", "medium"),
    "etcd": ("etcd", "high"), "docker": ("Docker Engine API", "high"),
    "kubernetes": ("Kubernetes API", "high"), "kubelet": ("Kubernetes kubelet", "high"),
    "zabbix": ("Zabbix", "medium"), "prometheus": ("Prometheus", "medium"),
    "node_exporter": ("Prometheus exporter", "medium"), "grafana": ("Grafana", "medium"),
    "jenkins": ("Jenkins", "medium"), "gitlab": ("GitLab", "medium"),
    "rabbitmq": ("RabbitMQ management", "medium"), "zeromq": ("ZeroMQ", "medium"),
    "drupal": ("Drupal", ""), "ssh": ("SSH", ""),
    # стоковые ответы net/http Go: Caddy, Traefik или приложение на Go - по ним не различить
    "go_http": ("Go net/http (Caddy, Traefik...)", ""),
}
# CDN и защита от DDoS перед сервером: это не сервер владельца, помечаются отдельно (cdn порта)
CDNS = {"cloudflare": "Cloudflare", "cloudfront": "Amazon CloudFront", "akamai": "Akamai", "fastly": "Fastly",
        "ddos-guard": "DDoS-Guard"}

VERSION_RE = re.compile(r"^\d{1,5}(?:\.\d{1,9}){0,4}(?:p\d{1,3}|[a-z]|-?(?:rc|beta|alpha)\d{0,3})?$", re.I)
DISTROS = (("ubuntu", "ubuntu"), ("debian", "debian"), ("deb1", "debian"), ("+deb", "debian"),
           ("red hat", "rhel"), ("rhel", "rhel"), ("centos", "centos"), ("fedora", "fedora"),
           ("almalinux", "alma"), ("rocky", "rocky"), ("amazon", "amazon"), ("raspbian", "debian"),
           ("freebsd", "freebsd"), ("el7", "rhel"), ("el8", "rhel"), ("el9", "rhel"), ("suse", "suse"))
# имена в Server/X-Powered-By -> slug
_SERVER_NAMES = {
    "nginx": "nginx", "openresty": "openresty", "apache": "apache_httpd", "microsoft-iis": "iis",
    "lighttpd": "lighttpd", "caddy": "caddy", "litespeed": "litespeed", "openlitespeed": "openlitespeed",
    "gunicorn": "gunicorn", "werkzeug": "werkzeug", "envoy": "envoy", "haproxy": "haproxy", "squid": "squid",
    "varnish": "varnish", "php": "php", "openssl": "openssl", "express": "express", "asp.net": "aspnet",
    "couchdb": "couchdb", "minio": "minio", "docker": "docker", "jetty": "jetty", "apache-coyote": "tomcat",
    "apache tomcat": "tomcat", "tomcat": "tomcat",
}
# заголовки, которые сами называют продукт и версию
VERSION_HEADERS = {
    "x-puppet-version": "puppet", "x-jenkins": "jenkins", "x-aspnet-version": "aspnet",
    "x-aspnetmvc-version": "aspnet", "x-owa-version": "exchange",
}
# продукт -> служба, к которой он относится (находка «управляющая служба доступна из интернета»):
# X-Puppet-Version отдает Puppet Server (Puppet.version из JRuby), служба - та же
SERVICE_OF = {"puppet": "puppetserver"}
DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-generator", "microsoftsharepointteamservices",
                      *VERSION_HEADERS)

# порты-подсказки, если служба сама себя не назвала (уверенность low)
PORT_HINTS = {
    4505: "salt", 4506: "salt", 8140: "puppetserver", 8500: "consul", 4646: "nomad", 8200: "vault",
    2379: "etcd", 10050: "zabbix", 10051: "zabbix", 2375: "docker", 2376: "docker", 6443: "kubernetes",
    10250: "kubelet", 9090: "prometheus", 9100: "node_exporter", 6379: "redis", 11211: "memcached",
    3306: "mysql", 9200: "elasticsearch", 5984: "couchdb", 15672: "rabbitmq", 3000: "grafana",
    8080: "", 443: "", 80: "",
}


def svc(product: str, version: str = "", evidence: str = "", how: str = "", confidence: str = "high",
        distro: str = "") -> dict:
    version, build = norm_version(product, version)
    return {"product": product, "name": PRODUCTS.get(product, (product, ""))[0], "version": version,
            "evidence": clean(evidence, 200), "how": how, "confidence": confidence, "distro": distro or build}


# сколько чисел должно быть в версии: «nginx/1.18» (ServerTokens Minor) - не версия, по ней
# любой диапазон «< 1.18.x» дал бы ложную CVE
MIN_PARTS = {"openssh": 2, "exim": 2, "jenkins": 2, "squid": 2, "dropbear": 2, "iis": 2, "exchange": 2,
             "vsftpd": 2, "proftpd": 3}
_LEADING = re.compile(r"^(\d+(?:\.\d+){1,3}(?:p\d+)?)[-+~]([0-9a-z.+~-]*)$")


def norm_version(product: str, raw: str) -> tuple[str, str]:
    """(версия, сборка дистрибутива) из ответа службы; версия "" - это не номер версии.

    7.4.3-4ubuntu2.18 -> ("7.4.3", "ubuntu"): версия основной ветки, но сборка Ubuntu
    (исправления перенесены без смены номера)."""
    v = (raw or "").strip().strip("()[];,").lower()
    if product == "jetty":
        v = re.sub(r"\.v\d{8}$", "", v)  # 9.4.43.v20210629
    if product in ("kubernetes", "kubelet"):
        v = v.removeprefix("v").split("+", 1)[0].split("-", 1)[0]
    v = v.removeprefix("v") if re.match(r"^v\d", v) else v
    build = ""
    if not VERSION_RE.match(v) and (m := _LEADING.match(v)):
        build = distro_of(m.group(2)) or ("build" if re.search(r"[a-z]", m.group(2)) else "")
        v = m.group(1) if build else ""
    if not VERSION_RE.match(v):
        return "", ""
    parts = len(re.findall(r"\d+", re.sub(r"(p\d+|[a-z]+\d*)$", "", v)))
    if parts < MIN_PARTS.get(product, 3):
        return "", ""
    return clean(v, 40), build


def distro_of(text: str) -> str:
    low = (text or "").lower()
    return next((name for marker, name in DISTROS if marker in low), "")


# ---------------------------------------------------------------- разбор ответов
_TOKEN = re.compile(r"([A-Za-z][A-Za-z0-9_.+-]*(?: Tomcat)?)(?:/([^\s()]+)|\(([^)]*)\))?")


def from_server(value: str, header: str = "server") -> list[dict]:
    """Server: nginx/1.18.0 (Ubuntu), Apache/2.4.41 (Unix) OpenSSL/1.1.1f, Jetty(9.4.43.v20210629)..."""
    out: list[dict] = []
    distro = distro_of(value)
    for m in _TOKEN.finditer(value or ""):
        name = m.group(1).lower()
        slug = _SERVER_NAMES.get(name)
        if not slug or any(s["product"] == slug for s in out):
            continue
        raw = m.group(2) or (m.group(3) if slug == "jetty" else "") or ""
        if slug == "tomcat" and name == "apache-coyote":
            raw = ""  # 1.1 - версия коннектора, не Tomcat
        out.append(svc(slug, raw, f"{header}: {value}", f"header:{header}", "high", distro))
    return out


_NGINX_PAGE = re.compile(r"<center>\s*(nginx|openresty)(?:/([0-9][^<\s]*))?\s*</center>", re.I)
_APACHE_PAGE = re.compile(r"<address>\s*Apache(?:/([0-9][^\s<]*))?([^<]*)</address>", re.I)
_TOMCAT_PAGE = re.compile(r"Apache Tomcat/([0-9][0-9.]*)", re.I)
_JETTY_PAGE = re.compile(r"Powered by Jetty:// ?([0-9][^\s<]*)?", re.I)
_NGINX_ETAG = re.compile(r'^(?:W/)?"[0-9a-f]{8}-[0-9a-f]{1,10}"$')


def _json(body: str) -> dict | None:
    s = body.strip()
    if not s.startswith("{"):
        return None
    try:
        data = json_loads(s)
    except (ValueError, RecursionError):  # глубокая вложенность от цели - RecursionError, не ValueError
        return None
    return data if isinstance(data, dict) else None


def from_http(status: int | None, headers: dict, body: str, title: str = "") -> list[dict]:
    """Службы по одному ответу HTTP: заголовки, страница ошибки, JSON известных API."""
    out: list[dict] = []
    for name in ("server", "x-powered-by"):
        if headers.get(name):
            out += [s for s in from_server(headers[name], name) if s["product"] not in {x["product"] for x in out}]
    for name, slug in VERSION_HEADERS.items():
        value = headers.get(name, "")
        if value:
            out.append(svc(slug, value.split(",")[0].split()[0] if value.split() else "", f"{name}: {value}",
                           f"header:{name}", "high"))
    gen = headers.get("x-generator", "")
    if gen.lower().startswith("drupal"):
        out.append(svc("drupal", "", f"x-generator: {gen}", "header:x-generator", "high"))
    if m := _NGINX_PAGE.search(body):
        slug = m.group(1).lower()
        out.append(svc(slug, m.group(2) or "", f"error page: {m.group(0)}", "body", "high" if m.group(2) else "medium"))
    if m := _APACHE_PAGE.search(body):
        out.append(svc("apache_httpd", m.group(1) or "", f"error page: {m.group(0)}", "body",
                       "high" if m.group(1) else "medium", distro_of(m.group(2) or "")))
    if m := _TOMCAT_PAGE.search(body):
        out.append(svc("tomcat", m.group(1), f"page: {m.group(0)}", "body", "high"))
    if m := _JETTY_PAGE.search(body):
        out.append(svc("jetty", m.group(1) or "", f"page: {m.group(0)}", "body", "medium"))
    out += _named_pages(headers, body)
    data = _json(body)
    if data is not None:
        out += _from_json(data)
    low_title = (title or "").lower()
    for marker, slug in (("gitlab", "gitlab"), ("zabbix", "zabbix"), ("rabbitmq management", "rabbitmq"),
                         ("node exporter", "node_exporter"), ("grafana", "grafana"), ("jenkins", "jenkins"),
                         ("consul by hashicorp", "consul"), ("vault", "vault"), ("prometheus", "prometheus")):
        if marker in low_title:
            out.append(svc(slug, "", f"title: {title}", "title", "medium"))
            break
    etag = headers.get("etag", "")
    if not out and _NGINX_ETAG.match(etag):
        out.append(svc("nginx", "", f"etag: {etag} (nginx format)", "etag", "low"))
    return _dedup(out)


_IIS_DETAILED = re.compile(r"<title>IIS (\d+\.\d+) Detailed Error", re.I)
_IIS_CUSTOM = re.compile(r'<div id="header"><h1>Server Error</h1></div>', re.I)
_TOMCAT_REPORT = re.compile(r"<h1>HTTP Status \d{3} [–-] [^<]{0,80}</h1>\s*<hr class=\"line\"", re.I)
_LITESPEED_PAGE = re.compile(r"Proudly powered by\s+LiteSpeed Web Server", re.I)
_ENVOY_BODY = re.compile(r"^(?:upstream connect error or disconnect/reset before headers|no healthy upstream)", re.I)


def _named_pages(headers: dict, body: str) -> list[dict]:
    """Страница или заголовок прямо называет продукт, но без версии: Tomcat со скрытым server info,
    стоковые страницы IIS и LiteSpeed, заголовки x-envoy-* и x-litespeed-*."""
    out: list[dict] = []
    if m := _IIS_DETAILED.search(body):
        out.append(svc("iis", m.group(1), f"error page: {m.group(0)}", "body", "high"))
    elif _IIS_CUSTOM.search(body):
        out.append(svc("iis", "", "error page: IIS 'Server Error' page", "body", "medium"))
    if (m := _TOMCAT_REPORT.search(body)) and not _TOMCAT_PAGE.search(body):
        out.append(svc("tomcat", "", f"error page: {m.group(0)[:80]}", "body", "medium"))
    if m := _LITESPEED_PAGE.search(body):
        out.append(svc("litespeed", "", f"error page: {m.group(0)}", "body", "medium"))
    lsws = next((k for k in ("x-litespeed-cache", "x-litespeed-tag") if k in headers), "")
    if not lsws and "litespeed" in headers.get("x-turbo-charged-by", "").lower():
        lsws = "x-turbo-charged-by"
    if lsws:
        out.append(svc("litespeed", "", f"header: {lsws}", "header", "medium"))
    envoy = next((k for k in headers if k.startswith("x-envoy-")), "")
    if envoy:
        out.append(svc("envoy", "", f"header: {envoy}", "header", "medium"))
    elif m := _ENVOY_BODY.match(body.strip()):
        out.append(svc("envoy", "", f"error page: {m.group(0)}", "body", "medium"))
    return out


def _from_json(data: dict) -> list[dict]:
    ver = data.get("version")
    if isinstance(ver, dict) and data.get("tagline") == "You Know, for Search":
        return [svc("elasticsearch", str(ver.get("number") or ""), f"GET / -> version.number {ver.get('number')}",
                    "api", "high")]
    if "etcdserver" in data:
        return [svc("etcd", str(data.get("etcdserver") or ""), f"/version -> etcdserver {data.get('etcdserver')}",
                    "api", "high")]
    if "gitVersion" in data and "platform" in data:
        return [svc("kubernetes", str(data.get("gitVersion") or ""), f"/version -> gitVersion {data.get('gitVersion')}",
                    "api", "high")]
    if data.get("kind") == "Status" and data.get("apiVersion") == "v1":
        return [svc("kubernetes", "", "response kind=Status apiVersion=v1", "api", "medium")]
    if "ApiVersion" in data and "Version" in data:
        return [svc("docker", str(data.get("Version") or ""), f"/version -> Docker {data.get('Version')}", "api",
                    "high")]
    if "initialized" in data and "sealed" in data:
        return [svc("vault", str(data.get("version") or ""), f"/v1/sys/health -> version {data.get('version')}",
                    "api", "high")]
    if "database" in data and isinstance(ver, str) and "commit" in data:
        return [svc("grafana", ver, f"/api/health -> version {ver}", "api", "high")]
    inner = data.get("data")
    if data.get("status") == "success" and isinstance(inner, dict) and "goVersion" in inner:
        return [svc("prometheus", str(inner.get("version") or ""), f"buildinfo -> version {inner.get('version')}",
                    "api", "high")]
    return []


_FTP = (
    (re.compile(r"ProFTPD(?: ([0-9][0-9a-z.]*))?", re.I), "proftpd"),
    (re.compile(r"vsFTPd ([0-9][0-9.]*)", re.I), "vsftpd"),
    (re.compile(r"Pure-FTPd", re.I), "pure_ftpd"),
)
_SMTP = (
    (re.compile(r"Exim ([0-9][0-9.]*)", re.I), "exim"),
    (re.compile(r"Postfix", re.I), "postfix"),
    (re.compile(r"Sendmail ([0-9][0-9.]*)", re.I), "sendmail"),
    (re.compile(r"Microsoft ESMTP MAIL Service", re.I), "exchange"),
    (re.compile(r"Dovecot", re.I), "dovecot"),
)


def from_banner(raw: bytes) -> list[dict]:
    """Приветствие, которое служба пишет сама: SSH, FTP, SMTP, POP3/IMAP, MySQL, VNC, ZeroMQ, Redis, telnet."""
    if not raw:
        return []
    text = raw[:512].decode("latin-1", "replace")
    first = clean(text.split("\n", 1)[0], 200)
    if text.startswith("SSH-"):
        soft = first.split("-", 2)[2] if first.count("-") >= 2 else ""
        name, _, comment = soft.partition(" ")
        if m := re.match(r"OpenSSH_([0-9][0-9a-z.]*)", name, re.I):
            return [svc("openssh", m.group(1), first, "banner", "high", distro_of(comment or name))]
        if m := re.match(r"dropbear_([0-9.]+)", name, re.I):
            return [svc("dropbear", m.group(1), first, "banner", "high")]
        return [svc("ssh", "", first, "banner", "medium")]
    if raw.startswith(b"RFB "):
        return [svc("vnc", "", first, "banner", "medium")]
    if raw[:1] == b"\xff" and len(raw) >= 10 and raw[9:10] == b"\x7f":
        return [svc("zeromq", "", f"ZMTP greeting {raw[:11].hex()}", "banner", "medium")]
    if raw[:1] == b"\xff" and len(raw) >= 2 and raw[1] in (0xfb, 0xfc, 0xfd, 0xfe):
        return [svc("telnet", "", "telnet negotiation", "banner", "medium")]
    if mysql := _mysql_greeting(raw):
        return [mysql]
    if raw.startswith((b"-ERR", b"-NOAUTH", b"-DENIED", b"+PONG")):
        return [svc("redis", "", first, "banner", "medium")]
    if first.startswith("220"):
        for rx, slug in (*_FTP, *_SMTP):
            if m := rx.search(first):
                ver = m.group(1) if m.groups() and m.group(1) else ""
                return [svc(slug, ver, first, "banner", "high", distro_of(first))]
    if first.startswith(("+OK", "* OK")):
        if "dovecot" in first.lower():
            return [svc("dovecot", "", first, "banner", "high", distro_of(first))]
    return []


def _mysql_greeting(raw: bytes) -> dict | None:
    """Пакет приветствия MySQL/MariaDB: 3 байта длины, номер, протокол 10, версия до нуля."""
    if len(raw) < 6 or raw[3] != 0:
        return None
    length = int.from_bytes(raw[:3], "little")
    if not 10 <= length <= 1024:
        return None
    body = raw[4:]
    if body[:1] == b"\xff":  # Host '...' is not allowed to connect to this MySQL server
        msg = body[3:200].decode("latin-1", "replace")
        if "mysql" in msg.lower() or "mariadb" in msg.lower():
            return svc("mariadb" if "mariadb" in msg.lower() else "mysql", "", clean(msg, 120), "banner", "medium")
        return None
    if body[:1] != b"\x0a":
        return None
    end = body.find(b"\x00", 1)
    if end < 2:
        return None
    ver = body[1:end].decode("latin-1", "replace")
    if "mariadb" in ver.lower():
        m = re.search(r"(\d+\.\d+\.\d+)-MariaDB", ver, re.I)
        return svc("mariadb", m.group(1) if m else "", f"greeting {ver}", "banner", "high", distro_of(ver))
    m = re.match(r"(\d+\.\d+\.\d+)", ver)
    return svc("mysql", m.group(1) if m else "", f"greeting {ver}", "banner", "high", distro_of(ver))


def from_cert(tls: dict) -> list[dict]:
    issuer = str((tls or {}).get("issuer") or "")
    if issuer.lower().startswith("puppet ca"):
        return [svc("puppetserver", "", f"certificate issuer: {issuer}", "tls", "medium")]
    return []


def _dedup(items: list[dict]) -> list[dict]:
    """Одна запись на продукт: с версией и большей уверенностью."""
    rank = {"high": 0, "medium": 1, "low": 2}
    best: dict[str, dict] = {}
    for s in items:
        cur = best.get(s["product"])
        if cur is None or (bool(s["version"]), -rank[s["confidence"]]) > (bool(cur["version"]),
                                                                           -rank[cur["confidence"]]):
            best[s["product"]] = s
    return list(best.values())


# главная служба порта: управляющая служба важнее веб-сервера перед ней, продукт с версией - без версии
_SIDE = {"openssl", "php", "express", "aspnet"}


def primary(items: list[dict]) -> dict | None:
    if not items:
        return None
    rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(items, key=lambda s: (s["product"] in _SIDE, not PRODUCTS.get(s["product"], ("", ""))[1],
                                        rank[s["confidence"]], not s["version"]))[0]


# ---------------------------------------------------------------- сетевые пробы
async def _open(guard: Guard, ip: str, port: int, ctx: ssl.SSLContext | None = None,
                server_name: str | None = None):
    guard.check(ip)
    conn = asyncio.open_connection(ip, port, ssl=ctx, server_hostname=server_name if ctx else None)
    return await asyncio.wait_for(conn, CONNECT_TIMEOUT + (2 if ctx else 0))


async def _read(reader: asyncio.StreamReader, limit: int, wait_s: float) -> bytes:
    """До limit байт: wait_s - пауза между порциями, READ_BUDGET - на весь ответ."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + READ_BUDGET
    data = b""
    try:
        while len(data) < limit:
            left = deadline - loop.time()
            if left <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(min(8192, limit - len(data))), min(wait_s, left))
            if not chunk:
                break
            data += chunk
    except (OSError, TimeoutError, ssl.SSLError):
        pass
    return data[:limit]


async def greeting(guard: Guard, ip: str, port: int, wait: float = GREETING_TIMEOUT) -> bytes:
    """Что служба пишет сама сразу после соединения (без нашего запроса)."""
    try:
        reader, writer = await _open(guard, ip, port)
    except (OSError, TimeoutError):
        return b""
    try:
        first = await asyncio.wait_for(reader.read(1024), wait)
    except (OSError, TimeoutError):
        first = b""
    finally:
        writer.close()
    return first[:1024]


def _tls_ctx(alpn: list[str] | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # сертификат разбираем сами
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return ctx


async def tls_alpn(guard: Guard, ip: str, port: int, server_name: str | None) -> str | None:
    """Рукопожатие TLS с ALPN h2/http1.1. None - не TLS; "" - TLS без ALPN."""
    try:
        _, writer = await _open(guard, ip, port, _tls_ctx(["h2", "http/1.1"]), server_name)
    except (OSError, TimeoutError, ssl.SSLError):
        return None
    try:
        sslobj = writer.get_extra_info("ssl_object")
        return clean(sslobj.selected_alpn_protocol() or "", 16) if sslobj else ""
    finally:
        writer.close()


async def http_get(guard: Guard, ip: str, port: int, path: str, host: str | None, tls: bool,
                   server_name: str | None = None, limit: int = MAX_READ) -> tuple[int | None, dict[str, str], str]:
    """GET пути: статус, заголовки (все, в нижнем регистре, обрезанные) и начало тела (до limit байт).
    host None - запрос без заголовка Host (проба страницы ошибки 400)."""
    return await http_request(guard, ip, port, "GET", path, host, tls, server_name, limit=limit)


# Методы только для чтения: панель ничего не меняет на проверяемой системе
SAFE_METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")


async def http_request(guard: Guard, ip: str, port: int, method: str, path: str, host: str | None, tls: bool,
                       server_name: str | None = None, extra: dict[str, str] | None = None,
                       limit: int = MAX_READ) -> tuple[int | None, dict[str, str], str]:
    """Запрос безопасным методом (SAFE_METHODS) с дополнительными заголовками extra."""
    return parse_response(await _exchange(guard, ip, port, method, path, host, tls, server_name, extra, limit), limit)


async def http_get_raw(guard: Guard, ip: str, port: int, path: str, host: str | None, tls: bool,
                       server_name: str | None = None,
                       limit: int = MAX_READ) -> tuple[int | None, dict[str, str], bytes]:
    """GET как http_get, но начало тела - байтами: по ним узнаются архивы и дампы (магические байты zip, gzip, 7z)."""
    raw = await _exchange(guard, ip, port, "GET", path, host, tls, server_name, None, limit)
    status, headers, body = parse_head(raw)
    return status, headers, body[:limit]


_PRINTABLE = re.compile(r"[\x21-\x7e]{1,16384}")
_ASCII_SAFE = "".join(chr(c) for c in range(0x21, 0x7f))


def safe_path(path: str) -> bool:
    """Путь запроса: «/...» из печатного ASCII без пробелов (не длиннее 8192) или «*»."""
    return path == "*" or (path.startswith("/") and _PRINTABLE.fullmatch(path) is not None)


async def _exchange(guard: Guard, ip: str, port: int, method: str, path: str, host: str | None, tls: bool,
                    server_name: str | None, extra: dict[str, str] | None, limit: int) -> bytes:
    """Сырой ответ (до limit байт) на запрос безопасным методом; b"" - соединения нет.

    Путь бывает из недоверенного источника (веб-архив, код JS сайта): только печатный ASCII без пробелов,
    начинается с «/» (или «*» для OPTIONS). Иначе запрос не уходит (b""): CR/LF в пути дописали бы
    в запрос свои заголовки или второй запрос."""
    if method not in SAFE_METHODS:
        raise ValueError(f"unsafe method {method}")
    if any(ord(c) > 0x7e for c in path):
        path = quote(path, safe=_ASCII_SAFE)  # не-ASCII (кириллица в пути из архива) - в %XX, как браузер
    if not safe_path(path) or (host is not None and not _PRINTABLE.fullmatch(host)):
        return b""
    try:
        reader, writer = await _open(guard, ip, port, _tls_ctx() if tls else None, server_name)
    except (OSError, TimeoutError, ssl.SSLError):
        return b""
    try:
        host_line = f"Host: {host}\r\n" if host is not None else ""
        more = "".join(f"{k}: {v}\r\n" for k, v in (extra or {}).items() if "\r" not in k + v and "\n" not in k + v)
        writer.write(f"{method} {path} HTTP/1.1\r\n{host_line}User-Agent: Kaskan-scan\r\nAccept: */*\r\n{more}"
                     "Connection: close\r\n\r\n".encode())
        await writer.drain()
        raw = await _read(reader, limit, READ_TIMEOUT)
    except (OSError, ssl.SSLError):
        raw = b""
    finally:
        writer.close()
    return raw


def dechunk(body: bytes) -> bytes:
    """Тело ответа с Transfer-Encoding: chunked без строк размеров кусков. Обрезанный последний кусок
    остается как есть; если тело не в этом формате - возвращается без изменений."""
    out = bytearray()
    i = 0
    while i < len(body):
        j = body.find(b"\r\n", i, i + 64)
        if j < 0:
            break
        try:
            size = int(body[i:j].split(b";", 1)[0].strip(), 16)
        except ValueError:
            return bytes(out) if out else body
        if size == 0:
            break
        out += body[j + 2:j + 2 + size]
        i = j + 2 + size + 2
    return bytes(out) if out or not body else body


def parse_response(raw: bytes, limit: int = MAX_READ) -> tuple[int | None, dict[str, str], str]:
    if not raw.startswith(b"HTTP/"):
        return None, {}, raw[:2048].decode("latin-1", "replace")
    status, headers, body = parse_head(raw)
    return status, headers, body[:limit].decode("utf-8", "replace")


def parse_head(raw: bytes) -> tuple[int | None, dict[str, str], bytes]:
    """Статус, заголовки и тело ответа байтами (chunked - без размеров кусков). Не HTTP - (None, {}, b"")."""
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    parts = lines[0].decode("latin-1", "replace").split(" ", 2) if lines else []
    if not parts or not parts[0].startswith("HTTP/"):
        return None, {}, b""
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    headers: dict[str, str] = {}
    for line in lines[1:64]:
        name, sep, value = line.decode("latin-1", "replace").partition(":")
        name = name.strip().lower()
        if sep and name and name not in headers:
            headers[clean(name, 64)] = clean(value, 300)
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = dechunk(body)
    return status, headers, body


# Дополнительные GET только для чтения, если продукт угадан по первому ответу
FOLLOW = {
    "puppetserver": ["/puppet/v3/environments"],
    "kubernetes": ["/version"],
    "vault": ["/v1/sys/health"],
    "grafana": ["/api/health"],
    "prometheus": ["/api/v1/status/buildinfo"],
    "etcd": ["/version"],
    "docker": ["/version"],
}


def follow_paths(items: list[dict], port: int, headers: dict) -> list[str]:
    products = {s["product"] for s in items if not s["version"]}
    hint = PORT_HINTS.get(port, "")
    if hint and not items:
        products.add(hint)
    loc = headers.get("location", "")
    if loc in ("/ui/", "/ui") and port == 8200:
        products.add("vault")
    if loc.endswith("/login") and port == 3000:
        products.add("grafana")
    if loc.endswith("/graph") and port == 9090:
        products.add("prometheus")
    paths: list[str] = []
    for p in sorted(products):
        for path in FOLLOW.get(p, []):
            if path not in paths:
                paths.append(path)
    return paths[:2]


# ---------------------------------------------------------------- сервер со скрытой версией
# Server убран, server_tokens off, футер страниц вырезан - а стоковые страницы ошибок и формат
# ETag остаются. Ошибки уровня запроса (слишком длинный URI, нет Host) отвечает сам сервер на
# входе, даже если все пути проксируются в приложение. Пробы - только GET, не больше трех на порт:
#   GET /kaskan-check-<hex>   - несуществующий путь, страница 404;
#   GET /aaaa...              - путь LONG_URI байт: nginx (8 КБ) и Apache (8190) отвечают 414,
#                               HTTP.sys - 400 Invalid URL, Tomcat - 400;
#   GET / без заголовка Host  - HTTP/1.1 без Host: 400.
# Признаки слабые по одному: продукт без версии с уверенностью medium - от двух признаков,
# один признак - low (в инвентарь, но не основание для «вероятно затронут»). Перед CDN признаки
# могут прийти и от края CDN, поэтому уверенность там не выше low.
LONG_URI = 9 * 1024
ERROR_PROBES_BUDGET = 10.0  # секунд на все пробы порта

_STOCK_NGINX = re.compile(r"<html>\s*<head><title>(\d{3}) ([^<]{1,60})</title></head>\s*<body(?: bgcolor=\"white\")?>"
                          r"\s*<center><h1>\1 \2</h1></center>", re.I)
_STOCK_FOOTER = re.compile(r"<center><h1>[^<]*</h1></center>\s*<hr>\s*<center>([^<]{0,60})</center>", re.I)
_STOCK_APACHE = re.compile(r"<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2\.0//EN\">\s*<html><head>\s*"
                           r"<title>(\d{3}) [^<]{1,60}</title>\s*</head><body>\s*<h1>[^<]{1,60}</h1>", re.I)
_STOCK_HTTPSYS = re.compile(r"<h2>(?:Bad Request - Invalid (?:URL|Hostname|Header|Verb|Request)|Not Found)</h2>"
                            r"\s*<hr><p>HTTP Error (\d{3})\.", re.I)
_STOCK_GO = re.compile(r"^(?:404 page not found|400 Bad Request: missing required Host header)\s*$")
_STOCK_JETTY = re.compile(r"<h2>HTTP ERROR:? ?(\d{3})[^<]*</h2>", re.I)
_APACHE_ETAG = re.compile(r'^(?:W/)?"(?:[0-9a-f]{1,16}-)?[0-9a-f]{1,16}-[0-9a-f]{13,14}(?:-[0-9a-z]{1,10})?"$')


def cdn_of(headers: dict) -> str:
    """CDN по заголовкам ответа: Server, cf-ray, x-amz-cf-id и т.п. "" - не видно."""
    server = headers.get("server", "").lower()
    if server.startswith("cloudflare") or "cf-ray" in headers:
        return "cloudflare"
    if server.startswith("cloudfront") or "x-amz-cf-id" in headers:
        return "cloudfront"
    if server.startswith(("akamaighost", "akamainetstorage")) or "x-akamai-transformed" in headers:
        return "akamai"
    if "x-fastly-request-id" in headers or server.startswith("fastly"):
        return "fastly"
    if server.startswith("ddos-guard"):
        return "ddos-guard"
    return ""


def error_signs(probe: str, status: int | None, headers: dict, body: str) -> list[dict]:
    """Слабые признаки сервера в одном ответе: стоковая страница ошибки без имени продукта,
    формат ETag, Server HTTP.sys. Признак - {product, key, text}; key - одинаковые признаки из
    разных ответов считаются один раз."""
    if status is None:
        return []
    out: list[dict] = []

    def add(product: str, key: str, text: str) -> None:
        out.append({"product": product, "key": key, "text": f"{probe} -> {status}: {text}"[:120]})

    if m := _STOCK_NGINX.search(body):
        footer = _STOCK_FOOTER.search(body)
        if footer is None:
            add("nginx", f"page:{m.group(1)}", "nginx error page without footer")
        # с футером nginx/openresty - это from_http (уверенно), с чужим футером (cloudflare) - не nginx
    if (m := _STOCK_APACHE.search(body)) and "<address>" not in body:
        add("apache_httpd", f"page:{m.group(1)}", "Apache error page without signature")
    if m := _STOCK_HTTPSYS.search(body):
        add("iis", f"page:{m.group(1)}", "HTTP.sys (IIS) error page")
    if headers.get("server", "").lower().startswith("microsoft-httpapi"):
        add("iis", "server:httpapi", f"server: {headers['server'][:40]} (HTTP.sys)")
    if _STOCK_GO.match(body) and headers.get("content-type", "").startswith("text/plain"):
        add("go_http", f"page:{status}", "Go net/http plain text error")
    if (m := _STOCK_JETTY.search(body)) and not _JETTY_PAGE.search(body):
        add("jetty", f"page:{m.group(1)}", "Jetty error page")
    etag = headers.get("etag", "")
    if _NGINX_ETAG.match(etag):
        out.append({"product": "nginx", "key": "etag", "text": f"etag {etag[:40]}: nginx format"})
    elif _APACHE_ETAG.match(etag):
        out.append({"product": "apache_httpd", "key": "etag", "text": f"etag {etag[:40]}: Apache format"})
    return out


def hidden_server(signs: list[dict], cdn: str = "") -> dict | None:
    """Продукт по слабым признакам: medium - от двух признаков разного вида или трех стоковых страниц,
    иначе low.
    Признаки разных продуктов поровну - не угадываем."""
    by: dict[str, dict[str, dict]] = {}
    for s in signs:
        by.setdefault(s["product"], {}).setdefault(s["key"], s)
    if not by:
        return None
    ranked = sorted(by.items(), key=lambda kv: len(kv[1]), reverse=True)
    if len(ranked) > 1 and len(ranked[0][1]) == len(ranked[1][1]):
        return None
    product, found = ranked[0]
    texts = [s["text"] for s in found.values()]
    # medium - признаки разного вида (страница ошибки и ETag, страница и Server) или три стоковые
    # страницы: две страницы одного шаблона (414 и 400) - по сути один признак, его мало для
    # «вероятно затронут»
    kinds = {k.split(":", 1)[0] for k in found}
    strong = len(kinds) >= 2 or len(found) >= 3
    confidence = "medium" if strong and not cdn else "low"
    if cdn:
        texts.append(f"behind {CDNS.get(cdn, cdn)}: signs may come from the CDN edge")
    return svc(product, "", "; ".join(texts), "error_pages", confidence)


def needs_error_probes(items: list[dict]) -> bool:
    """Пробы страниц ошибок нужны, если веб-сервер не назван уверенно (PHP или OpenSSL в
    X-Powered-By - не сервер на входе)."""
    return not any(s["confidence"] in ("high", "medium") and s["product"] not in _SIDE for s in items)


async def error_probes(guard: Guard, ip: str, port: int, host: str, tls: bool,
                       server_name: str | None) -> tuple[list[dict], list[dict], list[dict], str]:
    """Пробы страниц ошибок на HTTP-порту (не больше трех GET, ERROR_PROBES_BUDGET секунд на все).
    Возвращает службы, названные ответом прямо, слабые признаки, что спрашивали (со статусами) и CDN."""
    probes = [("not-found path", f"/kaskan-check-{secrets.token_hex(4)}", host),
              ("long URI", "/" + "a" * LONG_URI, host),
              ("no Host", "/", None)]
    found: list[dict] = []
    signs: list[dict] = []
    asked: list[dict] = []
    cdn = [""]

    async def run() -> None:
        for label, path, host_header in probes:
            status, headers, body = await http_get(guard, ip, port, path, host_header, tls, server_name)
            asked.append({"probe": label, "status": status})
            if status is None:
                continue
            cdn[0] = cdn[0] or cdn_of(headers)
            named = from_http(status, headers, body)
            # ETag nginx в from_http - low; здесь он признак наравне с остальными
            found.extend(s for s in named if s["how"] != "etag")
            signs.extend(error_signs(label, status, headers, body))
            if any(s["confidence"] in ("high", "medium") and s["product"] not in _SIDE for s in found):
                break  # сервер назван прямо (футер, заголовок) - дальше спрашивать незачем

    try:
        await asyncio.wait_for(run(), ERROR_PROBES_BUDGET)
    except TimeoutError:
        asked.append({"probe": "time limit", "status": None})
    return found, signs, asked, cdn[0]


async def redis_info(guard: Guard, ip: str, port: int) -> dict | None:
    try:
        reader, writer = await _open(guard, ip, port)
    except (OSError, TimeoutError):
        return None
    try:
        writer.write(b"INFO server\r\n")
        await writer.drain()
        raw = await _read(reader, 8192, 2.0)
    except OSError:
        raw = b""
    finally:
        writer.close()
    if m := re.search(rb"redis_version:([0-9][0-9.]*)", raw):
        ver = m.group(1).decode()
        return svc("redis", ver, f"INFO server -> redis_version:{ver}", "api", "high")
    if raw.startswith((b"-NOAUTH", b"-ERR", b"-DENIED", b"$")):
        return svc("redis", "", clean(raw.split(b"\r\n", 1)[0], 120), "banner", "medium")
    return None


async def memcached_version(guard: Guard, ip: str, port: int) -> dict | None:
    try:
        reader, writer = await _open(guard, ip, port)
    except (OSError, TimeoutError):
        return None
    try:
        writer.write(b"version\r\n")
        await writer.drain()
        raw = await _read(reader, 256, 2.0)
    except OSError:
        raw = b""
    finally:
        writer.close()
    if m := re.match(rb"VERSION ([0-9][0-9.]*)", raw):
        return svc("memcached", m.group(1).decode(), clean(raw.split(b"\r\n", 1)[0], 80), "api", "high")
    return None
