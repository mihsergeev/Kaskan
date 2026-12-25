"""Проверка доступности (этап 1).

passive:  только DNS-записи имени (или PTR для IP). К цели не обращаемся.
standard: + TCP connect к короткому списку портов на разрешенных адресах,
          баннеры SSH/FTP/почты, HTTP(S)-ответ главной страницы и сертификат TLS.

Ничего не отправляем, кроме обычного GET / и чтения приветствия сервиса.
Полноценный внешний скан (nmap, Nuclei, testssl) появится на этапе 2.
"""

import asyncio
import html
import ipaddress
import re
import ssl
from collections.abc import Awaitable, Callable
from datetime import UTC

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from kaskan_scanner import fingerprint
from kaskan_scanner.guard import Guard, routable
from kaskan_scanner.panel_errors import TargetError
from kaskan_scanner.text import clean

HOST_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1433, 2375, 2376, 3000, 3306, 3389,
              5000, 5432, 5900, 6379, 6443, 8000, 8080, 8443, 8888, 9000, 9090, 9200, 10250, 11211, 27017]
NETWORK_PORTS = [22, 80, 443, 3389, 8080, 8443]
HTTP_PORTS = {80: "http", 8080: "http"}
HTTPS_PORTS = {443: "https", 8443: "https", 6443: "https", 10250: "https"}
BANNER_PORTS = {21: "ftp", 22: "ssh", 25: "smtp", 110: "pop3", 143: "imap", 587: "smtp"}
SERVICE = {**HTTP_PORTS, **HTTPS_PORTS, **BANNER_PORTS, 53: "dns", 465: "smtps", 993: "imaps", 995: "pop3s",
           1433: "mssql", 2375: "docker", 2376: "docker-tls", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
           5900: "vnc", 6379: "redis", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb"}
DNS_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA"]
CONNECT_TIMEOUT = 2.5
READ_TIMEOUT = 4.0
READ_BUDGET = 15.0  # на весь ответ HTTP: READ_TIMEOUT - только пауза между порциями
MAX_BODY = 64 * 1024
CONCURRENCY = 64

Report = Callable[[int, str], Awaitable[None]]


# ---------------------------------------------------------------- DNS
async def dns_records(host: str) -> dict:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5.0
    out: dict[str, list[str]] = {}
    for rtype in DNS_TYPES:
        try:
            answer = await resolver.resolve(host, rtype)
        except (dns.exception.DNSException, OSError):
            continue
        out[rtype] = [clean(r.to_text(), 300) for r in list(answer)[:20]]
    return out


def _resolver() -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver()
    r.lifetime = 5.0
    return r


async def zone_of(host: str) -> str:
    """Вершина зоны DNS, в которой лежит имя (по SOA). "" - DNS не ответил."""
    try:
        zone = await dns.asyncresolver.zone_for_name(host, resolver=_resolver(), lifetime=8.0)
    except (dns.exception.DNSException, OSError):
        return ""
    return clean(zone.to_text().rstrip("."), 253)


async def caa_present(host: str) -> bool | None:
    """Есть ли CAA у имени или у его родителей (так ищет удостоверяющий центр, RFC 8659).
    None - DNS не ответил, вывода не делаем. Самый верхний уровень (зона страны или .com) не спрашиваем."""
    resolver = _resolver()
    name = host.rstrip(".").lower()
    while "." in name:
        try:
            await resolver.resolve(name, "CAA")
            return True
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            pass
        except (dns.exception.DNSException, OSError):
            return None
        name = name.split(".", 1)[1]
    return False


async def dnssec_signed(zone: str) -> bool | None:
    """Подписана ли зона так, что это работает: у родителя опубликована DS-запись зоны.
    Подпись без DS у регистратора резолверы не проверяют. None - DNS не ответил."""
    if not zone or "." not in zone:
        return None
    try:
        await _resolver().resolve(zone, "DS")
        return True
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return False
    except (dns.exception.DNSException, OSError):
        return None


async def ptr(ip: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5.0
    try:
        answer = await resolver.resolve(dns.reversename.from_address(ip), "PTR")
    except (dns.exception.DNSException, OSError):
        return []
    return [clean(r.to_text(), 255) for r in list(answer)[:5]]


# ---------------------------------------------------------------- TCP
async def tcp_open(guard: Guard, ip: str, port: int, connect_s: float = CONNECT_TIMEOUT) -> bool:
    guard.check(ip)
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), connect_s)
    except (OSError, TimeoutError):
        return False
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return True


async def banner(guard: Guard, ip: str, port: int) -> str:
    guard.check(ip)
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), CONNECT_TIMEOUT)
    except (OSError, TimeoutError):
        return ""
    try:
        line = await asyncio.wait_for(reader.readline(), READ_TIMEOUT)
    except (OSError, TimeoutError, asyncio.LimitOverrunError, ValueError):
        line = b""
    finally:
        writer.close()
    return clean(line[:255])


# ---------------------------------------------------------------- HTTP и TLS
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
_TITLE_START = re.compile(rb"<title", re.I)
# Set-Cookie здесь нет: значение cookie (часто идентификатор сессии) в результат не попадает,
# от cookie остаются только имя и флаги (parse_cookie)
_KEEP_HEADERS = ("server", "x-powered-by", "location", "content-type", "strict-transport-security",
                 "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy",
                 "access-control-allow-origin", "access-control-allow-credentials",
                 "content-security-policy-report-only", "etag", *fingerprint.DISCLOSURE_HEADERS)
MAX_COOKIES = 20
# CSP бывает длинной, а script-src нередко в конце: эти заголовки храним длиннее остальных. Несколько
# заголовков одного имени браузер применяет все (каждый - своя политика): склеиваем через «, », как RFC 9110
CSP_HEADERS = ("content-security-policy", "content-security-policy-report-only")
CSP_LIMIT = 1024
_META = re.compile(r"<meta\b[^>]{0,3000}>", re.I)
_META_CSP = re.compile(r"""(?:^|[\s"'])http-equiv\s*=\s*(["']?)content-security-policy\1(?=[\s/>]|$)""", re.I)
_META_CONTENT = re.compile(r"""(?:^|[\s"'])content\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)


def parse_cookie(value: str) -> dict | None:
    """Имя cookie и ее флаги из Set-Cookie, без значения."""
    first, *attrs = value.split(";")
    name = first.split("=", 1)[0].strip()
    if not name:
        return None
    flags = {a.strip().split("=", 1)[0].lower(): a.strip().split("=", 1)[1].strip() if "=" in a else ""
             for a in attrs if a.strip()}
    return {"name": clean(name, 64), "secure": "secure" in flags, "httponly": "httponly" in flags,
            "samesite": clean(flags.get("samesite", ""), 16).lower()}


def parse_http(raw: bytes) -> dict:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status_line = lines[0].decode("latin-1", "replace") if lines else ""
    parts = status_line.split(" ", 2)
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    headers: dict[str, str] = {}
    cookies: list[dict] = []
    csp_len = 0  # длина действующей CSP до обрезки до CSP_LIMIT
    for line in lines[1:]:
        name, sep, value = line.decode("latin-1", "replace").partition(":")
        name = name.strip().lower()
        if sep and name == "content-security-policy" and value.strip():
            csp_len += len(value.strip()) + (2 if csp_len else 0)
        if sep and name == "set-cookie" and len(cookies) < MAX_COOKIES:
            if (c := parse_cookie(value)) is not None:
                cookies.append(c)
        elif sep and name in _KEEP_HEADERS and name not in headers:
            headers[name] = clean(value, CSP_LIMIT if name in CSP_HEADERS else 300)
        elif sep and name in CSP_HEADERS and value.strip():
            headers[name] = clean(f"{headers[name]}, {value.strip()}", CSP_LIMIT)
    # только от первого <title: search по 64 КБ из «<title>» без закрывающего тега - квадратичный
    # перебор, секунды блокировки цикла событий на ответ. Если не совпало от первого, не совпадет
    # и от следующих: их закрывающий тег был бы и после первого
    start = _TITLE_START.search(body)
    m = _TITLE.match(body, start.start()) if start else None
    out = {"status": status, "headers": headers, "title": clean(m.group(1), 200) if m else ""}
    if cookies:
        out["cookies"] = cookies
    if csp_len > CSP_LIMIT:  # хвост политики (frame-ancestors, script-src) не сохранен: по нему ничего не решаем
        out["csp_cut"] = True
    return out


def meta_csp(body: str) -> str:
    """Политика из <meta http-equiv="Content-Security-Policy"> в <head> страницы (браузер ее применяет, как
    заголовок, кроме frame-ancestors и report-uri). Report-Only в meta браузер не принимает - и мы тоже.
    Несколько meta - одна строка через «, »."""
    end = body.lower().find("<body")
    found = []
    for i, m in enumerate(_META.finditer(body, 0, end if end >= 0 else len(body))):
        if i >= 50:
            break
        tag = m.group(0)[5:-1]
        if _META_CSP.search(tag) and (c := _META_CONTENT.search(tag)):
            value = html.unescape(next(g for g in c.groups() if g is not None)).strip()
            if value:
                found.append(value)
    return clean(", ".join(found), CSP_LIMIT)


def cert_info(der: bytes | None) -> dict:
    """Сведения о сертификате. Сертификат присылает цель: кривой (неверный DER, даты вне диапазона,
    повторы расширений) не роняет скан - {"parse_error": ...}, проверки сертификата по нему не идут."""
    if not der:
        return {}
    try:
        return _cert_info(der)
    except Exception as exc:  # noqa: BLE001 - ValueError, x509.DuplicateExtension, UnsupportedGeneralNameType...
        error = exc
    # cryptography >= 51 не загружает сертификат, где в имени IA5String (emailAddress, DC) с не-ASCII, а такие
    # бывают у устройств. Читаем копию, где эти байты заменены на «?»: длины те же, подпись не проверяем.
    fixed = _ascii_ia5(der) if isinstance(error, ValueError) and "IA5String" in str(error) else None
    if fixed is not None and fixed != der:
        try:
            return _cert_info(fixed)
        except Exception as exc:  # noqa: BLE001 - тот же разбор, что и выше
            error = exc
    return {"parse_error": clean(f"unparsable certificate: {type(error).__name__}", 120)}


def _ascii_ia5(der: bytes) -> bytes | None:
    """Копия DER, где в каждой IA5String (во вложенных SEQUENCE/SET, без заглядывания в OCTET STRING
    расширений) байты >= 0x80 заменены на «?». None - структура DER не разбирается."""
    buf = bytearray(der)

    def walk(i: int, end: int, depth: int) -> None:
        if depth > 32:
            raise ValueError("too deep")
        while i < end:
            tag = buf[i]
            if tag & 0x1F == 0x1F or i + 1 >= end:
                raise ValueError("bad tag")
            size, i = buf[i + 1], i + 2
            if size & 0x80:
                k = size & 0x7F
                if not 0 < k <= 4 or i + k > end:
                    raise ValueError("bad length")
                size, i = int.from_bytes(buf[i:i + k]), i + k
            if i + size > end:
                raise ValueError("bad length")
            if tag == 0x16:  # IA5String
                for j in range(i, i + size):
                    if buf[j] >= 0x80:
                        buf[j] = 0x3F
            elif tag & 0x20:  # составной: SEQUENCE, SET, [n] EXPLICIT
                walk(i, i + size, depth + 1)
            i += size

    try:
        walk(0, len(buf), 0)
    except ValueError:
        return None
    return bytes(buf)


def _cert_info(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)

    def cn(name: x509.Name) -> str:
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return clean(str(attrs[0].value), 200) if attrs else clean(name.rfc4514_string(), 200)

    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        names = [clean(str(n), 200) for n in sans.get_values_for_type(x509.DNSName)][:20]
    except x509.ExtensionNotFound:
        names = []
    return {
        "subject": cn(cert.subject),
        "issuer": cn(cert.issuer),
        "not_before": cert.not_valid_before_utc.astimezone(UTC).isoformat(),
        "not_after": cert.not_valid_after_utc.astimezone(UTC).isoformat(),
        "san": names,
        "self_signed": cert.issuer == cert.subject,
    }


async def http_probe(guard: Guard, ip: str, port: int, tls: bool, host: str | None, keep_body: bool = False) -> dict:
    """GET / с правильным Host и SNI, но соединение строго с разрешенным IP.
    keep_body - тело страницы (до 64 КБ) в info["body"] и все заголовки ответа в info["all_headers"]: их забирает
    и убирает inspect_port (weblibs, признаки 1С-Битрикс)."""
    guard.check(ip)
    server_name = host if host and not _is_ip(host) else None
    info: dict = {}
    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # сертификат разбираем сами, проверка цепочки ниже
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=server_name if tls else None),
            CONNECT_TIMEOUT + 2,
        )
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        return {"error": clean(type(exc).__name__)}
    try:
        if tls:
            sslobj = writer.get_extra_info("ssl_object")
            info["tls"] = cert_info(sslobj.getpeercert(binary_form=True) if sslobj else None)
            info["tls"]["version"] = clean(sslobj.version() if sslobj else "")
        host_header = host or ip
        if ":" in host_header and not host_header.startswith("["):
            host_header = f"[{host_header}]"
        writer.write(
            f"GET / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Kaskan-discovery\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n".encode()
        )
        await writer.drain()
        raw = b""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + READ_BUDGET
        try:
            while len(raw) < MAX_BODY and (left := deadline - loop.time()) > 0:
                chunk = await asyncio.wait_for(reader.read(8192), min(READ_TIMEOUT, left))
                if not chunk:
                    break
                raw += chunk
        except (OSError, TimeoutError, ssl.SSLError):
            pass
        info.update(parse_http(raw[:MAX_BODY]))
        # что за служба: по заголовкам и странице, а если ответ не HTTP - по нему как по баннеру
        status, headers, body = fingerprint.parse_response(raw[:MAX_BODY])
        found = (fingerprint.from_http(status, headers, body, info.get("title", "")) if status is not None
                 else fingerprint.from_banner(raw[:1024]))
        if tls and "tls" in info:
            found += fingerprint.from_cert(info["tls"])
        if found:
            info["services"] = found[:4]
        if status is not None:
            # слабые признаки сервера (стоковая страница, ETag) и CDN: забирает и убирает inspect_port
            if signs := fingerprint.error_signs("GET /", status, headers, body):
                info["signs"] = signs
            if cdn := fingerprint.cdn_of(headers):
                info["cdn"] = cdn
            if meta := meta_csp(body):
                info["meta_csp"] = meta
            if keep_body:
                info["body"] = body
                info["all_headers"] = headers
    except (OSError, ssl.SSLError) as exc:
        info["error"] = clean(type(exc).__name__)
    finally:
        writer.close()
    if tls and "tls" in info:
        info["tls"]["valid"], info["tls"]["error"] = await tls_valid(ip, port, server_name)
    return info


async def tls_valid(ip: str, port: int, server_name: str | None) -> tuple[bool, str]:
    """Проверка цепочки и имени системным хранилищем: валиден ли сертификат для браузера."""
    if not server_name:
        return False, "no_hostname"
    ctx = ssl.create_default_context()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=server_name), CONNECT_TIMEOUT + 2
        )
    except ssl.SSLCertVerificationError as exc:
        return False, clean(exc.verify_message or "verify_failed", 120)
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        return False, clean(type(exc).__name__, 120)
    writer.close()
    return True, ""


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------- задача
async def run(spec: dict, guard: Guard, report: Report) -> dict:
    asset = spec["asset"]
    kind = asset["kind"]
    host = asset.get("host")
    result: dict = {"profile": spec["profile"], "dns": {}, "ptr": {}, "hosts": []}

    await report(5, "dns")
    if host and not _is_ip(host):
        result["dns"] = await dns_records(host)
    elif host:
        result["ptr"][host] = await ptr(host)

    if spec["profile"] != "standard":
        result["summary"] = {"hosts_up": None, "open_ports": None}
        return result

    ips: list[str] = spec["targets"]["ips"][:256]
    # адрес без маршрута у сканера (AAAA при выключенном IPv6) показался бы «все закрыто»: не проверяем
    if no_route := [ip for ip in ips if not routable(ip)]:
        ips = [ip for ip in ips if ip not in no_route]
        result["skipped_ips"] = no_route[:64]
        if not ips:
            raise TargetError(f"no route from the scanner to the target addresses: {', '.join(no_route[:4])}")
    if kind == "network":
        ports = NETWORK_PORTS
    elif kind in ("site", "cluster"):
        ports = sorted({asset["port"], 80, 443})
    else:
        ports = HOST_PORTS
    # какие порты проверялись: панель сравнивает сканы только по общим портам
    result["scanned_ports"] = sorted(set(ports))
    sem = asyncio.Semaphore(CONCURRENCY)
    total = len(ips) * len(ports)
    done = 0

    async def probe(ip: str, port: int) -> tuple[str, int, bool]:
        nonlocal done
        async with sem:
            ok = await tcp_open(guard, ip, port)
        done += 1
        return ip, port, ok

    await report(10, "ports")
    open_by_ip: dict[str, list[int]] = {ip: [] for ip in ips}
    tasks = [asyncio.create_task(probe(ip, p)) for ip in ips for p in ports]
    reporter_step = max(1, total // 10)
    try:
        for i, fut in enumerate(asyncio.as_completed(tasks), 1):
            ip, port, ok = await fut
            if ok:
                open_by_ip[ip].append(port)
            if i % reporter_step == 0:
                await report(10 + int(60 * i / total), f"ports {i}/{total}")
    finally:
        # при отмене не оставляем висящих соединений
        for t in tasks:
            t.cancel()

    await report(70, "services")
    site_scheme = asset.get("scheme")
    site_port = asset.get("port")
    for ip in ips:
        open_ports = sorted(open_by_ip[ip])
        if not open_ports and kind == "network":
            continue
        entry = {"ip": ip, "open_ports": []}
        for port in open_ports:
            item: dict = {"port": port, "service": SERVICE.get(port, "")}
            is_https = port in HTTPS_PORTS or (port == site_port and site_scheme == "https")
            is_http = port in HTTP_PORTS or (port == site_port and site_scheme == "http")
            if is_https:
                item["service"] = item["service"] or "https"
                item["http"] = await http_probe(guard, ip, port, True, host)
            elif is_http:
                item["service"] = item["service"] or "http"
                item["http"] = await http_probe(guard, ip, port, False, host)
            elif port in BANNER_PORTS:
                item["banner"] = await banner(guard, ip, port)
            if isinstance(item.get("http"), dict):
                item["http"].pop("signs", None)
                if cdn := item["http"].pop("cdn", None):
                    item["cdn"] = cdn
                if found := item["http"].pop("services", None):
                    item["svc"] = fingerprint.primary(found)
            entry["open_ports"].append(item)
        result["hosts"].append(entry)
    result["summary"] = {
        "hosts_up": sum(1 for h in result["hosts"] if h["open_ports"]),
        "open_ports": sum(len(h["open_ports"]) for h in result["hosts"]),
    }
    await report(95, "done")
    return result
