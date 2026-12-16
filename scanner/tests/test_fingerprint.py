"""Определение службы по ответу: разбор заголовков и баннеров, пробы на нестандартных портах,
список портов профилей, короткоживущие сертификаты, внутренние имена в сертификате."""

import asyncio
import ssl
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from kaskan_scanner import checks, discovery, external, fingerprint
from kaskan_scanner.guard import Guard

GUARD = Guard(["127.0.0.1"], allow_loopback=True)


def one(items: list[dict]) -> dict:
    assert len(items) == 1, items
    return items[0]


# ---------------------------------------------------------------- разбор
@pytest.mark.parametrize(("server", "product", "version", "distro"), [
    ("nginx/1.18.0 (Ubuntu)", "nginx", "1.18.0", "ubuntu"),
    ("nginx", "nginx", "", ""),
    ("nginx/1.18", "nginx", "", ""),  # ServerTokens Minor: не версия, иначе ложные CVE «< 1.18.x»
    ("openresty/1.21.4.1", "openresty", "1.21.4.1", ""),
    ("Jetty(9.4.43.v20210629)", "jetty", "9.4.43", ""),
    ("Jetty(9.4.z-SNAPSHOT)", "jetty", "", ""),
    ("Microsoft-IIS/10.0", "iis", "10.0", ""),
    ("Apache-Coyote/1.1", "tomcat", "", ""),  # версия коннектора, не Tomcat
    ("Docker/20.10.7 (linux)", "docker", "20.10.7", ""),
    ("lighttpd/1.4.59", "lighttpd", "1.4.59", ""),
])
def test_server_header(server, product, version, distro):
    s = one(fingerprint.from_server(server))
    assert (s["product"], s["version"], s["distro"]) == (product, version, distro)
    assert s["confidence"] == "high" and s["evidence"] == f"server: {server}"


def test_server_header_several_products():
    got = {s["product"]: s["version"] for s in fingerprint.from_server("Apache/2.4.41 (Unix) OpenSSL/1.1.1f PHP/7.4.3")}
    assert got == {"apache_httpd": "2.4.41", "openssl": "1.1.1f", "php": "7.4.3"}
    assert one(fingerprint.from_server("Apache/2.4"))["version"] == ""


def test_distro_build_version():
    php = one(fingerprint.from_server("PHP/7.4.3-4ubuntu2.18", "x-powered-by"))
    assert (php["version"], php["distro"]) == ("7.4.3", "ubuntu")
    assert fingerprint.norm_version("nginx", "1.22.1-9+deb12u2") == ("1.22.1", "debian")
    assert fingerprint.norm_version("nginx", "1.18.0-xyz") == ("1.18.0", "build")
    assert fingerprint.norm_version("nginx", "latest") == ("", "")
    assert fingerprint.norm_version("kubernetes", "v1.27.3+k3s1") == ("1.27.3", "")


def test_http_puppet_header_and_primary():
    found = fingerprint.from_http(403, {"x-puppet-version": "8.10.0", "server": "Jetty(9.4.z-SNAPSHOT)"},
                                  "Forbidden request: /puppet/v3/environments (method :get)")
    by = {s["product"]: s for s in found}
    # X-Puppet-Version - версия Puppet (Puppet.version), а не puppetserver: продукт puppet,
    # подпись называет обе вещи, версия самого Puppet Server неизвестна
    assert "puppetserver" not in by
    assert (by["puppet"]["version"], by["puppet"]["how"]) == ("8.10.0", "header:x-puppet-version")
    assert f'{by["puppet"]["name"]} {by["puppet"]["version"]}' == "Puppet Server, Puppet 8.10.0"
    assert by["jetty"]["version"] == ""
    # управляющая служба важнее веб-сервера перед ней
    assert fingerprint.primary(found)["product"] == "puppet"
    # сертификат Puppet CA (служба без версии) и заголовок на одном порту: главная - с версией Puppet
    both = fingerprint._dedup(found + fingerprint.from_cert({"issuer": "Puppet CA: puppet.example.invalid"}))
    assert {s["product"] for s in both} >= {"puppet", "puppetserver"}
    assert (fingerprint.primary(both)["product"], fingerprint.primary(both)["version"]) == ("puppet", "8.10.0")


def test_http_nginx_signs_without_version():
    page = "<html><head><title>404 Not Found</title></head><body><hr><center>nginx</center></body></html>"
    s = one(fingerprint.from_http(404, {}, page))
    assert (s["product"], s["version"], s["confidence"]) == ("nginx", "", "medium")
    s = one(fingerprint.from_http(404, {}, page.replace("nginx<", "nginx/1.25.3<")))
    assert (s["version"], s["confidence"]) == ("1.25.3", "high")
    # только формат ETag - слабый признак: в инвентарь, но не основание для «вероятно затронут»
    s = one(fingerprint.from_http(404, {"etag": '"6afdce95-5fd"'}, "Dead Host"))
    assert (s["product"], s["confidence"]) == ("nginx", "low")
    # ETag Apache (размер-mtime в микросекундах) за nginx не принимается
    assert fingerprint.from_http(200, {"etag": '"2aa6-59b6e0b3f5c80"'}, "") == []


def test_http_pages_and_apis():
    s = one(fingerprint.from_http(404, {}, "<address>Apache/2.4.41 (Ubuntu) Server at h Port 80</address>"))
    assert (s["product"], s["version"], s["distro"], s["how"]) == ("apache_httpd", "2.4.41", "ubuntu", "body")
    assert one(fingerprint.from_http(404, {}, "<h3>Apache Tomcat/9.0.31</h3>"))["version"] == "9.0.31"
    es = '{"name":"n","cluster_name":"c","version":{"number":"7.10.2"},"tagline":"You Know, for Search"}'
    assert one(fingerprint.from_http(200, {}, es))["product"] == "elasticsearch"
    k8s = '{"major":"1","minor":"27","gitVersion":"v1.27.3","platform":"linux/amd64"}'
    assert one(fingerprint.from_http(200, {}, k8s))["version"] == "1.27.3"
    assert one(fingerprint.from_http(200, {"x-jenkins": "2.401.3"}, ""))["product"] == "jenkins"
    assert one(fingerprint.from_http(403, {}, '{"kind":"Status","apiVersion":"v1","status":"Failure"}'))["product"] == \
        "kubernetes"
    assert fingerprint.from_http(200, {"server": "cloudflare"}, "<html>hi</html>") == []


def _mysql(version: bytes) -> bytes:
    payload = b"\x0a" + version + b"\x00" + b"\x01\x00\x00\x00" + b"abcdefgh\x00" + b"\xff\xf7"
    return len(payload).to_bytes(3, "little") + b"\x00" + payload


@pytest.mark.parametrize(("raw", "product", "version", "distro"), [
    (b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n", "openssh", "8.2p1", "ubuntu"),
    (b"SSH-2.0-OpenSSH_9.6\r\n", "openssh", "9.6", ""),
    (b"SSH-2.0-dropbear_2020.81\r\n", "dropbear", "2020.81", ""),
    (b"220 ProFTPD 1.3.5e Server (Debian) [::ffff:192.0.2.1]\r\n", "proftpd", "1.3.5e", "debian"),
    (b"220 (vsFTPd 3.0.3)\r\n", "vsftpd", "3.0.3", ""),
    (b"220 mx.example.invalid ESMTP Exim 4.94.2 Mon, 01 Dec 2026\r\n", "exim", "4.94.2", ""),
    (b"220 mx.example.invalid ESMTP Postfix (Ubuntu)\r\n", "postfix", "", "ubuntu"),
    (b"* OK [CAPABILITY IMAP4rev1] Dovecot (Debian) ready.\r\n", "dovecot", "", "debian"),
    (_mysql(b"8.0.35-0ubuntu0.22.04.1"), "mysql", "8.0.35", "ubuntu"),
    (_mysql(b"5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1"), "mariadb", "10.6.12", "ubuntu"),
    (b"RFB 003.008\n", "vnc", "", ""),
    (b"-ERR wrong number of arguments for 'get' command\r\n", "redis", "", ""),
])
def test_banners(raw, product, version, distro):
    s = one(fingerprint.from_banner(raw))
    assert (s["product"], s["version"], s["distro"]) == (product, version, distro)


def test_banner_zmtp_and_garbage():
    zmtp = b"\xff\x00\x00\x00\x00\x00\x00\x00\x01\x7f\x03\x00NULL"
    assert one(fingerprint.from_banner(zmtp))["product"] == "zeromq"
    assert fingerprint.from_banner(b"\x00\x01\x02hello") == []
    assert fingerprint.from_banner(b"") == []
    # управляющая строка в баннере не проходит дальше
    s = one(fingerprint.from_banner(b"SSH-2.0-OpenSSH_9.6 <script>\x1b[31m\r\n"))
    assert "\x1b" not in s["evidence"]


# ---------------------------------------------------------------- пробы на локальных серверах
async def _serve(handler, ctx=None):
    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=ctx)
    return server, server.sockets[0].getsockname()[1]


async def test_inspect_plain_http_on_odd_port():
    async def handler(reader, writer):
        await reader.read(2048)
        writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html\r\n\r\n<title>x</title>")
        await writer.drain()
        writer.close()

    server, port = await _serve(handler)
    async with server:
        item, extra = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    assert item["scheme"] == "http" and item["http"]["status"] == 200
    assert (item["svc"]["product"], item["svc"]["version"]) == ("nginx", "1.18.0")
    assert extra == []


async def test_inspect_ssh_banner_on_odd_port():
    async def handler(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
        await writer.drain()
        await asyncio.sleep(0.2)
        writer.close()

    server, port = await _serve(handler)
    async with server:
        item, _ = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    assert item["banner"].startswith("SSH-2.0-OpenSSH_9.6p1") and "http" not in item
    assert (item["svc"]["product"], item["svc"]["version"], item["svc"]["distro"]) == ("openssh", "9.6p1", "ubuntu")


async def test_inspect_redis_on_odd_port():
    async def handler(reader, writer):
        line = await reader.readline()
        if line.startswith(b"PING"):
            writer.write(b"+PONG\r\n")
        elif line.startswith(b"INFO"):
            writer.write(b"$40\r\n# Server\r\nredis_version:7.0.11\r\nredis_mode:standalone\r\n")
        else:
            writer.write(b"-ERR wrong number of arguments for 'get' command\r\n")
        await writer.drain()
        writer.close()

    server, port = await _serve(handler)
    async with server:
        item, extra = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    assert "http" not in item
    assert (item["svc"]["product"], item["svc"]["version"]) == ("redis", "7.0.11")
    # Redis без пароля на нестандартном порту ловится так же, как на 6379
    assert [f["rule_id"] for f in extra] == ["service.redis_noauth"]


async def test_inspect_silent_redis_answers_info():
    """Redis 7 закрывает соединение на GET с Host: без ответа - спрашиваем INFO server."""
    async def handler(reader, writer):
        data = await reader.read(2048)
        if data.startswith(b"INFO"):
            writer.write(b"$40\r\n# Server\r\nredis_version:7.2.4\r\n")
        elif data.startswith(b"PING"):
            writer.write(b"-NOAUTH Authentication required.\r\n")
        await writer.drain()
        writer.close()

    server, port = await _serve(handler)
    async with server:
        item, extra = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    assert "http" not in item and "scheme" not in item
    assert (item["svc"]["product"], item["svc"]["version"]) == ("redis", "7.2.4")
    assert extra == []


async def test_inspect_silent_port_stays_unknown():
    async def handler(reader, writer):
        await reader.read(2048)
        writer.close()

    server, port = await _serve(handler)
    async with server:
        item, extra = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    assert "http" not in item and "svc" not in item and extra == []


def _puppet_ctx(tmp_path) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Puppet CA: puppet.example.invalid")])
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "puppet.example.invalid")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("puppet.example.invalid"),
                                                        x509.DNSName("puppet.corp.hq"), x509.DNSName("puppet")]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # как Jetty на Java 8 у Puppet Server
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    return ctx


async def test_inspect_puppet_over_tls_on_odd_port(tmp_path):
    paths: list[str] = []

    async def handler(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()
            return
        path = head.split(b" ")[1].decode()
        paths.append(path)
        if path == "/puppet/v3/environments":
            writer.write(b"HTTP/1.1 403 Forbidden\r\nX-Puppet-Version: 8.10.0\r\nContent-Type: text/plain\r\n\r\n"
                         b"Forbidden request: /puppet/v3/environments (method :get)")
        else:
            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nNot Found")
        await writer.drain()
        writer.close()

    server, port = await _serve(handler, _puppet_ctx(tmp_path))
    async with server:
        item, _ = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    assert item["scheme"] == "https" and item["http"]["tls"]["version"] == "TLSv1.2"
    # молчащий порт: TLS, сертификат Puppet CA -> GET /puppet/v3/environments -> версия из заголовка
    # затем пробы CORS и TRACE на /
    assert paths == ["/", "/puppet/v3/environments", "/", "/"]
    assert (item["svc"]["product"], item["svc"]["version"]) == ("puppet", "8.10.0")
    assert item["svc"]["name"] == "Puppet Server, Puppet"
    loc = f"https://127.0.0.1:{port}"
    ids = {f["rule_id"] for f in checks.tls_checks(loc, item["http"]["tls"])}
    assert ids == {"tls.no_tls13", "tls.cert_internal_names"}
    names = checks.tls_checks(loc, item["http"]["tls"])[1]["evidence"]
    assert names == "puppet, puppet.corp.hq"
    assert [f["rule_id"] for f in checks.version_disclosure(loc, item["follow"][0]["headers"])] == \
        ["http.version_disclosure.x-puppet-version"]


def test_mgmt_service_only_public_and_confident():
    puppet = fingerprint.svc("puppet", "8.10.0", "x-puppet-version: 8.10.0", "header:x-puppet-version", "high")
    out = checks.mgmt_checks("8.8.8.8", 8140, puppet)
    # Puppet Server с версией Puppet - то же правило, что у Puppet Server по сертификату
    assert [(f["rule_id"], f["severity"], f["title"]) for f in out] == [
        ("exposure.mgmt_service.puppetserver", "high", "Puppet Server is reachable from the internet")]
    assert out[0]["evidence"].startswith("Puppet Server, Puppet 8.10.0: ")
    by_cert = fingerprint.svc("puppetserver", "", "certificate issuer: Puppet CA: x", "tls", "medium")
    by_cert_rules = [f["rule_id"] for f in checks.mgmt_checks("8.8.8.8", 8140, by_cert)]
    assert by_cert_rules == ["exposure.mgmt_service.puppetserver"]
    assert checks.mgmt_checks("192.0.2.10", 8140, puppet) == []  # не публичный адрес
    assert checks.mgmt_checks("8.8.8.8", 8140, {**puppet, "confidence": "low"}) == []
    assert checks.mgmt_checks("8.8.8.8", 443, fingerprint.svc("nginx", "1.18.0", "", "", "high")) == []
    # на портах из SENSITIVE_PORTS уже есть exposure.public_port.*
    assert checks.mgmt_checks("8.8.8.8", 2379, fingerprint.svc("etcd", "3.5.0", "", "api", "high")) == []


# ---------------------------------------------------------------- порты и время
def test_profile_ports():
    host = {"kind": "host", "port": None}
    std = set(external.port_list(host, False))
    for port in (8140, 4505, 4506, 8500, 4646, 8200, 2379, 10050, 10051, 9100, 6443, 2375, 22, 1024):
        assert port in std
    assert 900 < len(std) < 1500
    assert external.port_list(host, True) == list(range(1, 65536))
    net = set(external.port_list({"kind": "network", "port": None}, False))
    assert {8140, 4505, 10050} <= net and len(net) < 200
    # сайт и кластер (за CDN) - только веб-порты
    assert external.port_list({"kind": "site", "port": 443}, True) == sorted(external.DEEP_WEB_PORTS)


def test_compact_ports():
    assert external.compact_ports(range(1, 65536)) == [[1, 65535]]
    assert external.compact_ports([22, 80, 81, 82, 443, 444]) == [22, [80, 82], [443, 444]]
    assert external.compact_ports([]) == []


async def test_sweep_finds_open_and_respects_budget():
    async def handler(reader, writer):
        writer.close()

    server, port = await _serve(handler)
    reports = []

    async def report(p, m):
        reports.append(p)

    async with server:
        opened, done, complete = await external.sweep(GUARD, [("127.0.0.1", [port, 1])], report, concurrency=8,
                                                      connect_s=1, budget=30)
    assert complete and opened["127.0.0.1"] == [port] and done["127.0.0.1"] == {port, 1}


async def test_sweep_budget_marks_incomplete(monkeypatch):
    async def slow(guard, ip, port, connect_s=1.0):
        await asyncio.sleep(10)
        return False

    monkeypatch.setattr(external.discovery, "tcp_open", slow)

    async def report(p, m):
        pass

    opened, done, complete = await external.sweep(GUARD, [("127.0.0.1", list(range(1, 50)))], report,
                                                  concurrency=4, connect_s=1, budget=0.3)
    assert not complete and done["127.0.0.1"] == set()


async def test_pacer_limits_rate():
    pacer = external.Pacer(100)
    loop = asyncio.get_running_loop()
    start = loop.time()
    await asyncio.gather(*(pacer.wait() for _ in range(21)))
    assert loop.time() - start >= 0.19


# ---------------------------------------------------------------- сертификаты
def _cert(now, lifetime_days: float, left_days: float) -> dict:
    not_after = now + timedelta(days=left_days)
    return {"subject": "s", "issuer": "YE2", "not_before": (not_after - timedelta(days=lifetime_days)).isoformat(),
            "not_after": not_after.isoformat(), "valid": True}


def test_short_lived_certificate_is_not_expiring():
    now = datetime(2026, 12, 1, tzinfo=UTC)
    ids = lambda tls: [f["rule_id"] for f in checks.cert_checks("x", tls, True, now)]  # noqa: E731
    assert ids(_cert(now, 6, 4)) == []  # Let's Encrypt shortlived: 4 дня из 6 - норма
    assert ids(_cert(now, 6, 1.5)) == ["tls.cert_expiring"]  # меньше двух суток - всегда
    assert ids(_cert(now, 7, 5)) == []
    assert ids(_cert(now, 90, 10)) == ["tls.cert_expiring"]  # обычный сертификат: как раньше, < 14 дней
    assert ids(_cert(now, 90, 20)) == []
    assert ids(_cert(now, 45, 12)) == ["tls.cert_expiring"]
    assert ids(_cert(now, 6, -1)) == ["tls.cert_expired"]
    no_start = _cert(now, 90, 10)
    del no_start["not_before"]
    assert ids(no_start) == ["tls.cert_expiring"]


def test_internal_names():
    assert checks.internal_names(["www.example.invalid", "*.example.invalid", "host.corp", "srv1.hq", "puppet",
                                  "localhost", "192.0.2.1", "app.internal.", "a.lan"]) == \
        ["a.lan", "app.internal", "host.corp", "puppet", "srv1.hq"]
    assert checks.tls_checks("x", {"version": "TLSv1.3", "subject": "example.invalid", "san": []}) == []


def test_result_fits_size_limit(monkeypatch):
    monkeypatch.setattr(external, "RESULT_BUDGET", 600)
    item = {"port": 80, "svc": {"product": "nginx", "version": "1.18.0"}, "services": [{"x": "y" * 500}],
            "follow": [{"path": "/", "headers": {"server": "z" * 500}}],
            "http": {"status": 200, "headers": {"server": "nginx/1.18.0", "etag": "e" * 290}}}
    result = {"hosts": [{"ip": "192.0.2.1", "open_ports": [dict(item, port=p) for p in range(1, 4)]}],
              "errors": [], "findings": [{"big": "f" * 5000}]}
    external.fit(result)
    port = result["hosts"][0]["open_ports"][0]
    assert port["svc"]["version"] == "1.18.0" and "services" not in port and "follow" not in port
    assert "headers" not in port["http"] and port["http"]["status"] == 200
    assert len(result["errors"]) == 2


# ---------------------------------------------------------------- сервер со скрытой версией
def _nginx_page(status: str, footer: str | None = None) -> str:
    """Стоковая страница ошибки nginx; footer None - футер вырезан."""
    tail = f"<hr><center>{footer}</center>\r\n" if footer is not None else ""
    return (f"<html>\r\n<head><title>{status}</title></head>\r\n<body>\r\n<center><h1>{status}</h1></center>\r\n"
            f"{tail}</body>\r\n</html>\r\n")


APACHE_404 = ('<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>404 Not Found</title>\n'
              "</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n"
              "</body></html>\n")


def test_error_signs_nginx_without_footer():
    signs = (fingerprint.error_signs("long URI", 414, {}, _nginx_page("414 Request-URI Too Large"))
             + fingerprint.error_signs("no Host", 400, {}, _nginx_page("400 Bad Request"))
             + fingerprint.error_signs("not-found path", 404, {"etag": '"6afdce95-5fd"'}, "{}"))
    assert [s["key"] for s in signs] == ["page:414", "page:400", "etag"]
    s = fingerprint.hidden_server(signs)
    assert (s["product"], s["version"], s["confidence"], s["how"]) == ("nginx", "", "medium", "error_pages")
    assert s["evidence"].startswith("long URI -> 414: nginx error page without footer; no Host -> 400")
    # один признак - low: в инвентарь, но не для «вероятно затронут»
    assert fingerprint.hidden_server(signs[:1])["confidence"] == "low"
    # одна и та же страница дважды - один признак
    assert fingerprint.hidden_server(signs[:1] + signs[:1])["confidence"] == "low"
    # две страницы одного шаблона (414 и 400) - признак одного вида: мало для «вероятно затронут»
    assert fingerprint.hidden_server(signs[:2])["confidence"] == "low"
    # страница и ETag - разные виды; три стоковые страницы - тоже достаточно
    assert fingerprint.hidden_server([signs[0], signs[2]])["confidence"] == "medium"
    page404 = fingerprint.error_signs("not-found path", 404, {}, _nginx_page("404 Not Found"))
    assert fingerprint.hidden_server(signs[:2] + page404)["confidence"] == "medium"
    # старый nginx: <body bgcolor="white">
    old = _nginx_page("404 Not Found").replace("<body>", '<body bgcolor="white">')
    assert [s["key"] for s in fingerprint.error_signs("x", 404, {}, old)] == ["page:404"]
    assert fingerprint.hidden_server([]) is None


def test_error_signs_footers_and_cdn():
    # футер nginx - это from_http (уверенно), не слабый признак
    page = _nginx_page("414 Request-URI Too Large", "nginx")
    assert fingerprint.error_signs("long URI", 414, {}, page) == []
    assert one(fingerprint.from_http(414, {}, page))["confidence"] == "medium"
    # страница края Cloudflare сделана по шаблону nginx, но это не сервер владельца
    cf = _nginx_page("400 Bad Request", "cloudflare")
    headers = {"server": "cloudflare", "cf-ray": "8f0000000000-AMS"}
    assert fingerprint.error_signs("no Host", 400, headers, cf) == []
    assert fingerprint.from_http(400, headers, cf) == []
    assert fingerprint.cdn_of(headers) == "cloudflare"
    assert fingerprint.cdn_of({"x-amz-cf-id": "x"}) == "cloudfront"
    assert fingerprint.cdn_of({"server": "nginx"}) == ""
    # за CDN признаки могли прийти с его края: не выше low
    signs = (fingerprint.error_signs("not-found path", 404, {}, _nginx_page("404 Not Found"))
             + fingerprint.error_signs("x", 200, {"etag": '"6afdce95-5fd"'}, ""))
    s = fingerprint.hidden_server(signs, "cloudflare")
    assert s["confidence"] == "low" and "behind Cloudflare" in s["evidence"]


def test_error_signs_other_servers():
    a = fingerprint.error_signs("not-found path", 404, {"etag": '"2aa6-59b6e0b3f5c80"'}, APACHE_404)
    assert {(s["product"], s["key"]) for s in a} == {("apache_httpd", "page:404"), ("apache_httpd", "etag")}
    assert fingerprint.hidden_server(a)["product"] == "apache_httpd"
    httpsys = "<h2>Bad Request - Invalid URL</h2>\r\n<hr><p>HTTP Error 400. The request URL is invalid.</p>"
    iis = fingerprint.error_signs("long URI", 400, {"server": "Microsoft-HTTPAPI/2.0"}, httpsys)
    assert fingerprint.hidden_server(iis)["product"] == "iis"
    go = fingerprint.error_signs("no Host", 400, {"content-type": "text/plain; charset=utf-8"},
                                 "400 Bad Request: missing required Host header")
    assert [s["product"] for s in go] == ["go_http"]
    # признаки разных продуктов поровну - не угадываем
    assert fingerprint.hidden_server(a[:1] + fingerprint.error_signs("y", 414, {}, _nginx_page("414 X"))) is None


def test_named_error_pages():
    s = one(fingerprint.from_http(404, {}, "<title>IIS 10.0 Detailed Error - 404.0 - Not Found</title>"))
    assert (s["product"], s["version"], s["confidence"]) == ("iis", "10.0", "high")
    tomcat = '<h1>HTTP Status 404 – Not Found</h1><hr class="line" /><p><b>Type</b> Status Report</p>'
    assert one(fingerprint.from_http(404, {}, tomcat))["product"] == "tomcat"
    assert one(fingerprint.from_http(503, {"x-envoy-upstream-service-time": "3"}, ""))["product"] == "envoy"
    assert one(fingerprint.from_http(503, {}, "no healthy upstream"))["product"] == "envoy"
    assert one(fingerprint.from_http(404, {}, "Proudly powered by LiteSpeed Web Server"))["product"] == "litespeed"
    assert fingerprint.needs_error_probes([fingerprint.svc("php", "7.4.3", "", "", "high")])
    assert not fingerprint.needs_error_probes([fingerprint.svc("nginx", "", "", "", "medium")])


def _hidden_nginx(requests: list[bytes], footer_on_404: bool = False):
    """nginx перед приложением: Server убран, 404 отдает приложение, 414 и 400 - сам nginx без футера."""
    async def handler(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
            writer.close()
            return
        requests.append(head)
        line = head.split(b"\r\n", 1)[0]
        path = line.split(b" ")[1]
        if len(line) > 8192:
            body, status = _nginx_page("414 Request-URI Too Large").encode(), b"414 Request-URI Too Large"
        elif b"\r\nhost:" not in head.lower():
            body, status = _nginx_page("400 Bad Request").encode(), b"400 Bad Request"
        elif path == b"/":
            body, status = b"<html><title>app</title></html>", b"200 OK"
        elif footer_on_404:
            body, status = _nginx_page("404 Not Found", "nginx").encode(), b"404 Not Found"
        else:
            body, status = b'{"error":"not found"}', b"404 Not Found"
        writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Type: text/html\r\nETag: \"6afdce95-5fd\"\r\n"
                     b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
        writer.close()
    return handler


async def test_inspect_hidden_nginx_by_error_pages():
    requests: list[bytes] = []
    server, port = await _serve(_hidden_nginx(requests))
    async with server:
        item, _ = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    assert (item["svc"]["product"], item["svc"]["version"], item["svc"]["confidence"]) == ("nginx", "", "medium")
    assert item["svc"]["how"] == "error_pages" and "414" in item["svc"]["evidence"]
    assert [p["status"] for p in item["error_pages"]] == [404, 414, 400]
    # GET / и три пробы, только GET, длинный URI ~9 КБ; затем пробы CORS (GET) и TRACE
    assert len(requests) == 6 and all(r.startswith(b"GET ") for r in requests[:5])
    assert b"\r\nOrigin: " in requests[4] and requests[5].startswith(b"TRACE / ")
    assert 9000 < len(requests[2].split(b"\r\n", 1)[0]) < 10240
    assert requests[1].split(b" ")[1].startswith(b"/kaskan-check-")


async def test_inspect_error_probes_stop_on_footer_and_skip_named_server():
    requests: list[bytes] = []
    server, port = await _serve(_hidden_nginx(requests, footer_on_404=True))
    async with server:
        item, _ = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    # футер на 404 называет сервер прямо: дальше не спрашиваем
    assert (item["svc"]["product"], item["svc"]["confidence"]) == ("nginx", "medium")
    assert len(requests) == 4 and [p["status"] for p in item["error_pages"]] == [404]

    async def named(reader, writer):
        data = await reader.read(2048)
        if data.startswith(b"GET "):  # не считаем соединения проб приветствия и TLS
            requests.append(data)
        writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()

    requests.clear()
    server, port = await _serve(named)
    async with server:
        item, _ = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    # GET / и проба CORS (TRACE в счет не идет)
    assert len(requests) == 2 and "error_pages" not in item and item["svc"]["how"] == "header:server"


async def test_error_probes_time_limit(monkeypatch):
    async def slow(*args, **kwargs):
        await asyncio.sleep(5)
        return None, {}, ""

    monkeypatch.setattr(fingerprint, "http_get", slow)
    monkeypatch.setattr(fingerprint, "ERROR_PROBES_BUDGET", 0.2)
    found, signs, asked, cdn = await fingerprint.error_probes(GUARD, "127.0.0.1", 1, "h", False, None)
    assert found == [] and signs == [] and asked == [{"probe": "time limit", "status": None}] and cdn == ""


async def test_drip_feeding_server_does_not_hold_probe(monkeypatch):
    """Регрессия: срок чтения был только на паузу между порциями, и сервер, отдающий ответ
    по байту (tarpit), держал пробу до общего срока задачи."""
    monkeypatch.setattr(fingerprint, "READ_TIMEOUT", 0.5)
    monkeypatch.setattr(fingerprint, "READ_BUDGET", 1.0)
    monkeypatch.setattr(discovery, "READ_TIMEOUT", 0.5)
    monkeypatch.setattr(discovery, "READ_BUDGET", 1.0)

    async def handler(reader, writer):
        await reader.read(2048)
        try:
            # начало ответа сразу, дальше - по байту раз в 0.1 с (пауза меньше READ_TIMEOUT)
            writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx\r\n")
            for b in b"X-Pad: " + b"a" * 200:
                if reader.at_eof():
                    break
                writer.write(bytes([b]))
                await writer.drain()
                await asyncio.sleep(0.1)
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()

    server, port = await _serve(handler)
    async with server:
        loop = asyncio.get_running_loop()
        started = loop.time()
        status, _headers, _body = await fingerprint.http_get(GUARD, "127.0.0.1", port, "/", "x", False)
        assert loop.time() - started < 3 and status == 200
        started = loop.time()
        info = await discovery.http_probe(GUARD, "127.0.0.1", port, False, None)
        assert loop.time() - started < 3 and info["status"] == 200


def test_title_parse_is_linear():
    """Регрессия: 64 КБ «<title>» без закрывающего тега - секунды CPU на один ответ."""
    import time

    body = b"HTTP/1.1 200 OK\r\n\r\n" + b"<title>" * (discovery.MAX_BODY // 7)
    started = time.monotonic()
    assert discovery.parse_http(body)["title"] == ""
    assert time.monotonic() - started < 0.5
    ok = b"HTTP/1.1 200 OK\r\n\r\n<html><TITLE lang=en>Hello\n world</title><title>second</title>"
    assert discovery.parse_http(ok)["title"] == "Hello  world"
