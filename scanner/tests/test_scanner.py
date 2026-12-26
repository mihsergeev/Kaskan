import asyncio
import ipaddress
import json

import httpx
import pytest

from kaskan_scanner import discovery
from kaskan_scanner import main as scanner_main
from kaskan_scanner.guard import Guard, Refused, ip_class
from kaskan_scanner.main import Runner
from kaskan_scanner.text import clean


def test_guard_allows_only_job_targets():
    g = Guard(["10.20.30.120", "8.8.8.8"])
    assert str(g.check("10.20.30.120")) == "10.20.30.120"
    with pytest.raises(Refused):
        g.check("10.20.30.121")


def test_guard_refuses_forbidden_even_if_listed():
    for addr in ("127.0.0.1", "169.254.169.254", "::1", "0.0.0.1", "::ffff:127.0.0.1", "100.100.100.200",
                 "192.0.0.192", "fd00:ec2::254", "2002:a9fe:a9fe::1"):
        with pytest.raises(Refused):
            Guard([addr]).check(addr)


@pytest.mark.parametrize("addr,cls", [("127.0.0.1", "forbidden"), ("10.0.0.1", "private"), ("8.8.8.8", "public"),
                                      ("fe80::1", "forbidden"), ("fd00::1", "private"),
                                      # метаданные облаков вне 169.254/16 и через 6to4 (ревью сканера)
                                      ("100.100.100.200", "forbidden"), ("192.0.0.192", "forbidden"),
                                      ("fd00:ec2::254", "forbidden"), ("2002:a9fe:a9fe::", "forbidden"),
                                      ("2002:a9fe:a9fe:1::5", "forbidden"), ("2002:7f00:1::", "forbidden"),
                                      ("2002:c0a8:101::1", "private"), ("100.100.100.201", "private")])
def test_ip_class_matches_backend(addr, cls):
    import ipaddress
    assert ip_class(ipaddress.ip_address(addr)) == cls


def test_clean_strips_control_and_limits():
    assert clean(b"SSH-2.0-OpenSSH_9.6\r\n") == "SSH-2.0-OpenSSH_9.6"
    assert clean("a\x1b[31mred\x00") == "a[31mred"
    assert len(clean("x" * 1000, 50)) == 50


def test_parse_http_keeps_only_safe_fields():
    raw = (b"HTTP/1.1 301 Moved\r\nServer: nginx/1.24.0\r\nLocation: https://example.com/\r\n"
           b"X-Secret: nope\r\n\r\n<html><title> <script>x</script>Hi\n</title>")
    out = discovery.parse_http(raw)
    assert out["status"] == 301
    assert out["headers"] == {"server": "nginx/1.24.0", "location": "https://example.com/"}
    assert out["title"] == "<script>x</script>Hi"  # экранирует интерфейс, здесь только чистка


def test_parse_http_keeps_all_csp_headers():
    """Несколько заголовков CSP браузер применяет все: храним их вместе через «, » и длиннее прочих заголовков
    (script-src часто в конце длинной политики). Остальные заголовки - по-прежнему первый."""
    long = "default-src 'self'; img-src " + "https://img.example.invalid " * 30 + "; script-src 'self'"
    raw = (b"HTTP/1.1 200 OK\r\nContent-Security-Policy: frame-ancestors 'none'\r\n"
           b"content-security-policy: default-src 'self'\r\n"
           b"Content-Security-Policy-Report-Only: " + long.encode() + b"\r\n"
           b"Server: one\r\nServer: two\r\n\r\n<title>x</title>")
    headers = discovery.parse_http(raw)["headers"]
    assert headers["content-security-policy"] == "frame-ancestors 'none', default-src 'self'"
    assert headers["content-security-policy-report-only"] == long and len(long) > 300
    assert headers["server"] == "one"
    huge = b"HTTP/1.1 200 OK\r\nContent-Security-Policy: " + b"a" * 5000 + b"\r\n\r\n"
    assert len(discovery.parse_http(huge)["headers"]["content-security-policy"]) == discovery.CSP_LIMIT


def test_meta_csp_from_page_head():
    page = ('<html><head><META HTTP-EQUIV="Content-Security-Policy" content="default-src &#39;self&#39;">'
            '<meta http-equiv="Content-Security-Policy-Report-Only" content="report-only-ignored">'
            "<meta content='script-src a' http-equiv=content-security-policy />"
            '<meta name="description" content="Content-Security-Policy">'
            '</head><body><meta http-equiv="Content-Security-Policy" content="body-ignored"></body></html>')
    assert discovery.meta_csp(page) == "default-src 'self', script-src a"
    assert discovery.meta_csp("<html><head><title>x</title></head><body>no csp</body>") == ""
    assert discovery.meta_csp('<meta http-equiv="Content-Security-Policy">') == ""
    # длинная страница без закрывающих скобок не тормозит разбор
    assert discovery.meta_csp("<meta " + "a" * 60000) == ""


async def _serve(handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def test_discovery_standard_against_local_server(monkeypatch):
    async def http_handler(reader, writer):
        await reader.read(1024)
        writer.write(b"HTTP/1.1 200 OK\r\nServer: test-httpd\r\nContent-Type: text/html\r\n\r\n"
                     b"<title>Kaskan test</title>")
        await writer.drain()
        writer.close()

    server, port = await _serve(http_handler)
    closed_port = port + 1 if port < 65535 else port - 1
    monkeypatch.setattr(discovery, "HOST_PORTS", [port, closed_port])
    monkeypatch.setattr(discovery, "HTTP_PORTS", {port: "http"})

    async def no_ptr(ip):
        return []

    monkeypatch.setattr(discovery, "ptr", no_ptr)
    spec = {"profile": "standard", "targets": {"ips": ["127.0.0.1"]},
            "asset": {"kind": "host", "host": "127.0.0.1", "port": None, "scheme": None, "target": "127.0.0.1"}}
    reports = []

    async def report(p, m):
        reports.append((p, m))

    async with server:
        out = await discovery.run(spec, Guard(["127.0.0.1"], allow_loopback=True), report)
    host = out["hosts"][0]
    assert [p["port"] for p in host["open_ports"]] == [port]
    http = host["open_ports"][0]["http"]
    assert http["status"] == 200 and http["title"] == "Kaskan test" and http["headers"]["server"] == "test-httpd"
    assert out["summary"] == {"hosts_up": 1, "open_ports": 1}
    assert reports[0] == (5, "dns") and reports[-1][0] == 95


async def test_discovery_passive_does_not_touch_target(monkeypatch):
    async def boom(*a, **k):
        raise AssertionError("passive profile must not connect")

    monkeypatch.setattr(discovery, "tcp_open", boom)

    async def fake_dns(host):
        return {"A": ["8.8.8.8"]}

    monkeypatch.setattr(discovery, "dns_records", fake_dns)
    spec = {"profile": "passive", "targets": {"ips": []},
            "asset": {"kind": "site", "host": "example.com", "port": 443, "scheme": "https", "target": "x"}}

    async def report(p, m):
        pass

    out = await discovery.run(spec, Guard([]), report)
    assert out["dns"] == {"A": ["8.8.8.8"]} and out["hosts"] == []


async def test_runner_reports_cancel_and_finish(monkeypatch):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        calls.append((request.url.path, body))
        if request.url.path.endswith("/progress"):
            return httpx.Response(200, json={"cancel": True})
        return httpx.Response(200, json={"accepted": True})

    async def slow(spec, guard, report):
        await report(10, "start")
        await asyncio.sleep(10)
        return {}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", slow)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t") as api:
        await Runner(api, "s1").execute({"id": 7, "kind": "discovery", "profile": "standard",
                                         "targets": {"ips": []}, "asset": {}})
    finish = [b for path, b in calls if path.endswith("/finish")][0]
    assert finish["status"] == "cancelled" and finish["runner"] == "s1"


async def test_runner_marks_refused_as_failed(monkeypatch):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.url.path, json.loads(request.content or b"{}")))
        return httpx.Response(200, json={"cancel": False, "accepted": True})

    async def sneaky(spec, guard, report):
        guard.check("127.0.0.1")
        return {}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", sneaky)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t") as api:
        await Runner(api, "s1").execute({"id": 8, "kind": "discovery", "profile": "standard",
                                         "targets": {"ips": ["127.0.0.1"]}, "asset": {}})
    finish = calls[-1][1]
    assert finish["status"] == "failed" and finish["error"].startswith("refused:")


def test_guard_refuses_own_networks(tmp_path):
    from kaskan_scanner.guard import local_networks
    route = tmp_path / "route"
    # формат /proc/net/route: адреса в hex, little-endian
    route.write_text("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
                     "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\n"
                     "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n")
    nets = local_networks(str(route))
    assert [str(n) for n in nets] == ["172.18.0.0/16"]
    g = Guard(["172.18.0.3", "192.0.2.10"], own_networks=nets)
    with pytest.raises(Refused, match="own network"):
        g.check("172.18.0.3")
    assert str(g.check("192.0.2.10")) == "192.0.2.10"


def test_guard_refuses_own_ipv6_networks(tmp_path):
    """Сеть docker с IPv6 и свой адрес контейнера закрыты так же, как IPv4: раньше Guard знал только
    /proc/net/route, и цель на адрес из IPv6-сети сканера (или на сам контейнер) проходила."""
    from kaskan_scanner.guard import local_networks6
    z = "0" * 32
    route6 = tmp_path / "ipv6_route"
    # формат /proc/net/ipv6_route: сеть, длина префикса (hex), источник, длина, шлюз, метрика, refcnt, use, флаги,
    # интерфейс
    route6.write_text(
        f"fd000000000000010000000000000000 40 {z} 00 {z} 00000100 00000001 00000000 00000001 eth0\n"
        f"fd000000000000010000000000000003 80 {z} 00 {z} 00000000 00000004 00000000 80200001 eth0\n"
        f"00000000000000000000000000000001 80 {z} 00 {z} 00000000 00000002 00000000 80200001 lo\n"
        f"{z} 00 {z} 00 fd000000000000010000000000000001 00000400 00000003 00000000 00000003 eth0\n"
        "broken line\n"
        f"zz000000000000010000000000000000 40 {z} 00 {z} 00000100 00000001 00000000 00000001 eth0\n")
    nets = local_networks6(str(route6))
    assert [str(n) for n in nets] == ["fd00:0:0:1::/64", "fd00:0:0:1::3/128", "::1/128"]
    assert local_networks6(str(tmp_path / "missing")) == []
    g = Guard(["fd00:0:0:1::3", "fd00:0:0:1::1", "2001:db8::10", "192.0.2.10"], own_networks=nets)
    for own in ("fd00:0:0:1::3", "fd00:0:0:1::1"):
        with pytest.raises(Refused, match="own network"):
            g.check(own)
    assert str(g.check("2001:db8::10")) == "2001:db8::10"
    assert str(g.check("192.0.2.10")) == "192.0.2.10"
    assert g.own(ipaddress.ip_address("fd00:0:0:1::9")) and not g.own(ipaddress.ip_address("2001:db8::10"))
    # обе таблицы вместе: IPv4 и ::ffff:IPv4 по сети IPv4, IPv6 - по IPv6
    both = Guard(["172.18.0.3", "::ffff:172.18.0.3", "fd00:0:0:1::5"],
                 own_networks=[ipaddress.ip_network("172.18.0.0/16"), *nets])
    for own in ("172.18.0.3", "::ffff:172.18.0.3", "fd00:0:0:1::5"):
        with pytest.raises(Refused, match="own network"):
            both.check(own)



async def test_send_sbom_retries_until_backend_answers(tmp_path):
    """SBOM образа уходит в самопроверку панели; бэкенд мог еще не подняться."""
    seen: list[tuple[int, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((len(seen), request.content))
        if len(seen) == 1:
            return httpx.Response(503)
        return httpx.Response(200, json={"accepted": True, "changed": True})

    sbom = tmp_path / "scanner.cdx.json"
    sbom.write_bytes(b'{"bomFormat": "CycloneDX"}')
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t") as api:
        assert await scanner_main.send_sbom(api, str(sbom), attempts=3, retry=0) is True
        assert [body for _, body in seen] == [sbom.read_bytes()] * 2
        # SBOM в образе нет - пустое тело: панель покажет «нет данных», а не ошибку
        seen.clear()
        seen.append((0, b""))
        assert await scanner_main.send_sbom(api, str(tmp_path / "missing.json"), attempts=1, retry=0) is True
        assert seen[-1][1] == b""


def _flaky_backend(calls: list, fail: dict):
    """Бэкенд, который первые fail[path] запросов на путь роняет соединением (перезапуск)."""
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path.rsplit("/", 1)[1]
        if path == "finish-gz":  # панель до gzip-выгрузки: такого пути нет
            calls.append((path, None))
            return httpx.Response(404, json={"detail": "Not Found"})
        calls.append((path, json.loads(request.content or b"{}")))
        if fail.get(path, 0) > 0:
            fail[path] -= 1
            raise httpx.ConnectError("backend restarting")
        return httpx.Response(200, json={"cancel": False, "accepted": True})
    return handler


async def test_progress_blip_does_not_fail_job(monkeypatch):
    """Регрессия: недоступный на секунду бэкенд при отправке прогресса ронял весь скан."""
    calls: list = []

    async def ok(spec, guard, report):
        await report(10, "ports")
        await report(50, "services")
        return {"hosts": []}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", ok)
    transport = httpx.MockTransport(_flaky_backend(calls, {"progress": 1}))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as api:
        await Runner(api, "s1").execute({"id": 21, "kind": "discovery", "profile": "standard",
                                         "targets": {"ips": []}, "asset": {}})
    finish = [b for p, b in calls if p == "finish"]
    assert len(finish) == 1 and finish[0]["status"] == "succeeded" and finish[0]["result"] == {"hosts": []}


async def test_finish_is_retried_after_backend_restart(monkeypatch):
    """Регрессия: итог задачи терялся, если бэкенд перезапускался в момент сдачи."""
    calls: list = []

    async def ok(spec, guard, report):
        return {"hosts": []}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", ok)
    monkeypatch.setattr(scanner_main, "FINISH_RETRY", (0, 0))
    transport = httpx.MockTransport(_flaky_backend(calls, {"finish": 2}))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as api:
        await Runner(api, "s1").run_one({"id": 22, "kind": "discovery", "profile": "standard",
                                         "targets": {"ips": []}, "asset": {"target": "x"}})
    finish = [b for p, b in calls if p == "finish"]
    assert len(finish) == 3 and finish[-1]["status"] == "succeeded"


async def test_result_too_large_is_not_succeeded(monkeypatch):
    """Регрессия: результат, отброшенный по размеру, сдавался как succeeded без находок и покрытия."""
    calls: list = []

    async def huge(spec, guard, report):
        return {"hosts": [{"ip": "192.0.2.1", "pad": "x" * 600_000}]}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", huge)
    async with httpx.AsyncClient(transport=httpx.MockTransport(_flaky_backend(calls, {})),
                                 base_url="http://t") as api:
        await Runner(api, "s1").execute({"id": 23, "kind": "discovery", "profile": "standard",
                                         "targets": {"ips": []}, "asset": {}})
    [finish] = [b for p, b in calls if p == "finish"]
    assert finish["status"] == "failed" and finish["error"] == "result_too_large" and finish["result"] is None
    # новый сканер сначала пробует gzip-выгрузку, старая панель отвечает 404 - итог как раньше
    assert [p for p, _ in calls if p == "finish-gz"] == ["finish-gz"]
