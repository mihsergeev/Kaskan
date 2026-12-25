"""Устойчивость и граница сканера (ревью 15.12.2026, пакет 4). Без сети: соединения подменены."""

import asyncio
import errno
import gzip
import json
import time
from pathlib import Path

import httpx
import pytest

from kaskan_scanner import (
    checks,
    crawl,
    discovery,
    egress,
    external,
    findings,
    fingerprint,
    k8s,
    main,
    nucleisafe,
    panel_errors,
    text,
    tools,
)
from kaskan_scanner.guard import Guard, Refused, ip_class
from kaskan_scanner.panel_errors import TargetError


def _f(i: int, severity: str = "low", source: str = "nuclei", text: str = "") -> dict:
    return findings.make(source, f"{source}.rule", "Rule", severity, f"https://192.0.2.10:443/p{i}",
                         description=text, remediation=text, evidence=text)


# ---------------------------------------------------------------- предел и бюджет находок
def test_cap_keeps_important_and_withdraws_dropped_sources():
    items = [_f(i, "low", "nuclei") for i in range(5)] + [_f(9, "critical", "service")]
    result = {"findings": items, "coverage": ["nuclei", "service", "http"]}
    findings.cap(result, limit=3)
    assert len(result["findings"]) == 3 and result["findings"][0]["severity"] == "critical"
    # у nuclei отброшены находки: его прошлые находки бэкенд не закроет
    assert result["coverage"] == ["service", "http"]
    assert result["truncated"]["dropped"] == 3 and result["truncated"]["sources"] == ["nuclei"]


def test_fit_trims_texts_before_dropping():
    text = "x" * 4000
    result = {"findings": [_f(i, text=text) for i in range(100)], "coverage": ["nuclei"]}
    assert len(json.dumps(result)) > 1_000_000
    assert findings.fit(result, 400_000)
    assert len(json.dumps(result, separators=(",", ":"))) <= 400_000
    # все 100 находок на месте, укорочены тексты; покрытие не тронуто
    assert len(result["findings"]) == 100 and result["coverage"] == ["nuclei"]
    assert len(result["findings"][0]["description"]) <= 1500 and result["findings"][0]["description"].endswith("…")


def test_fit_drops_least_important_when_texts_are_not_enough():
    result = {"findings": [_f(i) for i in range(3000)] + [_f(5000, "high", "service")],
              "coverage": ["nuclei", "service"]}
    assert findings.fit(result, 100_000)
    assert len(json.dumps(result, separators=(",", ":"))) <= 100_000
    assert result["findings"][0]["severity"] == "high"
    assert result["coverage"] == ["service"] and result["truncated"]["sources"] == ["nuclei"]


def _runner(handler) -> main.Runner:
    api = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://backend")
    return main.Runner(api, "s1")


async def test_finish_small_result_goes_as_json():
    seen: list[httpx.Request] = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"accepted": True})

    r = await _runner(handler).finish(7, {"runner": "s1", "status": "succeeded", "result": {"findings": []}})
    assert r.status_code == 200 and seen[0].url.path == "/internal/jobs/7/finish"


async def test_finish_large_result_goes_gzipped():
    seen: list[httpx.Request] = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"accepted": True})

    text = "Same description for every location of the rule. " * 40
    payload = {"runner": "s1", "status": "succeeded",
               "result": {"findings": [_f(i, text=text) for i in range(2000)], "coverage": ["nuclei"]}}
    await _runner(handler).finish(7, payload)
    assert [r.url.path for r in seen] == ["/internal/jobs/7/finish-gz"]
    got = json.loads(gzip.decompress(seen[0].content))
    assert got["status"] == "succeeded" and len(got["result"]["findings"]) == 2000
    assert len(seen[0].content) < 1_000_000


async def test_finish_falls_back_when_backend_is_old():
    """Бэкенд без /finish-gz (выкат еще идет): задача failed с result_too_large, как раньше."""
    seen: list[httpx.Request] = []

    def handler(req):
        seen.append(req)
        if req.url.path.endswith("/finish-gz"):
            return httpx.Response(404, json={"detail": "Not Found"})
        return httpx.Response(200, json={"accepted": True})

    payload = {"runner": "s1", "status": "succeeded",
               "result": {"findings": [_f(i, text="y" * 500) for i in range(2000)], "coverage": ["nuclei"]}}
    await _runner(handler).finish(7, payload)
    assert [r.url.path for r in seen] == ["/internal/jobs/7/finish-gz", "/internal/jobs/7/finish"]
    last = json.loads(seen[1].content)
    assert last["status"] == "failed" and last["error"] == "result_too_large" and last["result"] is None


# ---------------------------------------------------------------- враждебный ответ цели
DEEP = "[" * 100_000 + "]" * 100_000


def test_deep_json_does_not_raise():
    assert fingerprint._json("{" + '"a":' * 50_000 + "1" + "}" * 50_000) is None
    assert checks._body_json(b"HTTP/1.1 200 OK\r\n\r\n" + DEEP.encode()) is None


def test_json_depth_limit_is_explicit():
    """Предел задает код, а не стек машины: 200 уровней разбираются, 201 - нет, скобки в строках не считаются."""
    ok = "[" * text.JSON_MAX_DEPTH + "]" * text.JSON_MAX_DEPTH
    assert text.json_loads(ok) is not None
    with pytest.raises(ValueError):
        text.json_loads("[" + ok + "]")
    assert text.json_loads('{"a": "' + "[" * 1000 + '"}') == {"a": "[" * 1000}


def test_broken_certificate_does_not_raise():
    info = discovery.cert_info(b"\x30\x82\x01\x00garbage")
    assert info == {"parse_error": "unparsable certificate: ValueError"}
    assert checks.cert_checks("https://192.0.2.10:443", info, False) == []


def test_certificate_with_non_ascii_ia5_name_is_read():
    """cryptography 51 не загружает сертификат с не-ASCII в IA5String имени (emailAddress у устройств): cert_info
    отдавал parse_error, и проверки сертификата цели пропадали. Теперь читается копия с «?» вместо таких байтов."""
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dev.example.invalid"),
                      x509.NameAttribute(NameOID.EMAIL_ADDRESS, "adminXX@example.invalid")])
    start = datetime(2026, 1, 1, tzinfo=UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(start).not_valid_after(start + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("dev.example.invalid")]), critical=False)
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    bad = der.replace(b"adminXX", "admin\u00e9".encode())  # «é» в UTF-8 - те же 2 байта: длины DER не меняются
    assert bad != der and len(bad) == len(der)
    info = discovery.cert_info(bad)
    assert info["subject"] == info["issuer"] == "dev.example.invalid"
    assert info["not_after"] == "2026-01-31T00:00:00+00:00"
    assert info["san"] == ["dev.example.invalid"]
    assert info["self_signed"] is True
    # обрезанный DER копию не дает: cert_info вернет parse_error
    assert discovery._ascii_ia5(bad[:-40] + b"\x16\x05ab") is None


async def test_inspect_failure_stays_in_port_record(monkeypatch):
    async def boom(*_a, **_kw):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(external, "inspect_port", boom)
    item, extra = await external.inspect_safe(Guard(["192.0.2.10"]), "192.0.2.10", 443, None, None, None)
    assert item == {"port": 443, "service": "https", "error": "inspect failed: RecursionError"} and extra == []
    # места порта не закрываются
    assert external.port_unchecked(item, "192.0.2.10", "example.invalid") == [
        "192.0.2.10:443", "http://example.invalid:443", "https://example.invalid:443"]

    async def refused(*_a, **_kw):
        raise Refused("192.0.2.99 not in job targets")

    monkeypatch.setattr(external, "inspect_port", refused)
    with pytest.raises(Refused):
        await external.inspect_safe(Guard(["192.0.2.10"]), "192.0.2.10", 443, None, None, None)


def test_port_unchecked_on_http_error():
    err = {"port": 443, "scheme": "https", "http": {"error": "ConnectionResetError"}}
    assert external.port_unchecked(err, "192.0.2.10", "example.invalid") == ["https://example.invalid:443"]
    silent = {"port": 8080, "scheme": "http", "http": {"status": None}}
    assert external.port_unchecked(silent, "2001:db8::5", None) == ["http://[2001:db8::5]:8080"]
    bad_cert = {"port": 443, "scheme": "https", "http": {"status": 200, "tls": {"parse_error": "x"}}}
    assert external.port_unchecked(bad_cert, "192.0.2.10", None) == ["https://192.0.2.10:443"]
    ok = {"port": 443, "scheme": "https", "http": {"status": 200, "headers": {}, "tls": {"subject": "a"}}}
    assert external.port_unchecked(ok, "192.0.2.10", None) == []
    assert external.port_unchecked({"port": 22, "banner": "SSH-2.0"}, "192.0.2.10", None) == []


async def test_discovery_skips_addresses_without_route(monkeypatch):
    monkeypatch.setattr(discovery, "routable", lambda ip: ":" not in ip)

    async def closed(*_a, **_kw):
        return False

    monkeypatch.setattr(discovery, "tcp_open", closed)
    spec = {"profile": "standard", "targets": {"ips": ["192.0.2.10", "2001:db8::10"]},
            "asset": {"kind": "host", "host": "192.0.2.10", "port": None, "scheme": None}}

    async def report(*_a):
        return None

    result = await discovery.run(spec, Guard(["192.0.2.10", "2001:db8::10"]), report)
    assert result["skipped_ips"] == ["2001:db8::10"] and [h["ip"] for h in result["hosts"]] == ["192.0.2.10"]
    spec["targets"]["ips"] = ["2001:db8::10"]
    with pytest.raises(TargetError):
        await discovery.run(spec, Guard(["2001:db8::10"]), report)


def test_web_only_host_gets_web_ports():
    ports = external.port_list({"kind": "host", "port": None, "web_only": True, "listen_ports": [22, 5432]}, False)
    assert ports == sorted(external.WEB_PORTS)
    assert 22 in external.port_list({"kind": "host", "port": None}, False)
    assert external.port_list({"kind": "host", "port": None, "web_only": True}, True) == sorted(external.DEEP_WEB_PORTS)


def test_site_local_ipv6_is_private():
    import ipaddress
    assert ip_class(ipaddress.ip_address("fec0::1")) == "private"


# ---------------------------------------------------------------- регулярка форм, путь запроса
def test_forms_are_linear_on_unclosed_tags():
    body = "<form action=/a>" * 30_000 + "<p>"
    started = time.monotonic()
    assert crawl.forms(body) == []
    assert time.monotonic() - started < 2
    page = '<FORM method=get action="/s"><input name=q><select name="cat"></select></form><form x>'
    targets, _follow, _skipped = crawl.extract(page, "http://192.0.2.10/", "http://192.0.2.10")
    assert "http://192.0.2.10/s?q=1&cat=1" in targets


async def test_exchange_refuses_unsafe_path(monkeypatch):
    async def no_connect(*_a, **_kw):
        raise AssertionError("must not connect")

    monkeypatch.setattr(fingerprint, "_open", no_connect)
    guard = Guard(["192.0.2.10"])
    for path in ("/a\r\nX-Injected: 1", "relative", "/a b", "/a\x00"):
        assert await fingerprint._exchange(guard, "192.0.2.10", 80, "GET", path, "h", False, None, None, 100) == b""
    assert await fingerprint._exchange(guard, "192.0.2.10", 80, "GET", "/", "h\r\nX: 1", False, None, None,
                                       100) == b""
    assert fingerprint.safe_path("/a?b=1&c=%2F") and fingerprint.safe_path("*")
    # проба 414 (длинный URI) должна уходить: путь длиннее 8 КБ
    assert fingerprint.safe_path("/" + "a" * fingerprint.LONG_URI)


async def test_exchange_encodes_non_ascii_path(monkeypatch):
    sent: list[bytes] = []

    class W:
        def write(self, data):
            sent.append(data)

        async def drain(self):
            return None

        def close(self):
            return None

    async def fake_open(*_a, **_kw):
        return asyncio.StreamReader(), W()

    async def fake_read(*_a, **_kw):
        return b"HTTP/1.1 200 OK\r\n\r\n"

    monkeypatch.setattr(fingerprint, "_open", fake_open)
    monkeypatch.setattr(fingerprint, "_read", fake_read)
    await fingerprint._exchange(Guard(["192.0.2.10"]), "192.0.2.10", 80, "GET", "/путь", "h", False, None, None, 100)
    assert sent[0].startswith(b"GET /%D0%BF%D1%83%D1%82%D1%8C HTTP/1.1\r\n")


# ---------------------------------------------------------------- k8s: лимиты ответа
def _k8s_spec():
    return {"id": 1, "asset": {"kind": "cluster", "host": "192.0.2.20", "port": 6443},
            "targets": {"ips": ["192.0.2.20"]}, "k8s": {"token": "t" * 40, "ca_pem": ""}}


async def _noop(*_a):
    return None


def _k8s_api(monkeypatch, handler):
    real = httpx.AsyncClient
    monkeypatch.setattr(k8s.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))


async def test_k8s_endless_continue_stops(monkeypatch):
    calls = {"n": 0}

    def handler(req):
        if req.url.path == "/version":
            return httpx.Response(200, json={"gitVersion": "v1"})
        calls["n"] += 1
        return httpx.Response(200, json={"items": [], "metadata": {"continue": "again"}})

    _k8s_api(monkeypatch, handler)
    monkeypatch.setattr(k8s, "MAX_PAGES", 3)
    out = await k8s.run(_k8s_spec(), Guard(["192.0.2.20"]), _noop)
    doc = json.loads(gzip.decompress(out["k8s_gz"]))
    assert calls["n"] == 3 * len(k8s.LISTS)
    assert any("more than 3 pages" in e for e in doc["errors"])


async def test_k8s_oversized_or_deep_answer_is_target_error(monkeypatch):
    def handler(req):
        if req.url.path == "/version":
            return httpx.Response(200, json={"gitVersion": "v1"})
        return httpx.Response(200, content=b'{"items": [' + b"{}," * 400 + b"{}]}")

    _k8s_api(monkeypatch, handler)
    monkeypatch.setattr(k8s, "MAX_PAGE_BYTES", 1000)
    with pytest.raises(TargetError, match="larger than"):
        await k8s.run(_k8s_spec(), Guard(["192.0.2.20"]), _noop)

    def deep(req):
        return httpx.Response(200, content=DEEP.encode())

    _k8s_api(monkeypatch, deep)
    with pytest.raises(TargetError):
        await k8s.run(_k8s_spec(), Guard(["192.0.2.20"]), _noop)


# ---------------------------------------------------------------- шаблоны nuclei на чужие хосты
def test_foreign_target_templates(tmp_path):
    http = tmp_path / "http" / "misc"
    http.mkdir(parents=True)
    (http / "own.yaml").write_text("id: own\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n")
    (http / "self.yaml").write_text("id: self\nself-contained: true\nhttp:\n  - raw:\n      - |\n"
                                    "        GET /user HTTP/1.1\n        Host: api.example.invalid\n")
    (http / "var.yaml").write_text("id: var\nhttp:\n  - method: GET\n    path:\n"
                                   "      - \"https://{{region}}.storage.example.invalid/x\"\n")
    (http / "hostvar.yaml").write_text("id: hostvar\nhttp:\n  - method: GET\n    path:\n"
                                       "      - \"https://{{Hostname}}/ok\"\n")
    tools._external_cache.clear()
    found = {Path(f).name for f in tools.external_host_templates(tmp_path)}
    assert found == {"self.yaml", "var.yaml"}
    assert "http/token-spray/" in tools.NUCLEI_EXCLUDED_DIRS
    assert nucleisafe.foreign_target("    path:\n      - \"https://{{Hostname}}.evil.example.invalid/\"\n")


async def test_warm_fills_caches_in_a_thread(tmp_path, monkeypatch):
    calls: list[str] = []

    def ext(tpl):
        calls.append("ext")
        tools._external_cache[str(tpl)] = []
        return []

    def blocked(tpl):
        calls.append("blocked")
        tools._blocked_cache[str(tpl)] = []
        return []

    monkeypatch.setattr(tools, "external_host_templates", ext)
    monkeypatch.setattr(tools, "nuclei_blocked_ids", blocked)
    tools._external_cache.pop(str(tmp_path), None)
    tools._blocked_cache.pop(str(tmp_path), None)
    await tools.warm(tmp_path)
    await tools.warm(tmp_path)
    assert calls == ["ext", "blocked"]


# ---------------------------------------------------------------- самопроверка фаервола выхода
def test_default_gateway(tmp_path):
    route = tmp_path / "route"
    route.write_text("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                     "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
                     "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n")
    assert egress.default_gateway(str(route)) == "172.18.0.1"
    assert egress.default_gateway(str(tmp_path / "missing")) is None


@pytest.mark.parametrize(("exc", "verdict"), [
    (OSError(errno.EHOSTUNREACH, "No route to host"), "blocked"),
    (ConnectionRefusedError(), "open"),
    (TimeoutError(), "unknown"),
    (OSError(errno.ENETUNREACH, "Network is unreachable"), "unknown"),
])
async def test_egress_probe_verdicts(monkeypatch, exc, verdict):
    async def fake(*_a, **_kw):
        raise exc

    monkeypatch.setattr(egress.asyncio, "open_connection", fake)
    assert await egress.probe("172.18.0.1", 9) == verdict


async def test_egress_check_reports_open(monkeypatch, caplog):
    async def probe(ip, port):
        return "unknown" if ip == egress.METADATA[0] else "open"

    monkeypatch.setattr(egress, "probe", probe)
    monkeypatch.setattr(egress, "default_gateway", lambda *_a: "172.18.0.1")
    got = await egress.check("172.18.0.1")
    assert got == {"metadata": "unknown", "gateway": "open", "gateway_ip": "172.18.0.1", "ok": False}

    task = asyncio.create_task(egress.watch(interval=3600))
    await asyncio.sleep(0.05)
    task.cancel()
    assert any(r.levelname == "ERROR" and "egress firewall is not active" in r.getMessage() for r in caplog.records)


async def test_egress_check_passing_again_resolves_panel_error(monkeypatch):
    """Фаервол поставили после старта: следующая успешная самопроверка закрывает ошибку в журнале панели
    (запись resolve с тем же действием), неуспешная - пишет ошибку, как раньше."""
    sent: list[dict] = []

    async def post(item: dict) -> int:
        sent.append(item)
        return 200

    sender = panel_errors.install(post)
    verdicts = iter(["open", "blocked"])

    async def probe(ip, port):
        return next(verdicts) if ip == egress.METADATA[0] else "unknown"

    monkeypatch.setattr(egress, "probe", probe)
    monkeypatch.setattr(egress, "default_gateway", lambda *_a: "172.18.0.1")
    task = asyncio.create_task(egress.watch(interval=0.01))
    try:
        for _ in range(100):
            await asyncio.sleep(0.01)
            await sender.flush()
            if len(sent) >= 2:
                break
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        panel_errors.uninstall()
    assert sent[0]["action"] == egress.ACTION and "egress firewall is not active" in sent[0]["message"]
    assert sent[1] == {"resolve": True, "action": egress.ACTION}


async def test_runner_posts_resolve_to_its_own_route():
    calls: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.url.path, json.loads(request.content or b"{}")))
        return httpx.Response(200, json={"resolved": 1})

    api = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t")
    runner_post = main.panel_error_post(api, "scan-1")
    assert await runner_post({"resolve": True, "action": egress.ACTION}) == 200
    assert await runner_post({"action": "x", "message": "boom", "detail": ""}) == 200
    assert calls == [("/internal/panel-error/resolve", {"runner": "scan-1", "action": egress.ACTION}),
                     ("/internal/panel-error", {"action": "x", "message": "boom", "detail": "", "runner": "scan-1"})]
