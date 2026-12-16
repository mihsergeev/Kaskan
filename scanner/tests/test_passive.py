"""Пассивные проверки этапа A: заголовки, cookie, CORS, TRACE, SPF, CAA, DNSSEC, открытые панели."""

import asyncio
import json

import dns.resolver
import pytest

from kaskan_scanner import checks, discovery, external, fingerprint, mail, tools
from kaskan_scanner.guard import Guard

GUARD = Guard(["127.0.0.1"], allow_loopback=True)
LOC = "https://www.example.invalid:443"


def rules(found: list[dict]) -> dict[str, dict]:
    return {f["rule_id"]: f for f in found}


# ---------------------------------------------------------------- cookie
def test_parse_http_keeps_cookie_flags_without_values():
    raw = (b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=SECRETVALUE123; Path=/; HttpOnly\r\n"
           b"Set-Cookie: lang=en; Secure; SameSite=Lax\r\nContent-Type: text/html\r\n\r\n<title>x</title>")
    out = discovery.parse_http(raw)
    assert out["cookies"] == [
        {"name": "sid", "secure": False, "httponly": True, "samesite": ""},
        {"name": "lang", "secure": True, "httponly": False, "samesite": "lax"},
    ]
    assert "set-cookie" not in out["headers"]
    assert "SECRETVALUE123" not in json.dumps(out)


def test_parse_http_limits_cookies():
    raw = b"HTTP/1.1 200 OK\r\n" + b"".join(b"Set-Cookie: c%d=1\r\n" % n for n in range(50)) + b"\r\n"
    assert len(discovery.parse_http(raw)["cookies"]) == discovery.MAX_COOKIES


def test_cookie_flags_on_https():
    found = checks.cookie_checks(LOC, [
        {"name": "PHPSESSID", "secure": False, "httponly": False, "samesite": ""},
        {"name": "lang", "secure": False, "httponly": False, "samesite": ""},
        {"name": "csrftoken", "secure": True, "httponly": False, "samesite": "lax"},
        {"name": "ok", "secure": True, "httponly": True, "samesite": "strict"},
    ], tls=True)
    assert len(found) == 1
    f = found[0]
    assert (f["rule_id"], f["severity"], f["source"]) == ("http.cookie_flags", "medium", "http")
    assert f["evidence"] == "PHPSESSID: no Secure, no HttpOnly; lang: no Secure"


def test_cookie_flags_plain_http_needs_only_httponly():
    # на HTTP Secure не требуем; не-сессионная cookie без HttpOnly - норма
    assert checks.cookie_checks("http://www.example.invalid:80", [
        {"name": "lang", "secure": False, "httponly": False, "samesite": ""}], tls=False) == []
    found = checks.cookie_checks("http://www.example.invalid:80", [
        {"name": "session", "secure": False, "httponly": False, "samesite": ""}], tls=False)
    assert found[0]["evidence"] == "session: no HttpOnly" and found[0]["severity"] == "medium"
    found = checks.cookie_checks("http://www.example.invalid:80", [
        {"name": "pref", "secure": False, "httponly": True, "samesite": "none"}], tls=False)
    assert found[0]["evidence"] == "pref: SameSite=None without Secure" and found[0]["severity"] == "low"


# ---------------------------------------------------------------- заголовки, CORS, TRACE
def test_http_checks_new_headers():
    http = {"status": 200, "title": "", "headers": {"content-type": "text/html",
                                                    "strict-transport-security": "max-age=1",
                                                    "x-frame-options": "DENY",
                                                    "content-security-policy": "default-src 'self'"}}
    got = rules(checks.http_checks(LOC, http, tls=True))
    assert set(got) == {"http.nosniff_missing", "http.referrer_policy_missing"}
    http["headers"] |= {"x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}
    assert checks.http_checks(LOC, http, tls=True) == []


def test_http_checks_skip_non_page_answers():
    # редирект и не-HTML: ни nosniff, ни Referrer-Policy
    assert checks.http_checks(LOC, {"status": 301, "headers": {"location": "/x"}}, tls=False) == []
    got = rules(checks.http_checks(LOC, {"status": 200, "headers": {"content-type": "application/json"}},
                                   tls=False))
    assert set(got) == {"http.nosniff_missing"}


def test_cors_reflect():
    origin = checks.CORS_PROBE_ORIGIN
    f = checks.cors_checks(LOC, {"acao": origin, "acac": "true"})[0]
    assert (f["rule_id"], f["severity"]) == ("http.cors_reflect", "high")
    assert f["evidence"] == f"Access-Control-Allow-Origin: {origin}; Access-Control-Allow-Credentials: true"
    assert checks.cors_checks(LOC, {"acao": origin})[0]["severity"] == "low"
    # звездочка и фиксированный список - не отражение
    assert checks.cors_checks(LOC, {"acao": "*", "acac": "true"}) == []
    assert checks.cors_checks(LOC, {"acao": "https://app.example.invalid"}) == []
    assert checks.cors_checks(LOC, {}) == []


def test_trace_finding():
    http = {"status": 200, "headers": {"content-type": "text/plain", "x-content-type-options": "nosniff"},
            "trace": 200}
    f = rules(checks.http_checks(LOC, http, tls=False))["http.trace_enabled"]
    assert (f["severity"], f["evidence"]) == ("low", "TRACE / -> 200")


def test_unsafe_methods_are_refused():
    for method in ("PUT", "POST", "DELETE", "PATCH", "put"):
        with pytest.raises(ValueError):
            asyncio.run(fingerprint.http_request(GUARD, "127.0.0.1", 1, method, "/", "x", False))


async def _serve(handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def _server(reflect: bool, echo_trace: bool, seen: list[bytes]):
    async def handler(reader, writer):
        head = await reader.read(4096)
        seen.append(head)
        lines = head.decode("latin-1").split("\r\n")
        origin = next((ln.split(": ", 1)[1] for ln in lines if ln.lower().startswith("origin: ")), "")
        extra = ""
        if reflect and origin:
            extra = f"Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"
        if head.startswith(b"TRACE ") and echo_trace:
            body = head
            ctype = "message/http"
        else:
            body = b"<html><title>app</title></html>"
            ctype = "text/html"
        writer.write(f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {len(body)}\r\n"
                     "Connection: close\r\n\r\n".encode() + body)
        await writer.drain()
        writer.close()
    return handler


async def test_web_probes_find_cors_and_trace():
    seen: list[bytes] = []
    server, port = await _serve(_server(reflect=True, echo_trace=True, seen=seen))
    async with server:
        http: dict = {}
        await external.web_probes(GUARD, "127.0.0.1", port, "www.example.invalid", False, None, http)
    assert http["cors"] == {"acao": checks.CORS_PROBE_ORIGIN, "acac": "true"} and http["trace"] == 200
    # только безопасные методы
    assert [h.split(b" ", 1)[0] for h in seen] == [b"GET", b"TRACE"]


async def test_web_probes_quiet_server():
    # SPA отвечает 200 на любой метод страницей приложения: это не эхо TRACE
    seen: list[bytes] = []
    server, port = await _serve(_server(reflect=False, echo_trace=False, seen=seen))
    async with server:
        http: dict = {}
        await external.web_probes(GUARD, "127.0.0.1", port, "www.example.invalid", False, None, http)
    assert http == {}


# ---------------------------------------------------------------- DNS
def test_spf_permissive():
    reject = mail.Dmarc(record="v=DMARC1; p=reject")
    cases = {
        '"v=spf1 include:_spf.example.invalid +all"': "medium",
        '"v=spf1 a mx all"': "medium",
        '"v=spf1 ip4:192.0.2.1 ?all"': "low",
        '"v=spf1 ip4:192.0.2.1 ~all"': None,
        '"v=spf1 ip4:192.0.2.1 -all"': None,
        '"v=spf1 ip4:192.0.2.1 " "+all"': "medium",  # длинная запись из двух строк
    }
    for txt, severity in cases.items():
        got = rules(mail.base_checks("example.invalid", checks.spf_records([txt]), reject))
        if severity is None:
            assert "dns.spf_permissive" not in got, txt
        else:
            assert got["dns.spf_permissive"]["severity"] == severity, txt
            assert got["dns.spf_permissive"]["evidence"].startswith("v=spf1"), txt
    assert checks.spf_all("v=spf1 include:allowed.example.invalid -all") == "-"
    assert checks.spf_all("v=spf1 mx") == ""


def test_dns_checks():
    dns_a = {"A": ["192.0.2.10"]}
    got = rules(checks.dns_checks("www.example.invalid", dns_a, False, "example.invalid", False))
    assert got["dns.caa_missing"]["location"] == "www.example.invalid"
    assert got["dns.dnssec_missing"]["location"] == "example.invalid"
    assert all(f["source"] == "dns" and f["severity"] == "low" for f in got.values())
    # DNS не ответил - вывода нет; есть CAA и DS - нет находок; нет адреса - не проверяем
    assert checks.dns_checks("www.example.invalid", dns_a, None, "example.invalid", None) == []
    assert checks.dns_checks("www.example.invalid", dns_a, True, "example.invalid", True) == []
    assert checks.dns_checks("www.example.invalid", {"MX": ["x"]}, False, "example.invalid", False) == []


class FakeResolver:
    def __init__(self, answers: dict[tuple[str, str], object]):
        self.answers = answers
        self.asked: list[tuple[str, str]] = []

    async def resolve(self, name, rtype):
        self.asked.append((str(name), rtype))
        got = self.answers.get((str(name), rtype), dns.resolver.NoAnswer())
        if isinstance(got, Exception):
            raise got
        return got


async def test_caa_walks_up_to_parent(monkeypatch):
    fake = FakeResolver({("example.invalid", "CAA"): ["0 issue \"ca.example.invalid\""],
                         ("www.example.invalid", "CAA"): dns.resolver.NoAnswer()})
    monkeypatch.setattr(discovery, "_resolver", lambda: fake)
    assert await discovery.caa_present("www.example.invalid") is True
    assert fake.asked == [("www.example.invalid", "CAA"), ("example.invalid", "CAA")]
    # ни у имени, ни у родителей; верхний уровень не спрашиваем
    fake = FakeResolver({})
    monkeypatch.setattr(discovery, "_resolver", lambda: fake)
    assert await discovery.caa_present("a.b.example.invalid") is False
    assert [n for n, _ in fake.asked] == ["a.b.example.invalid", "b.example.invalid", "example.invalid"]
    # сбой DNS - не знаем
    fake = FakeResolver({("www.example.invalid", "CAA"): dns.resolver.LifetimeTimeout()})
    monkeypatch.setattr(discovery, "_resolver", lambda: fake)
    assert await discovery.caa_present("www.example.invalid") is None


async def test_dnssec_by_ds(monkeypatch):
    monkeypatch.setattr(discovery, "_resolver", lambda: FakeResolver({("example.invalid", "DS"): ["1 2 3 abc"]}))
    assert await discovery.dnssec_signed("example.invalid") is True
    monkeypatch.setattr(discovery, "_resolver", lambda: FakeResolver({}))
    assert await discovery.dnssec_signed("example.invalid") is False
    monkeypatch.setattr(discovery, "_resolver",
                        lambda: FakeResolver({("example.invalid", "DS"): dns.resolver.NoNameservers()}))
    assert await discovery.dnssec_signed("example.invalid") is None
    assert await discovery.dnssec_signed("") is None


# ---------------------------------------------------------------- открытые панели (nuclei info)
def test_nuclei_panels_args(tmp_path):
    args = tools.nuclei_panels_args(tmp_path / "t", tmp_path / "o", "www.example.invalid", tmp_path)
    assert args[args.index("-severity") + 1] == "info"
    templates = [args[n + 1] for n, a in enumerate(args) if a == "-t"]
    assert templates == [str(tmp_path / "http" / "exposed-panels")]
    assert args[args.index("-etags") + 1] == tools.NUCLEI_EXCLUDED_TAGS
    assert "Host: www.example.invalid" in args and "-ni" in args


def test_parse_panels():
    line = json.dumps({"template-id": "grafana-detect", "info": {"name": "Grafana Login Panel",
                                                                 "severity": "info"},
                       "matched-at": "https://192.0.2.10:3000/login", "extracted-results": ["9.1.0"]})
    other = json.dumps({"template-id": "jenkins-login", "info": {"name": "Jenkins Login"},
                        "host": "https://192.0.2.10:8080"})
    found = tools.parse_panels([line, line, other, "garbage"])
    assert len(found) == 2
    f = found[0]
    assert (f["rule_id"], f["source"], f["severity"]) == ("panel.grafana-detect", "nuclei_panels", "low")
    assert f["location"] == "https://192.0.2.10:3000/login"
    assert f["evidence"] == "Grafana Login Panel; 9.1.0"
    assert found[1]["evidence"] == "Jenkins Login"
    # не версия - маской
    token = json.dumps({"template-id": "x-panel", "info": {"name": "X"}, "host": "https://192.0.2.10",
                        "extracted-results": ["abcdefSECRET123"]})
    assert "SECRET" not in tools.parse_panels([token])[0]["evidence"]


async def test_nuclei_panels_empty_targets(tmp_path):
    assert await tools.nuclei_panels([], tmp_path, None, 10) == []
