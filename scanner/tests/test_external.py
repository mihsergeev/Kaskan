import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from kaskan_scanner import checks, ct, discovery, external, tools
from kaskan_scanner.findings import make, mask
from kaskan_scanner.guard import Guard

# ---------------------------------------------------------------- образцы реального вывода (синтетические адреса)
NUCLEI_LINE = json.dumps({
    "template-id": "git-config",
    "info": {"name": "Git Configuration - Detect", "severity": "medium",
             "description": "Git configuration was detected.",
             "reference": ["https://example.invalid/ref", "javascript:alert(1)"],
             "classification": {"cve-id": None, "cvss-score": 5.3}},
    "matched-at": "http://10.20.30.121:8080/.git/config",
    "extracted-results": ["PLAINVALUE0123456789"],
    "curl-command": "curl -X GET 'http://10.20.30.121:8080/.git/config'",
})
NUCLEI_INFO = json.dumps({"template-id": "tech-detect", "info": {"name": "Tech", "severity": "info"},
                          "matched-at": "http://10.20.30.121:8080"})

TESTSSL_ITEMS = [
    {"id": "engine_problem", "severity": "WARN", "finding": "No engine"},
    {"id": "SSLv3", "severity": "OK", "finding": "not offered"},
    {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
    {"id": "TLS1_1", "severity": "LOW", "finding": "offered (deprecated)"},
    {"id": "cipherlist_aNULL", "severity": "CRITICAL", "finding": "offered"},
    {"id": "cipher-tls1_xc014", "severity": "LOW", "finding": "TLSv1 xc014 ECDHE-RSA-AES256-SHA"},
    {"id": "cipher_order", "severity": "CRITICAL", "finding": "NOT a server cipher order configured"},
    {"id": "cert_chain_of_trust", "severity": "CRITICAL", "finding": "failed (self signed)."},
    {"id": "HSTS", "severity": "LOW", "finding": "not offered"},
    {"id": "BEAST_CBC_TLS1", "severity": "MEDIUM", "finding": "ECDHE-RSA-AES256-SHA", "cve": "CVE-2011-3389"},
    {"id": "LUCKY13", "severity": "LOW", "finding": "potentially vulnerable", "cve": "CVE-2013-0169"},
    {"id": "overall_grade", "severity": "CRITICAL", "finding": "T"},
]

SSH_AUDIT = {
    "banner": {"raw": "SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8", "software": "OpenSSH_10.2p1"},
    "cves": [{"name": "CVE-2023-48795", "cvssv2": 5.9, "description": "Terrapin"}],
    "recommendations": {
        "critical": {"del": {"kex": [{"name": "ecdh-sha2-nistp256", "notes": ""},
                                     {"name": "diffie-hellman-group1-sha1", "notes": ""}],
                             "enc": [{"name": "aes128-cbc", "notes": ""}],
                             "mac": [{"name": "hmac-sha1-etm@openssh.com", "notes": ""}]}},
        "warning": {"del": {"kex": [{"name": "curve25519-sha256", "notes": ""}]}},
    },
}


def test_mask_hides_secrets():
    assert mask("PLAINVALUE0123456789") == "PLAI… (20)"
    assert mask("abc") == "ab…"


def test_make_filters_references_and_cves():
    f = make("x", "r", "t", "HIGH", "loc", cves=["cve-2024-1234", "bogus"], references=["javascript:x", "https://a"])
    assert f["severity"] == "high" and f["cves"] == ["CVE-2024-1234"] and f["references"] == ["https://a"]
    assert make("x", "r", "t", "weird", "loc")["severity"] == "info"


def test_parse_nuclei():
    out = tools.parse_nuclei([NUCLEI_LINE, NUCLEI_INFO, "garbage"], "nuclei")
    assert len(out) == 1
    f = out[0]
    assert f["rule_id"] == "nuclei.git-config" and f["severity"] == "medium" and f["cvss"] == 5.3
    assert f["location"] == "http://10.20.30.121:8080/.git/config"
    assert "PLAINVALUE01" not in f["evidence"] and "PLAI…" in f["evidence"]
    assert f["references"] == ["https://example.invalid/ref"]
    assert "curl" not in json.dumps(f)


def test_nuclei_args_are_safe():
    args = tools.nuclei_args(Path("/t/targets"), Path("/t/out"), "http", "example.com")
    joined = " ".join(args)
    for flag in ("-ni", "-dr", "-duc", "-or"):
        assert flag in args
    assert "intrusive" in joined and "default-login" in joined and "dos" in joined
    # шаблоны, которые входят под учетной записью или пишут в базу цели, не запускаются (регрессия 08.12)
    assert "authenticated" in joined and "instrusive" in joined
    eid = args[args.index("-eid") + 1].split(",")
    assert {"chamilo-lms-sqli", "CVE-2021-29203", "CVE-2024-51483"} <= set(eid)
    excluded = [args[i + 1] for i, a in enumerate(args) if a == "-et"]
    assert any(e.endswith("/code") for e in excluded) and any(e.endswith("/http/default-logins") for e in excluded)
    assert args[args.index("-H") + 1] == "Host: example.com" and args[args.index("-sni") + 1] == "example.com"
    assert "-H" not in tools.nuclei_args(Path("/t"), Path("/o"), "http", None)


def test_parse_testssl_aggregates():
    out, grade = tools.parse_testssl(TESTSSL_ITEMS, "10.20.30.121:8443")
    ids = {f["rule_id"]: f for f in out}
    assert grade == "T"
    assert set(ids) == {"testssl.TLS1", "testssl.TLS1_1", "testssl.cipherlist_aNULL", "testssl.BEAST_CBC_TLS1",
                        "testssl.LUCKY13"}
    assert ids["testssl.cipherlist_aNULL"]["severity"] == "high"
    assert ids["testssl.TLS1"]["severity"] == "low"
    assert ids["testssl.BEAST_CBC_TLS1"]["cves"] == ["CVE-2011-3389"]


def test_testssl_keeps_good_grade(monkeypatch, tmp_path):
    """Регрессия 11.12: оценки A, A+, A- testssl.sh пишет с важностью OK, и --severity LOW отсекал их из JSON -
    у всех хороших серверов оценка TLS была пустой. Подделка ведет себя как testssl.sh: с --severity в файл
    попадают только строки не ниже LOW."""
    full = [
        {"id": "TLS1", "severity": "OK", "finding": "not offered"},
        {"id": "cipher-tls1_2_xc02f", "severity": "OK",
         "finding": "TLSv1.2 xc02f ECDHE-RSA-AES128-GCM-SHA256 ECDH 253 AESGCM 128"},
        {"id": "cipher-tls1_2_xc013", "severity": "LOW",
         "finding": "TLSv1.2 xc013 ECDHE-RSA-AES128-SHA ECDH 253 AES 128"},
        {"id": "LUCKY13", "severity": "LOW", "finding": "potentially vulnerable", "cve": "CVE-2013-0169"},
        {"id": "final_score", "severity": "INFO", "finding": "90"},
        {"id": "overall_grade", "severity": "OK", "finding": "A"},
    ]
    seen: list[list[str]] = []

    async def fake_run(argv, limit_s, cwd, env=None):
        seen.append(argv)
        keep = full
        if "--severity" in argv:
            keep = [i for i in full if i["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")]
        Path(argv[argv.index("--jsonfile") + 1]).write_text(json.dumps(keep))
        return 0, ""

    monkeypatch.setattr(tools, "run", fake_run)
    found, grade = asyncio.run(tools.testssl("192.0.2.10", 443, "www.example.invalid", tmp_path, 60))
    assert grade == "A"
    assert [f["rule_id"] for f in found] == ["testssl.LUCKY13"]
    assert found[0]["evidence"] == "potentially vulnerable; ciphers: ECDHE-RSA-AES128-SHA"
    argv = seen[0]
    assert "--severity" not in argv
    assert argv[-1] == "www.example.invalid:443" and argv[argv.index("--ip") + 1] == "192.0.2.10"


def test_parse_testssl_lists_weak_ciphers():
    """Находка о слабых шифрах несет список наборов, которые предлагает сервер (строки cipher-* и cipherorder_*)."""
    items = [
        {"id": "cipherorder_TLSv1_2", "severity": "INFO",
         "finding": "ECDHE-RSA-AES128-GCM-SHA256 ECDHE-RSA-AES128-SHA256 ECDHE-RSA-CHACHA20-POLY1305"},
        {"id": "cipher-tls1_2_xc013", "severity": "LOW",
         "finding": "TLSv1.2   xc013   ECDHE-RSA-AES128-SHA   ECDH 253   AES   128   "
                    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"},
        {"id": "cipher-tls1_2_x0a", "severity": "MEDIUM",
         "finding": "TLSv1.2   x0a   DES-CBC3-SHA   RSA   3DES   168   TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
        {"id": "cipher-tls1_3_x1301", "severity": "OK", "finding": "TLSv1.3 x1301 TLS_AES_128_GCM_SHA256"},
        {"id": "cipherlist_OBSOLETED", "severity": "LOW", "finding": "offered"},
        {"id": "SWEET32", "severity": "LOW", "finding": "VULNERABLE, uses 64 bit block ciphers",
         "cve": "CVE-2016-2183"},
        {"id": "LUCKY13", "severity": "LOW", "finding": "potentially vulnerable <script>", "cve": "CVE-2013-0169"},
    ]
    out, _ = tools.parse_testssl(items, "192.0.2.10:443")
    ev = {f["rule_id"]: f["evidence"] for f in out}
    assert ev["testssl.cipherlist_OBSOLETED"] == "offered; ciphers: ECDHE-RSA-AES128-SHA256, ECDHE-RSA-AES128-SHA"
    assert ev["testssl.SWEET32"].endswith("; ciphers: DES-CBC3-SHA")
    assert ev["testssl.LUCKY13"].startswith("potentially vulnerable <script>; ciphers: ECDHE-RSA-AES128-SHA256")
    assert [tools.cipher_kind(n) for n in ("ECDHE-RSA-AES256-GCM-SHA384", "AES256-SHA", "RC4-MD5", "EXP-RC4-MD5",
                                           "EDH-RSA-DES-CBC-SHA", "ECDHE-ECDSA-AES128-CCM8")] == \
        ["", "cbc", "rc4", "weak", "weak", ""]


def test_parse_ssh_audit():
    out, banner = tools.parse_ssh_audit(SSH_AUDIT, "10.20.30.120:22")
    by = {f["rule_id"]: f for f in out}
    assert banner.startswith("SSH-2.0-OpenSSH_10.2p1")
    assert by["ssh.CVE-2023-48795"]["severity"] == "medium" and by["ssh.CVE-2023-48795"]["cves"] == ["CVE-2023-48795"]
    assert by["ssh.weak_algorithms"]["severity"] == "medium"
    assert "diffie-hellman-group1-sha1" in by["ssh.weak_algorithms"]["evidence"]
    assert "aes128-cbc" in by["ssh.weak_algorithms"]["evidence"]
    assert by["ssh.algorithm_recommendations"]["severity"] == "low"
    assert "curve25519" not in json.dumps(out)  # предупреждения уровня warning не превращаются в находки


def test_http_checks():
    http = {"status": 200, "title": "Index of /", "headers": {"server": "nginx/1.18.0", "content-type": "text/html"}}
    ids = {f["rule_id"] for f in checks.http_checks("https://h:443", http, tls=True)}
    assert ids == {"http.hsts_missing", "http.clickjacking", "http.csp_missing", "http.version_disclosure.server",
                   "http.dir_listing", "http.nosniff_missing", "http.referrer_policy_missing"}
    good = {"status": 200, "title": "ok", "headers": {"server": "nginx", "content-type": "text/html",
            "strict-transport-security": "max-age=1", "content-security-policy": "frame-ancestors 'none'",
            "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}}
    assert checks.http_checks("https://h:443", good, tls=True) == []
    redirect = {"status": 301, "headers": {"location": "https://h/"}}
    assert checks.plain_http_check("http://h:80", redirect, True) == []
    assert checks.plain_http_check("http://h:80", {"status": 200, "headers": {}}, True)[0]["rule_id"] == \
        "http.no_https_redirect"


def test_clickjacking_not_judged_on_truncated_csp():
    """Длинная CSP обрезается до CSP_LIMIT (discovery.parse_http): frame-ancestors в хвосте не виден, и
    «нет защиты от встраивания» было бы ложной находкой (регрессия ревью)."""
    policy = "default-src 'self'; img-src " + "https://img.example.invalid " * 60 + "; frame-ancestors 'none'"
    raw = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: " + policy.encode()
           + b"\r\n\r\n<html></html>")
    http = discovery.parse_http(raw)
    assert http["csp_cut"] is True and "frame-ancestors" not in http["headers"]["content-security-policy"]
    ids = {f["rule_id"] for f in checks.http_checks("https://h:443", http, tls=True)}
    assert "http.clickjacking" not in ids
    # короткая CSP без frame-ancestors - находка по-прежнему есть
    short = discovery.parse_http(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                                 b"Content-Security-Policy: default-src 'self'\r\n\r\n<html></html>")
    assert "csp_cut" not in short
    assert "http.clickjacking" in {f["rule_id"] for f in checks.http_checks("https://h:443", short, tls=True)}
    # две политики, вместе длиннее предела, - тоже обрезано
    two = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'; img-src "
           + b"a " * 300 + b"\r\nContent-Security-Policy: frame-ancestors 'none'; " + b"b " * 300 + b"\r\n\r\n")
    assert discovery.parse_http(two)["csp_cut"] is True


def _csp(headers: dict, status: int = 200, **http) -> list[tuple[str, str]]:
    page = {"status": status, "title": "ok", "headers": {"content-type": "text/html; charset=utf-8", **headers}, **http}
    return [(f["rule_id"], f["evidence"]) for f in checks.http_checks("https://h:443", page, tls=True)
            if f["rule_id"].startswith("http.csp")]


def test_csp_report_only_is_its_own_finding():
    """Только Content-Security-Policy-Report-Only: браузер ничего не блокирует - своя находка, а не «CSP есть».
    Регрессия: раньше такой сайт не получал ни одной находки про CSP."""
    ro = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; report-uri /csp"
    found = _csp({"content-security-policy-report-only": ro})
    assert found == [("http.csp_report_only", f"Content-Security-Policy-Report-Only: {ro}; "
                                              "scripts: 'unsafe-inline' without nonce or hash")]
    f = next(x for x in checks.http_checks("https://h:443", {"status": 200, "headers": {
        "content-type": "text/html", "content-security-policy-report-only": ro}}, tls=True)
        if x["rule_id"] == "http.csp_report_only")
    assert f["severity"] == "low" and "Content-Security-Policy" in f["remediation"]
    # nonce или хэш: 'unsafe-inline' браузер игнорирует, пометки нет; script-src важнее default-src
    assert _csp({"content-security-policy-report-only": "script-src 'unsafe-inline' 'nonce-r4nd0m'"}) == [
        ("http.csp_report_only", "Content-Security-Policy-Report-Only: script-src 'unsafe-inline' 'nonce-r4nd0m'")]
    assert "without nonce" not in _csp({"content-security-policy-report-only":
                                        "default-src 'unsafe-inline'; script-src 'self'"})[0][1]
    # политика без директив скриптов: встроенные скрипты она не запрещает, но и 'unsafe-inline' в ней нет
    assert "without nonce" not in _csp({"content-security-policy-report-only": "frame-ancestors 'self'"})[0][1]


def test_csp_enforced_wins_and_no_noise():
    ro = {"content-security-policy-report-only": "default-src 'self'"}
    # есть действующая CSP (хоть с 'unsafe-inline'): Report-Only рядом - обычная практика, находок нет
    assert _csp({"content-security-policy": "default-src 'self' 'unsafe-inline'", **ro}) == []
    # CSP в <meta http-equiv> браузер применяет так же: ни csp_report_only, ни csp_missing
    assert _csp(ro, meta_csp="default-src 'self'") == []
    assert _csp({}, meta_csp="default-src 'self'") == []
    # редирект и страница ошибки скриптов страницы не исполняют - как и у csp_missing, находки нет
    assert _csp(ro, status=302) == [] and _csp(ro, status=404) == []
    # не HTML
    assert _csp({"content-type": "application/json", **ro}) == []
    # пустой заголовок Content-Security-Policy политикой не считается
    assert [r for r, _ in _csp({"content-security-policy": " ", **ro})] == ["http.csp_report_only"]


def test_csp_report_only_from_cdn_monitoring_is_not_site_policy():
    """Cloudflare Page Shield сам ставит Report-Only со script-src 'none' для мониторинга скриптов: это не политика
    сайта, такой сайт - без CSP (csp_missing), а не «Report-Only с запретом всех скриптов»."""
    cf = ("script-src 'none'; connect-src 'none'; "
          "report-uri https://csp-reporting.cloudflare.com/cdn-cgi/script_monitor/report?m=abc")
    assert [r for r, _ in _csp({"content-security-policy-report-only": cf})] == ["http.csp_missing"]
    assert [r for r, _ in _csp({"content-security-policy-report-only":
                                cf.replace("script_monitor", "script-monitor")})] == ["http.csp_missing"]
    # своя политика сайта рядом с политикой CDN (два заголовка склеены через «, »): находка про свою
    own = "default-src 'self' 'unsafe-inline'"
    assert _csp({"content-security-policy-report-only": f"{cf}, {own}"}) == [
        ("http.csp_report_only", f"Content-Security-Policy-Report-Only: {own}; "
                                 "scripts: 'unsafe-inline' without nonce or hash")]
    assert _csp({}) == [("http.csp_missing", "")]


def test_csp_several_report_only_policies_and_long_value():
    # две политики: встроенный скрипт проходит, только если его разрешают обе
    both = "script-src 'unsafe-inline', default-src 'self' 'unsafe-inline'"
    assert "without nonce" in _csp({"content-security-policy-report-only": both})[0][1]
    one_blocks = "script-src 'unsafe-inline', script-src 'self'"
    assert "without nonce" not in _csp({"content-security-policy-report-only": one_blocks})[0][1]
    # значение обрезано (discovery.CSP_LIMIT): script-src мог не поместиться - пометку не ставим
    cut = "default-src 'self' 'unsafe-inline'; img-src " + "https://img.example.invalid " * 40
    cut = cut[:checks.CSP_LIMIT]
    found = _csp({"content-security-policy-report-only": cut})
    assert found[0][0] == "http.csp_report_only" and "without nonce" not in found[0][1]
    assert len(found[0][1]) < 300


def test_csp_inline_scripts():
    assert checks.csp_inline_scripts("default-src 'self' 'UNSAFE-INLINE'") is True
    assert checks.csp_inline_scripts("script-src-elem 'self'; script-src 'unsafe-inline'") is False
    assert checks.csp_inline_scripts("script-src 'unsafe-inline' 'sha256-abc='") is False
    assert checks.csp_inline_scripts("img-src *; ;") is None
    # повтор директивы браузер игнорирует: действует первая
    assert checks.csp_inline_scripts("script-src 'self'; script-src 'unsafe-inline'") is False
    assert checks.csp_policies(" a , , b;") == ["a", "b;"]


def test_cert_checks():
    now = datetime(2026, 11, 22, tzinfo=UTC)
    base = {"subject": "a", "issuer": "a", "self_signed": True, "valid": False, "error": "self signed"}
    expired = checks.cert_checks("x", {**base, "not_after": (now - timedelta(days=1)).isoformat()}, True, now)
    assert {f["rule_id"] for f in expired} == {"tls.cert_expired", "tls.cert_invalid"}
    soon = checks.cert_checks("x", {**base, "not_after": (now + timedelta(days=5)).isoformat()}, False, now)
    assert {f["rule_id"] for f in soon} == {"tls.cert_expiring", "tls.cert_self_signed"}
    ok = {**base, "self_signed": False, "valid": True, "not_after": (now + timedelta(days=90)).isoformat()}
    assert checks.cert_checks("x", ok, True, now) == []


def test_exposure_only_for_public():
    assert checks.exposure_checks("10.20.30.1", [6379, 22]) == []
    out = checks.exposure_checks("8.8.8.8", [6379, 22, 5432])
    assert [f["rule_id"] for f in out] == ["exposure.public_port.6379", "exposure.public_port.5432"]


async def test_redis_noauth_detected_and_auth_respected(monkeypatch):
    async def handler(reader, writer):
        line = await reader.readline()
        writer.write(b"+PONG\r\n" if line.startswith(b"PING") else b"-ERR\r\n")
        await writer.drain()
        writer.close()

    async def handler_auth(reader, writer):
        await reader.readline()
        writer.write(b"-NOAUTH Authentication required.\r\n")
        await writer.drain()
        writer.close()

    guard = Guard(["127.0.0.1"], allow_loopback=True)
    for h, expect in ((handler, ["service.redis_noauth"]), (handler_auth, [])):
        server = await asyncio.start_server(h, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setattr(checks, "_exchange", _redirect(checks._exchange, 6379, port))
        async with server:
            out = await checks.service_checks(guard, "127.0.0.1", 6379)
        monkeypatch.undo()
        assert [f["rule_id"] for f in out] == expect


def _redirect(fn, from_port, to_port):
    async def wrapped(guard, ip, port, payload, limit=4096, tls=False):
        return await fn(guard, ip, to_port if port == from_port else port, payload, limit, tls)
    return wrapped


def test_port_list_adds_server_ports():
    host = {"kind": "host", "port": None}
    base = external.port_list(host, False)
    assert set(range(1, 1025)) | set(external.HOST_PORTS) | external.INFRA_PORTS <= set(base)
    # порты, на которых сервер слушает по данным коллектора, проверяются тоже; мусор отбрасывается
    ports = external.port_list({**host, "listen_ports": [2221, 48080, 443, 0, 70000, "22", True]}, False)
    assert set(ports) == set(base) | {2221, 48080} and ports == sorted(ports)
    big = external.port_list({**host, "listen_ports": list(range(40000, 41000))}, False)
    assert len(set(big) - set(base)) == external.MAX_LISTEN_PORTS
    # сайту и подсети порты сервера не нужны
    site = external.port_list({"kind": "site", "port": 443, "listen_ports": [2221]}, False)
    assert 2221 not in site


async def test_crtsh_keeps_only_subdomains(monkeypatch):
    """Регрессия: endswith без точки пропускал чужие имена из того же сертификата."""
    rows = [{"name_value": "example.invalid\n*.example.invalid\nwww.example.invalid"},
            {"name_value": "otherexample.invalid\nAPI.Example.Invalid\nexample.invalid.attacker.invalid"}]
    real = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "crt.sh"
        return httpx.Response(200, json=rows)

    monkeypatch.setattr(ct.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    got = await ct.fetch("example.invalid")
    assert ct.names(got, "example.invalid") == ["api.example.invalid", "example.invalid", "www.example.invalid"]


# ---------------------------------------------------------------- время этапов
def test_stage_of():
    assert external.stage_of("ports 3/120") == "ports"
    assert external.stage_of("testssl 192.0.2.1:443") == "testssl"
    assert external.stage_of("nuclei http") == "nuclei http"
    assert external.stage_of("web crawl") == "web crawl"
    assert external.stage_of("web storage") == "web storage"
    assert external.stage_of("dns axfr") == "dns axfr"
    assert external.stage_of("dns mail") == "dns mail"
    assert external.stage_of("dns") == "dns"
    assert external.stage_of("") == ""


def test_timed_sums_stages():
    """Повторы одного этапа (ports 1/2, ports 2/2, testssl на двух портах) складываются, «done» не считается,
    последний этап закрывает close (в том числе при ошибке скана)."""
    ticks = iter([0.0, 1.0, 4.0, 6.0, 16.0, 26.0, 30.0, 31.0, 40.0, 45.0])

    def clock() -> float:
        return next(ticks)

    sent: list[str] = []

    async def report(progress: int, message: str) -> None:
        sent.append(message)

    timings: dict[str, float] = {}
    wrapped, close = external.timed(report, timings, clock)  # 0.0

    async def go() -> None:
        for msg in ("dns", "ports 1/2", "ports 2/2", "testssl 192.0.2.1:443", "testssl 192.0.2.1:8443",
                    "nuclei http", "done"):
            await wrapped(50, msg)

    asyncio.run(go())  # dns 1.0, ports 4.0, testssl 6.0, nuclei 16.0, done 26.0 (ports 2/2, testssl #2 - без часов)
    close()  # 30.0 - после done ничего не добавляет
    assert sent[-1] == "done" and len(sent) == 7
    assert timings == {"dns": 3.0, "ports": 2.0, "testssl": 10.0, "nuclei http": 10.0}

    timings2: dict[str, float] = {}
    wrapped2, close2 = external.timed(report, timings2, clock)  # 31.0
    asyncio.run(wrapped2(5, "ports"))  # 40.0 - ошибка скана посреди портов
    close2()  # 45.0
    assert timings2 == {"ports": 5.0}


def test_drop_bitrix_panel_dups():
    """Админка Битрикса - одна задача: находка nuclei bitrix-login на том же сайте и порту убирается,
    на другом порту и без проверки Битрикса - остается."""
    def f(rule: str, loc: str) -> dict:
        return {"rule_id": rule, "location": loc}

    found = [f("bitrix.admin_exposed", "https://www.example.invalid:443/bitrix/admin/"),
             f("panel.bitrix-login", "https://www.example.invalid/bitrix/admin/index.php"),
             f("panel.bitrix-login", "https://www.example.invalid:8443/bitrix/admin/"),
             f("panel.grafana-login", "https://www.example.invalid/login")]
    external.drop_bitrix_panel_dups(found)
    assert [x["location"] for x in found if x["rule_id"].startswith("panel.")] == [
        "https://www.example.invalid:8443/bitrix/admin/", "https://www.example.invalid/login"]
    only_nuclei = [f("panel.bitrix-login", "https://www.example.invalid/bitrix/admin/")]
    external.drop_bitrix_panel_dups(only_nuclei)
    assert len(only_nuclei) == 1
