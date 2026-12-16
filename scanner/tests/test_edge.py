"""Пограничные устройства и почта (edge.py): признаки главной без запросов, подтверждение пробой с базовым ответом,
только GET и лимит запросов, версия только из явной строки, технологии с CPE, вход в управление, Exchange вне
поддержки, порты Winbox, дубли nuclei panels и ошибочные версии шаблонов nuclei."""

import pytest

from kaskan_scanner import edge
from kaskan_scanner.guard import Guard

GUARD = Guard(["192.0.2.10"])
HOST = "vpn.example.invalid"
LOC = f"https://{HOST}:443"
HTML = {"content-type": "text/html; charset=utf-8"}
FGT_ROOT = ('<html><script type="text/javascript">if (window!=top) top.location=window.location;'
            'top.location="/remote/login";</script></html>')
FGT_LOGIN = ('<html><head><title></title><script src="/remote/fgt_lang?lang=en"></script>'
             '<script src="/sslvpn/js/login.js?q=0a1b"></script></head><body>'
             '<form action="/remote/logincheck" method="post"></form></body></html>')
FGT_ADMIN = ('<!DOCTYPE html><html class="main-app"><head><title></title></head><body>'
             '<f-icon class="ftnt-fortinet-grid icon-xl"></f-icon></body></html>')
ASA_LOGON = ('<html><head><link rel="stylesheet" href="/+CSCOU+/portal.css"><title>SSL VPN Service</title></head>'
             '<body><form action="/+webvpn+/index.html" method="post"></form></body></html>')
ASA_AUTH = ('<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request" '
            'aggregate-auth-version="2"><version who="sg">{v}</version><auth id="main"></auth></config-auth>')
OWA = ('<!DOCTYPE html><html><head><title>Outlook</title>'
       '<link rel="shortcut icon" href="/owa/auth/{b}/themes/resources/favicon.ico" type="image/x-icon">'
       '</head><body><form action="/owa/auth.owa" method="POST"></form></body></html>')
ROS = ('<html><head><title>RouterOS router configuration page</title></head><body>'
       '<h1>RouterOS v6.42</h1><a href="/webfig/">Webfig</a></body></html>')
NOT_FOUND = (404, HTML, "<html><body><h1>404 Not Found</h1></body></html>")


class Site:
    """Ответы по путям (и заголовкам запроса); не описанный путь - 404, страница шаблона с кодом 200 или SPA."""

    def __init__(self, files: dict, spa: bool = False, soft404: bool = False, error: int = 0):
        self.files, self.spa, self.soft404, self.error = files, spa, soft404, error
        self.calls: list[tuple[str, str, dict]] = []

    async def request(self, guard, ip, port, method, path, host, tls, server_name=None, extra=None, limit=0):
        self.calls.append((method, path, dict(extra or {})))
        key = (path, "aggregate") if (extra or {}).get("X-Aggregate-Auth") else path
        if key in self.files:
            return self.files[key]
        if self.error:
            return self.error, HTML, "<html>error</html>"
        if self.spa:
            return 200, HTML, '<html><head><script src="/assets/app.js"></script></head><body id="root"></body></html>'
        if self.soft404:
            return 200, HTML, f"<html><body>Page {path} was not found. FortiGate SonicWall Check Point</body></html>"
        return NOT_FOUND


async def run(monkeypatch, site: Site, hints: dict | None, **kw) -> edge.Result:
    monkeypatch.setattr(edge.fingerprint, "http_request", site.request)
    return await edge.scan(GUARD, "192.0.2.10", 443, HOST, True, HOST, LOC, hints, **kw)


def hints_of(headers: dict | None = None, page: str = "", cookies: list[str] = (), title: str = "",
             tls: dict | None = None) -> dict | None:
    return edge.detect(headers or {}, [{"name": c} for c in cookies], page, title, tls)


# ---------------------------------------------------------------- признаки главной
def test_detect_fortigate_vpn_and_plain_site():
    got = hints_of({"server": "xxxxxxxx-xxxxx"}, FGT_ROOT, tls={"subject": "FGT60FTK2009X0Y1", "issuer": "x"})
    fgt = got["products"]["fortios"]
    assert fgt["score"] >= 4 and not fgt["admin"]
    assert {"Server: xxxxxxxx-xxxxx", "redirect to /remote/login", "Fortinet certificate"} <= set(fgt["signs"])
    assert hints_of({"server": "nginx/1.24.0", "content-type": "text/html"},
                    "<html><title>Shop</title><a href='/login'>Login</a> remote work</html>", ["PHPSESSID"]) is None
    # статья о продукте - не продукт: слабые признаки, нужна проба
    weak = hints_of({}, "<p>We sell SonicWall and Check Point Software Technologies firewalls</p>")
    assert all(v["score"] < 2 for v in weak["products"].values())


def test_detect_versions_and_iis():
    ex = hints_of({"server": "Microsoft-IIS/10.0", "x-owa-version": "15.1.2507.39", "location": "/owa/"})
    assert ex["iis"] is True
    assert ex["products"]["exchange"]["version"] == "15.1.2507.39"
    assert ex["products"]["exchange"]["how"] == "X-OWA-Version"
    page = hints_of({}, OWA.format(b="15.2.1544"))
    assert page["products"]["exchange"]["version"] == "15.2.1544"
    ros = hints_of({}, ROS, title="RouterOS router configuration page")["products"]["mikrotik"]
    assert ros["version"] == "6.42" and ros["admin"]
    # хотспот MikroTik - портал для пользователей, не управление
    hs = hints_of({}, "<html>mikrotik hotspot > login</html>", title="mikrotik hotspot > login")["products"]
    assert not hs["mikrotik"]["admin"]
    assert hints_of({"server": "Microsoft-HTTPAPI/2.0"}) == {"iis": True}


# ---------------------------------------------------------------- пробы
async def test_fortigate_vpn_portal(monkeypatch):
    site = Site({"/remote/login": (200, HTML, FGT_LOGIN)})
    res = await run(monkeypatch, site, hints_of({"server": "xxxxxxxx-xxxxx"}, FGT_ROOT))
    assert [f.product for f in res.found] == ["fortios"]
    assert not res.found[0].admin and res.complete
    assert edge.tech(res) == [{"name": "Fortinet FortiGate (FortiOS)", "template": "edge.fortios",
                               "cpe": "fortinet:fortios", "part": "o"}]
    assert edge.findings(res) == []  # портал VPN наружу - штатно
    assert edge.inventory(res)[0]["product"] == "fortios"
    assert [c[1] for c in site.calls][1:] == ["/remote/login", "/login"]
    assert {c[0] for c in site.calls} == {"GET"}


async def test_fortigate_admin(monkeypatch):
    site = Site({"/login": (200, HTML, FGT_ADMIN)})
    res = await run(monkeypatch, site, hints_of({"location": "/login?redir=%2F"}, cookies=["APSCOOKIE_FGT123"]))
    got = edge.findings(res)
    assert [(f["rule_id"], f["severity"], f["location"]) for f in got] == [
        ("edge.admin.fortios", "high", f"{LOC}/login")]
    assert "GET /login (200)" in got[0]["evidence"] and "cookie APSCOOKIE_*" in got[0]["evidence"]


@pytest.mark.parametrize("kind", ["spa", "soft404"])
async def test_no_findings_on_catch_all(monkeypatch, kind):
    """Заглушка 200 на любой путь (SPA, своя 404 со словами продуктов): слабый признак не подтверждается."""
    site = Site({}, **{kind: True})
    hints = hints_of({"location": "/login?redir=%2F"}, "<p>SonicWall</p>")
    res = await run(monkeypatch, site, hints)
    assert res.found == [] and edge.findings(res) == []


async def test_cisco_asa_version_and_ftd(monkeypatch):
    site = Site({"/+CSCOE+/logon.html": (200, HTML, ASA_LOGON),
                 ("/", "aggregate"): (200, {"content-type": "text/xml"}, ASA_AUTH.format(v="9.16(4)57"))})
    res = await run(monkeypatch, site, hints_of({"location": "/+CSCOE+/logon.html"}, cookies=["webvpnlogin"]))
    assert res.found[0].version == "9.16.4.57"
    assert edge.tech(res)[0] == {"name": "Cisco ASA (AnyConnect, WebVPN)", "template": "edge.cisco_asa",
                                 "cpe": "cisco:adaptive_security_appliance_software", "part": "o",
                                 "version": "9.16.4.57"}
    sent = [c for c in site.calls if c[1] == "/" and c[2]]
    assert sent and sent[0][0] == "GET" and sent[0][2]["X-Aggregate-Auth"] == "1"
    assert edge.asa_version(ASA_AUTH.format(v="8.4(7.30)")) == "8.4.7.30"
    assert edge.asa_version(ASA_AUTH.format(v="9.8(4)")) == "9.8.4"
    # Firepower Threat Defense - своя нумерация: по CPE ASA это чужие CVE
    assert edge.asa_version(ASA_AUTH.format(v="7.2(5)")) == ""
    assert edge.asa_version("<version who=\"sg\">unknown</version>") == ""


async def test_exchange_on_iis_and_eol(monkeypatch):
    site = Site({"/owa/auth/logon.aspx": (200, HTML, OWA.format(b="15.1.2507")),
                 "/EWS/Exchange.asmx": (401, {"x-owa-version": "15.1.2507.39", "www-authenticate": "NTLM"}, "")})
    res = await run(monkeypatch, site, hints_of({"server": "Microsoft-IIS/10.0"}))
    ex = next(f for f in res.found if f.product == "exchange")
    assert ex.version == "15.1.2507.39" and ex.how == "X-OWA-Version"
    rules = {f["rule_id"]: f for f in edge.findings(res)}
    assert set(rules) == {"edge.eol.exchange"}
    assert rules["edge.eol.exchange"]["title"] == "Exchange Server 2016 is out of support"
    assert rules["edge.eol.exchange"]["location"] == f"{LOC}/owa/"
    assert {"cpe": "microsoft:exchange_server", "version": "15.1.2507.39"}.items() <= edge.tech(res)[0].items()
    # Exchange SE - в поддержке
    se = Site({"/owa/auth/logon.aspx": (200, {"x-owa-version": "15.2.2562.17", **HTML}, OWA.format(b="15.2.2562"))})
    res = await run(monkeypatch, se, hints_of({"server": "Microsoft-IIS/10.0"}))
    assert res.found[0].version == "15.2.2562.17" and edge.findings(res) == []
    assert all(c[1] != "/EWS/Exchange.asmx" for c in se.calls)  # точная версия уже есть
    assert edge.exchange_line("15.2.1748.10") == ("Exchange Server 2019", True)
    assert edge.exchange_line("15.0.1497") == ("Exchange Server 2013", True)
    assert edge.exchange_line("14.3.123.4") == ("Exchange Server 2010", True)
    assert edge.exchange_line("15.2") == ("", False)


async def test_plain_iis_site_errors_and_budget(monkeypatch):
    """Обычный сайт на IIS: две пробы наугад (OWA, RD Web Access), 5xx на них - не сбой прохода."""
    site = Site({}, error=500)
    res = await run(monkeypatch, site, hints_of({"server": "Microsoft-IIS/10.0"}))
    assert res.found == [] and res.requests == 3
    assert res.complete is False  # базовый запрос с 500: сервер не дал ответа для сравнения
    site = Site({})
    res = await run(monkeypatch, site, hints_of({"server": "Microsoft-IIS/10.0"}))
    assert res.found == [] and res.complete and [c[1] for c in site.calls][1:] == ["/owa/auth/logon.aspx", "/RDWeb/"]
    # много заподозренных продуктов: не больше MAX_REQUESTS, проход неполный
    many = hints_of({"location": "/login?redir=%2F", "server": "Microsoft-IIS/10.0"},
                    "<p>SonicWall Check Point Software Technologies usergate</p>", ["NSC_abc"])
    site = Site({})
    res = await run(monkeypatch, site, many)
    assert res.requests <= edge.MAX_REQUESTS and len(site.calls) == res.requests
    assert {c[0] for c in site.calls} == {"GET"}
    # время вышло: проход неполный, находок нет
    res = await run(monkeypatch, Site({}), hints_of({"server": "xxxxxxxx-xxxxx"}), budget_s=0)
    assert res.complete is False and res.requests == 0


async def test_routeros_admin_and_inventory_escaping(monkeypatch):
    site = Site({})
    hints = hints_of({}, ROS, title="RouterOS router configuration page")
    res = await run(monkeypatch, site, hints)
    got = edge.findings(res)
    assert [(f["rule_id"], f["location"]) for f in got] == [("edge.admin.mikrotik", f"{LOC}/")]
    assert "MikroTik RouterOS 6.42" in got[0]["evidence"]
    assert edge.tech(res)[0]["version"] == "6.42"
    # подсказки из результата: неизвестный продукт пропускается, управляющие символы вычищаются
    bad = {"products": {"mikrotik": {"score": 2, "signs": ["a\x00b\nc"], "version": "1.2", "admin": False},
                        "unknown": {"score": 5}}}
    res = await run(monkeypatch, Site({}), bad)
    inv = edge.inventory(res)
    assert [x["product"] for x in inv] == ["mikrotik"] and inv[0]["signs"] == ["ab c"]


async def test_no_hints_no_requests(monkeypatch):
    site = Site({})
    res = await run(monkeypatch, site, None)
    assert res.requests == 0 and site.calls == [] and res.complete


# ---------------------------------------------------------------- порты, дубли nuclei, версии nuclei
def test_winbox_ports():
    silent = [{"port": 8291, "service": ""}, {"port": 8728, "service": "", "http": {"error": "ConnectionResetError"}},
              {"port": 22, "banner": "SSH-2.0-OpenSSH_9.6"}]
    got = edge.winbox_findings("192.0.2.10", silent, True)
    assert [(f["rule_id"], f["severity"], f["location"]) for f in got] == [("edge.winbox", "medium", "192.0.2.10:8291")]
    assert "8728 (API) is silent too" in got[0]["evidence"] and "not used" in got[0]["evidence"]
    assert edge.winbox_findings("192.0.2.10", silent, False) == []
    assert edge.winbox_findings("192.0.2.10", silent[:1], True) == []  # один 8291 - мало
    web = [{"port": 8291}, {"port": 80, "edge": [{"product": "mikrotik"}], "http": {"status": 200}}]
    confirmed = edge.winbox_findings("192.0.2.10", web, True)[0]  # RouterOS подтвержден веб-портом - high
    assert "RouterOS answers on port 80" in confirmed["evidence"] and confirmed["severity"] == "high"
    talking = [{"port": 8291, "http": {"status": 200}, "scheme": "http"}, {"port": 8728}]
    assert edge.winbox_findings("192.0.2.10", talking, True) == []


def test_drop_panel_dups_and_nuclei_versions():
    def f(rule, loc):
        return {"rule_id": rule, "location": loc}

    found = [f("edge.admin.fortios", f"{LOC}/login"),
             f("panel.fortios-management-panel", "https://192.0.2.10:443/login?redir=/ng"),
             f("panel.fortios-management-panel", "https://192.0.2.10:8443/login?redir=/ng"),
             f("panel.esxi-system", "https://192.0.2.10:443/")]
    edge.drop_panel_dups(found, HOST)
    assert [x["location"] for x in found] == [f"{LOC}/login", "https://192.0.2.10:8443/login?redir=/ng",
                                              "https://192.0.2.10:443/"]
    tech = {("192.0.2.10", 443): [{"template": "zimbra-web-login", "cpe": "synacor:zimbra_collaboration_suite",
                                   "version": "230127090404"},
                                  {"template": "mikrotik-routeros", "cpe": "mikrotik:routeros", "version": "6.42"}]}
    edge.fix_nuclei_tech(tech)
    assert [x.get("version") for x in tech[("192.0.2.10", 443)]] == [None, "6.42"]


async def test_external_hints_without_requests(monkeypatch):
    """inspect_port: признаки устройства - по уже полученной главной и сертификату, без запросов."""
    from kaskan_scanner import external

    calls: list[str] = []

    async def no_get(*a, **kw):
        calls.append(a[3])
        return 404, {}, ""

    async def probe(guard, ip, port, tls, host, keep_body=False):
        return {"status": 200, "headers": {"server": "xxxxxxxx-xxxxx"}, "title": "", "body": FGT_ROOT,
                "all_headers": {"server": "xxxxxxxx-xxxxx", "content-type": "text/html"}, "cookies": [],
                "tls": {"subject": "FGT60FTK2009X0Y1", "issuer": "FGT60FTK2009X0Y1"}}

    async def nothing(*a, **kw):
        return None

    async def no_checks(*a, **kw):
        return []

    async def resp404(*a, **kw):
        return 404, {}, ""

    async def error_probes(*a, **kw):
        return [], [], [], ""

    monkeypatch.setattr(external.discovery, "http_probe", probe)
    monkeypatch.setattr(external.fingerprint, "http_get", no_get)
    monkeypatch.setattr(external.fingerprint, "http_request", resp404)
    monkeypatch.setattr(external.fingerprint, "tls_alpn", nothing)
    monkeypatch.setattr(external.fingerprint, "error_probes", error_probes)
    monkeypatch.setattr(external.checks, "service_checks", no_checks)
    item, _ = await external.inspect_port(GUARD, "192.0.2.10", 443, HOST, None, None)
    assert item["edge"]["products"]["fortios"]["score"] >= 4
    assert calls == []
    assert {8291, 8728, 8729, 10443, 7071} <= external.INFRA_PORTS
