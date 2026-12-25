"""Пограничные устройства и почтовые серверы, видимые из интернета (внешний скан, источник edge).

Шлюзы VPN, межсетевые экраны, почта и порталы удаленного доступа дают больше всего эксплуатируемых CVE, а nuclei
находит их плохо: шаблоны панелей и технологий ждут конкретный путь, у многих нет CPE или версии. Здесь продукт
узнается по тому, что уже получено, и по нескольким стоковым путям; результат - запись технологии порта (tech) с CPE
из словаря NVD (по ней бэкенд сопоставляет CVE через Grype), инвентарь порта (edge) и свои находки.

Признаки без запросов (detect) - на каждом веб-порту, по ответу на GET / (discovery.http_probe: заголовки, имена
cookie, тело, заголовок страницы) и сертификату (CN субъекта и выдавшего): Server, редирект главной, cookie
устройства, характерные пути в странице. Вес признака 2 - продукт узнан, 1 - заподозрен (нужна проба). Сервер IIS
(Microsoft-IIS, Microsoft-HTTPAPI) - повод проверить Outlook Web App и RD Web Access.

Пробы (scan) - только GET через fingerprint.http_request (белый список методов), без параметров, без входа, только
для заподозренных продуктов, не больше MAX_REQUESTS запросов и BUDGET секунд на порт:
- базовый запрос к заведомо несуществующему пути: ответ, похожий на него (soft-404, SPA), и признак, который есть
  и в нем, находкой не считаются; запрошенный путь из ответа вырезается (страница 404 часто его повторяет);
- стоковый путь продукта (портал VPN, вход в управление) с проверкой содержимого;
- версия - только из явной строки: X-OWA-Version или путь статики /owa/auth/<сборка>/ у Exchange, ответ
  Cisco ASA клиенту AnyConnect (GET / с заголовками X-Aggregate-Auth, <version who="sg">), заголовок страницы
  RouterOS. Без надежного источника продукт идет без версии: CVE по нему не сопоставляются, но он виден.

Exchange: NVD описывает версии Exchange по накопительным обновлениям (2019 cumulative_update_14), а исправления
выходят и внутри CU (SU); Grype на таком описании дает ложные совпадения. Поэтому сборка идет в tech как есть
(сопоставлений нет), а находка edge.eol.exchange - если ветка вне поддержки (все, кроме Exchange SE).

Находки: edge.admin.<продукт> - интерфейс управления устройством открыт в интернет (портал VPN, почта и RD Web
Access для пользователей - штатно, находки нет), edge.eol.exchange, edge.winbox - порты управления MikroTik
(Winbox 8291 и API) по раскладке открытых портов, без обмена по протоколу Winbox.

Тела ответов в результат не попадают, строки из ответов чистятся и обрезаются.
"""

import asyncio
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from kaskan_scanner import fingerprint
from kaskan_scanner.findings import make
from kaskan_scanner.guard import Guard, bracket
from kaskan_scanner.text import clean

SOURCE = "edge"
READ = 64 * 1024
BUDGET = 30.0  # секунд на все запросы порта
MAX_REQUESTS = 10  # базовый, по 2-3 пробы на продукт (не больше MAX_PRODUCTS) и версия
MAX_PRODUCTS = 3  # заподозренных продуктов на порт
MAX_PAGE = 256 * 1024


@dataclass(frozen=True)
class Product:
    name: str
    cpe: str = ""  # vendor:product в словаре NVD; "" - в NVD нет (продукт только в инвентаре порта)
    part: str = "a"  # a - приложение, o - ОС или прошивка
    kind: str = "vpn"  # для чего порт пользователям: vpn, mail, remote, virt, router


PRODUCTS: dict[str, Product] = {
    "fortios": Product("Fortinet FortiGate (FortiOS)", "fortinet:fortios", "o"),
    "panos": Product("Palo Alto Networks PAN-OS (GlobalProtect)", "paloaltonetworks:pan-os", "o"),
    "cisco_asa": Product("Cisco ASA (AnyConnect, WebVPN)", "cisco:adaptive_security_appliance_software", "o"),
    "citrix": Product("Citrix NetScaler Gateway", "citrix:netscaler_gateway"),
    "ivanti": Product("Ivanti Connect Secure (Pulse Secure)", "ivanti:connect_secure"),
    "sonicwall": Product("SonicWall SonicOS", "sonicwall:sonicos", "o"),
    "checkpoint": Product("Check Point Quantum Security Gateway", "checkpoint:quantum_security_gateway_firmware", "o"),
    "usergate": Product("UserGate NGFW"),
    "mikrotik": Product("MikroTik RouterOS", "mikrotik:routeros", "o", "router"),
    "exchange": Product("Microsoft Exchange Server", "microsoft:exchange_server", "a", "mail"),
    "zimbra": Product("Zimbra Collaboration", "synacor:zimbra_collaboration_suite", "a", "mail"),
    "rdweb": Product("Microsoft Remote Desktop Web Access", "", "a", "remote"),
    "esxi": Product("VMware ESXi", "vmware:esxi", "o", "virt"),
    "vcenter": Product("VMware vCenter Server", "vmware:vcenter_server", "a", "virt"),
    "horizon": Product("VMware Horizon", "vmware:horizon", "a", "remote"),
}


# ---------------------------------------------------------------- признаки без запросов
@dataclass(frozen=True)
class Sign:
    product: str
    where: str  # body, title, server, location, cookie (имена построчно), cert (CN субъекта и выдавшего), header
    pattern: re.Pattern
    weight: int  # 2 - продукт узнан, 1 - заподозрен
    label: str
    admin: bool = False  # признак интерфейса управления


def _s(product: str, where: str, pattern: str, weight: int, label: str, admin: bool = False, flags: int = re.I) -> Sign:
    return Sign(product, where, re.compile(pattern, flags | re.M), weight, label, admin)


_PATH = r"(?:^(?:https?://[^/\s]+)?)"  # начало Location: путь или адрес того же вида
SIGNS: tuple[Sign, ...] = (
    # FortiGate: стоковая главная SSL VPN - скрипт с переходом на /remote/login; Server заменен иксами
    _s("fortios", "server", r"^xxxxxxxx-xxxxx$", 2, "Server: xxxxxxxx-xxxxx"),
    _s("fortios", "body", r"""top\.location\s*=\s*["']/remote/login""", 2, "redirect to /remote/login"),
    _s("fortios", "location", _PATH + r"/remote/login", 1, "redirect to /remote/login"),
    _s("fortios", "body", r"/remote/fgt_lang|\bfgt_lang\b", 2, "SSL VPN login page (fgt_lang)"),
    _s("fortios", "cookie", r"^SVPN(?:NETWORK)?COOKIE$", 2, "cookie SVPNCOOKIE"),
    _s("fortios", "cookie", r"^APSCOOKIE_", 2, "cookie APSCOOKIE_*", True),
    _s("fortios", "body", r"ftnt-fortinet-grid", 2, "FortiOS management page", True),
    _s("fortios", "location", _PATH + r"/login\?redir=", 1, "redirect to /login?redir=", True),
    _s("fortios", "cert", r"\bforti(?:gate|net)\b|\bFG(?:T|VM|\d{2,3}[A-Z])[0-9A-Z]{7,}\b", 1, "Fortinet certificate"),
    # Palo Alto: портал GlobalProtect и вход в управление PAN-OS
    _s("panos", "location", r"/global-protect/(?:login\.esp|portal/)", 2, "redirect to /global-protect/"),
    _s("panos", "body", r"global-protect/(?:login\.esp|portal/)|<title>\s*globalprotect portal", 2,
       "GlobalProtect portal"),
    _s("panos", "location", _PATH + r"/php/login\.php", 1, "redirect to /php/login.php", True),
    _s("panos", "body", r"pan_form_content", 2, "PAN-OS management login (PAN_FORM_CONTENT)", True),
    # Cisco ASA: WebVPN (/+CSCOE+/), cookie webvpn, страница ASDM
    _s("cisco_asa", "location", r"/\+CSCOE\+/", 2, "redirect to /+CSCOE+/"),
    _s("cisco_asa", "body", r"/\+CSCO[EU]\+/", 2, "WebVPN paths /+CSCOE+/"),
    _s("cisco_asa", "cookie", r"^webvpn(?:context|login|lang|_as)?$", 2, "cookie webvpn"),
    _s("cisco_asa", "body", r"<title>\s*cisco asdm|/admin/public/asdm\.jnlp", 2, "Cisco ASDM page", True),
    # Citrix NetScaler Gateway: /vpn/index.html, /logon/LogonPoint/, служебные cookie шлюза
    _s("citrix", "location", r"/vpn/index\.html|/logon/logonpoint/", 2, "redirect to the gateway login"),
    _s("citrix", "body", r"_ctxstxt_|/vpn/resources/|/logon/logonpoint/", 2, "NetScaler Gateway login page"),
    _s("citrix", "title", r"citrix gateway|netscaler gateway|netscaler aaa", 2, "gateway page title"),
    _s("citrix", "cookie", r"^NSC_(?:TMAA|TMAS|AAAC|EPAC|DLGE|TEMP)$", 2, "cookie NSC_TMAS"),
    _s("citrix", "cookie", r"^NSC_", 1, "cookie NSC_*"),
    _s("citrix", "header", r"^via: .*\bns-cache\b", 1, "Via: NS-CACHE"),
    # Ivanti Connect Secure (Pulse Secure): /dana-na/, cookie DS*
    _s("ivanti", "location", r"/dana-na/auth/url_admin/", 2, "redirect to the admin sign-in", True),
    _s("ivanti", "location", r"/dana-na/", 2, "redirect to /dana-na/"),
    _s("ivanti", "body", r"/dana-na/|/dana-cached/", 2, "/dana-na/ paths"),
    _s("ivanti", "cookie", r"^DS(?:ID|SignInURL|LastAccess|FirstAccess|BrowserID)$", 2, "cookie DSID"),
    # SonicWall SonicOS: Server, вход в управление (auth.html, sonicui), сертификат по умолчанию
    _s("sonicwall", "server", r"sonicwall", 2, "Server: SonicWALL"),
    _s("sonicwall", "title", r"sonicwall\s*-\s*authentication|sonicwall network security login|sonicwall administrator",
       2, "SonicWall login page", True),
    _s("sonicwall", "body", r"/sonicui/7/", 2, "SonicOS management (sonicui)", True),
    _s("sonicwall", "location", _PATH + r"/(?:auth\.html|sonicui/7/)", 1, "redirect to the SonicWall login", True),
    _s("sonicwall", "body", r"sonicwall", 1, "SonicWall in the page"),
    _s("sonicwall", "cert", r"sonicwall", 1, "SonicWall certificate"),
    # Check Point: Server CPWS, Mobile Access и SNX, портал Gaia
    _s("checkpoint", "server", r"^cpws\b", 2, "Server: CPWS"),
    _s("checkpoint", "location", r"/sslvpn/login/", 2, "redirect to /sslvpn/Login/"),
    _s("checkpoint", "body", r"ssl network extender|check point mobile", 2, "Check Point Mobile Access page"),
    _s("checkpoint", "body", r"check\s?point software technologies", 1, "Check Point in the page"),
    _s("checkpoint", "location", _PATH + r"/cgi-bin/home\.tcl", 1, "redirect to the Gaia portal", True),
    _s("checkpoint", "title", r"^\s*gaia\b", 1, "Gaia portal title", True),
    # UserGate: консоль управления (Entensys), сертификат
    _s("usergate", "body", r"entensys\.console|console-utm-webui", 2, "UserGate management console", True),
    _s("usergate", "body", r"\busergate\b", 1, "UserGate in the page"),
    _s("usergate", "cert", r"usergate|entensys", 1, "UserGate certificate"),
    # MikroTik RouterOS: WebFig (версия в заголовке страницы), прокси, хотспот
    _s("mikrotik", "body", r"<h1>\s*routeros\b", 2, "RouterOS WebFig page", True),
    _s("mikrotik", "title", r"routeros", 2, "RouterOS page title", True),
    _s("mikrotik", "body", r"""(?:src|href)\s*=\s*["']?/webfig/""", 2, "WebFig paths", True),
    _s("mikrotik", "server", r"mikrotik httpproxy", 2, "Server: Mikrotik HttpProxy"),
    _s("mikrotik", "body", r"mikrotik hotspot", 2, "MikroTik hotspot page"),
    # Microsoft Exchange: X-OWA-Version, редирект на /owa/, статика /owa/auth/<сборка>/, свои заголовки
    _s("exchange", "header", r"^x-owa-version: \d", 2, "X-OWA-Version"),
    _s("exchange", "header", r"^x-(?:feserver|beserver|calculatedbetarget):", 2, "Exchange proxy headers"),
    _s("exchange", "location", r"/owa(?:/|$|\?)", 1, "redirect to /owa/"),
    _s("exchange", "body", r"/owa/auth/", 2, "Outlook Web App paths"),
    # Zimbra: страница входа веб-клиента, cookie, консоль администратора
    _s("zimbra", "title", r"zimbra administration", 2, "Zimbra admin console", True),
    _s("zimbra", "title", r"zimbra", 2, "Zimbra page title"),
    _s("zimbra", "cookie", r"^ZM_(?:TEST|LOGIN_CSRF|AUTH_TOKEN|ADMIN_AUTH_TOKEN)$", 2, "cookie ZM_*"),
    _s("zimbra", "body", r"zimbramail|/zimbra/(?:css|js|public)/", 1, "Zimbra paths"),
    # RD Web Access и RD Gateway
    _s("rdweb", "location", r"/rdweb/", 2, "redirect to /RDWeb/"),
    _s("rdweb", "cookie", r"^TSWAFeatureCheckCookie$", 2, "cookie TSWAFeatureCheckCookie"),
    _s("rdweb", "body", r"rd web access|remote desktop web access|/rdweb/(?:pages|webclient)/", 2,
       "RD Web Access page"),
    # VMware: ESXi Host Client, vCenter, Horizon
    _s("esxi", "body", r"""ng-app=["']esxuiapp""", 2, "ESXi Host Client", True),
    _s("esxi", "title", r"vmware esxi", 2, "VMware ESXi page title", True),
    _s("vcenter", "body", r"vmware vsphere.{0,4000}vcenter|vcenter.{0,4000}vmware vsphere", 2,
       "vCenter welcome page", True, re.I | re.S),
    _s("vcenter", "title", r"vmware vcenter|vsphere (?:web )?client", 2, "vCenter page title", True),
    _s("horizon", "title", r"vmware horizon", 2, "VMware Horizon page title"),
    _s("horizon", "location", r"/portal/webclient/", 2, "redirect to the Horizon web client"),
)
_IIS = re.compile(r"microsoft-iis|microsoft-httpapi", re.I)
_OWA_PATH = re.compile(r"/owa/(?:auth/)?((?:8|14|15)\.\d{1,2}\.\d{1,4}(?:\.\d{1,4})?)/", re.I)
_OWA_HEADER = re.compile(r"^\s*((?:8|14|15)\.\d{1,2}\.\d{1,4}(?:\.\d{1,4})?)\b")
_ROS_VERSION = re.compile(r"<h1>\s*RouterOS\s+v?(\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)\s*</h1>", re.I)
_ASA_VERSION = re.compile(r"""<version\s+who\s*=\s*["']sg["']\s*>\s*(\d{1,2})\.(\d{1,2})\((\d{1,3})(?:\.(\d{1,4}))?\)"""
                          r"""(\d{1,4})?\s*</version>""", re.I)


@dataclass
class Seen:
    """Что известно о продукте на порту."""
    score: int = 0
    admin: bool = False
    signs: list[str] = field(default_factory=list)
    version: str = ""
    how: str = ""  # откуда версия
    admin_path: str = ""


def exchange_version(value: str, header: bool = False) -> str:
    m = (_OWA_HEADER.match(value) if header else _OWA_PATH.search(value)) if value else None
    return m.group(1) if m else ""


def asa_version(body: str) -> str:
    """Версия Cisco ASA в виде NVD: 9.16(4)57 -> 9.16.4.57. Только ветки 8 и 9: Firepower Threat Defense
    отвечает тем же протоколом, но у него своя нумерация (6.x, 7.x), и по CPE ASA она дала бы чужие CVE."""
    m = _ASA_VERSION.search(body[:READ])
    if not m or m.group(1) not in ("8", "9"):
        return ""
    return ".".join(g for g in m.groups() if g)


def detect(headers: dict[str, str], cookies: list[dict], page: str, title: str = "",
           tls: dict | None = None) -> dict | None:
    """Пограничные устройства по ответу на GET / (заголовки - все, в нижнем регистре; cookies - имена из
    discovery.parse_cookie; tls - CN субъекта и выдавшего). None - ничего. {"products": {продукт: {score, admin,
    signs, version, how}}, "iis": True} - iis: сервер IIS, стоит проверить OWA и RD Web Access."""
    tls = tls or {}
    fields = {
        "body": page[:MAX_PAGE],
        "title": title or "",
        "server": headers.get("server", ""),
        "location": headers.get("location", ""),
        "cookie": "\n".join(str(c.get("name", "")) for c in cookies or [] if isinstance(c, dict)),
        "cert": f"{tls.get('subject') or ''}\n{tls.get('issuer') or ''}",
        "header": "\n".join(f"{k}: {v}" for k, v in headers.items()),
    }
    seen: dict[str, Seen] = {}
    for sign in SIGNS:
        if not fields[sign.where] or not sign.pattern.search(fields[sign.where]):
            continue
        s = seen.setdefault(sign.product, Seen())
        if sign.label not in s.signs:
            s.score += sign.weight
            s.signs.append(sign.label)
        s.admin = s.admin or sign.admin
    if (s := seen.get("exchange")) is not None:
        if version := exchange_version(headers.get("x-owa-version", ""), header=True):
            s.version, s.how = version, "X-OWA-Version"
        elif version := exchange_version(fields["body"]):
            s.version, s.how = version, "path /owa/auth/<build>/"
    if (s := seen.get("mikrotik")) is not None and (m := _ROS_VERSION.search(fields["body"])):
        s.version, s.how = m.group(1), "RouterOS page heading"
    out: dict = {}
    if seen:
        out["products"] = {k: {"score": v.score, "admin": v.admin, "signs": v.signs[:6], "version": v.version,
                               "how": v.how} for k, v in seen.items()}
    if _IIS.search(fields["server"]):
        out["iis"] = True
    return out or None


# ---------------------------------------------------------------- пробы
@dataclass(frozen=True)
class Probe:
    product: str
    path: str
    pattern: re.Pattern  # по ответу: статус, заголовки и тело в нижнем регистре без запрошенного пути
    role: str = "user"  # user - портал для пользователей, admin - вход в управление, version - версия
    status: tuple[int, ...] = (200,)
    headers: tuple[tuple[str, str], ...] = ()


def _p(product: str, path: str, pattern: str, role: str = "user", status: tuple[int, ...] = (200,),
       headers: tuple[tuple[str, str], ...] = ()) -> Probe:
    return Probe(product, path, re.compile(pattern, re.I | re.S | re.M), role, status, headers)


PROBES: dict[str, tuple[Probe, ...]] = {
    "fortios": (_p("fortios", "/remote/login", r"fgt_lang|/remote/logincheck|launchforticlient"),
                _p("fortios", "/login", r"ftnt-fortinet-grid|<f-icon\b|fortigate", "admin")),
    "panos": (_p("panos", "/global-protect/login.esp", r"globalprotect|global-protect/portal"),
              _p("panos", "/php/login.php", r"pan_form_content|palo alto networks", "admin")),
    "cisco_asa": (_p("cisco_asa", "/+CSCOE+/logon.html", r"/\+csco[eu]\+/|webvpn"),
                  # так подключается клиент AnyConnect: ответ config-auth с версией шлюза, без входа
                  _p("cisco_asa", "/", r"""<version\s+who\s*=\s*["']sg["']""", "version",
                     headers=(("X-Aggregate-Auth", "1"), ("X-Transcend-Version", "1"))),
                  _p("cisco_asa", "/admin/public/index.html", r"cisco asdm|asdm\.jnlp|startup\.jnlp", "admin")),
    "citrix": (_p("citrix", "/vpn/index.html", r"/vpn/resources/|_ctxstxt_|citrix gateway|netscaler gateway"),
               _p("citrix", "/logon/LogonPoint/index.html", r"_ctxstxt_|citrix|netscaler")),
    "ivanti": (_p("ivanti", "/dana-na/auth/url_default/welcome.cgi",
                  r"/dana-na/auth/url_default/login\.cgi|/dana-na/(?:css|imgs)/|/dana-cached/"),
               _p("ivanti", "/dana-na/auth/url_admin/welcome.cgi", r"/dana-na/auth/url_admin/login\.cgi", "admin")),
    "sonicwall": (_p("sonicwall", "/auth.html", r"sonicwall", "admin"),
                  _p("sonicwall", "/sonicui/7/login/", r"sonicwall", "admin")),
    "checkpoint": (_p("checkpoint", "/sslvpn/Login/Login", r"check\s?point|ssl network extender|mobile access"),),
    "usergate": (_p("usergate", "/static/console-utm-webui/js/preinit.js", r"entensys\.console", "admin"),),
    "mikrotik": (_p("mikrotik", "/webfig/", r"routeros|mikrotik", "admin"),),
    "exchange": (_p("exchange", "/owa/auth/logon.aspx", r"/owa/auth/\d|x-owa-version|outlook web app"),
                 _p("exchange", "/EWS/Exchange.asmx", r"^x-owa-version: \d", "version", (401, 200, 302, 403))),
    "zimbra": (_p("zimbra", "/js/zimbraMail/share/model/ZmSettings.js", r"zmsetting\.t_config"),
               _p("zimbra", "/zimbraAdmin/", r"zimbra administration", "admin")),
    "rdweb": (_p("rdweb", "/RDWeb/", r"pages/[a-z]{2}-[a-z]{2}/(?:default|login)\.aspx|tswafeaturecheckcookie|"
                 r"rd web access|remote desktop web", "user", (200, 301, 302)),),
    "esxi": (_p("esxi", "/ui/", r"""ng-app=["']esxuiapp|vmware host client""", "admin"),),
    "vcenter": (),
    "horizon": (_p("horizon", "/portal/info.jsp", r'"clientversion"\s*:'),),
}


@dataclass
class Resp:
    status: int | None
    headers: dict[str, str]
    body: str
    text: str  # статус, заголовки и тело в нижнем регистре без запрошенного пути


def _resp(path: str, status: int | None, headers: dict[str, str], body: str) -> Resp:
    text = "\n".join([str(status), *(f"{k}: {v}" for k, v in headers.items()), body[:READ]]).lower()
    if len(path) > 1:
        text = text.replace(path.lower(), " ")
    return Resp(status, headers, body, text)


def _same(r: Resp, base: Resp | None) -> bool:
    """Ответ такой же, как на несуществующий путь (SPA, заглушка 200 на любой адрес)."""
    if base is None or r.status != base.status:
        return False
    a, b = r.body.strip(), base.body.strip()
    return a == b or (len(a) > 200 and abs(len(a) - len(b)) < max(64, len(b) // 20) and a[:200] == b[:200])


def judge(probe: Probe, r: Resp, base: Resp | None) -> bool:
    """Проба подтвердила продукт: ожидаемый статус, признак в ответе, ответ не похож на базовый и признака нет
    в базовом ответе."""
    if r.status not in probe.status or _same(r, base):
        return False
    if not probe.pattern.search(r.text):
        return False
    return base is None or not probe.pattern.search(base.text)


@dataclass
class Found:
    product: str
    signs: list[str]
    admin: bool = False
    admin_path: str = ""
    version: str = ""
    how: str = ""


@dataclass
class Result:
    """Что нашли на одном веб-порту."""
    found: list[Found] = field(default_factory=list)
    requests: int = 0
    complete: bool = True
    web_loc: str = ""


async def scan(guard: Guard, ip: str, port: int, host_header: str, tls: bool, server_name: str | None,
               web_loc: str, hints: dict | None, *, budget_s: float = BUDGET) -> Result:
    """Подтверждение заподозренных продуктов, вход в управление и версия. hints - detect() главной."""
    res = Result(web_loc=web_loc)
    hints = hints or {}
    seen: dict[str, Seen] = {}
    for key, v in (hints.get("products") or {}).items():
        if key in PRODUCTS and isinstance(v, dict):
            seen[key] = Seen(int(v.get("score") or 0), bool(v.get("admin")), list(v.get("signs") or []),
                             str(v.get("version") or ""), str(v.get("how") or ""))
    order = sorted(seen, key=lambda k: -seen[k].score)[:MAX_PRODUCTS]
    speculative = [k for k in ("exchange", "rdweb") if hints.get("iis") and k not in order]
    if not order and not speculative:
        return res
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_s

    async def get(probe: Probe, lenient: bool = False) -> Resp | None:
        left = deadline - loop.time()
        if left <= 0 or res.requests >= MAX_REQUESTS:
            res.complete = False
            return None
        res.requests += 1
        try:
            status, headers, body = await asyncio.wait_for(fingerprint.http_request(
                guard, ip, port, "GET", probe.path, host_header, tls, server_name, dict(probe.headers), limit=READ),
                left)
        except TimeoutError:
            res.complete = False
            return None
        if status is None or (status >= 500 and not lenient):
            res.complete = False  # сбой или ошибка сервера: продукт на этом пути не определить
        return _resp(probe.path, status, headers, body)

    base = await get(_p("", f"/kaskan-{secrets.token_hex(6)}/", r"$^"))
    if base is None:
        return res
    for key in order + speculative:
        s = seen.setdefault(key, Seen())
        for probe in PROBES.get(key, ()):
            confirmed = s.score >= 2
            if probe.role == "version" and (not confirmed or len(s.version.split(".")) >= 4):
                continue  # версия - только у подтвержденного продукта и если точной еще нет
            r = await get(probe, key in speculative)
            if r is None:
                break
            if not judge(probe, r, None if probe.role == "version" else base):
                continue
            if probe.role == "version":
                version = asa_version(r.body) if key == "cisco_asa" else exchange_version(
                    r.headers.get("x-owa-version", ""), header=True)
                if version:
                    s.version, s.how = version, ("AnyConnect config-auth <version who=\"sg\">" if key == "cisco_asa"
                                                 else "X-OWA-Version")
                continue
            label = f"GET {probe.path} ({r.status})"
            if label not in s.signs:
                s.signs.append(label)
            s.score = max(s.score, 2)
            if probe.role == "admin":
                s.admin, s.admin_path = True, probe.path
            elif key == "exchange" and (version := exchange_version(r.headers.get("x-owa-version", ""), True)
                                        or exchange_version(r.body)):
                if len(version.split(".")) > len(s.version.split(".")) or not s.version:
                    s.version, s.how = version, "Outlook Web App login page"
        if res.requests >= MAX_REQUESTS:
            break
    for key, s in seen.items():
        if s.score >= 2:
            res.found.append(Found(key, s.signs[:6], s.admin, s.admin_path, s.version, s.how))
    return res


# ---------------------------------------------------------------- результат: инвентарь, технологии, находки
def inventory(res: Result) -> list[dict]:
    return [{"product": f.product, "name": PRODUCTS[f.product].name, "version": clean(f.version, 40),
             "admin": f.admin, "signs": [clean(x, 120) for x in f.signs[:4]]} for f in res.found]


def tech(res: Result) -> list[dict]:
    """Записи технологий порта (как tools.parse_tech): {name, template, cpe, part, version}; продукт без CPE
    в NVD в технологии не идет (он только в инвентаре)."""
    out = []
    for f in res.found:
        p = PRODUCTS[f.product]
        if not p.cpe:
            continue
        item = {"name": p.name, "template": f"edge.{f.product}", "cpe": p.cpe, "part": p.part}
        if f.version:
            item["version"] = clean(f.version, 40)
        out.append(item)
    return out


def exchange_line(build: str) -> tuple[str, bool]:
    """(ветка Exchange, вне поддержки) по сборке: 15.2.2562 и новее - Exchange SE, остальное - вне поддержки
    (2016 и 2019 - с 14.10.2025, платные ESU для них закончились 14.04.2026)."""
    parts = [int(x) for x in build.split(".")[:3] if x.isdigit()]
    if len(parts) < 3:
        return "", False
    major, minor, number = parts
    if major == 15 and minor == 2:
        return ("Exchange Server SE", False) if number >= 2562 else ("Exchange Server 2019", True)
    names = {(15, 1): "Exchange Server 2016", (15, 0): "Exchange Server 2013", (14,): "Exchange Server 2010",
             (8,): "Exchange Server 2007"}
    name = names.get((major, minor)) or names.get((major,)) or ""
    return name, bool(name)


# правило, название, уровень, описание, как исправить
RULES: dict[str, tuple[str, str, str, str]] = {
    "admin": (
        "Management interface of {name} is reachable from the internet", "high",
        "The login to the device management interface (web GUI or the vendor management tool) opens from the "
        "internet. Firewalls, VPN gateways and virtualization hosts get the most exploited vulnerabilities, and many "
        "of them are in the management interface and work before login; the login page is also a target for "
        "password guessing.",
        "Allow management only from the admin network or over VPN (trusted hosts on the device, a separate "
        "management interface), turn it off on the external interface, and keep the firmware up to date."),
    "eol": (
        "{name} is out of support", "high",
        "Microsoft no longer releases security updates for this Exchange version, and Exchange servers on the "
        "internet are attacked massively (ProxyLogon, ProxyShell, ProxyNotShell): new flaws in the old version stay "
        "open.",
        "Move the mailboxes to Exchange Server SE (or Exchange Online) and decommission the old server; until then "
        "publish OWA and ECP only over VPN or a reverse proxy with pre-authentication."),
    "winbox": (
        "MikroTik management ports are reachable from the internet", "high",
        "The Winbox port (8291) and the RouterOS API of the router accept connections from the internet: they give "
        "full control of the router, and old RouterOS versions read the user database without login "
        "(CVE-2018-14847). The scanner does not speak the Winbox protocol: the finding is based on the open ports.",
        "Allow Winbox and API only from the admin network (/ip service set winbox address=..., api disabled=yes), "
        "drop them on the WAN in /ip firewall filter and update RouterOS."),
}


def findings(res: Result) -> list[dict]:
    out = []
    for f in res.found:
        p = PRODUCTS[f.product]
        ver = f" {f.version}" if f.version else ""
        if f.admin:
            title, severity, description, remediation = RULES["admin"]
            path = f.admin_path or "/"
            out.append(make(SOURCE, f"edge.admin.{f.product}", title.format(name=p.name), severity,
                            res.web_loc + path,
                            evidence=f"{p.name}{ver}: " + "; ".join(f.signs[:4]),
                            description=description, remediation=remediation))
        if f.product == "exchange" and f.version:
            line, eol = exchange_line(f.version)
            if eol:
                title, severity, description, remediation = RULES["eol"]
                out.append(make(SOURCE, "edge.eol.exchange", title.format(name=line), severity, res.web_loc + "/owa/",
                                evidence=f"build {f.version} ({f.how}) - {line}; supported is only Exchange Server SE "
                                         "(build 15.2.2562 and newer)",
                                description=description, remediation=remediation,
                                references=["https://learn.microsoft.com/exchange/new-features/build-numbers-and-"
                                            "release-dates"]))
    return out


# ---------------------------------------------------------------- порты MikroTik
WINBOX_PORTS = {8291: "Winbox", 8728: "API", 8729: "API-SSL"}


def _silent(item: dict) -> bool:
    """Порт открыт, но не ответил как известная служба: нет приветствия, продукта и ответа HTTP."""
    http = item.get("http") or {}
    return (not item.get("svc") and not item.get("banner") and http.get("status") is None
            and not item.get("alpn") and item.get("scheme") != "https")


def winbox_findings(ip: str, items: list[dict], public: bool) -> list[dict]:
    """Winbox (8291) молчит, как сервер Winbox до запроса клиента, и есть второй признак MikroTik: молчащий API 8728,
    открытый 8729 или RouterOS на веб-порту того же адреса. Протокол Winbox не используется."""
    if not public:
        return []
    by_port = {i.get("port"): i for i in items}
    winbox = by_port.get(8291)
    if winbox is None or not _silent(winbox):
        return []
    more = []
    if 8728 in by_port and _silent(by_port[8728]):
        more.append("8728 (API) is silent too")
    if 8729 in by_port:
        more.append("8729 (API-SSL) is open")
    web = [i["port"] for i in items if any(e.get("product") == "mikrotik" for e in i.get("edge") or []
                                           if isinstance(e, dict))]
    if web:
        more.append(f"RouterOS answers on port {web[0]}")
    if not more:
        return []
    title, severity, description, remediation = RULES["winbox"]
    if not web:
        severity = "medium"  # только раскладка портов, RouterOS не подтвержден ответом веб-порта
    return [make(SOURCE, "edge.winbox", title, severity, f"{bracket(ip)}:8291",
                 evidence="port 8291 (Winbox) accepts connections and is silent; " + "; ".join(more)
                          + "; the Winbox protocol was not used",
                 description=description, remediation=remediation)]


# ---------------------------------------------------------------- nuclei: дубли и не-версии
# шаблоны nuclei panels, которые находят тот же вход в управление: при находке edge.admin.* на том же адресе
# и порту вторая задача не нужна
ADMIN_PANELS = {
    "fortios": ("fortios-management-panel",), "panos": ("panos-management-panel",),
    "sonicwall": ("sonicwall-management-panel", "sonic-wall-login"), "usergate": ("usergate-ngfw-admin-panel",),
    "mikrotik": ("mikrotik-routeros",), "zimbra": ("zimbra-web-client",), "esxi": ("esxi-system",),
}
# шаблоны, которые извлекают не номер версии: метку сборки статики Zimbra (v=230127090404) и внутренний номер
# Pulse Secure (9.1.11.13127 вместо 9.1R11.4 в NVD) - версия из них дала бы чужие CVE
NO_VERSION_TEMPLATES = ("zimbra-web-login", "zimbra-web-client", "pulse-secure-version")


def _origin(url: str) -> tuple[str, str, int]:
    try:
        u = urlsplit(url)
        return u.scheme, (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return "", "", 0


def drop_panel_dups(found: list[dict], hostname: str | None = None) -> None:
    """Убирает находки nuclei panels о том же входе в управление, что уже нашла edge.admin.*. Nuclei ходит по
    адресам IP, а место находки edge - имя сайта: при имени сайта совпадают схема и порт."""
    admin = [(f["rule_id"].removeprefix("edge.admin."), _origin(f["location"])) for f in found
             if f["rule_id"].startswith("edge.admin.")]
    if not admin:
        return
    name = (hostname or "").lower()

    def dup(f: dict) -> bool:
        if not f["rule_id"].startswith("panel."):
            return False
        tid = f["rule_id"].removeprefix("panel.")
        scheme, host, port = _origin(f["location"])
        return any(tid in ADMIN_PANELS.get(product, ()) and (s, p) == (scheme, port)
                   and (h == host or (name and h == name)) for product, (s, h, p) in admin)

    found[:] = [f for f in found if not dup(f)]


def fix_nuclei_tech(tech_by_port: dict[tuple[str, int], list[dict]]) -> None:
    for items in tech_by_port.values():
        for x in items:
            if x.get("template") in NO_VERSION_TEMPLATES:
                x.pop("version", None)
