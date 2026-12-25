"""Допуск к активным проверкам: что панели можно трогать и почему.

Правила:
- Пассивный профиль не обращается к цели (только DNS и сторонние источники),
  поэтому разрешен для любого актива.
- Активный (стандартный и глубокий) профиль требует, чтобы каждый адрес цели был:
  * публичным - и объект одобрен администратором (scan_approved), либо владение
    подтверждено (TXT-запись или файл), либо адрес попадает в ручное правило;
  * частным (внутренние сети) - только если администратор разрешил объекту
    внутреннюю сеть (allow_internal, действует вместе с одобрением) или адрес
    попадает в ручное правило CIDR.
- Служебные адреса (loopback, link-local, multicast, 0.0.0.0/8, ...)
  запрещены всегда: через них панель можно навести на саму себя или на
  метаданные облака.
- Решение принимается по адресам, в которые цель резолвится прямо сейчас:
  одобренный домен, который вдруг указывает на 10.0.0.5, без allow_internal
  внутрь не пустит.
- Подтвержденное владение доказывает контроль над именем (TXT или файл на сайте), а не над
  адресом: имя может стоять на CDN или общем хостинге. Поэтому сервер по имени, которому
  доступ дает только подтверждение, проверяется лишь по веб-портам (Decision.web_only), как
  сайт; все порты - после одобрения администратора или по правилу области.
- Собственные адреса панели (адреса KASKAN_PANEL_URL и KASKAN_SCAN_EGRESS, app/scan_egress.py)
  сервер и подсеть не сканируют: со стороны сканера это сам его хост, фаервол выхода закрывает
  его адреса, и скан показал бы «все закрыто». Сайт и кластер по имени идут через свой
  виртуальный хост (общий балансировщик или CDN), их это не касается.
"""

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.targets import Parsed, normalize_hostname

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Самая большая подсеть для одной задачи на этом этапе (адресов).
MAX_NETWORK_ADDRESSES = 256
_ZERO_NET = ipaddress.ip_network("0.0.0.0/8")
# устаревшие site-local IPv6 (RFC 3879): ipaddress считает их глобальными, по смыслу это внутренняя сеть
_SITE_LOCAL6 = ipaddress.ip_network("fec0::/10")
# адреса метаданных облаков вне 169.254.0.0/16 (Alibaba 100.100.100.200, Oracle 192.0.0.192, AWS по IPv6
# fd00:ec2::254): с них берутся ключи и токены облака, это не цель скана
METADATA = frozenset(ipaddress.ip_address(a) for a in ("100.100.100.200", "192.0.0.192", "fd00:ec2::254"))
# IPv6 со встроенным IPv4: 6to4 (2002:a9fe:a9fe:: - это 169.254.169.254 через ретранслятор) и NAT64 (64:ff9b::/96)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def embedded_v4(ip: IPAddress) -> ipaddress.IPv4Address | None:
    """IPv4 внутри IPv6-адреса: ::ffff:a.b.c.d, 6to4, NAT64. Нет - None."""
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None
_FORBIDDEN_V4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "100.100.100.200/32", "192.0.0.192/32"))


def _v6_images(net: ipaddress.IPv4Network) -> list[ipaddress.IPv6Network]:
    """Та же IPv4-сеть внутри IPv6: 6to4 (2002:xxxx:xxxx::) и NAT64 (64:ff9b::xxxx:xxxx)."""
    v4 = int(net.network_address)
    return [ipaddress.IPv6Network(((0x2002 << 112) | (v4 << 80), 16 + net.prefixlen)),
            ipaddress.IPv6Network(((0x0064FF9B << 96) | v4, 96 + net.prefixlen))]


_FORBIDDEN_V6 = (*(ipaddress.ip_network(n) for n in ("::/128", "::1/128", "fe80::/10", "ff00::/8", "::ffff:0:0/96",
                                                     "fd00:ec2::254/128")),
                 *(img for net in _FORBIDDEN_V4 for img in _v6_images(net)))

# Публичные суффиксы, на которые правило области «имя и поддомены» не ставится: оно открыло бы
# чужие сайты (любой *.github.io, любой *.co.uk). Полного списка PSL в образе нет, а качать его
# по сети панель не будет: здесь распространенные многоуровневые суффиксы (одноуровневые зоны
# вроде com или ru отсекает разбор имени, нужно хотя бы две метки).
PUBLIC_SUFFIXES = frozenset({
    # страны: второй уровень
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "ac.uk", "gov.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "org.nz", "net.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "co.kr", "or.kr",
    "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn", "gov.cn", "com.hk", "com.tw", "com.sg",
    "com.tr", "com.mx", "com.ar", "co.in", "net.in", "org.in", "co.za", "co.il", "com.ua", "org.ua",
    "net.ua", "in.ua", "kiev.ua", "com.ru", "net.ru", "org.ru", "pp.ru", "msk.ru", "spb.ru", "com.kz",
    "org.kz", "net.kz", "gov.kz", "edu.kz", "com.by", "co.id", "com.my", "com.vn", "com.pl", "net.pl",
    "org.pl", "co.at", "or.at", "com.es", "com.pt", "com.gr", "co.it", "com.de",
    # общие хостинги и платформы: на поддоменах - чужие сайты
    "github.io", "gitlab.io", "githubusercontent.com", "herokuapp.com", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "appspot.com", "azurewebsites.net",
    "cloudapp.net", "blob.core.windows.net", "cloudfront.net", "s3.amazonaws.com", "amazonaws.com",
    "elasticbeanstalk.com", "onrender.com", "fly.dev", "railway.app", "glitch.me", "repl.co",
    "blogspot.com", "wordpress.com", "tilda.ws", "ucoz.ru", "narod.ru", "nethouse.ru", "wixsite.com",
    "myshopify.com", "ngrok.io", "ngrok-free.app", "duckdns.org", "no-ip.org", "dyndns.org",
    "readthedocs.io", "surge.sh", "bitbucket.io",
})


def ip_class(ip: IPAddress) -> str:
    """forbidden | private | public."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip_class(ip.ipv4_mapped)
    if ip in METADATA:
        return "forbidden"
    inner = embedded_v4(ip)  # 6to4 и NAT64: класс встроенного адреса, если он не публичный
    if inner is not None and (cls := ip_class(inner)) != "public":
        return cls
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return "forbidden"
    if ip.version == 4 and ip in _ZERO_NET:
        return "forbidden"
    if not ip.is_global or (ip.version == 6 and ip in _SITE_LOCAL6):
        return "private"
    return "public"


def network_class(net: IPNetwork) -> str:
    """Худший класс среди адресов подсети."""
    forbidden = _FORBIDDEN_V4 if net.version == 4 else _FORBIDDEN_V6
    if any(net.overlaps(f) for f in forbidden):
        return "forbidden"
    first, last = net[0], net[-1]
    if net.version == 6 and net.overlaps(_SITE_LOCAL6):
        return "private"
    if ip_class(first) == "public" and ip_class(last) == "public" and net.is_global:
        return "public"
    return "private"


@dataclass(frozen=True)
class Rules:
    networks: tuple[IPNetwork, ...] = ()
    domains: tuple[str, ...] = ()

    @classmethod
    def from_rows(cls, rows: Iterable) -> "Rules":
        nets, doms = [], []
        for r in rows:
            if r.kind == "cidr":
                nets.append(ipaddress.ip_network(r.value, strict=False))
            elif r.kind == "domain":
                doms.append(r.value)
        return cls(tuple(nets), tuple(doms))

    def covers_ip(self, ip: IPAddress) -> bool:
        return any(ip.version == n.version and ip in n for n in self.networks)

    def covers_network(self, net: IPNetwork) -> bool:
        return any(net.version == n.version and net.subnet_of(n) for n in self.networks)

    def covers_host(self, host: str) -> bool:
        return any(host == d or host.endswith("." + d) for d in self.domains)


@dataclass
class Decision:
    allowed: bool
    reason: str = "ok"
    ips: list[str] = field(default_factory=list)
    # только веб-порты: сервер по имени, доступ к которому дает лишь подтвержденное владение
    web_only: bool = False


def is_public_suffix(host: str) -> bool:
    """Имя - публичный суффикс из встроенного списка (co.uk, github.io): правило на него не ставится."""
    return host.lower().rstrip(".") in PUBLIC_SUFFIXES


def _in(ip: IPAddress, nets: Iterable[IPNetwork]) -> bool:
    v4 = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    return any(v4.version == n.version and v4 in n for n in nets)


def parse_rule(kind: str, value: str) -> str:
    """Проверяет и нормализует значение правила. ValueError - недопустимо."""
    if kind == "cidr":
        net = ipaddress.ip_network(value.strip(), strict=False)
        if network_class(net) == "forbidden":
            raise ValueError("forbidden_network")
        # Правило шире /8 (или /32 для IPv6) почти наверняка ошибка ввода:
        # разрешать сканировать «весь интернет» панель не будет.
        if (net.version == 4 and net.prefixlen < 8) or (net.version == 6 and net.prefixlen < 32):
            raise ValueError("network_too_large")
        return str(net)
    if kind == "domain":
        host = normalize_hostname(value.strip().lstrip("*.").lstrip("."))
        if is_public_suffix(host):
            # правило открыло бы чужие сайты на поддоменах общего суффикса
            raise ValueError("public_suffix")
        return host
    raise ValueError("bad_kind")


def decide(target: Parsed, profile: str, verified: bool, rules: Rules,
           resolved: Iterable[IPAddress] = (), *, approved: bool = False,
           allow_internal: bool = False, own: Iterable[IPNetwork] = ()) -> Decision:
    """Можно ли выполнить проверку профиля profile и по каким адресам.

    approved - объект одобрен администратором: его публичные адреса разрешены, как
    при подтвержденном владении. allow_internal - вдобавок разрешены его частные
    адреса; без одобрения не действует. Ручные правила rules работают как раньше.

    verified - владение подтверждено (и подтверждение не истекло, app/verify.is_verified). Серверу
    по имени, которого пускает только оно, - web_only. own - адреса самой панели (app/scan_egress.py):
    сервер на них не сканируется (panel_address), из подсети они выпадают."""
    if profile == "passive":
        return Decision(True)
    # глубокий профиль - те же права, что у стандартного; отличается объемом проверок и окном времени
    if profile not in ("standard", "deep"):
        return Decision(False, "bad_profile")
    internal_ok = approved and allow_internal
    own = tuple(own)

    if target.kind == "network":
        net = target.network
        assert net is not None
        cls = network_class(net)
        if cls == "forbidden":
            return Decision(False, "forbidden_address")
        if net.num_addresses > MAX_NETWORK_ADDRESSES:
            return Decision(False, "network_too_large")
        covered = rules.covers_network(net) or (internal_ok if cls == "private" else approved)
        if not covered:
            return Decision(False, "internal_not_allowed" if cls == "private" else "not_approved")
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        ips = [str(h) for h in hosts if not _in(h, own)]
        if not ips:
            return Decision(False, "panel_address")
        return Decision(True, ips=ips)

    host_in_scope = target.host is not None and target.ip is None and rules.covers_host(target.host)
    addresses = [target.ip] if target.ip is not None else list(dict.fromkeys(resolved))
    if not addresses:
        return Decision(False, "no_addresses")
    classes = [(ip, ip_class(ip)) for ip in addresses]
    # служебный адрес среди любых - отказ; затем внутренние, затем публичные:
    # админу сразу видно, что нужно разрешить именно внутреннюю сеть
    if any(cls == "forbidden" for _, cls in classes):
        return Decision(False, "forbidden_address")
    if any(cls == "private" and not (internal_ok or rules.covers_ip(ip)) for ip, cls in classes):
        return Decision(False, "internal_not_allowed")
    if any(cls == "public" and not (approved or verified or host_in_scope or rules.covers_ip(ip))
           for ip, cls in classes):
        return Decision(False, "not_approved")
    if target.kind == "host" and any(_in(ip, own) for ip in addresses):
        return Decision(False, "panel_address")
    # сервер по имени, публичный адрес которого пускает только подтверждение владения: веб-порты
    web_only = target.kind == "host" and target.ip is None and any(
        cls == "public" and not (approved or host_in_scope or rules.covers_ip(ip)) for ip, cls in classes)
    return Decision(True, ips=[str(ip) for ip in addresses], web_only=web_only)


def is_internal(target: Parsed, resolved: Iterable[IPAddress] = ()) -> bool:
    """Цель во внутренней сети: частный IP, частная подсеть или имя, которое резолвится в частный адрес."""
    if target.network is not None:
        return network_class(target.network) == "private"
    addresses = [target.ip] if target.ip is not None else list(resolved)
    return any(ip_class(ip) == "private" for ip in addresses)


def is_forbidden(target: Parsed, resolved: Iterable[IPAddress] = ()) -> bool:
    if target.network is not None:
        return network_class(target.network) == "forbidden"
    addresses = [target.ip] if target.ip is not None else list(resolved)
    return any(ip_class(ip) == "forbidden" for ip in addresses)
