"""Сторож сканера: последняя линия перед сетевым соединением.

Бэкенд уже решил, какие адреса можно трогать, и прислал их в задаче. Сканер
все равно проверяет каждое соединение сам: адрес должен быть в списке задачи
и не быть служебным. Так ошибка или компрометация бэкенда не превращает
сканер в инструмент для обращения к loopback, метаданным облака и т.п.
Сети собственных интерфейсов сканера (сети docker: бэкенд, шлюз хоста) тоже
закрыты, даже если правило области вроде 172.16.0.0/12 их накрывает, - и IPv4,
и IPv6 (сеть docker с enable_ipv6, свой адрес контейнера).
Классификация совпадает с backend/app/scope.py (ip_class).
"""

import ipaddress
import socket

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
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


class Refused(Exception):
    pass


def local_networks(path: str = "/proc/net/route") -> list[ipaddress.IPv4Network]:
    """IPv4-сети интерфейсов контейнера (без маршрута по умолчанию)."""
    nets: list[ipaddress.IPv4Network] = []
    try:
        with open(path) as f:
            lines = f.read().splitlines()[1:]
    except OSError:
        return nets
    for line in lines:
        cols = line.split()
        if len(cols) < 8:
            continue
        try:
            dest = ipaddress.IPv4Address(int(cols[1], 16).to_bytes(4, "little"))
            mask = ipaddress.IPv4Address(int(cols[7], 16).to_bytes(4, "little"))
            if int(mask):
                nets.append(ipaddress.IPv4Network(f"{dest}/{mask}", strict=False))
        except ValueError:
            continue
    return nets


def local_networks6(path: str = "/proc/net/ipv6_route") -> list[ipaddress.IPv6Network]:
    """IPv6-сети интерфейсов контейнера (без маршрута по умолчанию): подсети и свои адреса (/128 из таблицы
    local). Формат строки: сеть (32 hex), длина префикса (hex), источник, длина, шлюз, метрика, ..., интерфейс."""
    nets: list[ipaddress.IPv6Network] = []
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError:
        return nets
    for line in lines:
        cols = line.split()
        if len(cols) < 10:
            continue
        try:
            plen = int(cols[1], 16)
            if plen:
                nets.append(ipaddress.IPv6Network((int(cols[0], 16), plen), strict=False))
        except ValueError:
            continue
    return list(dict.fromkeys(nets))


def own_network(ip: IPAddress, nets: list[IPNetwork]) -> bool:
    """Адрес в сети собственных интерфейсов сканера (IPv4 и в виде ::ffff:a.b.c.d, IPv6)."""
    addr = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    return any(addr.version == n.version and addr in n for n in nets)


def ip_class(ip: IPAddress) -> str:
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


def bracket(host: str) -> str:
    """Адрес для «хост:порт» и заголовка Host: IPv6 в квадратных скобках ([2001:db8::1]:443), как в URL."""
    return f"[{host}]" if ":" in host else host


def routable(ip: str) -> bool:
    """Есть ли у сканера маршрут к адресу. connect() сокета UDP только выбирает маршрут и ничего не шлет:
    без IPv6 в сети сканера (enable_ipv6: false) адрес AAAA дает ENETUNREACH, и скан портов показал бы
    по нему «все закрыто»."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((str(addr), 9))
    except OSError:
        return False
    return True


class Guard:
    def __init__(self, allowed: list[str], *, allow_loopback: bool = False,
                 own_networks: list[IPNetwork] | None = None):
        self.allowed = {ipaddress.ip_address(a) for a in allowed}
        self.own_networks: list[IPNetwork] = ([*local_networks(), *local_networks6()] if own_networks is None
                                              else list(own_networks))
        # только для тестов сканера на локальном сервере
        self._allow_loopback = allow_loopback

    def check(self, ip: str | IPAddress) -> IPAddress:
        addr = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
        if addr not in self.allowed:
            raise Refused(f"{addr} not in job targets")
        if ip_class(addr) == "forbidden" and not (self._allow_loopback and addr.is_loopback):
            raise Refused(f"{addr} is a forbidden address")
        if own_network(addr, self.own_networks):
            raise Refused(f"{addr} is in the scanner's own network")
        return addr

    def own(self, ip: IPAddress) -> bool:
        """Адрес в собственной сети сканера (для выборки адресов без check: mail, storage)."""
        return own_network(ip, self.own_networks)
