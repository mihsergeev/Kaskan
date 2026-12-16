"""Соединение с заранее проверенным адресом (защита от DNS rebinding).

Имя резолвится один раз, адрес проверяется, и соединение идет именно на него:
httpx получает URL с IP, а исходное имя уходит в заголовке Host и в SNI
(по нему же проверяется сертификат). Иначе httpx резолвил бы имя повторно,
и второй ответ DNS мог бы указать на loopback или метаданные облака.
"""

import ipaddress
from urllib.parse import urlsplit, urlunsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def pinned_request(url: str, ip: IPAddress) -> tuple[str, dict[str, str], dict[str, str]]:
    """(URL с адресом вместо имени, заголовки, extensions для httpx)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    shown = f"[{ip}]" if ip.version == 6 else str(ip)
    netloc = shown + (f":{parts.port}" if parts.port else "")
    new = urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
    host_header = f"[{host}]" if ":" in host else host
    if parts.port:
        host_header += f":{parts.port}"
    return new, {"host": host_header}, {"sni_hostname": host}


def local_networks(path: str = "/proc/net/route") -> list[ipaddress.IPv4Network]:
    """IPv4-сети интерфейсов контейнера (сети docker): туда уведомлениям ходить нельзя."""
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
        except ValueError:
            continue
        if int(mask) == 0:  # маршрут по умолчанию
            continue
        try:
            nets.append(ipaddress.IPv4Network(f"{dest}/{mask}", strict=False))
        except ValueError:
            continue
    return nets
