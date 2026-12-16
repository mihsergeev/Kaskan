"""С какого адреса сканер панели выходит в интернет.

Нужен «Что видно из интернета» (app/exposure.py): если этот адрес в белом списке фаервола
сервера, внешний скан видит открытыми порты, закрытые для остальных, и его результат
помечается как неточный.

- KASKAN_SCAN_EGRESS - адреса и подсети через запятую. Задайте, если сканер выходит через
  NAT, прокси или другой адрес, чем тот, по которому открывают панель.
- Без настройки - адреса имени из KASKAN_PANEL_URL (A и AAAA, только публичные): у панели
  на одном сервере адрес входа и выхода обычно один. Если панель за CDN, адреса CDN в белых
  списках серверов не встречаются, и пометки просто не будет.

own_networks() - адреса самой панели для области (app/scope.py, panel_address): и KASKAN_SCAN_EGRESS,
и адреса KASKAN_PANEL_URL. Сервер и подсеть на них не сканируются: изнутри это свой хост.
"""

import asyncio
import ipaddress
import socket
import time
from urllib.parse import urlsplit

from app.config import get_settings
from app.exposure import IPNet, parse_egress

_TTL_OK = 600.0
_TTL_FAIL = 60.0
_cache: dict[str, tuple[float, list[IPNet]]] = {}


def _host_nets(addrs: list[str]) -> list[IPNet]:
    out: list[IPNet] = []
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a.split("%", 1)[0])
        except ValueError:
            continue
        if ip.is_global:
            out.append(ipaddress.ip_network(ip))
    return sorted(set(out), key=lambda n: (n.version, n))[:8]


async def _resolve(host: str) -> list[IPNet]:
    now = time.monotonic()
    hit = _cache.get(host)
    if hit and hit[0] > now:
        return hit[1]
    try:
        infos = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout=2)
        nets = _host_nets([str(i[4][0]) for i in infos])
        _cache[host] = (now + _TTL_OK, nets)
    except (OSError, TimeoutError, UnicodeError):
        nets = []
        _cache[host] = (now + _TTL_FAIL, nets)
    return nets


async def scan_egress() -> tuple[list[IPNet], str]:
    """Адреса выхода сканера и откуда они: setting | panel_url | "" (неизвестны)."""
    s = get_settings()
    if s.scan_egress.strip():
        return parse_egress(s.scan_egress), "setting"
    host = urlsplit(s.panel_url.strip()).hostname if s.panel_url.strip() else None
    if not host:
        return [], ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        nets = await _resolve(host)
    else:
        nets = _host_nets([host])
    return nets, "panel_url" if nets else ""


async def own_networks() -> list[IPNet]:
    """Адреса самой панели: KASKAN_SCAN_EGRESS и публичные адреса имени из KASKAN_PANEL_URL."""
    s = get_settings()
    nets: list[IPNet] = parse_egress(s.scan_egress) if s.scan_egress.strip() else []
    host = urlsplit(s.panel_url.strip()).hostname if s.panel_url.strip() else None
    if host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            nets += await _resolve(host)
        else:
            nets += _host_nets([host])
    return list(dict.fromkeys(nets))
