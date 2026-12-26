"""Адрес клиента за обратным прокси.

Берем адрес из X-Forwarded-For по числу своих прокси (trusted_proxy_hops),
отсчитывая справа: каждый наш прокси дописывает в хвост адрес того, от кого
принял запрос. Все, что левее, прислал сам клиент, и этому верить нельзя:
иначе подменой заголовка он получал бы новый ключ лимитера на каждую попытку
входа и чужой адрес в журнале.

Заголовок принимается только от своего прокси - nginx фронтенда (trusted_proxies, по умолчанию
имя сервиса frontend, и loopback). uvicorn слушает во всех сетях бэкенда: сканер (scanapi),
feeds, matcher и notifier (db) достают его напрямую, и их X-Forwarded-For иначе обходил бы
KASKAN_COLLECTOR_IPS=auto и лимиты по адресу и писал бы чужой адрес в журнал. От них адрес
клиента - адрес самого соединения.
"""

import ipaddress
import logging
import socket
import threading
import time

from fastapi import Request

from app.config import get_settings

log = logging.getLogger("kaskan.clientip")

# имена прокси перерезолвятся не реже раза в REFRESH секунд: фронтенд пересоздают, и адрес меняется.
# Запрос с X-Forwarded-For от незнакомого адреса перерезолвит их сразу, но не чаще раза в MISS_REFRESH.
REFRESH = 30.0
MISS_REFRESH = 5.0
_clock = time.monotonic

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _valid(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return True


def _resolve(spec: str) -> tuple[Network, ...]:
    """Адреса и подсети как есть, имена - через DNS (в compose это DNS Docker: frontend -> адрес
    фронтенда в общей с бэкендом сети app). Не разрешилось - имени просто нет в списке."""
    nets: list[Network] = []
    for item in (p.strip() for p in spec.split(",")):
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
            continue
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(item, None, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            log.debug("trusted proxy %s does not resolve", item)
            continue
        for info in infos:
            try:
                nets.append(ipaddress.ip_network(str(info[4][0]).split("%")[0]))
            except ValueError:
                continue
    return tuple(dict.fromkeys(nets))


class _Proxies:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.spec: str | None = None
        self.nets: tuple[Network, ...] = ()
        self.at = 0.0
        self.miss_at = 0.0

    def reset(self) -> None:
        with self.lock:
            self.spec, self.nets, self.at, self.miss_at = None, (), 0.0, 0.0

    def _refresh(self, spec: str, now: float) -> None:
        self.nets = _resolve(spec)
        self.spec, self.at = spec, now

    def contains(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, spec: str) -> bool:
        now = _clock()
        with self.lock:
            if spec != self.spec or now - self.at >= REFRESH:
                self._refresh(spec, now)
            if any(ip in n for n in self.nets):
                return True
            if now - self.miss_at < MISS_REFRESH:
                return False
            self.miss_at = now
            self._refresh(spec, now)
            return any(ip in n for n in self.nets)


_proxies = _Proxies()
# сканеры, которым открыт внутренний API (/internal, app/api/internal.py): тот же разбор имен и подсетей
_scanners = _Proxies()


def reset() -> None:
    _proxies.reset()
    _scanners.reset()


def _peer_ip(request: Request) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    peer = request.client.host if request.client else ""
    try:
        ip = ipaddress.ip_address(peer)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def trusted_peer(request: Request) -> bool:
    """Соединение пришло от своего прокси: loopback или адрес из trusted_proxies."""
    ip = _peer_ip(request)
    if ip is None:
        return False
    if ip.is_loopback:
        return True
    return _proxies.contains(ip, get_settings().trusted_proxies)


def scanner_peer(request: Request) -> bool:
    """Соединение с внутренним API пришло от сканера: loopback или адрес из scanner_ips (по умолчанию имя
    сервиса scanner в compose). any - без проверки адреса (сканер вне compose без постоянного адреса)."""
    spec = get_settings().scanner_ips.strip()
    if spec.lower() == "any":
        return True
    ip = _peer_ip(request)
    if ip is None:
        return False
    if ip.is_loopback:
        return True
    return _scanners.contains(ip, spec)


def client_ip(request: Request, hops: int | None = None) -> str:
    if hops is None:
        hops = get_settings().trusted_proxy_hops
    peer = request.client.host if request.client else "unknown"
    if hops <= 0:
        return peer
    raw = request.headers.get("x-forwarded-for", "")
    chain = [p.strip() for p in raw.split(",") if p.strip()]
    if not chain or not trusted_peer(request):
        return peer
    ip = chain[max(0, len(chain) - hops)]
    return ip if _valid(ip) else peer
