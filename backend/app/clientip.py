"""Адрес клиента за обратным прокси.

Берем адрес из X-Forwarded-For по числу своих прокси (trusted_proxy_hops),
отсчитывая справа: каждый наш прокси дописывает в хвост адрес того, от кого
принял запрос. Все, что левее, прислал сам клиент, и этому верить нельзя:
иначе подменой заголовка он получал бы новый ключ лимитера на каждую попытку
входа и чужой адрес в журнале.
"""

import ipaddress

from fastapi import Request

from app.config import get_settings


def _valid(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return True


def client_ip(request: Request, hops: int | None = None) -> str:
    if hops is None:
        hops = get_settings().trusted_proxy_hops
    peer = request.client.host if request.client else "unknown"
    if hops <= 0:
        return peer
    raw = request.headers.get("x-forwarded-for", "")
    chain = [p.strip() for p in raw.split(",") if p.strip()]
    if not chain:
        return peer
    ip = chain[max(0, len(chain) - hops)]
    return ip if _valid(ip) else peer
