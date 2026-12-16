"""Резолвинг и подтверждение владения целью.

Подтвердить владение можно двумя способами:
- dns: TXT-запись «kaskan-verify=<токен>» на самом имени или на _kaskan-verify.<имя>;
- http: файл /.well-known/kaskan-verify.txt с токеном на сайте (или на IP хоста).

Перед HTTP-запросом адреса цели проверяются: панель не ходит по служебным и
частным адресам ради подтверждения - для внутренних сетей есть правила области.

Подтверждение действует VERIFY_TTL (is_verified): имя могут продать или перенаправить, и панель
не должна сканировать его бессрочно по старой проверке. Истекшее подтверждение оператор
повторяет той же кнопкой (токен прежний). Подтверждение доказывает контроль над именем, а не над
адресом: серверу по имени оно открывает только веб-порты (app/scope.py, web_only).
"""

import asyncio
import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import dns.asyncresolver
import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver
import httpx

from app.netpin import pinned_request
from app.scope import IPAddress, ip_class
from app.sessions import utcnow
from app.targets import Parsed

log = logging.getLogger("kaskan.verify")

DNS_TIMEOUT = 5.0
HTTP_TIMEOUT = 8.0
MAX_FILE = 1024
WELL_KNOWN = "/.well-known/kaskan-verify.txt"
VERIFY_TTL = timedelta(days=180)
METHODS = ("dns", "http")


def is_verified(asset, now: datetime | None = None) -> bool:
    """Владение подтверждено и подтверждение не старше VERIFY_TTL."""
    if getattr(asset, "verified_method", "") not in METHODS or asset.verified_at is None:
        return False
    return asset.verified_at > (now or utcnow()) - VERIFY_TTL


def well_known_urls(target: Parsed) -> list[str]:
    """Адреса файла подтверждения: у сайта и кластера - указанные схема и порт (порт опускается, только
    если он стандартный для этой схемы: http://host:443 - это порт 443 по HTTP), у сервера - https, затем http."""
    assert target.host is not None
    shown = f"[{target.host}]" if ":" in target.host else target.host
    if target.scheme:
        default = 443 if target.scheme == "https" else 80
        port = "" if target.port in (None, default) else f":{target.port}"
        return [f"{target.scheme}://{shown}{port}{WELL_KNOWN}"]
    return [f"https://{shown}{WELL_KNOWN}", f"http://{shown}{WELL_KNOWN}"]


class VerifyError(Exception):
    """Подтверждение не прошло. Текст - машинный код для интерфейса."""


async def resolve(host: str) -> list[IPAddress]:
    """A и AAAA записи имени. IP возвращается как есть. Ошибки - пустой список."""
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    out: list[IPAddress] = []
    for rtype in ("A", "AAAA"):
        try:
            answer = await resolver.resolve(host, rtype)
        except (dns.exception.DNSException, OSError):
            continue
        out.extend(ipaddress.ip_address(r.to_text()) for r in answer)
    return list(dict.fromkeys(out))


@dataclass
class Lookup:
    """Ответ DNS об имени: адреса A и AAAA, первая цель CNAME и был ли сбой (резолвер не ответил)."""

    addresses: list[IPAddress] = field(default_factory=list)
    cname: str = ""
    error: bool = False


def _first_cname(response, qname) -> str:
    """Цель первой записи CNAME самого имени в ответе (недоверенный текст - проверяет вызывающий)."""
    for rrset in getattr(response, "answer", None) or []:
        if rrset.rdtype == dns.rdatatype.CNAME and rrset.name == qname:
            for rr in rrset:
                return rr.target.to_text(omit_final_dot=True)
    return ""


async def lookup(host: str) -> Lookup:
    """Только запросы A и AAAA к резолверу, к самому имени соединений нет. NXDOMAIN и пустой ответ -
    не сбой (адресов нет), таймаут и отказ резолвера - сбой."""
    out = Lookup()
    try:
        qname = dns.name.from_text(host)
        resolver = dns.asyncresolver.Resolver()
    except (dns.exception.DNSException, OSError, ValueError):
        out.error = True
        return out
    resolver.lifetime = DNS_TIMEOUT

    async def one(rtype: str):
        try:
            answer = await resolver.resolve(qname, rtype)
            return list(answer), answer.response, False
        except dns.resolver.NXDOMAIN as exc:
            return [], (exc.kwargs.get("responses") or {}).get(qname), False
        except dns.resolver.NoAnswer as exc:
            return [], exc.kwargs.get("response"), False
        except (dns.exception.DNSException, OSError):
            return [], None, True

    results = await asyncio.gather(one("A"), one("AAAA"))
    addrs: list[IPAddress] = []
    for records, response, failed in results:
        out.error = out.error or failed
        for r in records:
            try:
                addrs.append(ipaddress.ip_address(r.to_text()))
            except ValueError:
                continue
        if not out.cname and response is not None:
            out.cname = _first_cname(response, qname)
    out.addresses = list(dict.fromkeys(addrs))
    if out.addresses:
        out.error = False  # один из запросов ответил: имя резолвится
    return out


async def txt_records(name: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    try:
        answer = await resolver.resolve(name, "TXT")
    except (dns.exception.DNSException, OSError):
        return []
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]


async def verify_dns(target: Parsed, token: str) -> None:
    if target.host is None or target.ip is not None:
        raise VerifyError("dns_needs_hostname")
    expected = f"kaskan-verify={token}"
    for name in (target.host, f"_kaskan-verify.{target.host}"):
        if any(expected in rec for rec in await txt_records(name)):
            return
    raise VerifyError("token_not_found")


async def fetch_well_known(url: str, ip: IPAddress | None = None) -> str:
    """Тело файла подтверждения, не больше MAX_FILE байт, без переходов по редиректам.

    Соединение идет на уже проверенный адрес ip (имя - в Host и SNI), чтобы
    повторный ответ DNS не увел запрос на внутренний адрес."""
    headers = {"User-Agent": "Kaskan-verify"}
    extensions: dict = {}
    if ip is not None:
        url, pin_headers, extensions = pinned_request(url, ip)
        headers |= pin_headers
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, follow_redirects=False, verify=False) as client:  # noqa: S501
        async with client.stream("GET", url, headers=headers, extensions=extensions) as resp:
            if resp.status_code != 200:
                raise VerifyError("file_not_found")
            body = b""
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_FILE:
                    break
            return body[:MAX_FILE].decode("utf-8", "replace")


async def verify_http(target: Parsed, token: str) -> None:
    if target.host is None:
        raise VerifyError("http_needs_host")
    addresses = await resolve(target.host)
    if not addresses:
        raise VerifyError("no_addresses")
    for ip in addresses:
        cls = ip_class(ip)
        if cls == "forbidden":
            raise VerifyError("forbidden_address")
        if cls == "private":
            raise VerifyError("private_use_scope")
    last = "file_not_found"
    for url in well_known_urls(target):
        try:
            body = await fetch_well_known(url, ip=addresses[0])
        except VerifyError as exc:
            last = str(exc)
            continue
        except (httpx.HTTPError, OSError, TimeoutError):
            last = "unreachable"
            continue
        if token in body:
            return
        last = "token_not_found"
    raise VerifyError(last)
