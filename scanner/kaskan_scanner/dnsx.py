"""Проверки DNS снаружи, только чтение: передача зоны (AXFR) и захват поддоменов по висящему CNAME.

AXFR - тот же запрос, что `dig axfr`, к NS-серверам зоны (не больше AXFR_MAX_NS). Читаем не больше
AXFR_MAX_RECORDS записей и AXFR_MAX_BYTES байт за AXFR_TIMEOUT секунд, в результат идет только имя NS
и число записей, содержимое зоны не сохраняется. NS-сервера - не цели скана, поэтому Guard к ним не
применяется, но соединение идет только на публичный адрес (не loopback, не внутренние сети).

Захват поддомена: имя ведет CNAME-записью на облачный сервис, где имя ресурса может занять кто угодно,
а цель CNAME не существует (NXDOMAIN). Только запросы к резолверу, к самим поддоменам не подключаемся:
они могут быть вне разрешенного объема скана.

Сбой DNS (таймаут, SERVFAIL) - не находка и не «чисто»: проверка возвращает ok=False, и источник не
попадает в coverage, чтобы прошлые находки не закрылись по пустому ответу.
"""

import asyncio
import ipaddress
import re

import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver

from kaskan_scanner import discovery
from kaskan_scanner.findings import make
from kaskan_scanner.guard import ip_class
from kaskan_scanner.text import clean

AXFR_MAX_NS = 4
AXFR_MAX_RECORDS = 2000
AXFR_MAX_BYTES = 2 * 1024 * 1024
AXFR_TIMEOUT = 10.0  # секунд на один NS, вместе с соединением

TAKEOVER_MAX_NAMES = 200
TAKEOVER_BUDGET = 60.0  # секунд на все имена
TAKEOVER_CONCURRENCY = 16

# Службы, где захват по NXDOMAIN цели подтвержден (can-i-take-over-xyz: статус Vulnerable, признак NXDOMAIN),
# и Azure Traffic Manager (Microsoft относит его к тем же висящим записям Azure). Имя ресурса в них глобальное
# и свободное после удаления: его может зарегистрировать кто угодно. S3, Heroku, GitHub Pages, Fastly, Shopify,
# Ghost, Pantheon, Netlify здесь нет: их имена резолвятся всегда, а захват виден только по ответу HTTP.
TAKEOVER_SUFFIXES = {
    "cloudapp.net": "Azure Cloud Services",
    "cloudapp.azure.com": "Azure Virtual Machines",
    "azurewebsites.net": "Azure App Service",
    "blob.core.windows.net": "Azure Blob Storage",
    "azure-api.net": "Azure API Management",
    "azurehdinsight.net": "Azure HDInsight",
    "azureedge.net": "Azure CDN",
    "azurecontainer.io": "Azure Container Instances",
    "database.windows.net": "Azure SQL Database",
    "azuredatalakestore.net": "Azure Data Lake Store",
    "search.windows.net": "Azure Cognitive Search",
    "azurecr.io": "Azure Container Registry",
    "redis.cache.windows.net": "Azure Cache for Redis",
    "servicebus.windows.net": "Azure Service Bus",
    "visualstudio.com": "Azure DevOps",
    "trafficmanager.net": "Azure Traffic Manager",
    "trydiscourse.com": "Discourse",
}
# Elastic Beanstalk: занять можно только имя вида <env>.<регион>.elasticbeanstalk.com
_BEANSTALK = re.compile(r"^[a-z0-9-]+\.[a-z]{2}(?:-gov)?-[a-z]+-\d\.elasticbeanstalk\.com$")


def service_of(target: str) -> str:
    """Название службы, если цель CNAME - имя ресурса в службе, уязвимой к захвату; иначе ""."""
    name = target.rstrip(".").lower()
    if _BEANSTALK.match(name):
        return "AWS Elastic Beanstalk"
    for suffix, service in TAKEOVER_SUFFIXES.items():
        if name.endswith("." + suffix):
            return service
    return ""


# ---------------------------------------------------------------- AXFR
async def _connect(ip: str, port: int = 53) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(ip, port)


async def _transfer(ip: str, zone: str, state: dict) -> bool:
    """Запрос AXFR по TCP и чтение ответа в пределах лимитов. В state - начата ли передача (первая запись SOA),
    сколько записей прочитано (без SOA) и дочитана ли зона. True - сервер ответил определенно (отказ или
    передача), исключение - ответа нет."""
    try:
        reader, writer = await _connect(ip)
    except ConnectionRefusedError:
        return True  # TCP 53 закрыт: зону не отдать
    try:
        query = dns.message.make_query(zone, dns.rdatatype.AXFR)
        wire = query.to_wire()
        writer.write(len(wire).to_bytes(2, "big") + wire)
        await writer.drain()
        size = 0
        while True:
            try:
                length = int.from_bytes(await reader.readexactly(2), "big")
            except asyncio.IncompleteReadError:
                return True  # сервер закрыл соединение: отказ или конец передачи
            size += length + 2
            if size > AXFR_MAX_BYTES:
                return True
            msg = dns.message.from_wire(await reader.readexactly(length), xfr=True, one_rr_per_rrset=True,
                                        ignore_trailing=True)
            if msg.id != query.id or msg.rcode() != dns.rcode.NOERROR or not msg.answer:
                return True  # REFUSED, NOTAUTH и т.п.
            for rrset in msg.answer:
                if rrset.rdtype == dns.rdatatype.SOA:
                    if state["started"]:
                        state["done"] = True  # вторая SOA - конец зоны
                        return True
                    state["started"] = True
                    continue
                if not state["started"]:
                    return True  # ответ не похож на передачу зоны
                state["records"] += len(rrset)
                if state["records"] >= AXFR_MAX_RECORDS:
                    return True
    finally:
        writer.close()


async def axfr(ip: str, zone: str) -> tuple[bool | None, int, bool]:
    """(отдает ли сервер зону, число записей без SOA, дочитана ли зона до конца). None - ответа нет."""
    state = {"started": False, "records": 0, "done": False}
    try:
        async with asyncio.timeout(AXFR_TIMEOUT):
            answered = await _transfer(ip, zone, state)
    except (TimeoutError, OSError, EOFError, dns.exception.DNSException, ValueError):
        answered = False
    if state["records"] > 0:
        return True, state["records"], state["done"]
    return (False if answered else None), 0, False


def _allowed(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """К NS подключаемся только по публичному адресу: NS чужой зоны может указывать на loopback или внутреннюю
    сеть сканера."""
    return ip_class(addr) == "public"


async def _address(resolver, name: str) -> str | None:
    """Публичный адрес NS: сначала IPv4, потом IPv6. "" - адреса нет (или только внутренний), None - DNS
    не ответил."""
    for rtype in ("A", "AAAA"):
        try:
            answer = await resolver.resolve(name, rtype)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except (dns.exception.DNSException, OSError):
            return None
        for rr in list(answer)[:8]:
            try:
                addr = ipaddress.ip_address(rr.to_text())
            except ValueError:
                continue
            if _allowed(addr):
                return str(addr)
    return ""


async def zone_servers(zone: str) -> list[tuple[str, str | None]] | None:
    """NS зоны (не больше AXFR_MAX_NS) с публичными адресами: (имя, адрес или None, если DNS не ответил).
    None - DNS не вернул список NS."""
    resolver = discovery._resolver()
    try:
        answer = await resolver.resolve(zone, "NS")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except (dns.exception.DNSException, OSError):
        return None
    names = sorted({clean(rr.to_text().rstrip(".").lower(), 253) for rr in answer})[:AXFR_MAX_NS]
    out: list[tuple[str, str | None]] = []
    for name in names:
        addr = await _address(resolver, name)
        if addr != "":
            out.append((name, addr))
    return out


async def axfr_checks(zone: str) -> tuple[list[dict], bool]:
    """Отдает ли какой-нибудь NS зону целиком. (находки, ok): ok - каждый NS ответил определенно."""
    if not zone:
        return [], False
    if "." not in zone:
        return [], True  # зоны верхнего уровня не спрашиваем
    servers = await zone_servers(zone)
    if servers is None:
        return [], False
    ok = all(addr is not None for _, addr in servers)
    targets = [(name, addr) for name, addr in servers if addr]
    results = await asyncio.gather(*(axfr(addr, zone) for _, addr in targets))
    opened: list[str] = []
    for (name, _addr), (open_, count, done) in zip(targets, results, strict=True):
        if open_ is None:
            ok = False
        elif open_:
            opened.append(f"{name}: {count} records" if done
                          else f"{name}: {count}+ records (read stopped at the limit)")
    if not opened:
        return [], ok
    return [make("dns_axfr", "dns.axfr_open", "DNS zone transfer (AXFR) is allowed", "high", zone,
                 evidence="; ".join(opened),
                 remediation="Allow zone transfers only to your secondary DNS servers (by address or TSIG key), "
                             "for example allow-transfer in BIND.")], ok


# ---------------------------------------------------------------- захват поддоменов
async def _dangling(resolver, name: str) -> tuple[bool, tuple[str, str] | None]:
    """(ответил ли DNS определенно, (цель CNAME, служба) если имя можно захватить)."""
    try:
        answer = await resolver.resolve(name, "CNAME")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return True, None
    except (dns.exception.DNSException, OSError):
        return False, None
    first = next(iter(answer), None)
    if first is None:
        return True, None
    target = clean(first.to_text().rstrip(".").lower(), 253)
    service = service_of(target)
    if not service:
        return True, None
    try:
        await resolver.resolve(target, "A")
    except dns.resolver.NXDOMAIN:
        return True, (target, service)
    except dns.resolver.NoAnswer:
        return True, None
    except (dns.exception.DNSException, OSError):
        return False, None
    return True, None


async def takeover_checks(names: list[str]) -> tuple[list[dict], bool]:
    """CNAME имен на облачные службы, где цель не существует. (находки, ok): ok - проверены все имена
    (не больше TAKEOVER_MAX_NAMES за TAKEOVER_BUDGET секунд) и DNS ответил на каждый запрос."""
    unique = list(dict.fromkeys(clean(n.strip().lower().rstrip("."), 253) for n in names if n and n.strip()))
    todo = unique[:TAKEOVER_MAX_NAMES]
    resolver = discovery._resolver()
    sem = asyncio.Semaphore(TAKEOVER_CONCURRENCY)
    results: dict[str, tuple[bool, tuple[str, str] | None]] = {}

    async def one(name: str) -> None:
        async with sem:
            results[name] = await _dangling(resolver, name)

    tasks = [asyncio.create_task(one(n)) for n in todo]
    complete = True
    try:
        if tasks:
            await asyncio.wait_for(asyncio.gather(*tasks), TAKEOVER_BUDGET)
    except TimeoutError:
        complete = False
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    out: list[dict] = []
    for name in todo:
        got = results.get(name)
        if got is None:
            continue
        if got[1] is not None:
            target, service = got[1]
            out.append(make("takeover", "dns.takeover", "Subdomain can be taken over (dangling CNAME)", "high", name,
                            evidence=f"{name} CNAME {target} (NXDOMAIN)",
                            remediation=f"Delete the CNAME record or create the resource {target} in {service} "
                                        "again under your account."))
    ok = complete and len(unique) <= TAKEOVER_MAX_NAMES and all(r[0] for r in results.values())
    return out, ok
