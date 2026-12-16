"""Висящие MX и NS домена и NS, которые не отвечают за зону. Только чтение.

Источник dns_dangling (все профили, только запросы к резолверу): MX имени и NS его зоны указывают на имя,
которого нет. Если нет и домена этого имени (NXDOMAIN у домена под зоной верхнего уровня или под известной
зоной регистрации вида co.uk), его может зарегистрировать кто угодно и принимать почту домена (dns.mx_dangling)
или отвечать за всю зону (dns.ns_dangling). Если домен есть, а имени в нем нет - почта на такой MX не
доставляется (dns.mx_unresolvable), резолверы зря спрашивают такой NS (dns.ns_unresolvable). Регистрацию
проверяем только по DNS: домен «на удержании» (clientHold) тоже не виден в зоне, это сказано в находке.
Делегирование со стороны родительской зоны (NS у регистратора) не спрашиваем: это запрос к серверам
реестра, а не к резолверу или NS домена; видны NS, которые отдает сама зона.

Источник dns_lame (стандартный и глубокий профиль): запрос SOA зоны напрямую к каждому NS (не больше MAX_NS,
по LAME_ADDRS публичным IPv4-адресам, LAME_TRIES попыток по LAME_TIMEOUT секунд), как AXFR-проверка в dnsx.
NS - не цели скана, Guard к ним не применяется, запрос идет только на публичный адрес. NS не отвечает за зону
(dns.ns_lame), если ни один его адрес не дал авторитетный ответ SOA: тишина после всех попыток, REFUSED,
SERVFAIL или ответ без флага AA. Если ни один NS зоны не ответил, дело скорее в сети сканера: находок нет,
источник не попадает в coverage. IPv6 не спрашиваем: у сканера его может не быть.

Сбой DNS и лимит - не находка и не «чисто»: источник не попадает в coverage.
"""

import asyncio
import ipaddress
from dataclasses import dataclass, field

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

from kaskan_scanner import discovery, dnsx
from kaskan_scanner.findings import make
from kaskan_scanner.mail import FAIL, NODATA, NXDOMAIN, OK, Dns
from kaskan_scanner.text import clean

SOURCE = "dns_dangling"
LAME_SOURCE = "dns_lame"
MAX_MX = 10
MAX_NS = 8
# худший случай без сбоев: MX и NS (2) + на имя A и AAAA (2 x 18) + на несуществующее имя NS домена
# и SOA зоны регистрации (2 x 18, SOA зоны общий) - 74; с повтором после сбоя - лимит
MAX_QUERIES = 90
BUDGET = 40.0  # секунд на все запросы к резолверу
LAME_ADDRS = 2
LAME_TRIES = 3
LAME_TIMEOUT = 2.0
# Зоны второго уровня, где домены регистрирует кто угодно (из Public Suffix List). Зоны верхнего уровня
# (одна метка) проверяются сами. Зона не из списка (com.kz или msk.ru есть, частные вроде github.io нет) -
# имя без адреса считаем просто ошибкой записи, а не доменом, который можно занять.
REGISTRY_ZONES = frozenset({
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "com.au", "net.au", "org.au", "id.au",
    "co.nz", "net.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "com.br", "net.br", "org.br",
    "com.ru", "net.ru", "org.ru", "pp.ru", "msk.ru", "spb.ru", "com.kz", "org.kz", "net.kz",
    "com.ua", "net.ua", "org.ua", "kiev.ua", "com.by", "co.uz", "com.uz", "net.uz", "org.uz",
    "com.kg", "net.kg", "org.kg", "com.tr", "net.tr", "org.tr", "com.cn", "net.cn", "org.cn",
    "com.hk", "com.tw", "co.kr", "co.in", "net.in", "org.in", "co.il", "org.il", "co.za", "org.za",
    "com.mx", "com.ar", "com.sg", "com.my",
})


@dataclass
class Target:
    """Имя из MX или NS и что с ним: ok, unresolvable (имени нет или нет адреса), unregistered (нет домена)."""
    name: str
    state: str = ""
    preference: int | None = None
    why: str = ""
    ipv4: list[str] = field(default_factory=list)


@dataclass
class Result:
    findings: list[dict] = field(default_factory=list)
    info: dict = field(default_factory=dict)
    ok: bool = True  # источник dns_dangling
    lame_ok: bool = False  # источник dns_lame


def registry_of(name: str) -> tuple[str, str]:
    """(домен, который регистрируют, зона регистрации) для имени: mx.old.example.co.uk - (example.co.uk, co.uk)."""
    labels = name.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in REGISTRY_ZONES:
        return ".".join(labels[-3:]), ".".join(labels[-2:])
    if len(labels) >= 2:
        return ".".join(labels[-2:]), labels[-1]
    return "", ""


def _norm(name: str) -> str:
    return clean(str(name).rstrip(".").lower(), 253)


async def _check(d: Dns, t: Target, zones: dict[str, asyncio.Task]) -> None:
    """Состояние имени. Адрес есть - ok; NXDOMAIN - проверяем, есть ли домен имени (или цели его CNAME)."""
    a = await d.get(t.name, "A")
    if a.status == FAIL:
        return
    if a.status == OK:
        t.state = "ok"
        t.ipv4 = [str(r) for r in a.rows[:8]]
        return
    if a.status == NODATA:
        aaaa = await d.get(t.name, "AAAA")
        if aaaa.status == FAIL:
            return
        if aaaa.status == OK:
            t.state = "ok"
            return
        t.state, t.why = "unresolvable", "no A or AAAA record"
        return
    missing = a.cname or t.name
    via = f" (CNAME {missing})" if a.cname else ""
    domain, registry = registry_of(missing)
    if not domain:
        t.state, t.why = "unresolvable", f"NXDOMAIN{via}"
        return
    if registry not in zones:  # зона регистрации общая у всех имен: спрашиваем один раз
        zones[registry] = asyncio.ensure_future(d.get(registry, "SOA"))
    reg, dom = await asyncio.gather(asyncio.shield(zones[registry]), d.get(domain, "NS"))
    if FAIL in (reg.status, dom.status):
        return
    if dom.status == NXDOMAIN and reg.status != NXDOMAIN:
        t.state = "unregistered"
        t.why = f"NXDOMAIN{via}, domain {domain} does not exist in DNS (not registered or on hold)"
    else:
        # домен есть (ошибка в имени) или нет самой зоны верхнего уровня (внутреннее имя вроде .local)
        t.state, t.why = "unresolvable", f"NXDOMAIN{via}"


def _mx_rows(rows: list) -> list[Target]:
    out: list[Target] = []
    for rr in rows:
        exchange = getattr(rr, "exchange", None)
        if exchange is None:
            parts = str(rr).split()
            pref, name = (parts[0], parts[-1]) if len(parts) >= 2 else ("", "")
        else:
            pref, name = getattr(rr, "preference", ""), exchange.to_text()
        name = _norm(name)
        if not name:
            continue  # null MX (RFC 7505)
        try:
            preference = int(pref)
        except (TypeError, ValueError):
            preference = None
        out.append(Target(name, preference=preference))
    uniq = {t.name: t for t in sorted(out, key=lambda t: t.preference if t.preference is not None else 65536,
                                      reverse=True)}
    return sorted(uniq.values(), key=lambda t: (t.preference if t.preference is not None else 65536, t.name))


def _mx_label(t: Target) -> str:
    return f"MX {t.preference} {t.name}" if t.preference is not None else f"MX {t.name}"


def _findings(host: str, zone: str, mx: list[Target], ns: list[Target]) -> list[dict]:
    out: list[dict] = []
    best = min((t.preference for t in mx if t.preference is not None), default=None)
    gone = [t for t in mx if t.state == "unregistered"]
    if gone:
        primary = any(t.preference is None or t.preference == best for t in gone)
        out.append(make(SOURCE, "dns.mx_dangling", "MX points to a domain that anyone can register",
                        "high" if primary else "medium", host,
                        evidence="; ".join(f"{_mx_label(t)}: {t.why}" for t in gone),
                        remediation="Remove the MX record or point it to a working mail server. If you still need "
                                    "the name, register its domain yourself first."))
    bad = [t for t in mx if t.state == "unresolvable"]
    if bad:
        # ни один MX не резолвится - почта домена не доставляется совсем
        dead = all(t.state in ("unresolvable", "unregistered") for t in mx)
        out.append(make(SOURCE, "dns.mx_unresolvable", "MX points to a name without an address",
                        "medium" if dead else "low", host,
                        evidence="; ".join(f"{_mx_label(t)}: {t.why}" for t in bad),
                        remediation="Point the MX record to an existing mail server name with an A or AAAA record, "
                                    "or remove it."))
    gone = [t for t in ns if t.state == "unregistered"]
    if gone:
        out.append(make(SOURCE, "dns.ns_dangling", "NS points to a domain that anyone can register", "high", zone,
                        evidence="; ".join(f"NS {t.name}: {t.why}" for t in gone),
                        remediation="Remove the NS record from the zone and at the registrar now. If you still need "
                                    "the name, register its domain yourself first."))
    bad = [t for t in ns if t.state == "unresolvable"]
    if bad:
        out.append(make(SOURCE, "dns.ns_unresolvable", "NS points to a name without an address", "low", zone,
                        evidence="; ".join(f"NS {t.name}: {t.why}" for t in bad),
                        remediation="Remove the NS record from the zone and at the registrar, or fix the name "
                                    "of the DNS server."))
    return out


# ---------------------------------------------------------------- NS не отвечают за зону
async def _query(q: dns.message.Message, ip: str, wait: float) -> dns.message.Message:
    return await dns.asyncquery.udp(q, ip, timeout=wait)


async def soa_status(ip: str, zone: str) -> str:
    """Ответ NS на SOA зоны без рекурсии: ok; timeout (тишина после всех попыток); REFUSED, SERVFAIL и т.п.;
    not authoritative (нет флага AA или SOA зоны); unknown - сбой на стороне сканера (сеть недоступна)."""
    q = dns.message.make_query(zone, dns.rdatatype.SOA)
    q.flags &= ~dns.flags.RD
    for _ in range(LAME_TRIES):
        try:
            r = await _query(q, ip, LAME_TIMEOUT)
        except (dns.exception.Timeout, TimeoutError):
            continue
        except (dns.exception.DNSException, ValueError, EOFError):
            continue  # чужой или битый ответ: как тишина
        except OSError:
            return "unknown"
        rcode = r.rcode()
        if rcode != dns.rcode.NOERROR:
            return clean(dns.rcode.to_text(rcode), 20)
        name = dns.name.from_text(zone)
        if not (r.flags & dns.flags.AA) or not any(
                rr.rdtype == dns.rdatatype.SOA and rr.name == name for rr in r.answer):
            return "not authoritative"
        return "ok"
    return "timeout"


async def lame_checks(zone: str, ns: list[Target]) -> tuple[list[dict], bool, dict]:
    """(находки, ok, сведения). NS без публичного IPv4 не проверяется."""
    plan: list[tuple[Target, list[str]]] = []
    for t in ns:
        addrs = []
        for a in t.ipv4:
            try:
                if dnsx._allowed(ipaddress.ip_address(a)):
                    addrs.append(a)
            except ValueError:
                continue
        if addrs:
            plan.append((t, addrs[:LAME_ADDRS]))
    results = await asyncio.gather(*(asyncio.gather(*(soa_status(a, zone) for a in addrs)) for _, addrs in plan))
    good, lame, unknown = [], [], []
    for (t, addrs), got in zip(plan, results, strict=True):
        if "ok" in got:
            good.append(t.name)
        elif "unknown" in got:
            unknown.append(t.name)
        else:
            lame.append(f"NS {t.name}: " + ", ".join(
                f"{a} {'no answer after ' + str(LAME_TRIES) + ' attempts' if s == 'timeout' else s}"
                for a, s in zip(addrs, got, strict=True)))
    info = {"checked": len(plan), "answered": len(good), "lame": len(lame)}
    if not good:
        return [], False, info  # ни один NS не ответил: скорее сеть сканера, вывода не делаем
    out = []
    if lame:
        out.append(make(LAME_SOURCE, "dns.ns_lame", "DNS server does not answer for the zone (lame delegation)",
                        "low", zone, evidence="; ".join(lame),
                        remediation="Remove the server from the NS records of the zone and at the registrar, or "
                                    "configure it to serve the zone."))
    return out, not unknown, info


# ---------------------------------------------------------------- проверка домена
async def scan(host: str, zone: str, *, direct: bool, resolver=None) -> Result:
    """MX имени и NS его зоны. direct - можно ли спрашивать NS напрямую (dns_lame, не в пассивном профиле)."""
    d = Dns(resolver or discovery._resolver(), max_queries=MAX_QUERIES, budget=BUDGET)
    res = Result()
    has_zone = bool(zone) and "." in zone  # зоны верхнего уровня не спрашиваем
    mx_a, ns_a = await asyncio.gather(d.get(host, "MX"),
                                      d.get(zone, "NS") if has_zone else asyncio.sleep(0, None))
    mx = _mx_rows(mx_a.rows)[:MAX_MX]
    ns: list[Target] = []
    if ns_a is not None:
        ns = [Target(n) for n in sorted({_norm(getattr(rr, "target", rr)) for rr in ns_a.rows} - {""})][:MAX_NS]
    zones: dict[str, asyncio.Task] = {}
    try:
        await asyncio.gather(*(_check(d, t, zones) for t in [*mx, *ns]))
    finally:
        for task in zones.values():
            task.cancel()
    res.ok = (not d.failed and mx_a.status != FAIL and bool(zone) and (ns_a is None or ns_a.status != FAIL)
              and all(t.state for t in [*mx, *ns]))
    res.findings = _findings(host, zone, mx, ns)
    res.info = {"mx": {t.name: t.state or "unknown" for t in mx}, "ns": {t.name: t.state or "unknown" for t in ns},
                "dns_queries": d.queries}
    if d.errors:
        res.info["dns_errors"] = d.errors
    if direct and has_zone and ns:
        found, ok, info = await lame_checks(zone, [t for t in ns if t.state == "ok"])
        res.findings += found
        res.lame_ok = ok and all(t.state for t in ns)
        res.info["lame"] = info
    return res
