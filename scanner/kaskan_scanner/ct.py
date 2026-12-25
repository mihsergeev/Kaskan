"""Сертификаты домена из журналов Certificate Transparency (crt.sh). Только чтение.

Один запрос к crt.sh на объект (тот же, что дает поддомены; повтор - только после 502/503/504): не больше
CRTSH_MAX_BYTES байт и CRTSH_BUDGET секунд, не больше MAX_ROWS строк. Ответ crt.sh - недоверенные данные:
имена проверяются по форме и обрезаются. К найденным именам не подключаемся (поддомены сканирует админ,
добавив их объектами), все остальное - запросы к резолверу: не больше MAX_QUERIES за BUDGET секунд.

В журналах есть и пре-сертификаты, и сами сертификаты: один сертификат - одна пара (УЦ, серийный номер).

Правило (источник ct) - tls.ct_caa_mismatch: действующий сертификат выпустил УЦ, которого не разрешает CAA
имени (RFC 8659: первая CAA-запись вверх от имени, для wildcard - issuewild, если он есть). УЦ обязан проверять
CAA при выпуске, поэтому это либо выпуск в обход политики, либо CAA сменили после выпуска (тогда продление у
этого УЦ не пройдет). medium, если такой сертификат выпущен за FRESH_DAYS дней, иначе low: старый сертификат
чаще всего остался от прежнего УЦ. Одна находка на имя с записью CAA. УЦ узнаем по организации издателя (CAS);
неизвестный УЦ - не находка, а сведения (result["ct"]["unknown_issuers"]). Отзыв сертификата crt.sh в JSON
не отдает: отозванный сертификат тоже попадет в находку.

Чего нет и почему:
- «сертификат имени скоро истекает, а нового нет»: crt.sh отстает от журналов на недели (в декабре 2026 его
  последний опрос журналов - 14.10.2026, сертификатов Let's Encrypt новее конца сентября у него нет), и такое
  правило давало бы находку на каждое имя с коротким сертификатом. Сертификат самого объекта проверяет
  tls_cert по соединению;
- всплески выпусков (например, wildcard от нового УЦ): хостинги и CDN выпускают сертификаты постоянно, без CAA
  отличить чужой выпуск от своего нечем. Сколько действующих сертификатов у какого УЦ и дата самого нового -
  в result["ct"] (issuers, newest).
"""

import asyncio
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx

from kaskan_scanner import discovery
from kaskan_scanner.findings import make
from kaskan_scanner.mail import FAIL, OK, Dns
from kaskan_scanner.text import clean, json_loads

SOURCE = "ct"
CRTSH_URL = "https://crt.sh/"
CRTSH_TIMEOUT = 25.0  # на соединение и паузу между порциями ответа
CRTSH_BUDGET = 90.0  # на весь запрос с повтором
CRTSH_RETRY_PAUSE = 3.0
CRTSH_MAX_BYTES = 16 * 1024 * 1024  # средний домен - сотни КБ; на очень больших crt.sh сам отказывает
MAX_ROWS = 60000  # больше в 16 МБ не помещается: лимит по размеру срабатывает раньше
MAX_SUBDOMAINS = 500
FRESH_DAYS = 30
MAX_CAA_NAMES = 100  # имен действующих сертификатов, для которых ищем CAA
MAX_FINDINGS = 30
# худший случай без сбоев: CAA каждого имени и его родителей до зоны верхнего уровня - для 100 имен одного
# домена около 100 + 3; с повтором после сбоя - лимит
MAX_QUERIES = 150
BUDGET = 45.0
CONCURRENCY = 8

_NAME = re.compile(r"^(\*\.)?[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$")
_ORG = re.compile(r'(?:^|,\s*)O=("(?:[^"]|"")*"|[^,]*)')

# УЦ по организации издателя -> идентификаторы, которые УЦ принимает в CAA (из их документации).
# Лишний идентификатор только убирает находку, поэтому списки широкие. Бренды-реселлеры, которые выпускают
# у того же УЦ (ZeroSSL, cPanel, GoGetSSL - Sectigo; Thawte, GeoTrust, RapidSSL - DigiCert), - к своему УЦ.
CAS: list[tuple[re.Pattern, str, frozenset[str]]] = [
    (re.compile(r"^let's encrypt$"), "Let's Encrypt", frozenset({"letsencrypt.org"})),
    (re.compile(r"sectigo|comodo|usertrust|zerossl|^cpanel|gogetssl"), "Sectigo",
     frozenset({"sectigo.com", "comodoca.com", "comodo.com", "usertrust.com", "trust-provider.com", "zerossl.com",
                "gogetssl.com"})),
    (re.compile(r"digicert|thawte|geotrust|rapidssl|symantec"), "DigiCert",
     frozenset({"digicert.com", "www.digicert.com", "digicert.ne.jp", "cybertrust.ne.jp", "symantec.com",
                "thawte.com", "geotrust.com", "rapidssl.com", "digitalcertvalidation.com"})),
    (re.compile(r"globalsign"), "GlobalSign", frozenset({"globalsign.com"})),
    (re.compile(r"^google trust services"), "Google Trust Services", frozenset({"pki.goog", "google.com"})),
    (re.compile(r"^amazon"), "Amazon", frozenset({"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"})),
    (re.compile(r"godaddy|starfield"), "GoDaddy", frozenset({"godaddy.com", "starfieldtech.com"})),
    (re.compile(r"^ssl corporation$|^ssl\.com"), "SSL.com", frozenset({"ssl.com"})),
    (re.compile(r"^entrust"), "Entrust", frozenset({"entrust.net", "affirmtrust.com"})),
    (re.compile(r"^buypass"), "Buypass", frozenset({"buypass.com", "buypass.no"})),
    (re.compile(r"hellenic academic|harica"), "HARICA", frozenset({"harica.gr"})),
    (re.compile(r"unizeto|asseco|certum"), "Certum", frozenset({"certum.pl", "certum.eu"})),
    (re.compile(r"^actalis"), "Actalis", frozenset({"actalis.it"})),
    (re.compile(r"identrust"), "IdenTrust", frozenset({"identrust.com"})),
    (re.compile(r"^certainly$"), "Certainly", frozenset({"certainly.com"})),
]


@dataclass
class Cert:
    id: int
    issuer: str
    org: str
    not_before: datetime
    not_after: datetime
    names: set[str]


@dataclass
class Result:
    findings: list[dict] = field(default_factory=list)
    info: dict = field(default_factory=dict)
    ok: bool = True


# ---------------------------------------------------------------- crt.sh
async def _get(client: httpx.AsyncClient, host: str) -> tuple[int, bytes | None]:
    async with client.stream("GET", CRTSH_URL, params={"q": f"%.{host}", "output": "json"},
                             headers={"User-Agent": "Kaskan"}) as r:
        if r.status_code != 200:
            return r.status_code, None
        body = bytearray()
        async for chunk in r.aiter_bytes():
            body += chunk
            if len(body) > CRTSH_MAX_BYTES:
                return r.status_code, None
        return r.status_code, bytes(body)


async def fetch(host: str) -> list[dict] | None:
    """Строки crt.sh по имени и его поддоменам. Запрос идет к crt.sh, не к цели. None - crt.sh не ответил
    или ответ больше лимита."""
    try:
        async with asyncio.timeout(CRTSH_BUDGET), \
                httpx.AsyncClient(timeout=CRTSH_TIMEOUT, follow_redirects=False) as client:
            status, body = await _get(client, host)
            if status in (502, 503, 504):  # crt.sh часто перегружен: одна попытка еще
                await asyncio.sleep(CRTSH_RETRY_PAUSE)
                status, body = await _get(client, host)
        if body is None:
            return None
        # ответ до CRTSH_MAX_BYTES: разбор в потоке (не держит цикл событий), глубина вложенности ограничена
        rows = await asyncio.to_thread(_parse, body)
    except (httpx.HTTPError, ValueError, RecursionError, TimeoutError):
        return None
    if not isinstance(rows, list):
        return None
    return [r for r in rows[:MAX_ROWS] if isinstance(r, dict)]


def _parse(body: bytes):
    return json_loads(body.decode("utf-8", "replace"))


def _in_domain(name: str, host: str) -> bool:
    return name == host or name.endswith("." + host)


def _names(row: dict) -> set[str]:
    out: set[str] = set()
    for name in str(row.get("name_value", ""))[:20000].split("\n")[:200]:
        name = clean(name.strip().lower().rstrip("."), 253)
        if _NAME.match(name):
            out.add(name)
    return out


def names(rows: list[dict], host: str) -> list[str]:
    """Имена поддоменов (без «*.») из ответа crt.sh: только само имя и его поддомены - в одном сертификате
    бывают чужие имена (otherexample.invalid - не поддомен example.invalid)."""
    out: set[str] = set()
    for row in rows:
        for name in _names(row):
            name = name.removeprefix("*.")
            if _in_domain(name, host):
                out.add(name)
    return sorted(out)[:MAX_SUBDOMAINS]


def _date(value) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(value)[:32])
    except ValueError:
        return None
    return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)


def org_of(issuer: str) -> str:
    """Организация (O=) из имени издателя в виде crt.sh: «C=US, O=Let's Encrypt, CN=R11»."""
    m = _ORG.search(issuer)
    if not m:
        return ""
    value = m.group(1).strip()
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        value = value[1:-1].replace('""', '"')
    return clean(value, 120)


def ca_of(org: str) -> tuple[str, frozenset[str]] | None:
    low = org.lower()
    for pattern, label, ids in CAS:
        if pattern.search(low):
            return label, ids
    return None


def certs(rows: list[dict], host: str, now: datetime) -> list[Cert]:
    """Действующие сертификаты с именами из домена, новые первыми. Пре-сертификат и сертификат - один
    сертификат (УЦ, серийный номер)."""
    out: dict[tuple, Cert] = {}
    for row in rows:
        na, nb = _date(row.get("not_after")), _date(row.get("not_before"))
        if na is None or nb is None or not nb <= now < na:
            continue
        in_domain = {n for n in _names(row) if _in_domain(n.removeprefix("*."), host)}
        if not in_domain:
            continue
        issuer = clean(str(row.get("issuer_name", "")), 300)
        key = (str(row.get("issuer_ca_id", issuer))[:40], clean(str(row.get("serial_number", "")), 80) or
               str(row.get("id", "")))
        try:
            cid = int(row.get("id", 0))
        except (TypeError, ValueError):
            cid = 0
        got = out.get(key)
        if got is None:
            out[key] = Cert(cid, issuer, org_of(issuer), nb, na, in_domain)
        else:
            got.names |= in_domain
            if cid and (not got.id or cid < got.id):
                got.id = cid
    return sorted(out.values(), key=lambda c: (c.not_before, c.id), reverse=True)


def _day(d: datetime) -> str:
    return d.strftime("%Y-%m-%d")


# ---------------------------------------------------------------- CAA
def caa_allows(rows: list, wildcard: bool) -> set[str] | None:
    """Кого разрешает набор CAA для имени: множество идентификаторов УЦ (пусто - никого), None - без ограничений.
    RFC 8659: для wildcard - issuewild, если он есть, иначе issue."""
    issue: list[str] = []
    wild: list[str] = []
    for rr in rows[:50]:
        tag = getattr(rr, "tag", b"")
        value = getattr(rr, "value", b"")
        tag = (tag.decode("ascii", "replace") if isinstance(tag, bytes) else str(tag)).lower()
        value = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
        domain = clean(value.split(";", 1)[0].strip().lower().rstrip("."), 253)
        if tag == "issue":
            issue.append(domain)
        elif tag == "issuewild":
            wild.append(domain)
    props = wild if wildcard and wild else issue
    if not props:
        return None
    return {p for p in props if p}


class Caa:
    """Поиск CAA вверх от имени (RFC 8659) с общим кэшем: (имя с CAA, записи), ("", []) - CAA нет нигде,
    None - DNS не ответил. Самый верхний уровень (зона страны или .com) не спрашиваем, как discovery.caa_present."""

    def __init__(self, d: Dns, sem: asyncio.Semaphore):
        self.d = d
        self.sem = sem
        self.cache: dict[str, asyncio.Future] = {}

    async def _own(self, name: str):
        async with self.sem:
            return await self.d.get(name, "CAA")

    async def find(self, name: str) -> tuple[str, list] | None:
        while "." in name:
            if name not in self.cache:
                self.cache[name] = asyncio.ensure_future(self._own(name))
            a = await asyncio.shield(self.cache[name])
            if a.status == FAIL:
                return None
            if a.status == OK and a.rows:
                return name, a.rows
            name = name.split(".", 1)[1]
        return "", []

    def close(self) -> None:
        for f in self.cache.values():
            f.cancel()


def _caa_text(allowed: set[str]) -> str:
    return ", ".join(sorted(allowed)[:8]) if allowed else 'no CA (issue ";")'


async def caa_mismatch(d: Dns, valid: list[Cert], now: datetime, sem: asyncio.Semaphore,
                       unknown: set[str]) -> tuple[list[dict], bool]:
    """Действующие сертификаты от УЦ, которых не разрешает CAA имени: одна находка на имя с записью CAA."""
    caa = Caa(d, sem)
    todo: list[tuple[Cert, str, str, frozenset[str]]] = []
    seen: set[str] = set()
    complete = True
    for c in valid:
        ca = ca_of(c.org)
        if ca is None:
            unknown.add(c.org or c.issuer[:120])
            continue
        for n in sorted(c.names):
            if n not in seen:
                if len(seen) >= MAX_CAA_NAMES:
                    complete = False
                    continue
                seen.add(n)
            todo.append((c, n, ca[0], ca[1]))
    names_ = sorted({n for _, n, _, _ in todo})
    try:
        found = await asyncio.gather(*(caa.find(n.removeprefix("*.")) for n in names_))
    finally:
        caa.close()
    relevant = dict(zip(names_, found, strict=True))
    if any(v is None for v in relevant.values()):
        complete = False
    # имя с CAA -> УЦ -> сертификаты (новые первыми)
    bad: dict[str, dict[str, list[tuple[Cert, str]]]] = {}
    allowed_at: dict[str, set[str]] = {}
    for c, n, label, ids in todo:
        got = relevant.get(n)
        if not got or not got[0]:
            continue
        owner, rows = got
        allowed = caa_allows(rows, n.startswith("*."))
        if allowed is None or allowed & ids:
            continue
        allowed_at.setdefault(owner, set()).update(allowed)
        per_ca = bad.setdefault(owner, {}).setdefault(label, [])
        if all(x[0] is not c for x in per_ca):
            per_ca.append((c, n))
    out: list[dict] = []
    fresh = now - timedelta(days=FRESH_DAYS)
    for owner in sorted(bad)[:MAX_FINDINGS]:
        parts, recent = [], False
        for label, items in sorted(bad[owner].items()):
            recent = recent or any(c.not_before >= fresh for c, _ in items)
            shown = "; ".join(f"crt.sh id {c.id} for {n}, issued {_day(c.not_before)}, valid until {_day(c.not_after)}"
                              for c, n in items[:3])
            more = f" and {len(items) - 3} more" if len(items) > 3 else ""
            parts.append(f"{label}: {shown}{more}")
        out.append(make(SOURCE, "tls.ct_caa_mismatch",
                        "Certificate issued by a CA that the CAA record does not allow",
                        "medium" if recent else "low", owner,
                        evidence=f"CAA at {owner} allows {_caa_text(allowed_at[owner])}. " + " | ".join(parts),
                        remediation="If you ordered the certificate, add its CA to the CAA record; if not, have the "
                                    "CA revoke it and find out who requested it."))
    return out, complete


# ---------------------------------------------------------------- проверка домена
async def check(host: str, rows: list[dict], *, resolver=None, now: datetime | None = None) -> Result:
    """Правила по сертификатам из crt.sh (rows - ответ fetch)."""
    now = now or datetime.now(UTC)
    res = Result()
    valid = certs(rows, host, now)
    issuers: dict[str, int] = {}
    for c in valid:
        ca = ca_of(c.org)
        label = ca[0] if ca else (c.org or "unknown")
        issuers[label] = issuers.get(label, 0) + 1
    d = Dns(resolver or discovery._resolver(), max_queries=MAX_QUERIES, budget=BUDGET)
    unknown: set[str] = set()
    res.findings, complete = await caa_mismatch(d, valid, now, asyncio.Semaphore(CONCURRENCY), unknown)
    res.ok = complete and not d.failed
    newest = max((c.not_before for c in valid), default=None)
    res.info = {"certs": len(valid), "issuers": dict(sorted(issuers.items())[:20]), "dns_queries": d.queries}
    if newest:
        res.info["newest"] = _day(newest)  # видно, насколько свежи данные crt.sh по домену
    if unknown:
        res.info["unknown_issuers"] = sorted(unknown)[:10]
    if d.errors:
        res.info["dns_errors"] = d.errors
    return res
