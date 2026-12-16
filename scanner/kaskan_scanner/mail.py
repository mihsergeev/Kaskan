"""Почта домена снаружи: SPF, DMARC, DKIM, MTA-STS и TLS-RPT. Только чтение.

DNS - запросы к резолверу, не к объекту: не больше MAX_QUERIES запросов и BUDGET секунд на домен.
К почтовым серверам (MX) не подключаемся и писем не отправляем: это чужие хосты.

Единственный HTTP-запрос - политика MTA-STS (RFC 8461): один GET https://mta-sts.<домен>/.well-known/mta-sts.txt
с проверкой сертификата, только если владелец сам опубликовал запись _mta-sts, только этот путь и только в
стандартном и глубоком профиле (пассивный к хостам не обращается). Хост mta-sts - не цель скана, поэтому Guard
к нему не применяется (как к NS в dnsx), но соединение идет только на публичный адрес вне сетей сканера.
Перенаправления не выполняем: отправители по RFC 8461 их тоже не выполняют.

Источники находок (coverage - закрывать ли прошлые находки):
- dns: прежние правила dns.spf_missing, dns.spf_permissive, dns.dmarc_missing, dns.dmarc_none - их отпечатки
  и решения людей не меняются; base_ok - на запросы MX, TXT и _dmarc DNS ответил определенно;
- mail: новые правила из DNS (SPF глубже, DMARC sp/pct, DKIM, запись MTA-STS, TLS-RPT, домен без MX);
- mta_sts: правила по самой политике MTA-STS (нужен HTTP-запрос).
Сбой DNS или лимит - не находка и не «чисто»: источник не попадает в coverage.
"""

import asyncio
import base64
import binascii
import ipaddress
import re
import ssl
from dataclasses import dataclass, field

import dns.exception
import dns.resolver
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from kaskan_scanner import checks, discovery, fingerprint
from kaskan_scanner.findings import make
from kaskan_scanner.guard import Guard, ip_class
from kaskan_scanner.text import clean

MAX_QUERIES = 70  # DNS-запросов на домен, с повторами после сбоя (без сбоев в худшем случае - 51)
BUDGET = 45.0  # секунд на все DNS-запросы домена
MAX_TXT = 4096  # символов одной TXT-записи (ключ DKIM 4096 бит - около 750)
MAX_RECORDS = 200  # записей одного ответа: у крупных доменов десятки TXT (подтверждения), SPF среди них не первая
DMARC_PARENTS = 4  # родителей, у которых ищем DMARC домена без своей записи
SPF_LOOKUP_LIMIT = 10  # RFC 7208 4.6.4: больше - permerror у получателя
SPF_MAX_COUNT = 30  # дальше дерево SPF не обходим: превышение уже видно
SPF_MAX_FETCH = 20  # записей SPF из include/redirect
SPF_MAX_DEPTH = 10
# Распространенные селекторы DKIM: перечислить селекторы домена нельзя, ищем по списку.
# default, dkim, mail - OpenDKIM, rspamd, Exim, iRedMail, mailcow и большинство хостингов (mail - и Яндекс 360);
# selector1/2 - Microsoft 365; google - Google Workspace; k1/k2 - Mailchimp, Mailgun; s1/s2 - SendGrid;
# smtp, mx - Mailgun; mailru - VK WorkMail (Mail.ru для бизнеса); yandex - старые настройки Яндекса;
# us - UniSender; beget - Beget; zoho - Zoho Mail; protonmail - Proton; fm1 - Fastmail; key1 - разное
SELECTORS = ("default", "dkim", "mail", "selector1", "selector2", "google", "k1", "k2", "s1", "s2", "smtp", "mx",
             "mailru", "yandex", "us", "beget", "zoho", "protonmail", "fm1", "key1")
DKIM_CONCURRENCY = 4
RETRY_PAUSE = 0.5
POLICY_PATH = "/.well-known/mta-sts.txt"
POLICY_MAX = 64 * 1024
POLICY_CONNECT = 8.0
MAX_AGE_MIN = 86400  # max_age политики enforce меньше суток - защита почти не держится между проверками
MAX_AGE_LIMIT = 31557600  # RFC 8461 3.2

OK, NODATA, NXDOMAIN, FAIL = "ok", "nodata", "nxdomain", "fail"


@dataclass
class Answer:
    status: str
    rows: list = field(default_factory=list)
    cname: str = ""  # NXDOMAIN после CNAME: несуществующее имя в конце цепочки


def _canonical(exc: dns.resolver.NXDOMAIN, name: str) -> str:
    """Имя, которого нет, если до него резолвер дошел по CNAME; иначе "" (имени нет само)."""
    try:
        got = clean(exc.canonical_name.to_text().rstrip(".").lower(), 253)
    except (TypeError, KeyError, AttributeError, ValueError):
        return ""
    return got if got and got != name.rstrip(".").lower() else ""


class Dns:
    """Запросы к резолверу с общим лимитом числа и времени. Сбой и лимит - FAIL и failed=True."""

    def __init__(self, resolver, max_queries: int | None = None, budget: float | None = None):
        """max_queries и budget - лимиты другой проверки (ct, dangling); по умолчанию - почты домена."""
        self.resolver = resolver
        self.left = MAX_QUERIES if max_queries is None else max_queries
        self.deadline = asyncio.get_running_loop().time() + (BUDGET if budget is None else budget)
        self.queries = 0
        self.failed = False
        self.errors: list[str] = []  # первые сбои: имя, тип, причина (в результат скана)

    def _fail(self, name: str, rtype: str, why: str) -> "Answer":
        self.failed = True
        if len(self.errors) < 5:
            self.errors.append(clean(f"{name} {rtype}: {why}", 300))
        return Answer(FAIL)

    async def get(self, name: str, rtype: str) -> Answer:
        """Ответ резолвера. Сбой (таймаут, SERVFAIL) повторяется один раз: резолверы отказывают на всплеске
        запросов, а один сбой лишает весь домен покрытия."""
        why = ""
        for attempt in range(2):
            if self.left <= 0 or asyncio.get_running_loop().time() >= self.deadline:
                return self._fail(name, rtype, why or "query limit")
            if attempt:
                await asyncio.sleep(RETRY_PAUSE)
            self.left -= 1
            self.queries += 1
            try:
                answer = await self.resolver.resolve(name, rtype)
            except dns.resolver.NXDOMAIN as exc:
                return Answer(NXDOMAIN, cname=_canonical(exc, name))
            except dns.resolver.NoAnswer:
                return Answer(NODATA)
            except (dns.exception.DNSException, OSError) as exc:
                why = type(exc).__name__
                continue
            return Answer(OK, list(answer)[:MAX_RECORDS])
        return self._fail(name, rtype, why)

    async def txt(self, name: str) -> Answer:
        a = await self.get(name, "TXT")
        return Answer(a.status, [txt_value(r) for r in a.rows])


def txt_value(rr) -> str:
    """Текст TXT-записи: строки записи склеиваются (длинная запись делится на части по 255)."""
    strings = getattr(rr, "strings", None)
    if strings is not None:
        raw = b"".join(s for s in strings if isinstance(s, bytes))[:MAX_TXT]
        return clean(raw, MAX_TXT)
    return clean(re.sub(r'"\s*"', "", str(rr)).strip().strip('"'), MAX_TXT)


def mx_names(rows: list) -> tuple[list[str], bool]:
    """(имена почтовых серверов, null MX - «почту не принимаем», RFC 7505)."""
    names: list[str] = []
    for rr in rows:
        exchange = getattr(rr, "exchange", None)
        name = exchange.to_text() if exchange is not None else (str(rr).split() or [""])[-1]
        names.append(clean(name.rstrip(".").lower(), 253))
    real = [n for n in names if n]
    return real, bool(names) and not real


# ---------------------------------------------------------------- DMARC
def dmarc_records(txt: list[str]) -> list[str]:
    return [t for t in txt if re.match(r"v\s*=\s*dmarc1\s*(;|$)", t, re.I)]


def dmarc_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";")[:30]:
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        if sep and key and key not in tags:
            tags[key] = value.strip().lower()
    return tags


def dmarc_policy(tags: dict[str, str], inherited: bool = False) -> str:
    """Политика для писем домена: none, quarantine или reject. Неизвестная или пустая p - как none
    (RFC 7489 6.6.3: запись с rua без p - p=none). У родителя для поддомена действует sp, если она есть."""
    if inherited and tags.get("sp") in ("none", "quarantine", "reject"):
        return tags["sp"]
    p = tags.get("p", "")
    return p if p in ("quarantine", "reject") else "none"


@dataclass
class Dmarc:
    ok: bool = True  # DNS ответил определенно на все запросы
    record: str = ""  # действующая запись (своя или родителя)
    where: str = ""  # имя _dmarc, откуда запись
    own: bool = True
    multiple: bool = False  # у имени несколько записей DMARC - получатели не применяют ни одну

    @property
    def policy(self) -> str:
        return dmarc_policy(dmarc_tags(self.record), not self.own) if self.record else ""


async def dmarc_lookup(d: Dns, host: str, own: Answer) -> Dmarc:
    """Своя запись _dmarc или, если ее нет, первая найденная у родителей (домен организации, RFC 7489 6.6.3,
    без списка публичных суффиксов: на зоне страны записи DMARC не бывает)."""
    if own.status == FAIL:
        return Dmarc(ok=False)
    records = dmarc_records(own.rows)
    if len(records) > 1:
        return Dmarc(multiple=True, where=f"_dmarc.{host}")
    if records:
        return Dmarc(record=records[0], where=f"_dmarc.{host}")
    labels = host.split(".")
    for i in range(1, min(len(labels) - 1, DMARC_PARENTS + 1)):
        parent = ".".join(labels[i:])
        a = await d.txt(f"_dmarc.{parent}")
        if a.status == FAIL:
            return Dmarc(ok=False)
        found = dmarc_records(a.rows)
        if len(found) == 1:
            return Dmarc(record=found[0], where=f"_dmarc.{parent}", own=False)
    return Dmarc()


# ---------------------------------------------------------------- SPF
_MECH = re.compile(r"^[+\-~?]?(include|a|mx|ptr|exists)(?=$|[:/])", re.I)
_ALL = re.compile(r"^[+\-~?]?all$", re.I)


def spf_terms(record: str) -> list[tuple[str, str]]:
    """Механизмы записи, которые требуют запроса DNS (RFC 7208 4.6.4): (механизм, домен или "").
    redirect при наличии all не действует (RFC 7208 6.1)."""
    terms = record.split()[1:200]
    has_all = any(_ALL.match(t) for t in terms)
    out: list[tuple[str, str]] = []
    for term in terms:
        low = term.lower()
        if low.startswith("redirect="):
            if not has_all:
                out.append(("redirect", low[9:].rstrip(".")))
            continue
        m = _MECH.match(low)
        if m:
            rest = low[m.end():]
            target = rest[1:].split("/", 1)[0].rstrip(".") if rest.startswith(":") else ""
            out.append((m.group(1), target))
    return out


@dataclass
class SpfTree:
    lookups: int = 0  # запросов DNS при проверке у получателя (нижняя граница, если complete=False)
    ptr: bool = False  # механизм ptr в своей записи
    missing: list[str] = field(default_factory=list)  # include/redirect на домен без одной записи SPF
    loop: bool = False
    complete: bool = True
    fetched: int = 0


async def _spf_of(d: Dns, name: str) -> tuple[str, str]:
    a = await d.txt(name)
    if a.status != OK:
        return a.status, ""
    found = checks.spf_records(a.rows)
    if len(found) == 1:
        return OK, found[0]
    return ("multiple" if found else NODATA), ""


async def spf_walk(d: Dns, host: str, record: str) -> SpfTree:
    """Обход include и redirect, как у получателя: каждый домен запрашиваем один раз, цикл не обходим."""
    tree = SpfTree()
    cache: dict[str, tuple[str, str]] = {}

    async def walk(rec: str, chain: tuple[str, ...]) -> None:
        targets: list[tuple[str, str]] = []
        for kind, target in spf_terms(rec):
            tree.lookups += 1
            if kind == "ptr" and len(chain) == 1:
                tree.ptr = True
            if kind not in ("include", "redirect"):
                continue
            if not target or "%" in target:
                continue  # макрос раскрывается только у получателя
            if target in chain:
                tree.loop = True
                continue
            targets.append((kind, target))
        if tree.lookups > SPF_MAX_COUNT:
            return  # превышение лимита уже видно, дальше не обходим
        if len(chain) > SPF_MAX_DEPTH:
            tree.complete = False
            return
        todo = list(dict.fromkeys(t for _, t in targets if t not in cache))
        room = SPF_MAX_FETCH - tree.fetched
        if len(todo) > room:
            tree.complete = False
            todo = todo[:max(room, 0)]
        tree.fetched += len(todo)
        for name, got in zip(todo, await asyncio.gather(*(_spf_of(d, n) for n in todo)), strict=True):
            cache[name] = got
        for kind, target in targets:
            got = cache.get(target)
            if got is None or got[0] == FAIL:
                tree.complete = False
                continue
            status, sub = got
            if status != OK:
                why = {NXDOMAIN: "the domain does not exist", NODATA: "no SPF record",
                       "multiple": "several SPF records"}[status]
                path = " -> ".join((*chain[1:], f"{kind}:{target}"))
                if len(tree.missing) < 10 and path not in tree.missing:
                    tree.missing.append(clean(f"{path} ({why})", 300))
                continue
            if tree.lookups <= SPF_MAX_COUNT:
                await walk(sub, (*chain, target))

    await walk(record, (host,))
    return tree


# ---------------------------------------------------------------- DKIM
_DKIM_HINT = re.compile(r"(?:^|;)\s*(?:v\s*=\s*dkim1|p\s*=|k\s*=)", re.I)


def dkim_check(host: str, selector: str, txt: list[str]) -> tuple[dict | None, list[dict]]:
    """Запись DKIM селектора: (сведения для результата или None - записи нет, находки).
    TXT без признаков DKIM (подстановочная запись *, подтверждение домена) - не запись DKIM."""
    records = [t for t in txt if _DKIM_HINT.search(t)]
    if not records:
        return None, []
    loc = f"{selector}._domainkey.{host}"
    info: dict = {"selector": selector}

    def invalid(why: str) -> tuple[dict, list[dict]]:
        info["error"] = why
        return info, [make("mail", "dns.dkim_invalid", "DKIM record is invalid", "low", loc, evidence=why,
                           remediation="Publish the DKIM record exactly as the mail service gives it: "
                                       "v=DKIM1; k=rsa; p=<public key>.")]

    if len(records) > 1:
        return invalid(f"{len(records)} DKIM records for one selector")
    tags: dict[str, str] = {}
    for part in records[0].split(";")[:30]:
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        if sep and key and key not in tags:
            tags[key] = re.sub(r"\s+", "", value)
    if "v" in tags and tags["v"].upper() != "DKIM1":
        return invalid(f"v={clean(tags['v'], 20)}")
    if "p" not in tags:
        return invalid("no p= (public key)")
    if not tags["p"]:
        info["revoked"] = True  # пустой p= - ключ отозван (RFC 6376 3.6.1), это не ошибка
        return info, []
    try:
        raw = base64.b64decode(tags["p"] + "=" * (-len(tags["p"]) % 4), validate=True)
    except (binascii.Error, ValueError):
        return invalid("p= is not base64")
    kind = tags.get("k", "rsa").lower()
    found: list[dict] = []
    if kind == "rsa":
        try:
            key = load_der_public_key(raw)
        except (ValueError, TypeError):
            return invalid("p= is not an RSA public key")
        if not isinstance(key, rsa.RSAPublicKey):
            return invalid("p= is not an RSA public key")
        bits = key.key_size
        info["key"] = f"rsa {bits}"
        if bits <= 1024:
            found.append(make("mail", "dns.dkim_weak_key", "DKIM key is too short",
                              "medium" if bits < 1024 else "low", loc, evidence=f"RSA {bits} bit",
                              remediation="Generate a new 2048-bit DKIM key under a new selector, switch signing "
                                          "to it, then remove the old record."))
    elif kind == "ed25519":
        if len(raw) != 32:
            return invalid("ed25519 key is not 32 bytes")
        info["key"] = "ed25519"
    else:
        return invalid(f"unknown key type k={clean(kind, 20)}")
    if "y" in tags.get("t", "").lower().split(":"):
        info["testing"] = True
        found.append(make("mail", "dns.dkim_testing", "DKIM key is in test mode (t=y)", "low", loc,
                          evidence=clean(f"t={tags['t']}", 60),
                          remediation="Remove t=y from the DKIM record once signing works: in test mode "
                                      "receivers treat failed signatures as unsigned."))
    return info, found


# ---------------------------------------------------------------- MTA-STS
def sts_record(txt: list[str]) -> tuple[str, str]:
    """Запись _mta-sts: (запись, ошибка). ("", "") - записи нет."""
    records = [t for t in txt if re.match(r"v\s*=\s*stsv1\s*(;|$)", t, re.I)]
    if not records:
        return "", ""
    if len(records) > 1:
        return records[0], f"{len(records)} v=STSv1 records (senders ignore them all)"
    tags = dmarc_tags(records[0])
    if not re.fullmatch(r"[a-z0-9]{1,32}", tags.get("id", "")):
        return records[0], "no valid id= (1-32 letters and digits)"
    return records[0], ""


def parse_policy(body: str) -> tuple[dict, str]:
    """Политика MTA-STS (RFC 8461 3.2): ({version, mode, max_age, mx}, ошибка)."""
    policy: dict = {"mx": []}
    for line in body.splitlines()[:200]:
        line = line.strip()
        if not line:
            continue
        key, sep, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not sep or not re.fullmatch(r"[a-z0-9_]{1,32}", key):
            return policy, clean(f"not a policy line: {line}", 120)
        if key == "mx":
            if len(policy["mx"]) < 50:
                policy["mx"].append(clean(value.lower().rstrip("."), 253))
        elif key in ("version", "mode", "max_age") and key not in policy:
            policy[key] = clean(value, 40)
    if policy.get("version", "").lower() != "stsv1":
        return policy, "no version: STSv1"
    mode = policy.get("mode", "").lower()
    if mode not in ("enforce", "testing", "none"):
        return policy, clean(f"mode is {policy.get('mode') or 'missing'}", 80)
    policy["mode"] = mode
    age = policy.get("max_age", "")
    if not age.isdigit() or int(age) > MAX_AGE_LIMIT:
        return policy, clean(f"max_age is {age or 'missing'}", 80)
    policy["max_age"] = int(age)
    if mode != "none" and not policy["mx"]:
        return policy, "no mx: lines"
    return policy, ""


def mx_match(pattern: str, name: str) -> bool:
    """Имя MX подходит под шаблон политики: точное имя или *.домен - ровно одна метка слева (RFC 8461 4.1)."""
    pattern, name = pattern.lower().rstrip("."), name.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return name.endswith(suffix) and len(name) > len(suffix) and "." not in name[:-len(suffix)]
    return pattern == name


def policy_url(host: str) -> str:
    return f"https://mta-sts.{host}{POLICY_PATH}"


def policy_checks(host: str, policy: dict, mx: list[str]) -> list[dict]:
    """Находки по разобранной политике и настоящим MX домена."""
    loc = policy_url(host)
    out: list[dict] = []
    mode = policy["mode"]
    if mode != "enforce":
        out.append(make("mta_sts", "dns.mta_sts_not_enforced", "MTA-STS policy is not enforced", "low", loc,
                        evidence=f"mode: {mode}",
                        remediation="Once the TLS reports show no failures, switch the policy to mode: enforce "
                                    "and change the id in the _mta-sts record."))
    if mode != "none":
        uncovered = [m for m in mx if not any(mx_match(p, m) for p in policy["mx"])]
        if uncovered:
            out.append(make("mta_sts", "dns.mta_sts_mx_mismatch", "MTA-STS policy does not cover all MX servers",
                            "medium" if mode == "enforce" else "low", loc,
                            evidence=clean(f"MX not in the policy: {', '.join(uncovered[:10])}; "
                                           f"policy mx: {', '.join(policy['mx'][:10])}", 600),
                            remediation="Add every MX host to the mx: lines of the policy (or a *.domain pattern), "
                                        "then change the id in the _mta-sts record: in enforce mode senders do "
                                        "not deliver to an MX that is not listed."))
    if mode == "enforce" and policy["max_age"] < MAX_AGE_MIN:
        out.append(make("mta_sts", "dns.mta_sts_max_age", "MTA-STS policy max_age is too short", "low", loc,
                        evidence=f"max_age: {policy['max_age']}",
                        remediation="Set max_age to at least a week (604800), better 31557600: senders keep the "
                                    "policy that long and stay protected between fetches."))
    return out


def _public(addr: str, guard: Guard | None) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip_class(ip) != "public":
        return False
    v4 = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    nets = guard.own_networks if guard is not None else []
    return not (v4.version == 4 and any(v4 in n for n in nets))


async def _connect(ip: str, name: str):
    ctx = ssl.create_default_context()  # цепочка и имя проверяются, как у отправителя почты
    return await asyncio.wait_for(asyncio.open_connection(ip, 443, ssl=ctx, server_hostname=name), POLICY_CONNECT)


async def fetch_policy(d: Dns, host: str, guard: Guard | None) -> tuple[str, str, str]:
    """GET политики MTA-STS: (состояние, пояснение, тело). Состояние: ok, unavailable (определенно не отдается:
    нет адреса, сертификат, отказ в соединении, не 200) или unknown (DNS или сеть не ответили - вывода нет)."""
    name = f"mta-sts.{host}"
    addrs: list[str] = []
    for rtype in ("A", "AAAA"):
        a = await d.get(name, rtype)
        if a.status == FAIL:
            return "unknown", "DNS did not answer", ""
        addrs += [clean(r.to_text() if hasattr(r, "to_text") else str(r), 64) for r in a.rows]
        if addrs:
            break
    if not addrs:
        return "unavailable", f"{name} has no address", ""
    public = [x for x in addrs if _public(x, guard)]
    if not public:
        return "unavailable", f"{name} resolves only to non-public addresses", ""
    try:
        reader, writer = await _connect(public[0], name)
    except ssl.SSLCertVerificationError as exc:
        return "unavailable", clean(f"certificate: {exc.verify_message or 'verify failed'}", 200), ""
    except ConnectionRefusedError:
        return "unavailable", f"{public[0]}:443 refused the connection", ""
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        return "unknown", clean(type(exc).__name__, 60), ""
    try:
        writer.write(f"GET {POLICY_PATH} HTTP/1.1\r\nHost: {name}\r\nUser-Agent: Kaskan-scan\r\n"
                     "Accept: text/plain\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        raw = await fingerprint._read(reader, POLICY_MAX + 16384, fingerprint.READ_TIMEOUT)
    except (OSError, ssl.SSLError):
        raw = b""
    finally:
        writer.close()
    status, headers, body = fingerprint.parse_response(raw, POLICY_MAX)
    if status is None:
        return "unknown", "no HTTP response", ""
    if status != 200:
        where = f" to {headers['location']}" if 300 <= status < 400 and headers.get("location") else ""
        return "unavailable", clean(f"GET {POLICY_PATH} -> {status}{where}", 300), ""
    return "ok", "", body


# ---------------------------------------------------------------- проверка домена
@dataclass
class Result:
    findings: list[dict] = field(default_factory=list)
    info: dict = field(default_factory=dict)
    base_ok: bool = True  # источник dns: MX, TXT и DMARC получены
    mail_ok: bool = True  # источник mail
    policy_ok: bool = True  # источник mta_sts


def base_checks(host: str, spf: list[str], dmarc: Dmarc) -> list[dict]:
    """Прежние правила (источник dns) для домена, который принимает почту."""
    out: list[dict] = []
    if not spf:
        out.append(make("dns", "dns.spf_missing", "SPF record is missing", "low", host,
                        remediation="Publish a TXT record v=spf1 listing the servers allowed to send mail."))
    for record in spf[:1]:
        qualifier = checks.spf_all(record)
        if qualifier in ("+", "?"):
            out.append(make("dns", "dns.spf_permissive", "SPF record allows any sender",
                            "medium" if qualifier == "+" else "low", host, evidence=clean(record, 300),
                            remediation="End the SPF record with -all (or ~all while testing) "
                                        "so that other servers cannot send mail for the domain."))
    if not dmarc.ok:
        return out
    loc = f"_dmarc.{host}"
    if not dmarc.record:
        out.append(make("dns", "dns.dmarc_missing", "DMARC record is missing", "low", loc,
                        evidence="several DMARC records: receivers apply none of them" if dmarc.multiple else "",
                        remediation="Publish _dmarc TXT v=DMARC1; p=quarantine or p=reject with reporting."))
    elif dmarc.policy == "none":
        src = "" if dmarc.own else f"{dmarc.where}: "
        out.append(make("dns", "dns.dmarc_none", "DMARC policy is p=none", "low", loc,
                        evidence=clean(src + dmarc.record.lower(), 200),
                        remediation="Move the DMARC policy to quarantine or reject."))
    return out


def dmarc_checks(host: str, dmarc: Dmarc) -> list[dict]:
    """Своя запись DMARC с p=quarantine/reject, которая на деле защищает не все письма."""
    if not dmarc.record or not dmarc.own or dmarc.policy == "none":
        return []
    tags = dmarc_tags(dmarc.record)
    loc = f"_dmarc.{host}"
    out: list[dict] = []
    if tags.get("sp") == "none":
        out.append(make("mail", "dns.dmarc_sp_none", "DMARC does not protect subdomains (sp=none)", "low", loc,
                        evidence=clean(dmarc.record, 200),
                        remediation="Remove sp=none (subdomains then follow p) or set sp=quarantine or sp=reject."))
    pct = tags.get("pct", "100")
    if pct.isdigit() and int(pct) < 100:
        out.append(make("mail", "dns.dmarc_pct", "DMARC policy applies only to part of the mail (pct<100)", "low",
                        loc, evidence=clean(dmarc.record, 200),
                        remediation="Raise pct to 100 (or remove it) once the DMARC reports show that legitimate "
                                    "mail passes."))
    return out


def spf_checks(host: str, spf: list[str], tree: SpfTree | None) -> list[dict]:
    out: list[dict] = []
    if len(spf) > 1:
        out.append(make("mail", "dns.spf_multiple", "Several SPF records (SPF fails with permerror)", "medium", host,
                        evidence=clean(" | ".join(spf[:5]), 600),
                        remediation="Merge everything into one v=spf1 record: with several records receivers "
                                    "treat SPF as a permanent error."))
    if tree is None:
        return out
    if tree.lookups > SPF_LOOKUP_LIMIT or tree.loop:
        count = f"{tree.lookups}" + ("+" if not tree.complete or tree.lookups > SPF_MAX_COUNT else "")
        out.append(make("mail", "dns.spf_lookups", "SPF needs more than 10 DNS lookups (permerror)", "medium", host,
                        evidence=clean(f"{count} DNS lookups (include, a, mx, ptr, exists, redirect), limit 10"
                                       + ("; include loop" if tree.loop else ""), 300),
                        remediation="Cut the number of include, a, mx and redirect in the SPF record and in the "
                                    "records it includes: drop senders you no longer use, replace a and mx with "
                                    "ip4/ip6 ranges."))
    if tree.missing:
        out.append(make("mail", "dns.spf_include_missing", "SPF includes a domain without an SPF record", "medium",
                        host, evidence=clean("; ".join(tree.missing), 600),
                        remediation="Remove the include (or redirect) or fix the name: receivers treat SPF as a "
                                    "permanent error, and an unregistered domain can be taken by anyone to send "
                                    "mail that passes your SPF."))
    if tree.ptr:
        out.append(make("mail", "dns.spf_ptr", "SPF uses the ptr mechanism", "info", host,
                        evidence=clean(spf[0], 300),
                        remediation="Replace ptr with ip4/ip6 ranges or include: ptr is slow, unreliable and "
                                    "RFC 7208 says not to use it."))
    return out


def spoofable_check(host: str, spf: list[str], dmarc: Dmarc) -> list[dict]:
    """Домен без почты (нет MX или null MX), но с адресом: письма от его имени не запрещены ни SPF -all, ни
    DMARC quarantine/reject (свой или родителя)."""
    if dmarc.policy in ("quarantine", "reject"):
        return []
    if len(spf) == 1 and checks.spf_all(spf[0]) == "-":
        return []
    spf_text = spf[0] if len(spf) == 1 else ("several records" if spf else "none")
    dmarc_text = (f"{dmarc.where}: {dmarc.record}" if dmarc.record
                  else "several records" if dmarc.multiple else "none")
    return [make("mail", "dns.nomail_spoofable", "Domain without mail can be used to send forged mail", "low", host,
                 evidence=clean(f"no MX; SPF: {spf_text}; DMARC: {dmarc_text}", 600),
                 remediation="Publish a null SPF record v=spf1 -all and _dmarc v=DMARC1; p=reject, and optionally "
                             "a null MX (MX 0 .).")]


async def scan(host: str, has_address: bool, *, fetch: bool, guard: Guard | None = None,
               resolver=None) -> Result:
    """Почта домена. fetch - можно ли запросить политику MTA-STS по HTTPS (не в пассивном профиле)."""
    d = Dns(resolver or discovery._resolver())
    res = Result()
    mx_a, txt_a, own_dmarc = await asyncio.gather(d.get(host, "MX"), d.txt(host), d.txt(f"_dmarc.{host}"))
    mx, null_mx = mx_names(mx_a.rows)
    spf = checks.spf_records(txt_a.rows)
    res.info = {"mx": mx[:10], "null_mx": null_mx, "spf": len(spf)}
    if FAIL in (mx_a.status, txt_a.status):
        res.base_ok = res.mail_ok = res.policy_ok = False
        res.info["dns_errors"] = d.errors
        return res
    if not mx and not has_address and not spf:
        return res  # имя не принимает и не отправляет почту и не адресует ничего: проверять нечего
    dmarc = await dmarc_lookup(d, host, own_dmarc)
    res.base_ok = dmarc.ok
    if dmarc.record:
        res.info["dmarc"] = {"policy": dmarc.policy, "from": dmarc.where}
        if not dmarc.own:
            res.info["dmarc"]["inherited"] = True  # запись родительского домена (экран результата пишет об этом)
    if mx:
        res.findings += base_checks(host, spf, dmarc)
    elif has_address and dmarc.ok:
        res.findings += spoofable_check(host, spf, dmarc)
    res.findings += dmarc_checks(host, dmarc)
    tree = await spf_walk(d, host, spf[0]) if len(spf) == 1 else None
    if tree is not None:
        res.info["spf_lookups"] = tree.lookups
    res.findings += spf_checks(host, spf, tree)
    # DKIM - у домена, который принимает почту или отправляет ее (есть SPF)
    if mx or spf:
        sem = asyncio.Semaphore(DKIM_CONCURRENCY)

        async def one(sel: str) -> Answer:
            async with sem:
                return await d.txt(f"{sel}._domainkey.{host}")

        keys: list[dict] = []
        for sel, a in zip(SELECTORS, await asyncio.gather(*(one(s) for s in SELECTORS)), strict=True):
            info, found = dkim_check(host, sel, a.rows) if a.status == OK else (None, [])
            if info is not None:
                keys.append(info)
            res.findings += found
        res.info["dkim"] = keys  # пусто - ни один распространенный селектор не найден; это не находка
    res.policy_ok = await sts_checks(d, host, mx, res, fetch, guard)
    res.info["dns_queries"] = d.queries
    if d.errors:
        res.info["dns_errors"] = d.errors
    res.mail_ok = not d.failed and (tree is None or tree.complete)
    res.policy_ok = res.policy_ok and not d.failed
    return res


async def sts_checks(d: Dns, host: str, mx: list[str], res: Result, fetch: bool, guard: Guard | None) -> bool:
    """MTA-STS и TLS-RPT домена с MX. Возвращает, определен ли результат политики (источник mta_sts)."""
    if not mx:
        return True
    a = await d.txt(f"_mta-sts.{host}")
    if a.status == FAIL:
        return False
    record, error = sts_record(a.rows)
    if not record:
        res.findings.append(make("mail", "dns.mta_sts_missing", "MTA-STS is not configured", "low", f"_mta-sts.{host}",
                                 remediation="Publish an MTA-STS policy (mode: testing, then enforce) and the "
                                             "_mta-sts TXT record, so that senders deliver mail only over TLS "
                                             "with a valid certificate."))
        return True
    res.info["mta_sts"] = {"record": True}
    rpt = await d.txt(f"_smtp._tls.{host}")
    if rpt.status != FAIL:
        if not [t for t in rpt.rows if re.match(r"v\s*=\s*tlsrptv1\s*;.*rua\s*=", t, re.I)]:
            res.findings.append(make("mail", "dns.tlsrpt_missing", "TLS-RPT is not configured", "low",
                                     f"_smtp._tls.{host}",
                                     remediation="Publish _smtp._tls TXT v=TLSRPTv1; rua=mailto:<address> to get "
                                                 "reports about failed TLS deliveries to your MX."))
    if error:
        res.findings.append(make("mail", "dns.mta_sts_invalid", "MTA-STS record or policy is invalid", "low",
                                 f"_mta-sts.{host}", evidence=clean(f"{record}: {error}", 400),
                                 remediation="Publish one TXT record v=STSv1; id=<new id> at _mta-sts."))
        return True  # отправители политику не запросят
    if not fetch:
        return False
    state, why, body = await fetch_policy(d, host, guard)
    if state == "unknown":
        return False
    loc = policy_url(host)
    if state == "unavailable":
        res.findings.append(make("mta_sts", "dns.mta_sts_unavailable", "MTA-STS policy is not available", "low", loc,
                                 evidence=why,
                                 remediation="Serve the policy at this address over HTTPS with a valid certificate "
                                             "for mta-sts.<domain>, with status 200 and no redirect."))
        res.info["mta_sts"]["policy"] = "unavailable"
        return True
    policy, error = parse_policy(body)
    if error:
        res.findings.append(make("mta_sts", "dns.mta_sts_invalid", "MTA-STS record or policy is invalid", "low", loc,
                                 evidence=error,
                                 remediation="Fix the policy: version: STSv1, mode: enforce or testing, an mx: line "
                                             "per MX host and max_age in seconds."))
        res.info["mta_sts"]["policy"] = "invalid"
        return True
    res.info["mta_sts"].update({"mode": policy["mode"], "max_age": policy["max_age"]})
    res.findings += policy_checks(host, policy, mx)
    return True
