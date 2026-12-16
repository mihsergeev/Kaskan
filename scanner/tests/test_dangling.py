"""Висящие MX и NS (имя без адреса, домен, который можно зарегистрировать) и NS, которые не отвечают за зону.

Сеть не используется: резолвер и прямые запросы к NS подменяются. Адреса - документационная сеть 192.0.2.0/24."""

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import pytest

from kaskan_scanner import dangling, dnsx, mail

D = "example.invalid"


@pytest.fixture(autouse=True)
def doc_addresses_are_public(monkeypatch):
    real = dnsx._allowed
    monkeypatch.setattr(dnsx, "_allowed", lambda a: str(a).startswith("192.0.2.") or real(a))


def rd(rtype: str, text: str):
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype), text)


class FakeResolver:
    def __init__(self, answers: dict[tuple[str, str], object]):
        self.answers = answers
        self.asked: list[tuple[str, str]] = []

    async def resolve(self, name, rtype):
        self.asked.append((str(name), rtype))
        got = self.answers.get((str(name), rtype), dns.resolver.NoAnswer())
        if isinstance(got, Exception):
            raise got
        return got


def nx_via(name: str, target: str) -> dns.resolver.NXDOMAIN:
    """NXDOMAIN после CNAME name -> target, как его возвращает dnspython."""
    qname = dns.name.from_text(name)
    r = dns.message.make_response(dns.message.make_query(qname, "A"))
    r.find_rrset(r.answer, qname, dns.rdataclass.IN, dns.rdatatype.CNAME, create=True).add(
        rd("CNAME", target + "."), 300)
    r.set_rcode(dns.rcode.NXDOMAIN)
    return dns.resolver.NXDOMAIN(qnames=[qname], responses={qname: r})


def zone_answers() -> dict:
    return {
        (D, "MX"): [rd("MX", f"10 mx1.{D}."), rd("MX", "20 mx.gone-mail.invalid."), rd("MX", f"30 mx-old.{D}.")],
        (f"mx1.{D}", "A"): [rd("A", "192.0.2.25")],
        # MX в домене, которого нет: его можно зарегистрировать
        ("mx.gone-mail.invalid", "A"): dns.resolver.NXDOMAIN(),
        ("gone-mail.invalid", "NS"): dns.resolver.NXDOMAIN(),
        # имени нет, домен свой - просто ошибка записи
        (f"mx-old.{D}", "A"): dns.resolver.NXDOMAIN(),
        (D, "NS"): [rd("NS", f"ns1.{D}."), rd("NS", "ns.expired-dns.invalid."), rd("NS", f"ns2.{D}.")],
        (f"ns1.{D}", "A"): [rd("A", "192.0.2.53")],
        ("ns.expired-dns.invalid", "A"): dns.resolver.NXDOMAIN(),
        ("expired-dns.invalid", "NS"): dns.resolver.NXDOMAIN(),
        (f"ns2.{D}", "A"): dns.resolver.NoAnswer(),
        (f"ns2.{D}", "AAAA"): dns.resolver.NoAnswer(),
        ("invalid", "SOA"): [rd("SOA", "a.nic.invalid. h.nic.invalid. 1 2 3 4 5")],
    }


def test_registry_of():
    assert dangling.registry_of("mx.old.example.co.uk") == ("example.co.uk", "co.uk")
    assert dangling.registry_of("mx.oldco.invalid") == ("oldco.invalid", "invalid")
    assert dangling.registry_of("oldco.com.kz") == ("oldco.com.kz", "com.kz")
    # частная зона не из списка: домен второго уровня
    assert dangling.registry_of("x.user.github.io") == ("github.io", "io")
    assert dangling.registry_of("localhost") == ("", "")


async def test_dangling_mx_and_ns():
    fake = FakeResolver(zone_answers())
    res = await dangling.scan(D, D, direct=False, resolver=fake)
    assert res.ok is True and res.lame_ok is False
    by = {f["rule_id"]: f for f in res.findings}
    assert set(by) == {"dns.mx_dangling", "dns.mx_unresolvable", "dns.ns_dangling", "dns.ns_unresolvable"}
    mx = by["dns.mx_dangling"]
    # резервный MX (не наименьший приоритет) - medium
    assert (mx["source"], mx["severity"], mx["location"]) == ("dns_dangling", "medium", D)
    assert mx["evidence"] == ("MX 20 mx.gone-mail.invalid: NXDOMAIN, domain gone-mail.invalid does not exist in DNS "
                              "(not registered or on hold)")
    assert by["dns.mx_unresolvable"]["severity"] == "low"
    assert by["dns.mx_unresolvable"]["evidence"] == f"MX 30 mx-old.{D}: NXDOMAIN"
    ns = by["dns.ns_dangling"]
    assert (ns["severity"], ns["location"]) == ("high", D) and "NS ns.expired-dns.invalid: NXDOMAIN" in ns["evidence"]
    assert by["dns.ns_unresolvable"]["evidence"] == f"NS ns2.{D}: no A or AAAA record"
    # зона регистрации общая - спрашивается один раз; свой домен для mx-old проверен по NS
    assert fake.asked.count(("invalid", "SOA")) == 1
    assert res.info["mx"] == {f"mx1.{D}": "ok", "mx.gone-mail.invalid": "unregistered", f"mx-old.{D}": "unresolvable"}


async def test_primary_mx_dangling_via_cname_is_high():
    answers = {
        (D, "MX"): [rd("MX", f"10 mail.{D}.")],
        (f"mail.{D}", "A"): nx_via(f"mail.{D}", "mx.old-provider.invalid"),
        ("old-provider.invalid", "NS"): dns.resolver.NXDOMAIN(),
    }
    res = await dangling.scan(D, D, direct=False, resolver=FakeResolver(answers))
    (f,) = res.findings
    assert (f["rule_id"], f["severity"]) == ("dns.mx_dangling", "high")
    assert f["evidence"].startswith(f"MX 10 mail.{D}: NXDOMAIN (CNAME mx.old-provider.invalid), "
                                    "domain old-provider.invalid does not exist")


async def test_all_mx_broken_and_internal_names():
    answers = {
        (D, "MX"): [rd("MX", "10 mail.local."), rd("MX", "0 .")],
        ("mail.local", "A"): dns.resolver.NXDOMAIN(),
        ("mail.local", "NS"): dns.resolver.NXDOMAIN(),
        # зоны верхнего уровня local нет: зарегистрировать нельзя
        ("local", "SOA"): dns.resolver.NXDOMAIN(),
    }
    res = await dangling.scan(D, D, direct=False, resolver=FakeResolver(answers))
    (f,) = res.findings
    assert (f["rule_id"], f["severity"]) == ("dns.mx_unresolvable", "medium")
    assert f["evidence"] == "MX 10 mail.local: NXDOMAIN"
    # null MX и домен без MX - не находка
    answers = {(D, "MX"): [rd("MX", "0 .")]}
    res = await dangling.scan(D, D, direct=False, resolver=FakeResolver(answers))
    assert res.findings == [] and res.ok is True


async def test_dns_failure_is_not_clean():
    answers = zone_answers() | {("mx.gone-mail.invalid", "A"): dns.resolver.LifetimeTimeout()}
    res = await dangling.scan(D, D, direct=False, resolver=FakeResolver(answers))
    assert res.ok is False
    assert "dns.mx_dangling" not in {f["rule_id"] for f in res.findings}
    answers = zone_answers() | {("gone-mail.invalid", "NS"): dns.resolver.NoNameservers()}
    res = await dangling.scan(D, D, direct=False, resolver=FakeResolver(answers))
    assert res.ok is False and "dns.mx_dangling" not in {f["rule_id"] for f in res.findings}
    # зона объекта неизвестна (DNS не ответил на SOA) - NS не проверены
    res = await dangling.scan(D, "", direct=False, resolver=FakeResolver(zone_answers()))
    assert res.ok is False and not any(f["rule_id"].startswith("dns.ns_") for f in res.findings)


async def test_query_limit(monkeypatch):
    monkeypatch.setattr(dangling, "MAX_QUERIES", 3)
    res = await dangling.scan(D, D, direct=False, resolver=FakeResolver(zone_answers()))
    assert res.ok is False


# ---------------------------------------------------------------- NS не отвечают за зону
def soa_reply(q: dns.message.Message, *, aa: bool = True, rcode=dns.rcode.NOERROR, soa: bool = True):
    r = dns.message.make_response(q)
    if aa:
        r.flags |= dns.flags.AA
    r.set_rcode(rcode)
    if soa and rcode == dns.rcode.NOERROR:
        r.answer.append(dns.rrset.from_text(D + ".", 300, "IN", "SOA",
                                            f"ns1.{D}. hostmaster.{D}. 1 7200 3600 1209600 300"))
    return r


def lame_answers(n: int) -> dict:
    out = {(D, "MX"): dns.resolver.NoAnswer(),
           (D, "NS"): [rd("NS", f"ns{i}.{D}.") for i in range(n)]}
    out |= {(f"ns{i}.{D}", "A"): [rd("A", f"192.0.2.{60 + i}")] for i in range(n)}
    return out


def patch_query(monkeypatch, behavior: dict) -> list[str]:
    asked: list[str] = []

    async def query(q, ip, wait):
        asked.append(ip)
        assert not q.flags & dns.flags.RD  # без рекурсии
        b = behavior[ip]
        if isinstance(b, Exception):
            raise b
        return b(q)

    monkeypatch.setattr(dangling, "_query", query)
    return asked


async def test_lame_delegation(monkeypatch):
    asked = patch_query(monkeypatch, {
        "192.0.2.60": soa_reply,
        "192.0.2.61": dns.exception.Timeout(),
        "192.0.2.62": lambda q: soa_reply(q, rcode=dns.rcode.REFUSED),
        "192.0.2.63": lambda q: soa_reply(q, aa=False),
    })
    res = await dangling.scan(D, D, direct=True, resolver=FakeResolver(lame_answers(4)))
    assert res.ok is True and res.lame_ok is True
    (f,) = res.findings
    assert (f["source"], f["rule_id"], f["severity"], f["location"]) == ("dns_lame", "dns.ns_lame", "low", D)
    assert f["evidence"] == (f"NS ns1.{D}: 192.0.2.61 no answer after 3 attempts; NS ns2.{D}: 192.0.2.62 REFUSED; "
                             f"NS ns3.{D}: 192.0.2.63 not authoritative")
    assert asked.count("192.0.2.61") == dangling.LAME_TRIES and asked.count("192.0.2.60") == 1
    assert res.info["lame"] == {"checked": 4, "answered": 1, "lame": 3}


async def test_lame_needs_one_working_ns(monkeypatch):
    # ни один NS не ответил - скорее сеть сканера (перехват DNS, фильтр): вывода нет, покрытия нет
    patch_query(monkeypatch, {"192.0.2.60": dns.exception.Timeout(),
                              "192.0.2.61": lambda q: soa_reply(q, rcode=dns.rcode.SERVFAIL)})
    res = await dangling.scan(D, D, direct=True, resolver=FakeResolver(lame_answers(2)))
    assert res.findings == [] and res.lame_ok is False and res.ok is True
    # сеть сканера недоступна для одного из NS - его не судим, покрытия нет
    patch_query(monkeypatch, {"192.0.2.60": soa_reply, "192.0.2.61": OSError("network unreachable")})
    res = await dangling.scan(D, D, direct=True, resolver=FakeResolver(lame_answers(2)))
    assert res.findings == [] and res.lame_ok is False


async def test_lame_only_public_ipv4_and_not_passive(monkeypatch):
    answers = lame_answers(2) | {(f"ns1.{D}", "A"): [rd("A", "10.0.0.53")]}
    asked = patch_query(monkeypatch, {"192.0.2.60": soa_reply})
    res = await dangling.scan(D, D, direct=True, resolver=FakeResolver(answers))
    assert asked == ["192.0.2.60"] and res.findings == [] and res.lame_ok is True
    # пассивный профиль: к NS напрямую не обращаемся
    asked = patch_query(monkeypatch, {})
    res = await dangling.scan(D, D, direct=False, resolver=FakeResolver(answers))
    assert asked == [] and res.lame_ok is False and "lame" not in res.info


async def test_canonical_name_of_nxdomain():
    d = mail.Dns(FakeResolver({(f"mail.{D}", "A"): nx_via(f"mail.{D}", "mx.old-provider.invalid"),
                               (f"gone.{D}", "A"): dns.resolver.NXDOMAIN()}))
    got = await d.get(f"mail.{D}", "A")
    assert (got.status, got.cname) == (mail.NXDOMAIN, "mx.old-provider.invalid")
    got = await d.get(f"gone.{D}", "A")
    assert (got.status, got.cname) == (mail.NXDOMAIN, "")
