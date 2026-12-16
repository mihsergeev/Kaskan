"""Проверки DNS снаружи: передача зоны (AXFR), захват поддоменов по висящему CNAME, security.txt.
(crt.sh - в test_ct.py.)

Сеть не используется: резолвер и TCP-соединение с NS подменяются, ответы AXFR собираются dnspython."""

import asyncio
import ipaddress
from datetime import UTC, datetime

import dns.message
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import pytest

from kaskan_scanner import checks, dnsx

ZONE = "example.invalid"
SOA = "ns1.example.invalid. hostmaster.example.invalid. 1 7200 3600 1209600 300"


@pytest.fixture(autouse=True)
def doc_addresses_are_public(monkeypatch):
    """В тестах NS живут в документационной сети 192.0.2.0/24: считаем ее публичной."""
    real = dnsx._allowed
    monkeypatch.setattr(dnsx, "_allowed", lambda a: str(a).startswith("192.0.2.") or real(a))
    return real


def rd(rtype: str, text: str):
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype), text)


class FakeResolver:
    def __init__(self, answers: dict[tuple[str, str], object], delay: float = 0):
        self.answers = answers
        self.asked: list[tuple[str, str]] = []
        self.delay = delay

    async def resolve(self, name, rtype):
        self.asked.append((str(name), rtype))
        if self.delay:
            await asyncio.sleep(self.delay)
        got = self.answers.get((str(name), rtype), dns.resolver.NoAnswer())
        if isinstance(got, Exception):
            raise got
        return got


# ---------------------------------------------------------------- захват поддоменов
def test_service_of():
    assert dnsx.service_of("old-app.azurewebsites.net.") == "Azure App Service"
    assert dnsx.service_of("x.trafficmanager.net") == "Azure Traffic Manager"
    assert dnsx.service_of("vm1.westeurope.cloudapp.azure.com") == "Azure Virtual Machines"
    assert dnsx.service_of("shop.us-east-1.elasticbeanstalk.com") == "AWS Elastic Beanstalk"
    assert dnsx.service_of("forum.trydiscourse.com") == "Discourse"
    # имя самого сервиса и похожие домены - не цель для захвата
    assert dnsx.service_of("azurewebsites.net") == ""
    assert dnsx.service_of("x.azurewebsites.net.example.invalid") == ""
    assert dnsx.service_of("elasticbeanstalk.com") == ""
    # службы, где захват виден только по ответу HTTP, по DNS не проверяются
    assert dnsx.service_of("x.herokuapp.com") == ""
    assert dnsx.service_of("user.github.io") == ""


async def test_takeover_dangling_cname(monkeypatch):
    fake = FakeResolver({
        ("old.example.invalid", "CNAME"): [rd("CNAME", "old-app.azurewebsites.net.")],
        ("old-app.azurewebsites.net", "A"): dns.resolver.NXDOMAIN(),
        # цель на сервисе существует - захватить нельзя
        ("app.example.invalid", "CNAME"): [rd("CNAME", "live-app.azurewebsites.net.")],
        ("live-app.azurewebsites.net", "A"): [rd("A", "192.0.2.10")],
        # CNAME не на уязвимый сервис - цель не спрашиваем
        ("www.example.invalid", "CNAME"): [rd("CNAME", "lb.example.invalid.")],
        ("gone.example.invalid", "CNAME"): dns.resolver.NXDOMAIN(),
    })
    monkeypatch.setattr(dnsx.discovery, "_resolver", lambda: fake)
    found, ok = await dnsx.takeover_checks(["example.invalid", "old.example.invalid", "app.example.invalid",
                                            "www.example.invalid", "gone.example.invalid", "OLD.example.invalid."])
    assert ok is True
    assert len(found) == 1
    f = found[0]
    assert (f["source"], f["rule_id"], f["severity"], f["location"]) == (
        "takeover", "dns.takeover", "high", "old.example.invalid")
    assert f["evidence"] == "old.example.invalid CNAME old-app.azurewebsites.net (NXDOMAIN)"
    assert "Azure App Service" in f["remediation"]
    assert ("lb.example.invalid", "A") not in fake.asked
    # одинаковые имена спрашиваются один раз
    assert fake.asked.count(("old.example.invalid", "CNAME")) == 1


async def test_takeover_dns_failure_is_not_clean(monkeypatch):
    # сбой на запросе CNAME или цели - ни находки, ни покрытия
    for answers in ({("old.example.invalid", "CNAME"): dns.resolver.LifetimeTimeout()},
                    {("old.example.invalid", "CNAME"): [rd("CNAME", "old-app.azurewebsites.net.")],
                     ("old-app.azurewebsites.net", "A"): dns.resolver.NoNameservers()}):
        monkeypatch.setattr(dnsx.discovery, "_resolver", lambda a=answers: FakeResolver(a))
        assert await dnsx.takeover_checks(["old.example.invalid"]) == ([], False)


async def test_takeover_limits(monkeypatch):
    monkeypatch.setattr(dnsx.discovery, "_resolver", lambda: FakeResolver({}))
    monkeypatch.setattr(dnsx, "TAKEOVER_MAX_NAMES", 3)
    names = [f"n{i}.example.invalid" for i in range(5)]
    # имен больше лимита: проверены не все - покрытия нет
    assert await dnsx.takeover_checks(names) == ([], False)
    assert await dnsx.takeover_checks(names[:3]) == ([], True)
    # предел времени
    monkeypatch.setattr(dnsx.discovery, "_resolver", lambda: FakeResolver({}, delay=5))
    monkeypatch.setattr(dnsx, "TAKEOVER_BUDGET", 0.05)
    assert await dnsx.takeover_checks(names[:2]) == ([], False)


# ---------------------------------------------------------------- AXFR
class FakeWriter:
    def __init__(self, reader: asyncio.StreamReader, answer):
        self.reader = reader
        self.answer = answer
        self.closed = False

    def write(self, data: bytes) -> None:
        query = dns.message.from_wire(data[2:])
        assert query.question[0].rdtype == dns.rdatatype.AXFR
        assert data[:2] == (len(data) - 2).to_bytes(2, "big")
        for msg in self.answer(query):
            wire = msg.to_wire()
            self.reader.feed_data(len(wire).to_bytes(2, "big") + wire)
        self.reader.feed_eof()

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        pass


def zone_answer(records: int, *, chunks: int = 1, end: bool = True):
    """Ответ сервера, который отдает зону: SOA, records A-записей (в chunks сообщениях), SOA."""
    def answer(query):
        rrs = [dns.rrset.from_text(f"{ZONE}.", 300, "IN", "SOA", SOA)]
        rrs += [dns.rrset.from_text(f"h{i}.{ZONE}.", 300, "IN", "A", f"192.0.2.{i % 250 + 1}") for i in range(records)]
        if end:
            rrs.append(dns.rrset.from_text(f"{ZONE}.", 300, "IN", "SOA", SOA))
        size = -(-len(rrs) // chunks)
        out = []
        for n in range(0, len(rrs), size):
            msg = dns.message.make_response(query)
            msg.answer = rrs[n:n + size]
            out.append(msg)
        return out
    return answer


def refused(query):
    msg = dns.message.make_response(query)
    msg.set_rcode(dns.rcode.REFUSED)
    return [msg]


def patch_connect(monkeypatch, by_ip: dict[str, object]) -> list[str]:
    asked: list[str] = []

    async def connect(ip, port=53):
        asked.append(ip)
        got = by_ip[ip]
        if isinstance(got, BaseException):
            raise got
        reader = asyncio.StreamReader()
        return reader, FakeWriter(reader, got)

    monkeypatch.setattr(dnsx, "_connect", connect)
    return asked


async def test_axfr_single_server(monkeypatch):
    patch_connect(monkeypatch, {"192.0.2.53": zone_answer(5, chunks=3), "192.0.2.54": refused,
                                "192.0.2.55": ConnectionRefusedError(), "192.0.2.56": TimeoutError()})
    assert await dnsx.axfr("192.0.2.53", ZONE) == (True, 5, True)
    assert await dnsx.axfr("192.0.2.54", ZONE) == (False, 0, False)
    assert await dnsx.axfr("192.0.2.55", ZONE) == (False, 0, False)
    assert await dnsx.axfr("192.0.2.56", ZONE) == (None, 0, False)


async def test_axfr_stops_at_limit(monkeypatch):
    monkeypatch.setattr(dnsx, "AXFR_MAX_RECORDS", 10)
    patch_connect(monkeypatch, {"192.0.2.53": zone_answer(50, chunks=5)})
    assert await dnsx.axfr("192.0.2.53", ZONE) == (True, 10, False)
    monkeypatch.setattr(dnsx, "AXFR_MAX_RECORDS", 2000)
    monkeypatch.setattr(dnsx, "AXFR_MAX_BYTES", 700)
    patch_connect(monkeypatch, {"192.0.2.53": zone_answer(50, chunks=10)})
    open_, count, done = await dnsx.axfr("192.0.2.53", ZONE)
    assert open_ is True and 0 < count < 50 and done is False


async def test_axfr_only_soa_is_not_a_transfer(monkeypatch):
    patch_connect(monkeypatch, {"192.0.2.53": zone_answer(0)})
    assert await dnsx.axfr("192.0.2.53", ZONE) == (False, 0, False)


def test_ns_address_must_be_public(doc_addresses_are_public):
    for ip in ("10.0.0.53", "127.0.0.1", "169.254.169.254", "::1", "192.0.2.53"):
        assert doc_addresses_are_public(ipaddress.ip_address(ip)) is False


def ns_resolver(extra: dict | None = None) -> FakeResolver:
    return FakeResolver({
        (ZONE, "NS"): [rd("NS", "ns1.example.invalid."), rd("NS", "ns2.example.invalid."),
                       rd("NS", "ns-int.example.invalid.")],
        ("ns1.example.invalid", "A"): [rd("A", "192.0.2.53")],
        ("ns2.example.invalid", "A"): [rd("A", "192.0.2.54")],
        # внутренний адрес: не подключаемся
        ("ns-int.example.invalid", "A"): [rd("A", "10.0.0.53")],
        **(extra or {}),
    })


async def test_axfr_checks_finding(monkeypatch):
    monkeypatch.setattr(dnsx.discovery, "_resolver", ns_resolver)
    asked = patch_connect(monkeypatch, {"192.0.2.53": zone_answer(7), "192.0.2.54": refused})
    found, ok = await dnsx.axfr_checks(ZONE)
    assert ok is True
    assert sorted(asked) == ["192.0.2.53", "192.0.2.54"]
    assert len(found) == 1
    f = found[0]
    assert (f["source"], f["rule_id"], f["severity"], f["location"]) == ("dns_axfr", "dns.axfr_open", "high", ZONE)
    # улика - имя NS и число записей, содержимого зоны нет
    assert f["evidence"] == "ns1.example.invalid: 7 records"
    assert "h1." not in str(f)


async def test_axfr_checks_closed_and_failures(monkeypatch):
    monkeypatch.setattr(dnsx.discovery, "_resolver", ns_resolver)
    patch_connect(monkeypatch, {"192.0.2.53": refused, "192.0.2.54": refused})
    assert await dnsx.axfr_checks(ZONE) == ([], True)
    # один NS не ответил - не «чисто»
    patch_connect(monkeypatch, {"192.0.2.53": refused, "192.0.2.54": TimeoutError()})
    assert await dnsx.axfr_checks(ZONE) == ([], False)
    # адрес NS не узнали
    monkeypatch.setattr(dnsx.discovery, "_resolver",
                        lambda: ns_resolver({("ns2.example.invalid", "A"): dns.resolver.LifetimeTimeout()}))
    patch_connect(monkeypatch, {"192.0.2.53": refused})
    assert await dnsx.axfr_checks(ZONE) == ([], False)
    # список NS не получили
    monkeypatch.setattr(dnsx.discovery, "_resolver",
                        lambda: FakeResolver({(ZONE, "NS"): dns.resolver.NoNameservers()}))
    assert await dnsx.axfr_checks(ZONE) == ([], False)
    # зона неизвестна - нет покрытия; зону верхнего уровня не спрашиваем
    assert await dnsx.axfr_checks("") == ([], False)
    assert await dnsx.axfr_checks("invalid") == ([], True)


async def test_axfr_checks_limits_servers(monkeypatch):
    answers = {(ZONE, "NS"): [rd("NS", f"ns{i}.example.invalid.") for i in range(8)]}
    answers |= {(f"ns{i}.example.invalid", "A"): [rd("A", f"192.0.2.{60 + i}")] for i in range(8)}
    monkeypatch.setattr(dnsx.discovery, "_resolver", lambda: FakeResolver(answers))
    asked = patch_connect(monkeypatch, {f"192.0.2.{60 + i}": refused for i in range(8)})
    assert await dnsx.axfr_checks(ZONE) == ([], True)
    assert len(asked) == dnsx.AXFR_MAX_NS


# ---------------------------------------------------------------- security.txt
NOW = datetime(2026, 12, 8, tzinfo=UTC)
LOC = "https://www.example.invalid:443"
TXT = "Contact: mailto:security@example.invalid\nExpires: 2027-06-30T00:00:00.000Z\nPreferred-Languages: en, ru\n"


def test_security_txt_present():
    assert checks.security_txt_check(LOC, 200, {"content-type": "text/plain"}, TXT, NOW) == []
    # подписанный файл и поле в другом регистре
    signed = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ncontact: https://example.invalid/report\n"
    assert checks.security_txt_check(LOC, 200, {}, signed, NOW) == []
    # перенаправление на security.txt другого адреса
    assert checks.security_txt_check(LOC, 301, {"location": "https://example.invalid/.well-known/security.txt"},
                                     "", NOW) == []


def test_security_txt_missing():
    for status, body in ((404, "not found"), (200, "<!doctype html><html>Contact: us</html>"), (200, "hello"),
                         (301, "")):
        found = checks.security_txt_check(LOC, status, {"location": "/login"}, body, NOW)
        assert len(found) == 1
        f = found[0]
        assert (f["source"], f["rule_id"], f["severity"], f["location"]) == (
            "security_txt", "http.security_txt_missing", "low", LOC)
        assert f["evidence"] == f"GET /.well-known/security.txt -> {status}"


def test_security_txt_expired():
    old = "Contact: mailto:security@example.invalid\nExpires: 2025-01-31T23:59:59Z\n"
    (f,) = checks.security_txt_check(LOC, 200, {}, old, NOW)
    assert f["rule_id"] == "http.security_txt_missing" and f["evidence"] == "expired 2025-01-31"
    assert f["title"] == "security.txt has expired"
    # непонятная дата - не находка
    assert checks.security_txt_check(LOC, 200, {}, "Contact: x\nExpires: soon\n", NOW) == []


def test_security_txt_no_answer():
    assert checks.security_txt_check(LOC, None, {}, "", NOW) is None
    assert checks.security_txt_check(LOC, 503, {}, "", NOW) is None
    assert checks.security_txt_check(LOC, 429, {}, "", NOW) is None
