"""Почта домена: SPF, DMARC, DKIM, MTA-STS, TLS-RPT, домен без почты (mail.py).

Сеть не используется: резолвер подменяется, соединение с хостом mta-sts - тоже. Домены - example.invalid,
адреса - 192.0.2.0/24, ключи DKIM собраны из синтетических чисел."""

import asyncio
import base64
import ipaddress
import ssl

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from kaskan_scanner import checks, mail
from kaskan_scanner.guard import Guard

D = "example.invalid"
GUARD = Guard([], own_networks=[])


def rd(rtype: str, text: str):
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype), text)


def txt(*values: str) -> list:
    return [rd("TXT", " ".join(f'"{p}"' for p in _parts(v))) for v in values]


def _parts(value: str) -> list[str]:
    """Длинная TXT-запись - строки по 255 символов, как в DNS."""
    return [value[i:i + 255] for i in range(0, len(value), 255)] or [""]


def rules(found: list[dict]) -> dict[str, dict]:
    return {f["rule_id"]: f for f in found}


class FakeResolver:
    def __init__(self, answers: dict[tuple[str, str], object]):
        self.answers = answers
        self.asked: list[tuple[str, str]] = []

    async def resolve(self, name, rtype):
        self.asked.append((str(name), rtype))
        got = self.answers.get((str(name), rtype), dns.resolver.NXDOMAIN())
        if isinstance(got, Exception):
            raise got
        return got


@pytest.fixture(autouse=True)
def doc_addresses_are_public(monkeypatch):
    """Хост mta-sts в тестах живет в 192.0.2.0/24: считаем ее публичной. Повтор запроса после сбоя - без паузы."""
    real = mail.ip_class
    monkeypatch.setattr(mail, "ip_class", lambda a: "public" if str(a).startswith("192.0.2.") else real(a))
    monkeypatch.setattr(mail, "RETRY_PAUSE", 0)


def dkim_key(bits: int, fmt=serialization.PublicFormat.SubjectPublicKeyInfo) -> str:
    """Публичный ключ RSA нужной длины из синтетического модуля (простота не нужна: ключ только разбирается)."""
    n = (1 << (bits - 1)) | 0xF1
    pub = rsa.RSAPublicNumbers(65537, n).public_key()
    return base64.b64encode(pub.public_bytes(serialization.Encoding.DER, fmt)).decode()


# ---------------------------------------------------------------- SPF и DMARC прежних правил (источник dns)
def test_base_checks():
    """Прежние правила для домена с MX: источник dns и места те же, что раньше (отпечатки не меняются)."""
    got = rules(mail.base_checks(D, [], mail.Dmarc()))
    assert set(got) == {"dns.spf_missing", "dns.dmarc_missing"}
    assert got["dns.dmarc_missing"]["location"] == f"_dmarc.{D}" and got["dns.spf_missing"]["location"] == D
    assert all(f["source"] == "dns" for f in got.values())
    none = mail.Dmarc(record="v=DMARC1; p=none", where=f"_dmarc.{D}")
    assert [f["rule_id"] for f in mail.base_checks(D, ["v=spf1 -all"], none)] == ["dns.dmarc_none"]
    # DNS не ответил на _dmarc - о DMARC вывода нет, SPF проверяется
    assert [f["rule_id"] for f in mail.base_checks(D, [], mail.Dmarc(ok=False))] == ["dns.spf_missing"]


def test_dmarc_sp_none_is_not_p_none():
    """Регрессия: p=reject; sp=none считалась политикой p=none (регулярка ловила sp=none)."""
    strict = mail.Dmarc(record="v=DMARC1; p=reject; sp=none; rua=mailto:d@example.invalid")
    assert strict.policy == "reject"
    assert mail.base_checks(D, ["v=spf1 -all"], strict) == []
    got = rules(mail.dmarc_checks(D, strict))
    assert set(got) == {"dns.dmarc_sp_none"}
    assert got["dns.dmarc_sp_none"]["source"] == "mail" and got["dns.dmarc_sp_none"]["location"] == f"_dmarc.{D}"


def test_dmarc_pct_and_policy():
    got = rules(mail.dmarc_checks(D, mail.Dmarc(record="v=DMARC1; p=quarantine; pct=20")))
    assert set(got) == {"dns.dmarc_pct"} and got["dns.dmarc_pct"]["severity"] == "low"
    assert mail.dmarc_checks(D, mail.Dmarc(record="v=DMARC1; p=reject; pct=100; sp=reject")) == []
    # p=none: pct и sp ничего не меняют, хватает находки dns.dmarc_none
    assert mail.dmarc_checks(D, mail.Dmarc(record="v=DMARC1; p=none; pct=10; sp=none")) == []
    # запись родителя: sp и pct - его настройки, не этого имени
    assert mail.dmarc_checks(D, mail.Dmarc(record="v=DMARC1; p=reject; sp=none", own=False)) == []
    # для поддомена действует sp родителя, без sp - p; p без значения - как none
    assert mail.Dmarc(record="v=DMARC1; p=reject; sp=none", own=False).policy == "none"
    assert mail.Dmarc(record="v=DMARC1; p=none; sp=reject", own=False).policy == "reject"
    assert mail.Dmarc(record="v=DMARC1; p=quarantine", own=False).policy == "quarantine"
    assert mail.Dmarc(record="v=DMARC1; rua=mailto:d@example.invalid").policy == "none"


async def test_dmarc_inherited_from_parent():
    fake = FakeResolver({(f"_dmarc.{D}", "TXT"): txt("v=DMARC1; p=reject")})
    got = await mail.dmarc_lookup(mail.Dns(fake), f"mail.www.{D}", mail.Answer(mail.NXDOMAIN))
    assert (got.record, got.where, got.own, got.policy) == ("v=DMARC1; p=reject", f"_dmarc.{D}", False, "reject")
    # верхний уровень (invalid) не спрашиваем
    assert [n for n, _ in fake.asked] == [f"_dmarc.www.{D}", f"_dmarc.{D}"]
    # несколько записей у имени - получатели не применяют ни одной
    many = await mail.dmarc_lookup(mail.Dns(fake), D, mail.Answer(mail.OK, ["v=DMARC1; p=reject", "v=DMARC1; p=none"]))
    assert many.multiple and not many.record and many.ok
    assert rules(mail.base_checks(D, ["v=spf1 -all"], many))["dns.dmarc_missing"]["evidence"].startswith("several")
    # сбой у родителя - вывода нет
    fake = FakeResolver({(f"_dmarc.{D}", "TXT"): dns.resolver.LifetimeTimeout()})
    assert (await mail.dmarc_lookup(mail.Dns(fake), f"www.{D}", mail.Answer(mail.NODATA))).ok is False


# ---------------------------------------------------------------- SPF глубже (источник mail)
def test_spf_terms():
    assert mail.spf_terms("v=spf1 a mx:mx.example.invalid/24 ip4:192.0.2.1 include:_spf.example.invalid "
                          "exists:%{i}.example.invalid ptr -all redirect=other.example.invalid") == [
        ("a", ""), ("mx", "mx.example.invalid"), ("include", "_spf.example.invalid"),
        ("exists", "%{i}.example.invalid"), ("ptr", "")]
    # redirect действует только без all; all и ip4 запросов не требуют
    assert mail.spf_terms("v=spf1 ip4:192.0.2.0/24 redirect=_spf.example.invalid") == [
        ("redirect", "_spf.example.invalid")]
    assert mail.spf_terms("v=spf1 +all") == []


async def test_spf_lookups_over_limit():
    """include в include: 1 + 5 + 5 = 11 запросов у получателя - больше 10, permerror."""
    answers = {(f"a.{D}", "TXT"): txt("v=spf1 include:b.example.invalid a mx ptr exists:x.example.invalid -all"),
               (f"b.{D}", "TXT"): txt("v=spf1 a mx a:c.example.invalid mx:c.example.invalid "
                                      "include:c.example.invalid ~all"),
               (f"c.{D}", "TXT"): txt("v=spf1 ip4:192.0.2.0/24 -all")}
    fake = FakeResolver(answers)
    tree = await mail.spf_walk(mail.Dns(fake), D, "v=spf1 include:a.example.invalid ip4:192.0.2.1 -all")
    assert tree.lookups == 11 and tree.complete and not tree.missing and not tree.ptr
    got = rules(mail.spf_checks(D, ["v=spf1 include:a.example.invalid -all"], tree))
    assert set(got) == {"dns.spf_lookups"}
    f = got["dns.spf_lookups"]
    assert (f["source"], f["severity"], f["location"]) == ("mail", "medium", D) and f["evidence"].startswith("11 DNS")
    # каждый домен запрашивается один раз
    assert sorted(n for n, _ in fake.asked) == [f"a.{D}", f"b.{D}", f"c.{D}"]


async def test_spf_loop_and_missing_include():
    answers = {(f"a.{D}", "TXT"): txt("v=spf1 include:example.invalid -all"),
               (f"empty.{D}", "TXT"): txt("google-site-verification=x"),
               (f"two.{D}", "TXT"): txt("v=spf1 -all", "v=spf1 ~all")}
    tree = await mail.spf_walk(mail.Dns(FakeResolver(answers)), D,
                               "v=spf1 include:a.example.invalid include:gone.example.invalid "
                               "include:empty.example.invalid include:two.example.invalid ptr -all")
    assert tree.loop and tree.ptr and tree.complete
    assert tree.missing == ["include:gone.example.invalid (the domain does not exist)",
                            "include:empty.example.invalid (no SPF record)",
                            "include:two.example.invalid (several SPF records)"]
    got = rules(mail.spf_checks(D, ["v=spf1 include:a.example.invalid ptr -all"], tree))
    assert set(got) == {"dns.spf_lookups", "dns.spf_include_missing", "dns.spf_ptr"}
    assert "include loop" in got["dns.spf_lookups"]["evidence"]
    assert got["dns.spf_include_missing"]["severity"] == "medium" and got["dns.spf_ptr"]["severity"] == "info"


async def test_spf_walk_limits_and_failures():
    # цепочка из 40 redirect: обход останавливается, превышение лимита видно, запросов - не больше SPF_MAX_FETCH
    answers = {(f"r{i}.{D}", "TXT"): txt(f"v=spf1 a redirect=r{i + 1}.example.invalid") for i in range(40)}
    fake = FakeResolver(answers)
    tree = await mail.spf_walk(mail.Dns(fake), D, "v=spf1 redirect=r0.example.invalid")
    assert tree.lookups > mail.SPF_LOOKUP_LIMIT and len(fake.asked) <= mail.SPF_MAX_FETCH
    assert rules(mail.spf_checks(D, ["v=spf1 redirect=r0.example.invalid"], tree))["dns.spf_lookups"]
    # include не ответил - результат неполный, вывода о нем нет
    fake = FakeResolver({(f"a.{D}", "TXT"): dns.resolver.NoNameservers()})
    tree = await mail.spf_walk(mail.Dns(fake), D, "v=spf1 include:a.example.invalid -all")
    assert not tree.complete and not tree.missing
    assert mail.spf_checks(D, ["v=spf1 include:a.example.invalid -all"], tree) == []


def test_spf_multiple():
    got = rules(mail.spf_checks(D, ["v=spf1 mx -all", "v=spf1 include:_spf.example.invalid ~all"], None))
    assert set(got) == {"dns.spf_multiple"} and got["dns.spf_multiple"]["severity"] == "medium"
    assert " | " in got["dns.spf_multiple"]["evidence"]


# ---------------------------------------------------------------- DKIM
def test_dkim_key_sizes():
    loc = f"selector1._domainkey.{D}"
    info, found = mail.dkim_check(D, "selector1", [f"v=DKIM1; k=rsa; p={dkim_key(2048)}"])
    assert info == {"selector": "selector1", "key": "rsa 2048"} and found == []
    _, found = mail.dkim_check(D, "selector1", [f"v=DKIM1; k=rsa; p={dkim_key(1024)}"])
    assert [(f["rule_id"], f["severity"], f["location"], f["evidence"]) for f in found] == [
        ("dns.dkim_weak_key", "low", loc, "RSA 1024 bit")]
    # ключ в формате PKCS#1 и с пробелами внутри p= (так его режут некоторые панели DNS)
    key = dkim_key(512, serialization.PublicFormat.PKCS1)
    _, found = mail.dkim_check(D, "selector1", [f"v=DKIM1; p={key[:20]} {key[20:]}"])
    assert [(f["rule_id"], f["severity"], f["source"]) for f in found] == [("dns.dkim_weak_key", "medium", "mail")]


def test_dkim_testing_invalid_and_revoked():
    _, found = mail.dkim_check(D, "mail", [f"v=DKIM1; t=y:s; p={dkim_key(2048)}"])
    assert [f["rule_id"] for f in found] == ["dns.dkim_testing"]
    for record, why in (("v=DKIM1; k=rsa", "no p="), ("v=DKIM1; p=@@@", "not base64"),
                        (f"v=DKIM1; p={base64.b64encode(b'junk').decode()}", "not an RSA"),
                        ("v=DKIM1; k=ed25519; p=" + base64.b64encode(b"x" * 31).decode(), "32 bytes"),
                        ("v=DKIM2; p=abc", "v=DKIM2"), ("v=DKIM1; k=dsa; p=YWJj", "unknown key type")):
        _, found = mail.dkim_check(D, "mail", [record])
        assert [f["rule_id"] for f in found] == ["dns.dkim_invalid"], record
        assert why in found[0]["evidence"], record
    # пустой p= - ключ отозван, не ошибка; ed25519 - не RSA, длину не проверяем
    assert mail.dkim_check(D, "mail", ["v=DKIM1; p="]) == ({"selector": "mail", "revoked": True}, [])
    ed = base64.b64encode(b"k" * 32).decode()
    assert mail.dkim_check(D, "mail", [f"v=DKIM1; k=ed25519; p={ed}"]) == ({"selector": "mail", "key": "ed25519"}, [])
    # подстановочная TXT-запись (SPF, подтверждение домена) - это не DKIM
    assert mail.dkim_check(D, "mail", ["v=spf1 -all", "google-site-verification=x"]) == (None, [])


# ---------------------------------------------------------------- MTA-STS
POLICY = ("version: STSv1\r\nmode: enforce\r\nmx: mx1.example.invalid\r\nmx: *.mail.example.invalid\r\n"
          "max_age: 604800\r\n")


def test_sts_record_and_policy():
    assert mail.sts_record(["v=spf1 -all"]) == ("", "")
    assert mail.sts_record(["v=STSv1; id=20261208T000000"]) == ("v=STSv1; id=20261208T000000", "")
    assert "id=" in mail.sts_record(["v=STSv1;"])[1]
    assert "2 v=STSv1" in mail.sts_record(["v=STSv1; id=a1", "v=STSv1; id=b2"])[1]
    policy, error = mail.parse_policy(POLICY)
    assert error == "" and policy == {"mx": ["mx1.example.invalid", "*.mail.example.invalid"], "version": "STSv1",
                                      "mode": "enforce", "max_age": 604800}
    assert mail.parse_policy("<!doctype html><html>")[1].startswith("not a policy line")
    assert mail.parse_policy(POLICY.replace("enforce", "strict"))[1] == "mode is strict"
    assert mail.parse_policy(POLICY.replace("604800", "99999999999"))[1].startswith("max_age")
    assert mail.parse_policy("version: STSv1\nmode: testing\nmax_age: 86400\n")[1] == "no mx: lines"
    assert mail.parse_policy("version: STSv1\nmode: none\nmax_age: 86400\n")[1] == ""


def test_mx_match():
    assert mail.mx_match("*.mail.example.invalid", "mx2.mail.example.invalid.")
    assert not mail.mx_match("*.mail.example.invalid", "a.b.mail.example.invalid")
    assert not mail.mx_match("*.mail.example.invalid", "mail.example.invalid")
    assert mail.mx_match("MX1.example.invalid", "mx1.example.invalid")


def test_policy_checks():
    policy, _ = mail.parse_policy(POLICY)
    assert mail.policy_checks(D, policy, ["mx1.example.invalid", "a.mail.example.invalid"]) == []
    got = rules(mail.policy_checks(D, policy, ["mx1.example.invalid", "backup.example.invalid"]))
    f = got["dns.mta_sts_mx_mismatch"]
    assert (f["source"], f["severity"], f["location"]) == (
        "mta_sts", "medium", "https://mta-sts.example.invalid/.well-known/mta-sts.txt")
    assert "backup.example.invalid" in f["evidence"]
    testing, _ = mail.parse_policy(POLICY.replace("enforce", "testing").replace("604800", "300"))
    got = rules(mail.policy_checks(D, testing, ["backup.example.invalid"]))
    assert set(got) == {"dns.mta_sts_not_enforced", "dns.mta_sts_mx_mismatch"}
    assert got["dns.mta_sts_mx_mismatch"]["severity"] == "low"
    assert got["dns.mta_sts_not_enforced"]["evidence"] == "mode: testing"
    short, _ = mail.parse_policy(POLICY.replace("604800", "3600"))
    assert set(rules(mail.policy_checks(D, short, ["mx1.example.invalid"]))) == {"dns.mta_sts_max_age"}


class FakeWriter:
    def __init__(self):
        self.sent = b""

    def write(self, data: bytes) -> None:
        self.sent += data

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass


def serve(monkeypatch, response: bytes | Exception) -> list:
    """Подмена соединения с хостом mta-sts: ответ или исключение рукопожатия."""
    calls: list = []

    async def connect(ip: str, name: str):
        calls.append((ip, name))
        if isinstance(response, Exception):
            raise response
        reader = asyncio.StreamReader()
        reader.feed_data(response)
        reader.feed_eof()
        writer = FakeWriter()
        calls.append(writer)
        return reader, writer

    monkeypatch.setattr(mail, "_connect", connect)
    return calls


STS_HOST = {(f"mta-sts.{D}", "A"): [rd("A", "192.0.2.25")]}


async def test_fetch_policy(monkeypatch):
    body = POLICY.encode()
    calls = serve(monkeypatch, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
                  + f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
    state, why, got = await mail.fetch_policy(mail.Dns(FakeResolver(STS_HOST)), D, GUARD)
    assert (state, why, got) == ("ok", "", POLICY)
    assert calls[0] == ("192.0.2.25", f"mta-sts.{D}")
    assert calls[1].sent.startswith(b"GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: mta-sts.example.invalid\r\n")
    # перенаправление не выполняется: отправители его тоже не выполняют
    serve(monkeypatch, b"HTTP/1.1 301 Moved\r\nLocation: https://www.example.invalid/\r\n\r\n")
    state, why, _ = await mail.fetch_policy(mail.Dns(FakeResolver(STS_HOST)), D, GUARD)
    assert state == "unavailable" and why == "GET /.well-known/mta-sts.txt -> 301 to https://www.example.invalid/"
    err = ssl.SSLCertVerificationError()
    err.verify_message = "certificate has expired"
    serve(monkeypatch, err)
    assert (await mail.fetch_policy(mail.Dns(FakeResolver(STS_HOST)), D, GUARD))[:2] == (
        "unavailable", "certificate: certificate has expired")
    serve(monkeypatch, ConnectionRefusedError())
    assert (await mail.fetch_policy(mail.Dns(FakeResolver(STS_HOST)), D, GUARD))[0] == "unavailable"
    # сеть не ответила - вывода нет
    serve(monkeypatch, TimeoutError())
    assert (await mail.fetch_policy(mail.Dns(FakeResolver(STS_HOST)), D, GUARD))[0] == "unknown"


async def test_fetch_policy_addresses(monkeypatch):
    calls = serve(monkeypatch, b"HTTP/1.1 200 OK\r\n\r\n" + POLICY.encode())
    assert (await mail.fetch_policy(mail.Dns(FakeResolver({})), D, GUARD))[:2] == (
        "unavailable", f"mta-sts.{D} has no address")
    # внутренний адрес и сеть самого сканера - не подключаемся
    private = {(f"mta-sts.{D}", "A"): [rd("A", "10.0.0.5"), rd("A", "127.0.0.1")]}
    assert (await mail.fetch_policy(mail.Dns(FakeResolver(private)), D, GUARD))[0] == "unavailable"
    own = Guard([], own_networks=[ipaddress.ip_network("192.0.2.0/24")])
    assert (await mail.fetch_policy(mail.Dns(FakeResolver(STS_HOST)), D, own))[0] == "unavailable"
    assert calls == []
    failing = {(f"mta-sts.{D}", "A"): dns.resolver.LifetimeTimeout()}
    assert (await mail.fetch_policy(mail.Dns(FakeResolver(failing)), D, GUARD))[0] == "unknown"


# ---------------------------------------------------------------- домен целиком
SPF = "v=spf1 mx include:_spf.example.invalid -all"


def mail_domain(extra: dict | None = None) -> dict:
    """Домен с MX и полностью настроенной почтой."""
    base = {(D, "MX"): [rd("MX", "10 mx1.example.invalid.")],
            (D, "TXT"): txt("google-site-verification=x", SPF),
            (f"_dmarc.{D}", "TXT"): txt("v=DMARC1; p=reject; rua=mailto:d@example.invalid"),
            (f"_spf.{D}", "TXT"): txt("v=spf1 ip4:192.0.2.0/24 -all"),
            (f"selector1._domainkey.{D}", "TXT"): txt(f"v=DKIM1; k=rsa; p={dkim_key(2048)}"),
            (f"_mta-sts.{D}", "TXT"): txt("v=STSv1; id=20261208"),
            (f"_smtp._tls.{D}", "TXT"): txt("v=TLSRPTv1; rua=mailto:tls@example.invalid"),
            **STS_HOST}
    base.update(extra or {})
    return base


async def test_scan_clean_domain(monkeypatch):
    calls = serve(monkeypatch, b"HTTP/1.1 200 OK\r\n\r\n" + POLICY.encode())
    fake = FakeResolver(mail_domain())
    res = await mail.scan(D, True, fetch=True, guard=GUARD, resolver=fake)
    assert res.findings == [] and res.base_ok and res.mail_ok and res.policy_ok
    assert res.info["dkim"] == [{"selector": "selector1", "key": "rsa 2048"}]
    assert res.info["mta_sts"] == {"record": True, "mode": "enforce", "max_age": 604800}
    assert res.info["spf_lookups"] == 2 and res.info["dmarc"] == {"policy": "reject", "from": f"_dmarc.{D}"}
    assert len(calls) == 2
    # худший случай по запросам - в пределах лимита
    assert len(fake.asked) == res.info["dns_queries"] <= mail.MAX_QUERIES
    assert len(mail.SELECTORS) == len(set(mail.SELECTORS)) == 20


async def test_scan_findings_and_passive(monkeypatch):
    calls = serve(monkeypatch, b"HTTP/1.1 404 Not Found\r\n\r\n")
    weak = mail_domain({(f"_smtp._tls.{D}", "TXT"): dns.resolver.NoAnswer(),
                          (f"_dmarc.{D}", "TXT"): txt("v=DMARC1; p=reject; sp=none"),
                          (f"mail._domainkey.{D}", "TXT"): txt(f"v=DKIM1; p={dkim_key(1024)}")})
    res = await mail.scan(D, True, fetch=True, guard=GUARD, resolver=FakeResolver(weak))
    got = rules(res.findings)
    assert set(got) == {"dns.tlsrpt_missing", "dns.dmarc_sp_none", "dns.dkim_weak_key", "dns.mta_sts_unavailable"}
    assert got["dns.mta_sts_unavailable"]["source"] == "mta_sts" and got["dns.tlsrpt_missing"]["source"] == "mail"
    assert res.mail_ok and res.policy_ok and len(calls) == 2
    # пассивный профиль: к хосту mta-sts не обращаемся, о политике вывода нет
    calls.clear()
    res = await mail.scan(D, True, fetch=False, guard=GUARD, resolver=FakeResolver(weak))
    assert "dns.mta_sts_unavailable" not in rules(res.findings) and calls == []
    assert res.mail_ok and not res.policy_ok


async def test_scan_without_mta_sts(monkeypatch):
    serve(monkeypatch, AssertionError("no _mta-sts - no request"))
    fake = FakeResolver(mail_domain({(f"_mta-sts.{D}", "TXT"): dns.resolver.NoAnswer()}))
    res = await mail.scan(D, True, fetch=True, guard=GUARD, resolver=fake)
    assert [f["rule_id"] for f in res.findings] == ["dns.mta_sts_missing"]
    assert res.findings[0]["location"] == f"_mta-sts.{D}" and res.policy_ok
    # TLS-RPT без MTA-STS не спрашиваем: его отсутствие - не находка
    assert (f"_smtp._tls.{D}", "TXT") not in fake.asked
    bad = mail_domain({(f"_mta-sts.{D}", "TXT"): txt("v=STSv1;")})
    res = await mail.scan(D, True, fetch=True, guard=GUARD, resolver=FakeResolver(bad))
    assert [(f["rule_id"], f["source"]) for f in res.findings] == [("dns.mta_sts_invalid", "mail")]


async def test_scan_dns_failure_keeps_old_findings(monkeypatch):
    serve(monkeypatch, b"HTTP/1.1 200 OK\r\n\r\n" + POLICY.encode())
    # MX не ответил: ни находок, ни покрытия (dns, mail, mta_sts)
    res = await mail.scan(D, True, fetch=True, guard=GUARD,
                          resolver=FakeResolver(mail_domain({(D, "MX"): dns.resolver.LifetimeTimeout()})))
    assert res.findings == [] and not (res.base_ok or res.mail_ok or res.policy_ok)
    assert res.info["dns_errors"] == [f"{D} MX: LifetimeTimeout"]
    # один селектор DKIM не ответил: прежние правила закрываются, новые - нет
    res = await mail.scan(D, True, fetch=True, guard=GUARD, resolver=FakeResolver(
        mail_domain({(f"k1._domainkey.{D}", "TXT"): dns.resolver.NoNameservers()})))
    assert res.findings == [] and res.base_ok and not res.mail_ok and not res.policy_ok
    # лимит запросов
    monkeypatch.setattr(mail, "MAX_QUERIES", 10)
    res = await mail.scan(D, True, fetch=True, guard=GUARD, resolver=FakeResolver(mail_domain()))
    assert not res.mail_ok and res.info["dns_queries"] == 10


async def test_dns_retry_once():
    class Flaky(FakeResolver):
        async def resolve(self, name, rtype):
            self.asked.append((str(name), rtype))
            if len(self.asked) == 1:
                raise dns.resolver.NoNameservers()
            return txt("v=spf1 -all")

    d = mail.Dns(Flaky({}))
    got = await d.txt(D)
    assert got.status == mail.OK and got.rows == ["v=spf1 -all"] and not d.failed and d.queries == 2


async def test_scan_domain_without_mail(monkeypatch):
    serve(monkeypatch, AssertionError("no MX - no MTA-STS request"))
    # адрес есть, MX нет, ни SPF -all, ни DMARC: от имени домена можно слать письма
    fake = FakeResolver({(D, "TXT"): txt("google-site-verification=x")})
    res = await mail.scan(D, True, fetch=True, guard=GUARD, resolver=fake)
    got = rules(res.findings)
    assert set(got) == {"dns.nomail_spoofable"}
    f = got["dns.nomail_spoofable"]
    assert (f["source"], f["severity"], f["location"]) == ("mail", "low", D)
    assert f["evidence"] == "no MX; SPF: none; DMARC: none" and res.mail_ok and res.policy_ok
    # DKIM, MTA-STS и TLS-RPT у имени без почты не спрашиваем
    assert not [n for n, _ in fake.asked if "_domainkey" in n or "_mta-sts" in n or "_smtp" in n]
    # null MX и v=spf1 -all - защищен; DMARC родителя с p=reject - тоже
    null = {(D, "MX"): [rd("MX", "0 .")], (D, "TXT"): txt("v=spf1 -all")}
    res = await mail.scan(D, True, fetch=True, guard=GUARD, resolver=FakeResolver(null))
    assert res.findings == [] and res.info["null_mx"] is True
    parent = {(f"_dmarc.{D}", "TXT"): txt("v=DMARC1; p=reject")}
    res = await mail.scan(f"www.{D}", True, fetch=True, guard=GUARD, resolver=FakeResolver(parent))
    assert res.findings == []
    assert res.info["dmarc"] == {"policy": "reject", "from": f"_dmarc.{D}", "inherited": True}
    # родитель с sp=none: поддомен не защищен
    parent = {(f"_dmarc.{D}", "TXT"): txt("v=DMARC1; p=reject; sp=none")}
    res = await mail.scan(f"www.{D}", True, fetch=True, guard=GUARD, resolver=FakeResolver(parent))
    assert "_dmarc.example.invalid: v=DMARC1; p=reject; sp=none" in res.findings[0]["evidence"]
    # без адреса и без почты - проверять нечего
    res = await mail.scan(D, False, fetch=True, guard=GUARD, resolver=FakeResolver({}))
    assert res.findings == [] and res.mail_ok


async def test_long_txt_and_many_records():
    """Регрессия: SPF за 20-й TXT-записью и длинная запись (больше 300 символов) терялись - ложный spf_missing."""
    long_spf = "v=spf1 " + " ".join(f"ip4:192.0.2.{i}" for i in range(60)) + " -all"
    fake = FakeResolver({(D, "TXT"): txt(*[f"verification-{i}=x" for i in range(30)], long_spf)})
    values = (await mail.Dns(fake).txt(D)).rows
    assert checks.spf_records(values) == [long_spf] and len(long_spf) > 300
    assert checks.spf_all(long_spf) == "-"
