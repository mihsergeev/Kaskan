"""Сертификаты из журналов CT (crt.sh): запрос с лимитами, разбор недоверенного ответа, УЦ против CAA.

Сеть не используется: crt.sh - httpx.MockTransport, резолвер подменяется. Данные синтетические."""

import asyncio
from datetime import UTC, datetime, timedelta

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import httpx

from kaskan_scanner import ct

D = "example.invalid"
NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
LE = "C=US, O=Let's Encrypt, CN=R11"
SECTIGO = "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA DV R36"
DIGICERT = "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1"
REAL_CLIENT = httpx.AsyncClient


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


def row(cid: int, issuer: str, names: str, nb: datetime, days: int, *, ca: int = 1, serial: str = "") -> dict:
    return {"id": cid, "issuer_ca_id": ca, "issuer_name": issuer, "name_value": names,
            "not_before": nb.strftime("%Y-%m-%dT%H:%M:%S"), "not_after": (nb + timedelta(days=days)).isoformat(),
            "serial_number": serial or f"s{cid}", "common_name": names.split("\n")[0], "result_count": 2}


def mock_crtsh(monkeypatch, handler) -> list[httpx.Request]:
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    monkeypatch.setattr(ct.httpx, "AsyncClient",
                        lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(wrapped), **kw))
    monkeypatch.setattr(ct, "CRTSH_RETRY_PAUSE", 0)
    return seen


# ---------------------------------------------------------------- crt.sh
async def test_fetch_one_request_with_limits(monkeypatch):
    rows = [row(1, LE, f"{D}\nwww.{D}", NOW, 90)]
    seen = mock_crtsh(monkeypatch, lambda r: httpx.Response(200, json=rows))
    assert await ct.fetch(D) == rows
    assert len(seen) == 1 and seen[0].url.host == "crt.sh"
    assert seen[0].url.params["q"] == f"%.{D}" and seen[0].url.params["output"] == "json"


async def test_fetch_retries_once_after_overload(monkeypatch):
    answers = iter([httpx.Response(502), httpx.Response(200, json=[])])
    seen = mock_crtsh(monkeypatch, lambda r: next(answers))
    assert await ct.fetch(D) == [] and len(seen) == 2
    # crt.sh так и не ответил - None (имена неполные, прошлые находки не закрываются)
    seen = mock_crtsh(monkeypatch, lambda r: httpx.Response(503))
    assert await ct.fetch(D) is None and len(seen) == 2
    # отказ по существу (404 - слишком много результатов) не повторяется
    seen = mock_crtsh(monkeypatch, lambda r: httpx.Response(404))
    assert await ct.fetch(D) is None and len(seen) == 1


async def test_fetch_rejects_big_or_strange_answers(monkeypatch):
    monkeypatch.setattr(ct, "CRTSH_MAX_BYTES", 1000)
    mock_crtsh(monkeypatch, lambda r: httpx.Response(200, json=[row(i, LE, f"n{i}.{D}", NOW, 90) for i in range(50)]))
    assert await ct.fetch(D) is None
    for body in (b"{}", b"not json", b'{"a": [1, 2]}'):
        mock_crtsh(monkeypatch, lambda r, b=body: httpx.Response(200, content=b))
        assert await ct.fetch(D) is None
    # глубокая вложенность от crt.sh (или того, кто встал на его место) - не RecursionError, а «нет ответа»;
    # разбор идет в потоке, а не в цикле событий
    monkeypatch.setattr(ct, "CRTSH_MAX_BYTES", 2_000_000)
    threads: list = []
    real_to_thread = ct.asyncio.to_thread

    async def to_thread(fn, *a):
        threads.append(fn)
        return await real_to_thread(fn, *a)

    monkeypatch.setattr(ct.asyncio, "to_thread", to_thread)
    for body in (b"[" * 200_000 + b"]" * 200_000, b'[{"a":' * 50_000 + b"1" + b"}]" * 50_000):
        mock_crtsh(monkeypatch, lambda r, b=body: httpx.Response(200, content=b))
        assert await ct.fetch(D) is None
    assert threads == [ct._parse, ct._parse]
    # мусорные строки списка отбрасываются, число строк ограничено
    monkeypatch.setattr(ct, "MAX_ROWS", 3)
    mock_crtsh(monkeypatch, lambda r: httpx.Response(200, json=[1, "x", {"id": 1}, {"id": 2}]))
    assert await ct.fetch(D) == [{"id": 1}]


async def test_fetch_time_limit(monkeypatch):
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200, json=[])

    monkeypatch.setattr(ct.httpx, "AsyncClient", lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(slow), **kw))
    monkeypatch.setattr(ct, "CRTSH_BUDGET", 0.05)
    assert await ct.fetch(D) is None


def test_names_and_certs_from_untrusted_rows():
    rows = [
        row(10, LE, f"{D}\n*.{D}\nWWW.{D}.", NOW - timedelta(days=10), 90, serial="aa"),
        # пре-сертификат того же сертификата: тот же УЦ и серийный номер
        row(11, LE, f"{D}\n*.{D}\nwww.{D}", NOW - timedelta(days=10), 90, serial="aa"),
        # чужие имена, разметка и мусор в name_value
        row(12, SECTIGO, f"other{D}\n<script>.{D}\nbad name.{D}\nuser@{D}\napi.{D}", NOW - timedelta(days=5), 365),
        # истекший и еще не начавший действовать - не действующие
        row(13, DIGICERT, f"old.{D}", NOW - timedelta(days=400), 365),
        row(14, DIGICERT, f"future.{D}", NOW + timedelta(days=1), 365),
        {"id": 15, "issuer_name": LE, "name_value": f"x.{D}", "not_before": "yesterday", "not_after": None},
    ]
    assert ct.names(rows, D) == [f"api.{D}", D, f"future.{D}", f"old.{D}", f"www.{D}", f"x.{D}"]
    got = ct.certs(rows, D, NOW)
    assert [(c.id, c.org, sorted(c.names)) for c in got] == [
        (12, "Sectigo Limited", [f"api.{D}"]),
        (10, "Let's Encrypt", [f"*.{D}", D, f"www.{D}"]),
    ]


def test_issuer_to_ca():
    assert ct.org_of(LE) == "Let's Encrypt"
    assert ct.org_of('C=US, ST=Arizona, O="GoDaddy.com, Inc.", CN=Go Daddy Secure Certificate Authority - G2') \
        == "GoDaddy.com, Inc."
    assert ct.org_of("CN=no org") == ""
    assert ct.ca_of("Let's Encrypt")[0] == "Let's Encrypt"
    assert ct.ca_of("GoDaddy.com, Inc.")[0] == "GoDaddy"
    # бренды, которые выпускает тот же УЦ
    for org in ("ZeroSSL", "GoGetSSL", "cPanel, Inc.", "COMODO CA Limited"):
        assert ct.ca_of(org)[0] == "Sectigo", org
    assert ct.ca_of("DigiCert Inc")[0] == ct.ca_of("thawte, Inc.")[0] == "DigiCert"
    assert "pki.goog" in ct.ca_of("Google Trust Services")[1]
    assert ct.ca_of("Example Regional CA") is None and ct.ca_of("") is None


def test_caa_allows():
    rows = [rd("CAA", '0 issue "letsencrypt.org; validationmethods=dns-01"'), rd("CAA", '0 issue "pki.goog"'),
            rd("CAA", '0 iodef "mailto:security@example.invalid"')]
    assert ct.caa_allows(rows, False) == {"letsencrypt.org", "pki.goog"}
    # без issuewild wildcard следует issue
    assert ct.caa_allows(rows, True) == {"letsencrypt.org", "pki.goog"}
    wild = [*rows, rd("CAA", '0 issuewild "sectigo.com"')]
    assert ct.caa_allows(wild, True) == {"sectigo.com"}
    assert ct.caa_allows(wild, False) == {"letsencrypt.org", "pki.goog"}
    assert ct.caa_allows([rd("CAA", '0 issue ";"')], False) == set()
    # только iodef - выпуск не ограничен
    assert ct.caa_allows([rd("CAA", '0 iodef "mailto:x@example.invalid"')], False) is None


# ---------------------------------------------------------------- CAA против УЦ
def caa_rows() -> list[dict]:
    return [
        row(1, LE, f"{D}\nwww.{D}", NOW - timedelta(days=20), 90),
        # wildcard разрешен issuewild
        row(2, SECTIGO, f"*.{D}", NOW - timedelta(days=100), 365, ca=2),
        # свежий сертификат Sectigo для обычного имени: CAA разрешает только Let's Encrypt
        row(3, SECTIGO, f"shop.{D}", NOW - timedelta(days=5), 365, ca=2, serial="s3"),
        row(4, SECTIGO, f"shop.{D}", NOW - timedelta(days=5), 365, ca=2, serial="s3"),
        # старый сертификат DigiCert еще действует
        row(5, DIGICERT, f"api.{D}\nwww.api.{D}", NOW - timedelta(days=200), 397, ca=3),
        # у dev своя CAA: только Google Trust Services
        row(6, LE, f"dev.{D}", NOW - timedelta(days=60), 90),
        # неизвестный УЦ - сведения, не находка
        row(7, "C=XX, O=Example Regional CA, CN=Example DV", f"www.{D}", NOW - timedelta(days=3), 90, ca=4),
        # истекший сертификат не в счет
        row(8, DIGICERT, f"old.{D}", NOW - timedelta(days=500), 397, ca=3),
    ]


def caa_answers() -> dict:
    return {
        (D, "CAA"): [rd("CAA", '0 issue "letsencrypt.org"'), rd("CAA", '0 issuewild "sectigo.com"')],
        (f"dev.{D}", "CAA"): [rd("CAA", '0 issue "pki.goog"')],
        (f"www.api.{D}", "CAA"): dns.resolver.NXDOMAIN(),
    }


async def test_caa_mismatch():
    fake = FakeResolver(caa_answers())
    res = await ct.check(D, caa_rows(), resolver=fake, now=NOW)
    assert res.ok is True
    by = {f["location"]: f for f in res.findings}
    assert set(by) == {D, f"dev.{D}"}
    main = by[D]
    assert (main["source"], main["rule_id"], main["severity"]) == ("ct", "tls.ct_caa_mismatch", "medium")
    assert main["evidence"].startswith(f"CAA at {D} allows letsencrypt.org. ")
    assert "DigiCert: crt.sh id 5 for api.example.invalid, issued 2026-05-23" in main["evidence"]
    assert f"Sectigo: crt.sh id 3 for shop.{D}, issued 2026-12-04" in main["evidence"]
    assert main["evidence"].count("crt.sh id") == 2  # пре-сертификат не повторяется, второе имя DigiCert - тоже
    assert "revoke" in main["remediation"]
    # у dev сертификат старше FRESH_DAYS - low
    assert by[f"dev.{D}"]["severity"] == "low" and "allows pki.goog" in by[f"dev.{D}"]["evidence"]
    assert res.info["certs"] == 6 and res.info["issuers"] == {
        "DigiCert": 1, "Example Regional CA": 1, "Let's Encrypt": 2, "Sectigo": 2}
    assert res.info["unknown_issuers"] == ["Example Regional CA"]
    # CAA ищется вверх от имени, общий родитель спрашивается один раз; зону верхнего уровня не спрашиваем
    assert fake.asked.count((D, "CAA")) == 1 and ("invalid", "CAA") not in fake.asked
    assert all(not n.startswith("*") for n, _ in fake.asked)


async def test_no_caa_no_findings():
    res = await ct.check(D, caa_rows(), resolver=FakeResolver({}), now=NOW)
    assert res.findings == [] and res.ok is True


async def test_old_mismatch_is_low():
    rows = [row(5, DIGICERT, f"api.{D}", NOW - timedelta(days=200), 397)]
    (f,) = (await ct.check(D, rows, resolver=FakeResolver(caa_answers()), now=NOW)).findings
    assert f["severity"] == "low" and f["location"] == D
    # запрет всем (issue ";")
    answers = {(D, "CAA"): [rd("CAA", '0 issue ";"')]}
    (f,) = (await ct.check(D, rows, resolver=FakeResolver(answers), now=NOW)).findings
    assert 'allows no CA (issue ";")' in f["evidence"]


async def test_caa_dns_failure_is_not_clean():
    answers = caa_answers() | {(f"shop.{D}", "CAA"): dns.resolver.LifetimeTimeout()}
    res = await ct.check(D, caa_rows(), resolver=FakeResolver(answers), now=NOW)
    assert res.ok is False
    # находка по shop не делается по неполным данным, DigiCert для api остается
    main = next(f for f in res.findings if f["location"] == D)
    assert "shop" not in main["evidence"] and "DigiCert" in main["evidence"]
    assert res.info["dns_errors"]


async def test_caa_names_limit(monkeypatch):
    monkeypatch.setattr(ct, "MAX_CAA_NAMES", 2)
    res = await ct.check(D, caa_rows(), resolver=FakeResolver(caa_answers()), now=NOW)
    assert res.ok is False


async def test_no_certs():
    res = await ct.check(D, [], resolver=FakeResolver({}), now=NOW)
    assert (res.findings, res.ok, res.info["certs"]) == ([], True, 0)
