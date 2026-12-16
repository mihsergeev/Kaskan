"""Страна по IP: офлайн-таблица, приватные адреса без флага, поле в API объектов.

Таблица в тестах синтетическая и описывает документационные диапазоны (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). В рабочем режиме эти адреса не
публичные и страны не получают, поэтому там, где нужен путь до таблицы, проверка
«публичный ли адрес» подменяется: документационные считаются публичными, частные - нет.
"""

import gzip
import ipaddress

import pytest

from app import geoip, verify
from app.models import HostConnection, HostSnapshot, Job
from app.sessions import utcnow

from .conftest import make_asset

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def _n(ip: str) -> int:
    return int(ipaddress.ip_address(ip))


TABLE = "\n".join([
    "# synthetic test table",
    "4 0 ZZ",
    f"4 {_n('192.0.2.0')} NL",
    f"4 {_n('192.0.2.128')} DE",
    f"4 {_n('192.0.3.0')} ZZ",
    f"4 {_n('198.51.100.0')} KZ",
    f"4 {_n('198.51.101.0')} ZZ",
    f"4 {_n('203.0.113.0')} JP",
    f"4 {_n('203.0.114.0')} ZZ",
    "6 0 ZZ",
    f"6 {_n('2001:db8::'):x} FI",
    f"6 {_n('2001:db9::'):x} ZZ",
]) + "\n"


def _doc_public(addr) -> bool:
    """Подмена geoip._skip: документационные адреса считаются публичными."""
    if any(addr in net for net in DOC_NETS if net.version == addr.version):
        return False
    return not addr.is_global


@pytest.fixture
def table(tmp_path):
    path = tmp_path / "geoip.csv.gz"
    path.write_bytes(gzip.compress(TABLE.encode()))
    geoip.use_table(path)
    yield path
    geoip.use_table()


@pytest.fixture
def doc_public(table, monkeypatch):
    monkeypatch.setattr(geoip, "_skip", _doc_public)
    yield


def test_lookup_ranges_and_bounds(table):
    geoip.load()
    look = lambda ip: geoip._lookup(ipaddress.ip_address(ip))  # noqa: E731
    assert look("192.0.2.0") == "NL" and look("192.0.2.127") == "NL"
    assert look("192.0.2.128") == "DE" and look("192.0.2.255") == "DE"
    assert look("192.0.3.0") == ""
    assert look("198.51.100.7") == "KZ" and look("203.0.113.250") == "JP"
    assert look("2001:db8::1") == "FI" and look("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff") == "FI"
    assert look("2001:db9::") == "" and look("::2") == ""


@pytest.mark.parametrize("ip", [
    "10.1.2.3", "172.16.0.1", "192.168.1.10", "100.64.0.1", "127.0.0.1", "169.254.1.1", "0.0.0.0",  # noqa: S104
    "224.0.0.1", "::1", "fe80::1", "fd00::1", "::ffff:10.1.2.3",
    # документационные тоже не публичные
    "192.0.2.10", "198.51.100.7", "2001:db8::1",
    "", "not-an-ip", "192.0.2.999",
])
def test_no_country_for_private_and_bad(table, ip):
    assert geoip.country_of(ip) == ""


def test_public_predicate():
    assert not geoip._skip(ipaddress.ip_address("8.8.8.8"))
    assert not geoip._skip(ipaddress.ip_address("2a00:1450::1"))
    assert geoip._skip(ipaddress.ip_address("10.0.0.1")) and geoip._skip(ipaddress.ip_address("100.64.0.1"))


def test_country_of_forms(doc_public):
    assert geoip.country_of("192.0.2.5") == "NL"
    assert geoip.country_of(" 192.0.2.200 ") == "DE"
    assert geoip.country_of("::ffff:198.51.100.7") == "KZ"
    assert geoip.country_of("[2001:db8::5]") == "FI"
    assert geoip.country_of("10.0.0.1") == ""
    assert geoip.first_country("", "10.0.0.1", "192.0.3.1", "203.0.113.4") == "JP"


def test_broken_table_gives_no_flags(tmp_path, monkeypatch):
    path = tmp_path / "geoip.csv.gz"
    path.write_bytes(gzip.compress(b"4 0 ZZ\n4 3221225984 NL\n4 broken\n"))
    geoip.use_table(path)
    monkeypatch.setattr(geoip, "_skip", _doc_public)
    try:
        assert geoip.country_of("192.0.2.5") == "" and geoip.loaded()
        geoip.use_table(tmp_path / "missing.csv.gz")
        assert geoip.country_of("192.0.2.5") == ""
    finally:
        geoip.use_table()


def test_bundled_table():
    """Таблица в репозитории читается и знает известный публичный диапазон."""
    geoip.use_table()
    geoip.load()
    assert len(geoip._v4) > 100_000 and len(geoip._v6_hi) > 10_000
    assert list(geoip._v4[:1000]) == sorted(geoip._v4[:1000])
    assert geoip.country_of("8.8.8.8") == "US"


async def test_api_country_and_os(app, admin, factory, doc_public, monkeypatch):
    by_ip = await make_asset(admin, "host", "192.0.2.21", "by-target")
    by_agent = await make_asset(admin, "host", "agent.example.invalid", "by-agent")
    by_ssh = await make_asset(admin, "host", "ssh.example.invalid", "by-ssh")
    private = await make_asset(admin, "host", "10.20.30.40", "private")
    site = await make_asset(admin, "site", "shop.example.invalid")
    unscanned = await make_asset(admin, "site", "new.example.invalid")
    net = await make_asset(admin, "network", "192.0.2.0/28", "lab-net")
    async with factory() as db:
        db.add_all([
            # агент важнее SSH, отозванное подключение не в счет
            HostConnection(asset_id=by_agent["id"], mode="ssh", status="active", remote_ip="203.0.113.9"),
            HostConnection(asset_id=by_agent["id"], mode="agent", status="active", remote_ip="198.51.100.7"),
            HostConnection(asset_id=by_agent["id"], mode="agent", status="revoked", remote_ip="192.0.2.1"),
            HostSnapshot(asset_id=by_agent["id"], mode="agent", collected_at=utcnow(), os_id="ubuntu",
                         os_version="26.04", report={"host": {"os": {"pretty_name": "Ubuntu 26.04.1 LTS"}}}),
            Job(asset_id=by_ssh["id"], kind="collect", profile="passive", status="succeeded",
                result={"ip": "2001:db8::7", "bytes": 10}),
            HostSnapshot(asset_id=by_ssh["id"], mode="ssh", collected_at=utcnow(), os_id="debian",
                         os_version="13", report={"host": {"os": {}}}),
            # частная цель и частный адрес агента: флага нет
            HostConnection(asset_id=private["id"], mode="agent", status="active", remote_ip="192.168.1.10"),
            Job(asset_id=site["id"], kind="discovery", profile="standard", status="succeeded",
                result={"hosts": [{"ip": "203.0.113.20", "open_ports": []}]}),
            Job(asset_id=net["id"], kind="discovery", profile="standard", status="succeeded",
                result={"hosts": [{"ip": "192.0.2.1", "open_ports": []}]}),
        ])
        await db.commit()

    async def no_dns(host):
        raise AssertionError(f"DNS lookup for {host}")

    monkeypatch.setattr(verify, "resolve", no_dns)
    rows = {a["id"]: a["facts"] for a in (await admin.get("/api/assets")).json()}
    assert rows[by_ip["id"]]["country"] == "NL"
    assert rows[by_agent["id"]]["country"] == "KZ"
    assert rows[by_agent["id"]]["os_id"] == "ubuntu" and rows[by_agent["id"]]["os_name"] == "Ubuntu 26.04.1 LTS"
    assert rows[by_ssh["id"]]["country"] == "FI"
    assert rows[by_ssh["id"]]["os_name"] == "debian 13"
    assert rows[private["id"]]["country"] == ""
    assert rows[site["id"]]["country"] == "JP" and rows[site["id"]]["os_id"] == ""
    assert rows[unscanned["id"]]["country"] == ""
    assert rows[net["id"]]["country"] == ""
    one = (await admin.get(f"/api/assets/{by_agent['id']}")).json()
    assert one["facts"]["country"] == "KZ" and one["facts"]["os_name"] == "Ubuntu 26.04.1 LTS"

