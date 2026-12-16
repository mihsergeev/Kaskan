"""«Что видно из интернета» у сервера за NAT: службы на всех интерфейсах без подтверждения снаружи
не «опасны» и не «наружу», адрес выхода (NAT) - не адрес сервера, скан этого адреса серверу
не приписывается. Сервер с публичным адресом на интерфейсе - как раньше.

Адреса синтетические: 203.0.113.0/24 и 192.0.2.0/24 - «публичные» (документация), 172.16.10.0/24 -
внутренняя сеть.
"""

from app import exposure
from app.models import HostConnection, HostSnapshot, Job
from app.sessions import utcnow
from tests.conftest import make_asset


def _l(port: int, process: str = "svchost.exe", address: str = "0.0.0.0", proto: str = "tcp") -> dict:  # noqa: S104
    return {"proto": proto, "address": address, "port": port, "process": process}


NAT_IP = "203.0.113.4"
# Windows-сервер во внутренней сети: RPC, SMB, RDP, WinRM на всех интерфейсах, NetBIOS - на своем адресе
WIN = {
    "host": {"hostname": "win-01", "os": {"id": "windows", "pretty_name": "Windows Server 2022 Standard"},
             "addresses": ["172.16.10.5", "fe80::1"]},
    "windows": {"edition": "ServerStandard"},
    "listening": [_l(135), _l(135, address="::"), _l(445, "System"), _l(3389), _l(5985, "System"),
                  _l(139, "System", "172.16.10.5"), _l(443, "System")],
}


def _v(ports: list[exposure.Port]) -> dict[int, str]:
    return {p.port: p.verdict for p in ports}


def test_placement():
    place = exposure.placement(WIN, [NAT_IP, NAT_IP])
    assert (place.state, place.nat_ip, place.complete) == ("nat", NAT_IP, True)
    assert place.addresses == ["172.16.10.5"]  # без link-local, адрес сокета 139 тот же
    assert place.foreign(NAT_IP) and not place.foreign("172.16.10.5")
    # публичный адрес на интерфейсе - не NAT, даже если агент приходит с другого адреса
    pub = {**WIN, "host": {**WIN["host"], "addresses": ["172.16.10.5", "192.0.2.71"]}}
    assert exposure.placement(pub, [NAT_IP]).state == "public"
    # во внутренней сети без публичного выхода
    assert exposure.placement(WIN, ["172.16.0.1"]).state == "private"
    # CGNAT - не публичный адрес
    cgnat = {**WIN, "host": {**WIN["host"], "addresses": ["100.64.1.2"]}}
    assert exposure.placement(cgnat, [NAT_IP]).state == "nat"
    # старый агент без адресов интерфейсов: частный адрес сокета ничего не доказывает (docker0, VPN)
    old = {**WIN, "host": {"hostname": "win-01"}}
    place = exposure.placement(old, [NAT_IP])
    assert place.state == "" and place.addresses == ["172.16.10.5"] and not place.foreign(NAT_IP)
    # а публичный адрес сокета доказывает
    assert exposure.placement({"listening": [_l(25, "master", "192.0.2.9")]}, [NAT_IP]).state == "public"
    # мусор в отчете не ломает разбор
    junk = {"host": {"addresses": [5, None, "x" * 100, "::ffff:172.16.10.5", "127.0.0.1"]}, "listening": ["x"]}
    assert exposure.server_addresses(junk) == (["172.16.10.5"], True)


def test_nat_server_has_nothing_outside_until_checked():
    place = exposure.placement(WIN, [NAT_IP])
    ports = exposure.build(None, [], WIN, place=place)
    # по-старому все это было «опасно» и «наружу»
    old = _v(exposure.build(None, [], WIN))
    assert old[135] == "danger" and old[3389] == "danger"
    assert set(_v(ports).values()) == {"listening"}
    assert not any(exposure.is_reachable(p) for p in ports)
    assert sum(1 for p in ports if p.verdict in ("extra", "danger")) == 0
    # риск по справочнику остается: по нему карточка дает совет по настройке
    rdp = next(p for p in ports if p.port == 3389)
    assert rdp.risk == "danger" and rdp.outside == "" and not rdp.nat_open


def test_nat_address_scan_is_not_the_server():
    """Скан адреса выхода видит шлюз: его порты серверу не приписываются, совпавший порт - «проброс?»."""
    place = exposure.placement(WIN, [NAT_IP])
    scan = {"scanned_ports": [[1, 1024], 3389], "hosts": [{"ip": NAT_IP, "open_ports": [
        {"port": 443, "service": "https"}, {"port": 8080, "service": "http"}, {"port": 3389, "service": "ms-wbt"}]}]}
    finding = type("F", (), {"rule_id": "exposure.public_port.3389", "status": "open",
                             "location": f"{NAT_IP}:3389", "accepted_until": None})()
    ports = exposure.build(scan, [finding], WIN, place=place)
    by = {p.port: p for p in ports}
    assert 8080 not in by  # порт шлюза, сервер его не слушает
    assert by[443].verdict == "nat" and by[443].nat_open and by[443].outside == "" and by[443].ip == ""
    assert by[3389].verdict == "nat" and by[3389].findings == 0  # находка шлюза серверу не приписана
    # 135 скан проверял, но на шлюзе: «закрыт» про сервер ничего не говорит
    assert by[135].verdict == "listening" and by[135].outside == "" and not by[135].nat_open
    assert exposure.scan_foreign(scan, place) and not any(exposure.is_reachable(p) for p in ports)
    # узел проверки по адресу выхода - то же самое
    probe = exposure.ProbeResult(node="probe-1", node_ip="198.51.100.20", ip=NAT_IP, port=5985, state="open",
                                 at=utcnow())
    by = {p.port: p for p in exposure.build(None, [], WIN, probes=[probe], place=place)}
    assert by[5985].verdict == "nat" and by[5985].probe == "" and by[5985].probes == []


def test_nat_firewall_open_is_not_internet():
    """Правила фаервола пускают всех, но сервер за NAT: из интернета это не следует."""
    rep = {**WIN, "firewall": {"active": True, "ports": [
        {"proto": "tcp", "port": 3389, "address": "0.0.0.0", "access": "open"},  # noqa: S104
        {"proto": "tcp", "port": 445, "address": "0.0.0.0", "access": "filtered"}]}}  # noqa: S104
    by = {p.port: p for p in exposure.build(None, [], rep, place=exposure.placement(rep, [NAT_IP]))}
    assert by[3389].reach == "open" and by[3389].verdict == "listening" and not exposure.is_reachable(by[3389])
    assert by[445].verdict == "closed"  # закрытое фаерволом - по-прежнему «закрыто»
    # адреса не известны (старый агент) - правила, которые пускают всех, подтверждают, как раньше
    old = {**rep, "host": {"hostname": "win-01"}, "listening": [x for x in rep["listening"] if x["port"] != 139]}
    by = {p.port: p for p in exposure.build(None, [], old, place=exposure.placement(old, [NAT_IP]))}
    assert by[3389].verdict == "danger" and exposure.is_reachable(by[3389])
    assert by[135].verdict == "listening"  # правил по порту нет и скана не было


def test_public_server_as_before():
    """Публичный адрес на интерфейсе: оценки те же, что без place; скан своего адреса - как раньше."""
    rep = {**WIN, "host": {**WIN["host"], "os": {"id": "ubuntu"}, "addresses": ["192.0.2.71", "172.17.0.1"]}}
    rep["listening"] = [_l(22, "sshd"), _l(6379, "redis-server"), _l(5432, "postgres", "127.0.0.1"),
                        _l(48080, "java")]
    scan = {"scanned_ports": [[1, 65535]], "hosts": [{"ip": "192.0.2.71", "open_ports": [
        {"port": 22, "service": "ssh"}, {"port": 9000, "service": "http"}]}]}
    place = exposure.placement(rep, ["192.0.2.71"])
    assert place.state == "public"
    for s in (None, scan):
        new = exposure.build(s, [], rep, place=place)
        old = exposure.build(s, [], rep)
        row = lambda p: (p.port, p.ip, p.verdict, p.outside)  # noqa: E731
        assert [row(p) for p in new] == [row(p) for p in old]
    assert _v(exposure.build(None, [], rep, place=place)) == {22: "expected", 6379: "danger", 48080: "unusual"}
    assert _v(exposure.build(scan, [], rep, place=place))[6379] == "closed"


def test_report_keeps_host_addresses():
    import gzip
    import json

    from app.collector import report as report_mod

    def doc(host: dict) -> bytes:
        return gzip.compress(json.dumps({"schema": 1, "agent": {"version": "0.11.0", "mode": "agent"},
                                         "collected_at": "2026-12-14T10:00:00Z", "host": host}).encode())

    rep, _, _ = report_mod.parse(doc({"hostname": "win-01", "addresses": ["172.16.10.5", "x" * 100]
                                      + [f"10.0.0.{i}" for i in range(50)]}))
    host = rep.model_dump(mode="json", by_alias=True)["host"]
    assert host["addresses"][0] == "172.16.10.5" and len(host["addresses"][1]) == 64
    assert len(host["addresses"]) == 32  # лишние отброшены, отчет принят
    for bad in ({"hostname": "a"}, {"hostname": "a", "addresses": None}, {"hostname": "a", "addresses": "x"}):
        rep, _, _ = report_mod.parse(doc(bad))
        assert rep.model_dump(mode="json")["host"]["addresses"] == []


async def test_exposure_api_nat(admin, factory):
    a = await make_asset(admin, "host", NAT_IP, "win-01")
    now = utcnow()
    async with factory() as db:
        db.add_all([
            HostConnection(asset_id=a["id"], mode="agent", status="active", remote_ip=NAT_IP),
            HostSnapshot(asset_id=a["id"], mode="agent", collected_at=now, report=WIN),
        ])
        await db.commit()
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert (body["place"], body["nat_ip"], body["addresses"], body["os"]) == ("nat", NAT_IP, ["172.16.10.5"],
                                                                               "windows")
    assert body["source"] == "host" and body["extra"] == 0 and body["reachable"] == 0
    assert {p["verdict"] for p in body["ports"]} == {"listening"} and not body["scan_foreign"]
    # скан цели объекта (адреса выхода) - это шлюз
    async with factory() as db:
        db.add(Job(asset_id=a["id"], kind="external", profile="standard", status="succeeded", finished_at=now,
                   result={"scanned_ports": [[1, 65535]], "summary": {"hosts_up": 1, "open_ports": 2},
                           "hosts": [{"ip": NAT_IP, "open_ports": [
                       {"port": 443, "service": "https"}, {"port": 8443, "service": "https"}]}]}))
        await db.commit()
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert body["source"] == "scan" and body["scan_foreign"] is True and body["extra"] == 0
    by = {p["port"]: p for p in body["ports"]}
    assert 8443 not in by and by[443]["verdict"] == "nat" and by[443]["nat_open"] is True
    assert body["scan"]["open"] == 2  # итог скана как есть: что открыто на адресе выхода


async def test_exposure_api_public_and_old_agent(admin, factory):
    a = await make_asset(admin, "host", "192.0.2.74", "srv-74")
    pub = {"host": {"os": {"id": "ubuntu"}, "addresses": ["192.0.2.74"]},
           "listening": [_l(22, "sshd"), _l(6379, "redis-server")]}
    async with factory() as db:
        db.add(HostSnapshot(asset_id=a["id"], mode="agent", collected_at=utcnow(), report=pub))
        await db.commit()
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert (body["place"], body["os"], body["extra"]) == ("public", "linux", 1)
    assert {p["port"]: p["verdict"] for p in body["ports"]} == {22: "expected", 6379: "danger"}
    # старый агент: адресов нет, фаервола нет, снаружи не проверялось - ничего не «наружу»
    async with factory() as db:
        db.add(HostSnapshot(asset_id=a["id"], mode="agent", collected_at=utcnow(),
                            report={"listening": pub["listening"]}))
        await db.commit()
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert (body["place"], body["extra"]) == ("", 0)
    assert {p["verdict"] for p in body["ports"]} == {"listening"}
