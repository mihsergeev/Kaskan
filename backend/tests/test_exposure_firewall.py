"""«Что видно из интернета» с итогом фаервола от агента: «Снаружи» по правилам сервера,
пометка скана с адреса панели из белого списка, счетчики и оценки, старые агенты.

Адреса синтетические (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
"""

from app import exposure
from app.config import get_settings
from app.models import HostSnapshot
from app.sessions import utcnow
from tests.conftest import make_asset
from tests.test_exposure import REPORT, _by_port

ANY ="0.0.0.0"  # noqa: S104 - адрес из отчета, не bind


def _fw(port: int, access: str, address: str = ANY, **kw) -> dict:
    return {"proto": kw.pop("proto", "tcp"), "port": port, "address": address, "access": access, **kw}


FW_REPORT = {**REPORT, "firewall": {"active": True, "ufw": "active", "ports": [
    _fw(443, "open"), _fw(443, "open", "::"), _fw(2221, "allowlist", allow=["198.51.100.7", "203.0.113.0/28"]),
    _fw(6379, "allowlist", allow=["192.0.2.200", "203.0.113.0/24"]), _fw(10050, "filtered"),
    _fw(3128, "filtered", ifaces=["tailscale0"]), _fw(49100, "docker_bypass", via="docker"),
    _fw(8443, "open"), _fw(2053, "unknown", reason="ipset office"), _fw(51820, "open", proto="udp")]}}

FW_SCAN = {"hosts": [{"ip": "192.0.2.70", "open_ports": [
    {"port": 443, "service": "https"}, {"port": 2221, "service": "ssh"}, {"port": 6379, "service": "redis"},
    {"port": 3128, "service": "http"}]}],
    "scanned_ports": [443, 2221, 3128, 6379, 8443, 10050, 49100, 2053]}


class _F:
    def __init__(self, rule_id: str, location: str, status: str = "open"):
        self.rule_id, self.location, self.status, self.accepted_until = rule_id, location, status, None


def test_firewall_reach_without_scan():
    ports = _by_port(exposure.build(None, [], FW_REPORT))
    assert (ports[443].reach, ports[443].verdict) == ("open", "expected")
    # белый список и закрытое фаерволом - не «опасно», а со своей пометкой
    assert (ports[6379].reach, ports[6379].verdict, ports[6379].allow) == (
        "allowlist", "limited", ["192.0.2.200", "203.0.113.0/24"])
    assert (ports[10050].reach, ports[10050].verdict) == ("filtered", "closed")
    assert ports[3128].ifaces == ["tailscale0"] and ports[3128].verdict == "closed"
    # Docker в обход ufw: база снаружи - опасно
    assert (ports[49100].reach, ports[49100].via, ports[49100].verdict) == ("docker_bypass", "docker", "danger")
    # «не ясно» - оценка как раньше, по справочнику
    assert (ports[2053].reach, ports[2053].fw_reason, ports[2053].verdict) == ("unknown", "ipset office", "unusual")
    assert ports[51820].reach == "open"
    assert sum(exposure.is_reachable(p) for p in ports.values()) == 4  # 443, 8443, 49100, 51820/udp


def test_firewall_marks_scan_from_allowlisted_panel():
    egress = exposure.parse_egress("198.51.100.7, bad, 2001:db8::/64")
    assert [str(n) for n in egress] == ["198.51.100.7/32", "2001:db8::/64"]
    ports = _by_port(exposure.build(FW_SCAN, [], FW_REPORT, egress=egress))
    # панель в белом списке 2221: скан неточен, «Снаружи» - по фаерволу
    ssh = ports[2221]
    assert (ssh.outside, ssh.reach, ssh.scan_note, ssh.panel_allowed) == ("open", "allowlist", "allowlisted", True)
    assert ssh.verdict == "limited"
    # 6379: адрес панели известен и не в списке, а скан достучался - правила разобраны не так
    redis = ports[6379]
    assert (redis.reach, redis.scan_note, redis.verdict) == ("unknown", "mismatch", "danger")
    # 3128 по правилам закрыт, но скан достучался: «не ясно», оценка по скану
    assert (ports[3128].reach, ports[3128].scan_note) == ("unknown", "mismatch")
    # 8443 по правилам открыт всем, скан не достучался: закрыт где-то снаружи сервера
    assert (ports[8443].outside, ports[8443].reach, ports[8443].scan_note, ports[8443].verdict) == (
        "closed", "filtered", "upstream", "closed")
    assert (ports[443].reach, ports[443].scan_note) == ("open", "")
    # 49100 тоже за фаерволом провайдера: скан не достучался, хотя Docker пускает всех
    assert sum(exposure.is_reachable(p) for p in ports.values()) == 2  # 443, 51820/udp

    # адрес выхода сканера неизвестен: открытый в скане порт из белого списка - «вероятно, панель в списке»
    ports = _by_port(exposure.build(FW_SCAN, [], FW_REPORT))
    assert (ports[2221].scan_note, ports[2221].reach, ports[6379].scan_note, ports[6379].reach) == (
        "likely", "allowlist", "likely", "allowlist")
    assert ports[6379].verdict == "limited" and not ports[6379].panel_allowed


def test_firewall_overrides_scan_findings_of_allowlisted_panel():
    # находка «Redis открыт наружу» со скана с адреса панели из белого списка
    found = [_F("exposure.public_port.6379", "192.0.2.70:6379")]
    egress = exposure.parse_egress("192.0.2.200")
    ports = _by_port(exposure.build(FW_SCAN, found, FW_REPORT, egress=egress))
    assert (ports[6379].scan_note, ports[6379].verdict, ports[6379].findings) == ("allowlisted", "limited", 1)
    # без итога фаервола находка решает, как раньше
    ports = _by_port(exposure.build(FW_SCAN, found, REPORT, egress=egress))
    assert (ports[6379].reach, ports[6379].verdict) == ("", "extra")


def test_old_agent_without_firewall_ports():
    assert exposure.firewall_ports(REPORT) is None
    assert exposure.firewall_ports({"firewall": {"active": True, "rules": 3}}) is None
    assert exposure.firewall_ports({"firewall": {"ports": None}}) is None
    ports = _by_port(exposure.build(FW_SCAN, [], REPORT, egress=exposure.parse_egress("192.0.2.200")))
    assert all(p.reach == "" and p.firewall == "" and p.scan_note == "" for p in ports.values())
    assert ports[3128].outside == "open" and ports[10050].outside == "closed" and ports[10050].verdict == "closed"
    assert sum(exposure.is_reachable(p) for p in ports.values()) == 4
    # мусор в итоге агента отбрасывается
    junk = {"firewall": {"ports": [{"proto": "tcp", "port": 70000, "access": "open"}, "x",
                                   {"proto": "icmp", "port": 1, "access": "open"},
                                   {"proto": "tcp", "port": 22, "access": "maybe"},
                                   {"proto": "tcp", "port": 22, "access": "allowlist", "address": ANY,
                                    "allow": ["198.51.100.1", 5] * 40, "allow_more": -3}]}}
    got = exposure.firewall_ports(junk)
    assert list(got) == [("tcp", 22, ANY)]
    assert len(got[("tcp", 22, ANY)]["allow"]) == 32 and got[("tcp", 22, ANY)]["allow_more"] == 0


def test_report_keeps_firewall_ports():
    import gzip
    import json

    from app.collector import report as report_mod

    def doc(fw: dict) -> bytes:
        return gzip.compress(json.dumps({"schema": 1, "agent": {"version": "0.11.0", "mode": "agent"},
                                         "collected_at": "2026-11-23T10:00:00Z", "host": {"hostname": "srv"},
                                         "firewall": fw}).encode())

    rep, _, _ = report_mod.parse(doc({"active": True, "ports": [
        {"proto": "tcp", "port": 22, "address": ANY, "access": "allowlist", "allow": ["198.51.100.7"],
         "reason": "x" * 500, "extra_field": 1}]}))
    dumped = rep.model_dump(mode="json")["firewall"]
    assert dumped["ports"][0]["allow"] == ["198.51.100.7"] and len(dumped["ports"][0]["reason"]) == 120
    assert exposure.firewall_ports({"firewall": dumped}) is not None
    # старый агент без поля и новый с null (не считал) - None, как раньше
    for fw in ({"active": True}, {"active": True, "ports": None}):
        rep, _, _ = report_mod.parse(doc(fw))
        assert exposure.firewall_ports({"firewall": rep.model_dump(mode="json")["firewall"]}) is None


async def test_scan_egress_setting_and_panel_url(monkeypatch):
    from app import scan_egress

    monkeypatch.setattr(get_settings(), "scan_egress", "203.0.113.9, 198.51.100.0/24")
    nets, src = await scan_egress.scan_egress()
    assert [str(n) for n in nets] == ["203.0.113.9/32", "198.51.100.0/24"] and src == "setting"
    monkeypatch.setattr(get_settings(), "scan_egress", "")
    monkeypatch.setattr(get_settings(), "panel_url", "")
    assert await scan_egress.scan_egress() == ([], "")
    # адрес панели - литерал: только публичный
    monkeypatch.setattr(get_settings(), "panel_url", "https://8.8.8.8:8443")
    nets, src = await scan_egress.scan_egress()
    assert [str(n) for n in nets] == ["8.8.8.8/32"] and src == "panel_url"
    monkeypatch.setattr(get_settings(), "panel_url", "http://127.0.0.1:18140")
    assert await scan_egress.scan_egress() == ([], "")

    async def fake_resolve(host):
        assert host == "panel.example.invalid"
        return scan_egress._host_nets(["1.1.1.1", "10.0.0.5", "2606:4700::1111"])

    monkeypatch.setattr(scan_egress, "_resolve", fake_resolve)
    monkeypatch.setattr(get_settings(), "panel_url", "https://panel.example.invalid")
    nets, src = await scan_egress.scan_egress()
    assert [str(n) for n in nets] == ["1.1.1.1/32", "2606:4700::1111/128"] and src == "panel_url"


async def test_exposure_api_firewall(admin, factory, monkeypatch):
    monkeypatch.setattr(get_settings(), "scan_egress", "198.51.100.7")
    a = await make_asset(admin, "host", "192.0.2.73", "srv-73")
    async with factory() as db:
        db.add(HostSnapshot(asset_id=a["id"], mode="agent", collected_at=utcnow(), report=FW_REPORT))
        await db.commit()
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert body["firewall"] is True and body["egress"] == ["198.51.100.7/32"] and body["egress_source"] == "setting"
    assert body["reachable"] == 4 and body["extra"] == 1  # только PostgreSQL в обход ufw
    row = next(p for p in body["ports"] if p["port"] == 2221)
    assert (row["reach"], row["allow"], row["panel_allowed"], row["verdict"]) == (
        "allowlist", ["198.51.100.7", "203.0.113.0/28"], True, "limited")
    # старый агент: поля пустые, как раньше
    async with factory() as db:
        db.add(HostSnapshot(asset_id=a["id"], mode="agent", collected_at=utcnow(), report=REPORT))
        await db.commit()
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert body["firewall"] is False and body["place"] == ""
    assert all(p["reach"] == "" for p in body["ports"])
    # ни правил, ни адресов интерфейсов, ни скана: что видно снаружи, не подтверждено (было extra == 2)
    assert body["extra"] == 0 and {p["verdict"] for p in body["ports"]} == {"listening"}
