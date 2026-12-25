"""Область сканирования и разбор целей: самые важные правила безопасности."""

import ipaddress

import pytest

from app import scope, targets
from app.scope import Rules, decide, ip_class

ip = ipaddress.ip_address


@pytest.mark.parametrize("kind,raw,expected", [
    ("site", "Example.COM", "https://example.com"),
    ("site", "https://example.com/some/path?q=1", "https://example.com"),
    ("site", "http://example.com:80/", "http://example.com"),
    ("site", "example.com:8443", "https://example.com:8443"),
    ("site", "https://пример.рф", "https://xn--e1afmkfd.xn--p1ai"),
    ("site", "https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"),
    ("cluster", "k8s.example.com", "https://k8s.example.com:6443"),
    ("cluster", "https://k8s.example.com:443", "https://k8s.example.com"),
    ("host", "192.0.2.10", "192.0.2.10"),
    ("host", "2001:DB8::0001", "2001:db8::1"),
    ("host", "Srv.Example.com.", "srv.example.com"),
    ("network", "192.0.2.77/24", "192.0.2.0/24"),
])
def test_parse_normalizes(kind, raw, expected):
    assert targets.parse(kind, raw).target == expected


@pytest.mark.parametrize("kind,raw,code", [
    ("site", "ftp://example.com", "bad_scheme"),
    ("site", "https://user:pw@example.com", "credentials_in_url"),
    ("site", "https://localhost", "bad_hostname"),
    ("site", "https://exa mple.com", "bad_target"),
    ("site", "https://-bad-.com", "bad_hostname"),
    ("site", "https://example.com:99999", "bad_port"),
    ("host", "not_a_host", "bad_hostname"),
    ("host", "1.2.3", "bad_hostname"),
    ("network", "10.0.0.0/33", "bad_network"),
    ("bogus", "x", "bad_kind"),
])
def test_parse_rejects(kind, raw, code):
    with pytest.raises(targets.TargetError) as exc:
        targets.parse(kind, raw)
    assert str(exc.value) == code


@pytest.mark.parametrize("addr,cls", [
    ("127.0.0.1", "forbidden"), ("0.1.2.3", "forbidden"), ("169.254.169.254", "forbidden"),
    ("224.0.0.1", "forbidden"), ("255.255.255.255", "forbidden"), ("::1", "forbidden"),
    ("fe80::1", "forbidden"), ("ff02::1", "forbidden"), ("::", "forbidden"),
    ("::ffff:127.0.0.1", "forbidden"), ("::ffff:10.0.0.1", "private"),
    ("10.1.2.3", "private"), ("172.20.0.5", "private"), ("10.20.30.120", "private"),
    ("100.64.0.1", "private"), ("fd00::5", "private"), ("192.0.2.1", "private"),
    ("8.8.8.8", "public"), ("2a00:1450:4001::1", "public"),
    # метаданные облаков вне 169.254/16 и метаданные через 6to4 (ревью сканера)
    ("100.100.100.200", "forbidden"), ("192.0.0.192", "forbidden"), ("fd00:ec2::254", "forbidden"),
    ("2002:a9fe:a9fe::", "forbidden"), ("2002:a9fe:a9fe:1::5", "forbidden"), ("2002:7f00:1::", "forbidden"),
    ("2002:c0a8:101::1", "private"), ("100.100.100.201", "private"), ("fd00:ec2::253", "private"),
])
def test_ip_class(addr, cls):
    assert ip_class(ip(addr)) == cls


@pytest.mark.parametrize("net,cls", [
    ("100.100.100.0/24", "forbidden"), ("100.100.100.200/32", "forbidden"), ("192.0.0.0/24", "forbidden"),
    ("fd00:ec2::/112", "forbidden"), ("2002:a9fe:a9fe::/48", "forbidden"), ("2002:a9fe::/32", "forbidden"),
    ("2002:7f00::/24", "forbidden"), ("2002::/16", "forbidden"), ("64:ff9b::a9fe:0/112", "forbidden"),
    ("100.100.101.0/24", "private"), ("fd00:ec3::/64", "private"), ("8.8.8.0/24", "public"),
])
def test_network_class_metadata(net, cls):
    assert scope.network_class(ipaddress.ip_network(net)) == cls
    # и правило области на такую подсеть не создается
    if cls == "forbidden" and not net.startswith("2002::"):
        with pytest.raises(ValueError, match="forbidden_network"):
            scope.parse_rule("cidr", net)


def host(raw):
    return targets.parse("host", raw)


def site(raw):
    return targets.parse("site", raw)


def test_passive_is_always_allowed():
    assert decide(host("127.0.0.1"), "passive", False, Rules()).allowed
    assert decide(site("example.com"), "passive", False, Rules()).allowed


def test_deep_has_the_same_rights_as_standard():
    assert decide(host("8.8.8.8"), "deep", True, Rules()).allowed
    assert decide(host("8.8.8.8"), "deep", False, Rules(), approved=True).allowed
    d = decide(host("8.8.8.8"), "deep", False, Rules())
    assert not d.allowed and d.reason == decide(host("8.8.8.8"), "standard", False, Rules()).reason


def test_public_needs_approval_verification_or_rule():
    assert decide(host("8.8.8.8"), "standard", False, Rules()).reason == "not_approved"
    assert decide(host("8.8.8.8"), "standard", True, Rules()).ips == ["8.8.8.8"]
    assert decide(host("8.8.8.8"), "standard", False, Rules(), approved=True).ips == ["8.8.8.8"]
    rules = Rules(networks=(ipaddress.ip_network("8.8.8.0/24"),))
    assert decide(host("8.8.8.8"), "standard", False, rules).allowed


def test_private_needs_internal_permission_or_rule():
    # подтверждение владения и одобрение без внутренней сети внутрь не пускают
    d = decide(host("10.20.30.120"), "standard", True, Rules())
    assert not d.allowed and d.reason == "internal_not_allowed"
    assert decide(host("10.20.30.120"), "standard", False, Rules(), approved=True).reason == "internal_not_allowed"
    # внутренняя сеть без одобрения не действует
    assert decide(host("10.20.30.120"), "standard", False, Rules(), allow_internal=True).reason \
        == "internal_not_allowed"
    d = decide(host("10.20.30.120"), "standard", False, Rules(), approved=True, allow_internal=True)
    assert d.ips == ["10.20.30.120"]
    rules = Rules(networks=(ipaddress.ip_network("10.20.30.0/24"),))
    assert decide(host("10.20.30.120"), "standard", False, rules).ips == ["10.20.30.120"]


def test_forbidden_never_allowed():
    rules = Rules(networks=(ipaddress.ip_network("10.0.0.0/8"),))
    for addr in ("127.0.0.1", "169.254.169.254", "::1", "0.0.0.1", "::ffff:127.0.0.1"):
        d = decide(host(addr), "standard", True, rules, approved=True, allow_internal=True)
        assert not d.allowed and d.reason == "forbidden_address"
    d = decide(site("example.com"), "deep", True, rules, [ip("8.8.8.8"), ip("169.254.169.254")],
               approved=True, allow_internal=True)
    assert d.reason == "forbidden_address"


def test_dns_rebinding_approved_site_pointing_inside_is_refused():
    for kw in ({"approved": True}, {}):
        d = decide(site("example.com"), "standard", True, Rules(), [ip("8.8.8.8"), ip("10.0.0.5")], **kw)
        assert not d.allowed and d.reason == "internal_not_allowed"
    d = decide(site("example.com"), "standard", True, Rules(), [ip("127.0.0.1")], approved=True)
    assert d.reason == "forbidden_address"
    # админ разрешил внутреннюю сеть этому имени - пускает, служебные адреса - по-прежнему нет
    d = decide(site("example.com"), "standard", False, Rules(), [ip("8.8.8.8"), ip("10.0.0.5")],
               approved=True, allow_internal=True)
    assert d.ips == ["8.8.8.8", "10.0.0.5"]


def test_not_approved_site_inside_asks_for_internal_first():
    # неодобренное имя с внутренним адресом: причина - внутренняя сеть, чтобы админ разрешил ее сразу
    d = decide(site("example.com"), "standard", False, Rules(), [ip("8.8.8.8"), ip("10.0.0.5")])
    assert d.reason == "internal_not_allowed"


def test_domain_rule_covers_subdomains_but_not_lookalikes():
    rules = Rules(domains=("example.com",))
    assert decide(site("api.example.com"), "standard", False, rules, [ip("8.8.8.8")]).allowed
    assert decide(site("example.com"), "standard", False, rules, [ip("8.8.8.8")]).allowed
    assert decide(site("badexample.com"), "standard", False, rules, [ip("8.8.8.8")]).reason == "not_approved"
    # доменное правило не открывает частные адреса: для них нужна подсеть
    assert decide(site("in.example.com"), "standard", False, rules, [ip("10.0.0.1")]).reason == "internal_not_allowed"


def test_no_addresses():
    assert decide(site("example.com"), "standard", True, Rules(), [], approved=True).reason == "no_addresses"


def test_network_rules():
    net = targets.parse("network", "10.20.30.0/24")
    assert decide(net, "standard", False, Rules()).reason == "internal_not_allowed"
    assert decide(net, "standard", False, Rules(), approved=True).reason == "internal_not_allowed"
    d = decide(net, "standard", False, Rules(), approved=True, allow_internal=True)
    assert d.allowed and len(d.ips) == 254
    rules = Rules(networks=(ipaddress.ip_network("10.0.0.0/8"),))
    d = decide(net, "standard", False, rules)
    assert d.allowed and len(d.ips) == 254 and "10.20.30.1" in d.ips
    big = targets.parse("network", "10.20.28.0/22")
    assert decide(big, "standard", False, rules).reason == "network_too_large"
    # лимит размера подсети сохраняется и для одобренной подсети
    assert decide(big, "standard", False, Rules(), approved=True, allow_internal=True).reason == "network_too_large"
    lo = targets.parse("network", "127.0.0.0/30")
    assert decide(lo, "standard", False, Rules(networks=(ipaddress.ip_network("127.0.0.0/8"),)),
                  approved=True, allow_internal=True).reason == "forbidden_address"
    # публичная подсеть: достаточно одобрения админа, подтверждение владения к подсети не применяется
    pub = targets.parse("network", "8.8.8.0/28")
    assert decide(pub, "standard", True, Rules()).reason == "not_approved"
    assert len(decide(pub, "standard", False, Rules(), approved=True).ips) == 14


def test_is_internal():
    assert scope.is_internal(host("10.0.0.5")) and not scope.is_internal(host("8.8.8.8"))
    assert scope.is_internal(targets.parse("network", "192.0.2.0/24"))
    assert scope.is_internal(site("example.com"), [ip("8.8.8.8"), ip("10.0.0.5")])
    assert not scope.is_internal(site("example.com"), [ip("8.8.8.8")])
    assert not scope.is_internal(host("127.0.0.1")) and scope.is_forbidden(host("127.0.0.1"))


@pytest.mark.parametrize("kind,value,expected", [
    ("cidr", "10.20.30.7/24", "10.20.30.0/24"),
    ("domain", "*.Example.com", "example.com"),
    ("domain", ".example.com", "example.com"),
])
def test_parse_rule_ok(kind, value, expected):
    assert scope.parse_rule(kind, value) == expected


@pytest.mark.parametrize("kind,value", [
    ("cidr", "127.0.0.0/8"), ("cidr", "169.254.0.0/16"), ("cidr", "0.0.0.0/0"),
    ("cidr", "10.0.0.0/4"), ("cidr", "::/0"), ("cidr", "garbage"), ("domain", "localhost"),
])
def test_parse_rule_rejects(kind, value):
    with pytest.raises((ValueError, targets.TargetError)):
        scope.parse_rule(kind, value)
