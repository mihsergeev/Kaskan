"""«Фаервол фильтрует входящие»: итог агента по всем цепочкам hook input и старый формат.

Данные синтетические: имена таблиц и цепочек как у nftables, iptables-nft и iptables-legacy.
"""

import datetime as dt

from app.collector import checks
from app.collector.report import ReportIn
from tests.test_collector import make_report
from tests.test_hardening import hardened, results

NOW = dt.datetime(2026, 12, 1, tzinfo=dt.UTC)

EMPTY_INET = {"source": "nftables", "family": "inet", "table": "filter", "chain": "input", "policy": "accept",
              "rules": 0, "v4": "accept", "v6": "accept"}
LEGACY = {"source": "iptables-legacy", "family": "ip", "table": "filter", "chain": "INPUT", "policy": "drop",
          "rules": 11, "sets": 5, "v4": "drop_policy"}


def fw_check(firewall: dict) -> tuple[str, str]:
    rep = hardened()
    rep["firewall"] = firewall
    return results(rep)["sys.firewall"]


def inactive_finding(firewall: dict) -> dict | None:
    rep = make_report()
    rep["firewall"] = firewall
    found = checks.host_findings(ReportIn.model_validate(rep), None, NOW)
    return next((f for f in found if f["rule_id"] == "host.firewall_inactive"), None)


def test_legacy_ipset_next_to_empty_inet_passes():
    # сервер из жалобы: старая сводка видела только пустую inet filter
    old = {"active": False, "backend": "nftables", "input_policy": "accept", "rules": 0}
    assert fw_check(old) == ("fail", "nftables, input policy accept, rules 0")
    # новый агент: те же старые поля (агент их тоже поправляет) и итог по цепочкам
    new = dict(old, active=True, input_policy="drop",
               input={"v4": "filtered", "v6": "open", "chains": [EMPTY_INET, LEGACY]})
    status, ev = fw_check(new)
    assert status == "pass"
    assert ev == "iptables-legacy: INPUT policy DROP, 11 rules (ipset allow-lists); IPv6 not filtered"
    assert inactive_finding(new) is None
    # решает итог по цепочкам, а не старый флаг
    assert fw_check(dict(new, active=False))[0] == "pass"


def test_open_and_unknown():
    open_ = {"active": False, "backend": "nftables", "input_policy": "accept", "rules": 0,
             "input": {"v4": "open", "v6": "open", "chains": [EMPTY_INET]}}
    assert fw_check(open_) == ("fail", "nftables: inet filter input policy accept, 0 rules; IPv4 not filtered")
    f = inactive_finding(open_)
    assert f and f["evidence"].startswith("nftables: inet filter input policy accept, 0 rules; IPv4 not filtered; "
                                          "listening on all interfaces: ")
    # ufw включен, но правила пропускают все (ufw default allow incoming)
    status, ev = fw_check(dict(open_, ufw="active", active=True))
    assert status == "fail" and ev.endswith("IPv4 not filtered; ufw active")

    err = "iptables-legacy: open /proc/net/ip_tables_names: permission denied"
    unknown = dict(open_, input={"v4": "unknown", "v6": "unknown", "chains": [EMPTY_INET], "errors": [err]})
    status, ev = fw_check(unknown)
    assert status == "unknown" and ev.endswith("IPv4 unclear; not read: " + err)
    assert inactive_finding(unknown) is None
    assert checks.LEGACY_NO_NET_RAW not in ev  # отказ чтения /proc - не про CAP_NET_RAW
    # агент со старым юнитом без CAP_NET_RAW: iptables-legacy-save получает отказ - метка для подсказки
    denied = ("iptables-legacy: iptables-legacy-save: exit status 1: iptables-save v1.8.7 (legacy): "
              "Cannot initialize: Permission denied (you must be root)")
    status, ev = fw_check(dict(open_, input={"v4": "unknown", "v6": "none", "chains": [EMPTY_INET],
                                             "errors": [denied]}))
    assert status == "unknown" and ev.startswith(checks.LEGACY_NO_NET_RAW + "; nftables: inet filter")
    # правила не прочитать, но firewalld включен
    assert fw_check(dict(unknown, firewalld="active"))[0] == "pass"
    # правил нет совсем
    assert fw_check(dict(open_, input={"v4": "open", "v6": "open"})) == ("fail", "no input chains; IPv4 not filtered")


def test_chain_labels_and_families():
    firewalld = {"source": "nftables", "family": "inet", "table": "firewalld", "chain": "filter_INPUT",
                 "policy": "accept", "rules": 5, "sets": 1, "v4": "drop_rule", "v6": "drop_rule"}
    ip6 = {"source": "iptables-nft", "family": "ip6", "table": "filter", "chain": "INPUT", "policy": "drop",
           "rules": 3, "v6": "drop_policy"}
    status, ev = fw_check({"input": {"v4": "filtered", "v6": "filtered", "chains": [firewalld, ip6]}})
    assert status == "pass"
    assert ev == ("nftables: inet firewalld filter_INPUT policy accept, ends with drop/reject, 5 rules "
                  "(address set allow-lists)")
    # у сервера нет адресов IPv4: решает IPv6
    status, ev = fw_check({"input": {"v4": "none", "v6": "filtered", "chains": [ip6]}})
    assert (status, ev) == ("pass", "ip6tables-nft: INPUT policy DROP, 3 rules")
    status, ev = fw_check({"input": {"v4": "none", "v6": "open", "chains": [EMPTY_INET]}})
    assert (status, ev) == ("fail", "nftables: inet filter input policy accept, 0 rules; IPv6 not filtered")
    # IPv6 закрыт, IPv4 открыт - не выполнено
    status, ev = fw_check({"input": {"v4": "open", "v6": "filtered", "chains": [EMPTY_INET, ip6]}})
    assert status == "fail" and ev.endswith("IPv4 not filtered")


def test_old_agent_unchanged():
    assert fw_check({"active": True, "backend": "nftables", "input_policy": "drop", "rules": 12, "ufw": "active"}) == (
        "pass", "nftables, input policy drop, rules 12")
    old = {"active": False, "backend": "iptables", "input_policy": "accept", "rules": 3}
    assert fw_check(old) == ("fail", "iptables, input policy accept, rules 3")
    f = inactive_finding(old)
    assert f and f["evidence"].startswith("input policy: accept; listening on all interfaces: ")


def test_report_limits():
    chain = dict(LEGACY, table="t" * 200, extra="ignored")
    rep = make_report()
    rep["firewall"] = {"input": {"v4": "filtered", "v6": None, "chains": [chain], "errors": ["e" * 500],
                                 "unknown_field": 1}}
    fw = ReportIn.model_validate(rep).firewall
    assert fw.input.v6 == "" and len(fw.input.chains[0].table) == 64 and len(fw.input.errors[0]) == 200
    assert ReportIn.model_validate(make_report()).firewall.input is None
