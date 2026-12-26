"""Полнота внешнего скана: что скан не проверил, не должно закрываться как «исправлено».

- nuclei: ненулевой код (SIGKILL), снятый по -mhe адрес и большая доля ошибок - не полный прогон;
- SYN-прокси и tarpit (answers_all): доля открытых от проверенных, без находок и разбора портов;
- ssh-audit сверх предела и порты сверх max_fp - в unchecked;
- общий срок задачи: ближе к сроку сдается частичный итог с coverage только пройденных этапов.

Сеть не нужна: этапы и инструменты подменяются. Адреса - документационные."""

import asyncio
import json
from pathlib import Path

import pytest

from kaskan_scanner import checks, discovery, external, storage, tools
from kaskan_scanner import main as scanner_main
from kaskan_scanner.guard import Guard
from kaskan_scanner.main import Runner

IP = "192.0.2.10"


# ---------------------------------------------------------------- nuclei: код выхода, -mhe, доля ошибок
def _fake_nuclei(monkeypatch, *, code: int = 0, lines: list[dict] | None = None, elog: dict[str, int] | None = None,
                 stats: dict | None = None, elog_rows: list[dict] | None = None, tpl: Path | None = None,
                 stderr: str = "") -> list[list[str]]:
    calls: list[list[str]] = []

    async def fake_run(argv, limit_s, cwd, env=None):
        calls.append(argv)
        out = Path(argv[argv.index("-o") + 1])
        out.write_text("".join(json.dumps(x) + "\n" for x in lines or []))  # nuclei создает -o при старте
        rows = [{"template": "/tpl/http/x.yaml", "type": "http", "input": f"http://{a}/p", "address": a,
                 "error": "port closed or filtered", "kind": "network-permanent-error"}
                for a, n in (elog or {}).items() for _ in range(n)] + (elog_rows or [])
        Path(argv[argv.index("-elog") + 1]).write_text("".join(json.dumps(r) + "\n" for r in rows))
        return code, stderr + json.dumps({k: str(v) for k, v in (stats or {"templates": 10, "requests": 500,
                                                                            "errors": 0}).items()})

    async def no_warm(_tpl):
        return None

    monkeypatch.setattr(tools, "run", fake_run)
    monkeypatch.setattr(tools, "templates", lambda: (tpl or Path("/tpl"), "builtin"))
    monkeypatch.setattr(tools, "warm", no_warm)
    monkeypatch.setattr(tools, "exclude_ids", lambda tpl, extra=(): ["-eid", "x"])
    monkeypatch.setattr(tools, "exclude_external", lambda tpl: [])
    return calls


FINDING = {"template-id": "git-config", "info": {"name": "Git Config", "severity": "medium"},
           "matched-at": f"http://{IP}:8080/.git/config"}


async def test_nuclei_killed_run_is_an_error_even_with_output(tmp_path, monkeypatch):
    """SIGKILL (код -9) после части находок: файл -o есть, но прогон не полный - ToolError, а не «все чисто»."""
    _fake_nuclei(monkeypatch, code=-9, lines=[FINDING])
    for call in (tools.nuclei("http", [f"http://{IP}:8080"], tmp_path, None, 60, incomplete=[]),
                 tools.nuclei_panels([f"http://{IP}:8080"], tmp_path, None, 60, incomplete=[]),
                 tools.nuclei_expose([f"http://{IP}:8080"], tmp_path, None, 60, incomplete=[]),
                 tools.nuclei_tech([f"http://{IP}:8080"], tmp_path, None, 60, incomplete=[]),
                 tools.nuclei_dast([f"http://{IP}:8080/?q=1"], tmp_path, None, f"http://{IP}:8080", 60,
                                   incomplete=[]),
                 tools.nuclei("network", [f"{IP}:2222"], tmp_path, None, 60, incomplete=[])):
        with pytest.raises(tools.ToolError, match="exit -9"):
            await call
    # код 1 без шаблонов (все отфильтрованы) - тоже ошибка
    _fake_nuclei(monkeypatch, code=1)
    with pytest.raises(tools.ToolError, match="exit 1"):
        await tools.nuclei("network", [f"{IP}:2222"], tmp_path, None, 60)


async def test_nuclei_host_dropped_by_mhe_is_incomplete(tmp_path, monkeypatch):
    """-mhe снимает адрес с прогона молча, с кодом 0: адрес с NUCLEI_MAX_HOST_ERRORS ошибками в -elog -
    неполный. У соседнего три ошибки шаблона, которого нет в каталоге: какие находки он давал, неизвестно -
    тоже неполный (раньше до порога не держалось ничего); цель без ошибок - полная."""
    calls = _fake_nuclei(monkeypatch, lines=[FINDING],
                         elog={f"{IP}:8080": tools.NUCLEI_MAX_HOST_ERRORS, "192.0.2.11:80": 3})
    partial: list[str] = []
    got = await tools.nuclei("http", [f"http://{IP}:8080", "http://192.0.2.11:80", "http://192.0.2.12:80"],
                             tmp_path, None, 60, incomplete=partial)
    assert [f["rule_id"] for f in got] == ["nuclei.git-config"]
    assert partial == [f"http://{IP}:8080", "http://192.0.2.11:80"]
    argv = calls[0]
    assert argv[argv.index("-mhe") + 1] == str(tools.NUCLEI_MAX_HOST_ERRORS) and "-elog" in argv and "-stats" in argv
    # IPv6 в журнале - в скобках
    _fake_nuclei(monkeypatch, elog={"[2001:db8::1]:443": 40})
    partial = []
    await tools.nuclei_panels(["https://[2001:db8:0::1]:443"], tmp_path, None, 60, incomplete=partial)
    assert partial == ["https://[2001:db8:0::1]:443"]


async def test_nuclei_high_error_share_marks_every_target(tmp_path, monkeypatch):
    _fake_nuclei(monkeypatch, stats={"templates": 1163, "requests": 72, "errors": 47})
    partial: list[str] = []
    await tools.nuclei("network", [f"{IP}:2222", f"{IP}:5000"], tmp_path, None, 60, incomplete=partial)
    assert partial == [f"{IP}:2222", f"{IP}:5000"]
    # ошибок мало - прогон полный
    _fake_nuclei(monkeypatch, stats={"templates": 1863, "requests": 5943, "errors": 108})
    partial = []
    await tools.nuclei("network", [f"{IP}:2222"], tmp_path, None, 60, incomplete=partial)
    assert partial == []


def test_target_address_and_stats():
    assert tools.target_address("http://192.0.2.10:80") == ("192.0.2.10", 80)
    assert tools.target_address("https://192.0.2.10/x") == ("192.0.2.10", 443)
    assert tools.target_address("192.0.2.10:22") == ("192.0.2.10", 22)
    assert tools.target_address("[2001:DB8::1]:443") == ("2001:db8::1", 443)
    assert tools.target_address("https://[2001:db8:0::1]:8443/p") == ("2001:db8::1", 8443)
    assert tools.target_address("2001:db8::1") is None and tools.target_address("") is None
    err = '{"duration":"0:00:35","errors":"338","hosts":"1","requests":"935","templates":"1865","total":"5504"}'
    assert tools.nuclei_stats(err) == {"templates": 1865, "requests": 935, "total": 5504, "errors": 338}


def test_probe_closed_answers_do_not_exclude_product():
    probe = tools.Probe("/", r"grafana")
    for status in (401, 403, 429, 500, 503, None):
        assert tools.probe_says(probe, status, {}, "Forbidden") is None
    assert tools.probe_says(probe, 404, {}, "not found") is False
    assert tools.probe_says(probe, 200, {}, "<title>Grafana</title>") is True


# ---------------------------------------------------------------- внешний скан целиком (этапы подменены)
SPEC = {"id": 7, "kind": "external", "profile": "standard", "targets": {"ips": [IP]},
        "asset": {"kind": "host", "host": IP}}


def world(monkeypatch, open_ports: list[int], *, services: dict[int, dict] | None = None):
    """Скан сервера IP: открыты open_ports, разбор порта - services[порт] (по умолчанию SSH). Возвращает журнал."""
    seen: dict = {"inspected": [], "ssh": [], "nuclei": []}

    async def fake_ptr(_host):
        return []

    async def fake_sweep(guard, plan, report, *, concurrency, connect_s, budget):
        seen["budget"] = budget
        return ({ip: sorted(p for p in open_ports if p in ports) for ip, ports in plan},
                {ip: set(ports) for ip, ports in plan}, True)

    async def fake_inspect(guard, ip, port, hostname, site_port, site_scheme):
        seen["inspected"].append(port)
        item = {"port": port, "service": "ssh", "banner": "SSH-2.0-OpenSSH_9.6"}
        return (services or {}).get(port, item), []

    async def fake_ssh(ip, port, workdir, limit_s):
        seen["ssh"].append(port)
        return [], "SSH-2.0-OpenSSH_9.6"

    async def fake_storage(refs, own, guard, *, budget_s, **_kw):
        return storage.Result(ok=True, info={})

    monkeypatch.setattr(external, "routable", lambda ip: True)
    monkeypatch.setattr(discovery, "ptr", fake_ptr)
    monkeypatch.setattr(external, "sweep", fake_sweep)
    monkeypatch.setattr(external, "inspect_safe", fake_inspect)
    monkeypatch.setattr(tools, "ssh_audit", fake_ssh)
    monkeypatch.setattr(storage, "scan", fake_storage)
    monkeypatch.setattr(checks, "ip_class", lambda _a: "public")  # находки «порт виден из интернета»
    return seen


async def _report(_progress, _message):
    return None


def _guard() -> Guard:
    return Guard([IP], own_networks=[])


async def test_ssh_audit_limit_and_fp_limit_go_to_unchecked(monkeypatch):
    """Разбирается MAX_FP_PORTS портов, ssh-audit - MAX_SSH_AUDIT из них: остальные порты - в unchecked,
    их прошлые находки не закрываются; ssh в coverage по проверенным."""
    ports = [22, 101, 102, 103, 104, 105, 106, 107]  # порты из списка сервера, не известные службы
    seen = world(monkeypatch, ports)
    _fake_nuclei(monkeypatch)
    monkeypatch.setattr(external, "MAX_FP_PORTS", 7)
    result = await external.run(SPEC, _guard(), _report)
    assert sorted(seen["inspected"]) == ports[:7] and len(seen["ssh"]) == external.MAX_SSH_AUDIT
    unchecked = result["unchecked"]
    assert f"{IP}:107" in unchecked and f"http://{IP}:107" in unchecked  # сверх max_fp: не разобран
    audited = {f"{IP}:{p}" for p in seen["ssh"]}
    skipped = [f"{IP}:{p}" for p in ports[:7] if f"{IP}:{p}" not in audited]
    assert len(skipped) == 2 and all(s in unchecked for s in skipped) and not audited & set(unchecked)
    assert "ssh" in result["coverage"] and "ports" in result["coverage"]


async def test_tarpit_host_gives_no_findings_and_is_not_inspected(monkeypatch):
    """SYN-прокси: открыто почти все из ~1200 проверенных портов (меньше старого порога 512 на подсети и больше -
    у сервера). Порты не разбираются, находок exposure и mgmt нет, места адреса - в unchecked."""
    plan_ports = external.port_list(SPEC["asset"], False)
    seen = world(monkeypatch, plan_ports)
    _fake_nuclei(monkeypatch)
    result = await external.run(SPEC, _guard(), _report)
    assert seen["inspected"] == [] and seen["ssh"] == []
    assert not [f for f in result["findings"] if f["rule_id"].startswith(("exposure.", "service."))]
    [host] = result["hosts"]
    assert host["answers_all"] == len(plan_ports) and host["open_ports"] == []
    assert f"{IP}:" in result["unchecked"] and f"https://{IP}:" in result["unchecked"]
    assert "service" not in result["coverage"]
    # подсеть: стандартный список ~150 портов, 140 открытых - тоже ловушка (порог 512 тут не срабатывал)
    net = {**SPEC, "asset": {"kind": "network", "host": "192.0.2.0/28"}}
    ports = external.port_list(net["asset"], False)
    seen = world(monkeypatch, ports[:int(len(ports) * 0.9)])
    result = await external.run(net, _guard(), _report)
    assert result["hosts"][0]["answers_all"] and seen["inspected"] == []


def test_answers_all_threshold():
    assert external.answers_all(140, 150) and external.answers_all(600, 65535)
    assert not external.answers_all(40, 45)  # мало портов в списке (сайт, короткий список) - не ловушка
    assert not external.answers_all(100, 1200) and not external.answers_all(13, 13)


async def test_real_host_keeps_exposure_findings(monkeypatch):
    world(monkeypatch, [22, 3306], services={3306: {"port": 3306, "service": "mysql"}})
    _fake_nuclei(monkeypatch)
    result = await external.run(SPEC, _guard(), _report)
    assert [f["location"] for f in result["findings"] if f["rule_id"] == "exposure.public_port.3306"] == \
        [f"{IP}:3306"]
    assert "ports" in result["coverage"] and "unchecked" not in result


async def test_nuclei_network_partial_and_killed_in_scan(monkeypatch):
    world(monkeypatch, [22, 2222])
    _fake_nuclei(monkeypatch, elog={f"{IP}:2222": 31})
    result = await external.run(SPEC, _guard(), _report)
    assert "nuclei_network" in result["coverage"] and f"{IP}:2222" in result["unchecked"]
    assert f"{IP}:22" not in result["unchecked"]
    assert any(e.startswith("nuclei network: 1 target(s) checked partly") for e in result["errors"])
    _fake_nuclei(monkeypatch, code=-9)
    result = await external.run(SPEC, _guard(), _report)
    assert "nuclei_network" not in result["coverage"]
    assert any(e.startswith("nuclei network: exit -9") for e in result["errors"])


async def test_deadline_hands_in_partial_result(monkeypatch):
    """Этап завис ближе к сроку: скан останавливается за FINISH_RESERVE до срока и сдает итог - находки и
    coverage пройденных этапов (ports), без coverage остановленного (ssh) и следующих."""
    seen = world(monkeypatch, [22, 3306], services={3306: {"port": 3306, "service": "mysql"}})
    _fake_nuclei(monkeypatch)
    stopped = asyncio.Event()

    async def hung_ssh(ip, port, workdir, limit_s):
        seen["ssh_limit"] = limit_s
        try:
            await asyncio.sleep(3600)
        finally:
            stopped.set()

    monkeypatch.setattr(tools, "ssh_audit", hung_ssh)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + external.FINISH_RESERVE + 0.5
    result = await asyncio.wait_for(external.run(SPEC, _guard(), _report, deadline=deadline), 10)
    assert stopped.is_set() and result["partial"] is True
    assert "ports" in result["coverage"] and "ssh" not in result["coverage"]
    assert "nuclei_network" not in result["coverage"]
    assert [f["rule_id"] for f in result["findings"]] == ["exposure.public_port.3306"]
    assert any("time limit: the scan was stopped at «ssh-audit»" in e for e in result["errors"])
    # пределы этапов - не больше остатка срока
    assert seen["budget"] <= 1.0 and seen["ssh_limit"] == 1.0


async def test_scan_without_deadline_runs_to_the_end(monkeypatch):
    world(monkeypatch, [22])
    _fake_nuclei(monkeypatch)
    result = await external.run(SPEC, _guard(), _report)
    assert "partial" not in result and {"ports", "ssh", "nuclei_network"} <= set(result["coverage"])


async def test_runner_passes_job_deadline_to_external(monkeypatch):
    got = {}

    async def fake_external(spec, guard, report, *, deadline=None):
        got["deadline"] = deadline
        return {"findings": []}

    monkeypatch.setattr(external, "run", fake_external)
    monkeypatch.setitem(scanner_main.HANDLERS, "external", fake_external)

    class Api:
        async def post(self, url, json=None, **_kw):
            class R:
                status_code = 200

                @staticmethod
                def json():
                    return {"cancel": False, "accepted": True}
            return R()

    loop = asyncio.get_running_loop()
    before = loop.time()
    await Runner(Api(), "s1").execute({**SPEC, "max_seconds": 600})
    assert before + 600 - scanner_main.JOB_MARGIN - 1 < got["deadline"] <= loop.time() + 600 - scanner_main.JOB_MARGIN


# ---------------------------------------------------------------- IPv6: адрес в скобках в месте и в Host
V6 = "2001:db8::5"


async def test_ipv6_locations_and_host_header_use_brackets(monkeypatch):
    """«2001:db8::5:6379» не отличить от адреса 2001:db8::5:6379: место находки и Host - «[2001:db8::5]:порт»,
    как в ip_prefixes и port_places (иначе unchecked и закрытие не совпадают с местами находок)."""
    from kaskan_scanner import edge, onec
    sent: list[bytes] = []

    async def fake_exchange(guard, ip, port, payload, limit=4096, tls=False):
        sent.append(payload)
        if payload.startswith(b"PING"):
            return b"+PONG\r\n"
        return b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ApiVersion": "1.43", "Version": "24"}'

    monkeypatch.setattr(checks, "_exchange", fake_exchange)
    monkeypatch.setattr(checks, "ip_class", lambda _a: "public")
    guard = Guard([V6], own_networks=[])
    assert [f["location"] for f in await checks.service_checks(guard, V6, 6379)] == [f"[{V6}]:6379"]
    assert [f["location"] for f in await checks.service_checks(guard, V6, 2375)] == [f"[{V6}]:2375"]
    assert b"Host: [2001:db8::5]\r\n" in sent[-1]
    assert [f["location"] for f in checks.exposure_checks(V6, [3306])] == [f"[{V6}]:3306"]
    mgmt = checks.mgmt_checks(V6, 8500, {"product": "consul", "confidence": "high", "evidence": "x"})
    assert [f["location"] for f in mgmt] == [f"[{V6}]:8500"]
    silent = [{"port": p} for p in (1541, 1560, 8291, 8728)]
    assert [f["location"] for f in onec.cluster_findings(V6, silent, True)] == [f"[{V6}]:1541"]
    assert [f["location"] for f in edge.winbox_findings(V6, silent, True)] == [f"[{V6}]:8291"]
    assert all(f["location"].startswith(tuple(external.ip_prefixes(V6)))
               for f in [*checks.exposure_checks(V6, [3306]), *mgmt])
    # IPv4 - как раньше
    assert [f["location"] for f in checks.exposure_checks(IP, [3306])] == [f"{IP}:3306"]


# ---------------------------------------------------------------- nuclei network: неполнота по шаблонам
# Журнал -elog как у nuclei 3.11.1 на живом Redis 6.0.5 (проверено 25.12.2026): чужие сетевые шаблоны ждут ответа и
# падают по i/o timeout (Redis ждет конца команды или отвечает коротко), exposed-redis отработал и в журнал не попал.
# У tarpit (принимает соединение и молчит) падает и exposed-redis; у службы, которая сразу закрывает, - EOF.
REDIS_FAILED = ["CVE-2004-0656", "CVE-2008-0702", "mongodb-unauth", "smtp-user-enum", "exposed-adb"]


def _templates(tmp_path: Path) -> Path:
    tpl = tmp_path / "tpl"
    for tid in [*REDIS_FAILED, "exposed-redis"]:
        f = tpl / "network" / f"{tid}.yaml"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"id: {tid}\n\ninfo:\n  name: {tid}\n  severity: high\n")
    return tpl


def _row(tpl: Path, tid: str, target: str, address: str | None = None, error: str = 'cause="i/o timeout"',
         kind: str | None = "network-temporary-error") -> dict:
    row = {"template": str(tpl / "network" / f"{tid}.yaml"), "type": "tcp", "input": target,
           "address": address or target, "error": error}
    if kind:
        row["kind"] = kind
    return row


def _redis_elog(tpl: Path, target: str, *, repeat: int = 10) -> list[dict]:
    """Больше NUCLEI_MAX_HOST_ERRORS строк на адрес, но exposed-redis среди них нет."""
    return [_row(tpl, tid, target) for _ in range(repeat) for tid in REDIS_FAILED]


REDIS_OPEN = {"template-id": "exposed-redis", "info": {"name": "Redis Server - Unauthenticated Access",
                                                       "severity": "high"}, "matched-at": f"{IP}:6379"}


async def test_live_redis_protocol_timeouts_hold_only_failed_templates(tmp_path, monkeypatch):
    """Регрессия e2e 1.1.0: Redis отвечает, чужие шаблоны падают по таймауту чтения (50 строк в -elog). Раньше порог
    NUCLEI_MAX_HOST_ERRORS объявлял порт «checked partly» и держал находки всех источников, теперь не проверены только
    упавшие шаблоны, а exposed-redis отработал - его находка может закрыться."""
    tpl = _templates(tmp_path)
    target = f"{IP}:6379"
    rows = _redis_elog(tpl, target)
    assert len(rows) >= tools.NUCLEI_MAX_HOST_ERRORS
    _fake_nuclei(monkeypatch, elog_rows=rows, tpl=tpl)
    partial: list[str] = []
    failed: dict[str, list[str]] = {}
    await tools.nuclei("network", [target], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert partial == []
    assert failed == {target: sorted(f"nuclei.{t}" for t in REDIS_FAILED)}
    assert "nuclei.exposed-redis" not in failed[target]
    # без failed (старый вызов) место с упавшими шаблонами - целиком неполное, как раньше
    partial = []
    await tools.nuclei("network", [target], tmp_path, None, 60, incomplete=partial)
    assert partial == [target]


async def test_tarpit_and_closing_service_hold_every_template(tmp_path, monkeypatch):
    """Tarpit и обрыв соединения: упал и exposed-redis - его находка не закрывается."""
    tpl = _templates(tmp_path)
    tarpit, closing = f"{IP}:7000", f"{IP}:7001"
    rows = [_row(tpl, tid, tarpit) for tid in [*REDIS_FAILED, "exposed-redis"]]
    rows += [_row(tpl, tid, closing, error='cause="EOF"', kind="unknown-error") for tid in [*REDIS_FAILED,
                                                                                          "exposed-redis"]]
    _fake_nuclei(monkeypatch, elog_rows=rows, tpl=tpl)
    partial: list[str] = []
    failed: dict[str, list[str]] = {}
    await tools.nuclei("network", [tarpit, closing], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert partial == []
    assert all("nuclei.exposed-redis" in failed[t] for t in (tarpit, closing))


def test_network_gaps_unknown_template_other_port_and_big_journal(tmp_path, monkeypatch):
    """Шаблон вне каталога или без id - место целиком; шаблон со своим портом - и на цели, и на своем порту (там
    его находка); чужой адрес не учитывается; журнал больше предела или большая доля ошибок - все цели."""
    tpl = _templates(tmp_path)
    target = f"{IP}:6379"
    elog = tmp_path / "e.jsonl"
    rows = [_row(tpl, "mongodb-unauth", target, address=f"{IP}:27017", error="port closed or filtered",
                 kind="network-permanent-error"),
            _row(tpl, "exposed-adb", "192.0.2.99:5555"),
            {"template": "/elsewhere/x.yaml", "input": f"{IP}:2222", "address": f"{IP}:2222", "error": "EOF"},
            "not json", ["list"]]
    elog.write_text("".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in rows))
    whole, failed = tools.network_gaps([target, f"{IP}:2222"], elog, {}, tpl)
    assert whole == [f"{IP}:2222"]
    assert failed == {target: ["nuclei.mongodb-unauth"], f"{IP}:27017": ["nuclei.mongodb-unauth"]}
    # без id в файле шаблона - тоже целиком
    (tpl / "network" / "smtp-user-enum.yaml").write_text("info:\n  name: x\n")
    elog.write_text(json.dumps(_row(tpl, "smtp-user-enum", target)) + "\n")
    assert tools.network_gaps([target], elog, {}, tpl) == ([target], {})
    # журнала нет - ошибок не было
    assert tools.network_gaps([target], tmp_path / "none.jsonl", {}, tpl) == ([], {})
    # журнал больше предела - ошибки неизвестны
    elog.write_text("".join(json.dumps(r) + "\n" for r in _redis_elog(tpl, target)))
    monkeypatch.setattr(tools, "MAX_ELOG_BYTES", 200)
    assert tools.network_gaps([target], elog, {}, tpl) == ([target], {})
    monkeypatch.undo()
    # большая доля ошибок в итоге -stats - все цели
    assert tools.network_gaps([target], elog, {"requests": 60, "errors": 40}, tpl) == ([target], {})


async def test_redis_scan_holds_failed_templates_not_the_port(tmp_path, monkeypatch):
    """Внешний скан: порт Redis не в «не проверено» целиком (all), упавшие шаблоны - в unchecked_by.sources по
    источнику nuclei_network; ошибки «checked partly» нет. Для бэкенда 1.1.0 и раньше место остается в unchecked."""
    tpl = _templates(tmp_path)
    redis_item = {"port": 6379, "service": "redis", "banner": "-NOAUTH Authentication required."}
    world(monkeypatch, [22, 6379], services={6379: redis_item})
    _fake_nuclei(monkeypatch, elog_rows=_redis_elog(tpl, f"{IP}:6379"), tpl=tpl)
    result = await external.run(SPEC, _guard(), _report)
    assert "nuclei_network" in result["coverage"] and "service" in result["coverage"]
    scoped = result["unchecked_by"]
    assert f"{IP}:6379" not in scoped["all"]
    assert scoped["sources"] == [{"source": "nuclei_network", "place": f"{IP}:6379",
                                  "rules": sorted(f"nuclei.{t}" for t in REDIS_FAILED)}]
    assert result["unchecked"] == [f"{IP}:6379"]
    assert not any("checked partly" in e for e in result["errors"])
    assert result["nuclei_network"] == {"targets": 2, "partial": 0, "failed_templates": len(REDIS_FAILED)}


def test_scoped_unchecked_merges_and_caps_rules(monkeypatch):
    result: dict = {}
    external.scoped_unchecked(result, [], [])
    assert result == {}
    monkeypatch.setattr(external, "MAX_UNCHECKED_RULES", 3)
    by = [{"source": "nuclei_network", "place": "a:1", "rules": ["nuclei.x", "nuclei.y"]},
          {"source": "nuclei_network", "place": "a:1", "rules": ["nuclei.z"]},
          {"source": "nuclei_network", "place": "b:2", "rules": ["nuclei.x"]},
          {"source": "nuclei", "place": "http://a:80"},
          {"source": "nuclei", "place": "http://a:80", "rules": ["nuclei.q"]}]
    external.scoped_unchecked(result, ["c:3", "c:3"], by)
    # a:1 - три правила, всего четыре: самая длинная запись теряет правила (держится весь источник на месте)
    assert result["unchecked_by"] == {"all": ["c:3"], "sources": [
        {"source": "nuclei_network", "place": "a:1"},
        {"source": "nuclei_network", "place": "b:2", "rules": ["nuclei.x"]},
        {"source": "nuclei", "place": "http://a:80"}]}
    assert result["unchecked"] == ["c:3", "a:1", "b:2", "http://a:80"]


# ---------------------------------------------------------------- причина сбоя инструмента
def test_tool_failure_names_signal_and_skips_startup_warnings():
    warn = ("WARNING: sonic/ast only supports (go1.17~1.26 and amd64 CPU) or (go1.20~1.26 and arm64 CPU), but your "
            "environment is not suitable and will fallback to encoding/json")
    stats = '{"duration":"0:01:00","errors":"0","requests":"10","templates":"64"}'
    assert tools.tool_failure("nuclei network", -9, f"{warn}\n{stats}") == "nuclei network exit -9 (SIGKILL)"
    got = tools.tool_failure("nuclei http", 1, f"{warn}\n[INF] Current nuclei version: 3.11.1\n"
                                               f"[FTL] Could not run nuclei: no templates provided for scan\n{stats}")
    assert got == "nuclei http exit 1: [FTL] Could not run nuclei: no templates provided for scan"
    assert tools.tool_failure("testssl", 2, "line one\nlast words") == "testssl exit 2: last words"
    long = tools.tool_failure("nuclei x", 1, "error: " + "a" * 500)
    assert len(long) < 200 and long.startswith("nuclei x exit 1: error: aaa")
    assert tools.tool_failure("nuclei x", -999, "") == "nuclei x exit -999"
    assert tools.clean_lines(b"a\x1b[31m\r\nb\n\n\x00c", 100) == "a[31m\nb\nc"


async def test_killed_nuclei_message_in_scan_errors(monkeypatch):
    """Сбой nuclei в errors задачи и журнале панели: код и сигнал, а не первая строка stderr (предупреждение)."""
    world(monkeypatch, [22, 2222])
    _fake_nuclei(monkeypatch, code=-9, stderr="WARNING: sonic/ast only supports (go1.17~1.26 and amd64 CPU)\n")
    result = await external.run(SPEC, _guard(), _report)
    # имя прогона один раз (регрессия e2e 1.1.1: «nuclei panels: nuclei panels exit -9 (SIGKILL)»)
    assert "nuclei network: exit -9 (SIGKILL)" in result["errors"]
    assert not any("sonic" in e for e in result["errors"])


# ---------------------------------------------------------------- nuclei http: неполнота по шаблонам
def _http_templates(tmp_path: Path) -> Path:
    tpl = tmp_path / "tpl"
    for rel, tid in (("http/exposures/configs/git-config.yaml", "git-config"),
                     ("http/exposures/configs/laravel-env.yaml", "laravel-env"),
                     ("http/exposed-panels/grafana-detect.yaml", "grafana-detect"),
                     ("http/cves/2021/CVE-2021-41773.yaml", "CVE-2021-41773"),
                     ("dast/vulnerabilities/sqli/sqli-error-based.yaml", "sqli-error-based")):
        f = tpl / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"id: {tid}\n\ninfo:\n  name: {tid}\n  severity: high\n")
    return tpl


def _hrow(tpl: Path, rel: str, address: str, kind: str = "unknown-error",
          error: str = 'cause="connection reset by peer"') -> dict:
    return {"template": str(tpl / rel), "type": "http", "input": f"http://{address}/x", "address": address,
            "error": error, "kind": kind}


async def test_http_reset_holds_failed_templates_not_the_place(tmp_path, monkeypatch):
    """Живой nuclei 3.11.1: WAF сбрасывает соединение на /.git и /.env (unknown-error) - -mhe этого не считает, адрес
    получает все запросы. Не проверены только упавшие шаблоны, сколько бы строк ни было: раньше с 30 строк держались
    все находки nuclei на месте, а до 30 - ни одной (упавший шаблон «исправлялся»)."""
    tpl = _http_templates(tmp_path)
    target, other = f"http://{IP}:8080", "http://192.0.2.11:80"
    rows = [_hrow(tpl, "http/exposures/configs/git-config.yaml", f"{IP}:8080") for _ in range(40)]
    rows += [_hrow(tpl, "http/exposures/configs/laravel-env.yaml", f"{IP}:8080") for _ in range(19)]
    rows += [_hrow(tpl, "http/cves/2021/CVE-2021-41773.yaml", "192.0.2.11:80")]
    _fake_nuclei(monkeypatch, elog_rows=rows, tpl=tpl)
    partial: list[str] = []
    failed: dict[str, list[str]] = {}
    await tools.nuclei("http", [target, other], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert partial == []
    assert failed == {target: ["nuclei.git-config", "nuclei.laravel-env"], other: ["nuclei.CVE-2021-41773"]}
    # без failed - места целиком (tech: находок нет, упавший шаблон технологии - неполное определение)
    partial = []
    await tools.nuclei_tech([target], tmp_path, None, 60, incomplete=partial)
    assert partial == [target]


async def test_http_timeouts_may_drop_the_host(tmp_path, monkeypatch):
    """Таймауты (network-temporary-error) -mhe считает и снимает адрес молча: с HTTP_COUNTED_ERRORS таких ошибок место
    целиком неполное. Ошибка на своем порту шаблона ({{Host}}:9182) - у всех целей хоста."""
    tpl = _http_templates(tmp_path)
    target = f"https://{IP}:443"
    rel = "http/exposures/configs/git-config.yaml"
    rows = [_hrow(tpl, rel, f"{IP}:443", kind="network-temporary-error", error='cause="i/o timeout"')
            for _ in range(tools.HTTP_COUNTED_ERRORS - 1)]
    _fake_nuclei(monkeypatch, elog_rows=rows, tpl=tpl)
    partial: list[str] = []
    failed: dict[str, list[str]] = {}
    await tools.nuclei("http", [target], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert (partial, failed) == ([], {target: ["nuclei.git-config"]})
    # строка без kind считается так же (лишний раз не закрыть надежнее)
    rows.append({k: v for k, v in rows[0].items() if k != "kind"})
    _fake_nuclei(monkeypatch, elog_rows=rows, tpl=tpl)
    partial, failed = [], {}
    await tools.nuclei("http", [target], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert (partial, failed) == ([target], {})
    # свой порт шаблона
    _fake_nuclei(monkeypatch, elog_rows=[_hrow(tpl, "http/cves/2021/CVE-2021-41773.yaml", f"{IP}:9182")], tpl=tpl)
    partial, failed = [], {}
    await tools.nuclei("http", [target, "http://192.0.2.11:80"], tmp_path, None, 60, incomplete=partial,
                       failed=failed)
    assert (partial, failed) == ([], {target: ["nuclei.CVE-2021-41773"]})


async def test_mixed_run_error_share_counts_only_errors_the_journal_does_not_explain(tmp_path, monkeypatch):
    """Регрессия: порог доли ошибок по итогу -stats в смешанном прогоне помечал неполными все цели, и здоровую тоже.
    Числа - с живого nuclei 3.11.1 (http/exposures/configs): здоровая цель + сброс соединения - errors 324, requests
    961, 238 строк -elog на сбрасывающей цели. Строки журнала разбираются по своей цели, а порог - по остатку:
    324 - 238 = 86 < 0.3 * (961 - 238). Ошибки, которых журнал не объясняет, по-прежнему держат все цели."""
    tpl = _http_templates(tmp_path)
    healthy, reset = f"http://{IP}:8080", "http://192.0.2.11:80"
    rels = ["http/exposures/configs/git-config.yaml", "http/exposures/configs/laravel-env.yaml"]
    rows = [_hrow(tpl, rels[i % 2], "192.0.2.11:80") for i in range(238)]
    stats = {"templates": 221, "requests": 961, "errors": 324}
    assert stats["errors"] >= tools.NUCLEI_ERROR_SHARE * stats["requests"]  # по сырому итогу - все цели
    _fake_nuclei(monkeypatch, elog_rows=rows, tpl=tpl, stats=stats)
    partial: list[str] = []
    failed: dict[str, list[str]] = {}
    await tools.nuclei("http", [healthy, reset], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert partial == []
    assert failed == {reset: ["nuclei.git-config", "nuclei.laravel-env"]}
    # та же доля ошибок без журнала: к цели не отнести - все цели
    _fake_nuclei(monkeypatch, tpl=tpl, stats=stats)
    partial, failed = [], {}
    await tools.nuclei("http", [healthy, reset], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert (partial, failed) == ([healthy, reset], {})
    # журнал объясняет лишь часть: остаток 324 - 30 = 294 >= 0.3 * 931 - все цели
    _fake_nuclei(monkeypatch, elog_rows=rows[:30], tpl=tpl, stats=stats)
    partial, failed = [], {}
    await tools.nuclei("http", [healthy, reset], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert (partial, failed) == ([healthy, reset], {})
    # одна цель - как раньше, по сырому итогу (живой nuclei: errors 254, requests 277, 216 строк)
    _fake_nuclei(monkeypatch, elog_rows=rows[:216], tpl=tpl, stats={"templates": 221, "requests": 277,
                                                                    "errors": 254})
    partial, failed = [], {}
    await tools.nuclei("http", [reset], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert (partial, failed) == ([reset], {})
    # network: так же, строки журнала - по местам
    ntpl = _templates(tmp_path / "n")
    redis, other = f"{IP}:6379", f"{IP}:2222"
    nrows = _redis_elog(ntpl, redis, repeat=10)
    _fake_nuclei(monkeypatch, elog_rows=nrows, tpl=ntpl, stats={"templates": 1163, "requests": 150,
                                                                "errors": len(nrows) + 5})
    partial, failed = [], {}
    await tools.nuclei("network", [redis, other], tmp_path, None, 60, incomplete=partial, failed=failed)
    assert partial == [] and list(failed) == [redis]
    assert tools.error_share({"requests": 150, "errors": len(nrows) + 5}, [redis], len(nrows))


async def test_http_gaps_rules_of_panels_expose_and_dast(tmp_path, monkeypatch):
    """Правила упавших шаблонов - как у находок прохода: panel.<id>, web.<группа>.<id>, nuclei.<id> у dast (место -
    адрес цели фаззинга). Упавший в expose шаблон вне его наборов - группы нет, место целиком."""
    tpl = _http_templates(tmp_path)
    target = f"http://{IP}:8080"
    panel = _hrow(tpl, "http/exposed-panels/grafana-detect.yaml", f"{IP}:8080")
    config = _hrow(tpl, "http/exposures/configs/laravel-env.yaml", f"{IP}:8080")
    sqli = _hrow(tpl, "dast/vulnerabilities/sqli/sqli-error-based.yaml", f"{IP}:8080")

    async def gaps(rows, call):
        _fake_nuclei(monkeypatch, elog_rows=rows, tpl=tpl)
        partial: list[str] = []
        failed: dict[str, list[str]] = {}
        await call(partial, failed)
        return partial, failed

    assert await gaps([panel], lambda p, f: tools.nuclei_panels([target], tmp_path, None, 60, incomplete=p,
                                                                failed=f)) == ([], {target: ["panel.grafana-detect"]})
    got = await gaps([config], lambda p, f: tools.nuclei_expose([target], tmp_path, None, 60, incomplete=p,
                                                                failed=f))
    assert got == ([], {target: ["web.config.laravel-env"]})
    assert await gaps([config, panel], lambda p, f: tools.nuclei_expose([target], tmp_path, None, 60, incomplete=p,
                                                                        failed=f)) == ([target], {})
    assert await gaps([sqli], lambda p, f: tools.nuclei_dast([f"{target}/?q=1"], tmp_path, None, target, 60,
                                                             incomplete=p, failed=f)) == (
        [], {target: ["nuclei.sqli-error-based"]})


async def test_nuclei_output_over_limit_is_an_error(tmp_path, monkeypatch):
    """Вывод nuclei - недоверенные данные: больше предела он не читается целиком в память, прогон - ToolError
    (источник вне coverage), а не «находок нет»."""
    _fake_nuclei(monkeypatch, lines=[FINDING] * 50)
    monkeypatch.setattr(tools, "MAX_OUTPUT_BYTES", 1000)
    with pytest.raises(tools.ToolError, match="over the"):
        await tools.nuclei("http", [f"http://{IP}:8080"], tmp_path, None, 60, incomplete=[])
    monkeypatch.setattr(tools, "MAX_OUTPUT_BYTES", 10_000_000)
    assert len(await tools.nuclei("http", [f"http://{IP}:8080"], tmp_path, None, 60, incomplete=[])) == 50


async def test_ssh_audit_output_is_capped(tmp_path, monkeypatch):
    """Вывод ssh-audit - данные цели: больше предела не читается в память, это ошибка инструмента."""
    import sys
    real = asyncio.create_subprocess_exec
    payload = {"big": 'import sys; sys.stdout.write("x" * 300000)',
               "ok": 'import json; print(json.dumps({"banner": {"raw": "SSH-2.0-OpenSSH_9.6"}}))'}

    def run(kind):
        async def fake(*args, **kw):
            return await real(sys.executable, "-c", payload[kind], **kw)
        return fake

    monkeypatch.setattr(tools, "SSH_AUDIT_MAX_OUTPUT", 100_000)
    monkeypatch.setattr(tools.asyncio, "create_subprocess_exec", run("big"))
    with pytest.raises(tools.ToolError, match="over the limit"):
        await tools.ssh_audit("192.0.2.5", 22, tmp_path, 30)
    monkeypatch.setattr(tools.asyncio, "create_subprocess_exec", run("ok"))
    _items, banner = await tools.ssh_audit("192.0.2.5", 22, tmp_path, 30)
    assert "OpenSSH" in banner
