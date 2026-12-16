"""Серверы Windows: прием отчета агента Windows, MSRC (разбор, загрузка, сопоставление по сборке), программы
из проверенного списка, проверки настроек. И регрессия: отчет Linux обрабатывается как раньше.

Отчет - синтетический (tests/windows_report.json, адреса документационные). Фрагмент MSRC
(tests/msrc_2026_nov_fragment.json) - сокращенный реальный документ CVRF 2026-Nov: две CVE Windows и одна
CVE Office (должна отсеяться), продукты - серверы 2016-2025 с Server Core, Windows 11 24H2 x64/ARM64, Edge.
"""

import copy
import gzip
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.collector import checks
from app.collector import report as report_mod
from app.feeds import parse, sources, store
from app.hardening import host as hhost
from app.match import engines, merge, msrc, service, services, winapps
from app.match.osv_engine import Match
from app.models import AppSetting, EolProduct, MsrcFix
from app.sessions import utcnow
from tests.conftest import make_asset
from tests.test_collector import make_report

HERE = Path(__file__).parent
NOV = "2026-Nov"
CVE_EOP, CVE_RCE = "CVE-2026-100223", "CVE-2026-109459"


def win_report(**over) -> dict:
    rep = json.loads((HERE / "windows_report.json").read_text(encoding="utf-8"))
    rep["collected_at"] = utcnow().isoformat()
    rep["windows"]["last_update_at"] = (utcnow() - timedelta(days=10)).isoformat()
    for k, v in over.items():
        rep["windows"][k] = v
    return rep


def fragment() -> dict:
    return json.loads((HERE / "msrc_2026_nov_fragment.json").read_text(encoding="utf-8"))


def gz(doc) -> bytes:
    return gzip.compress(json.dumps(doc).encode())


def parsed(doc: dict) -> report_mod.ReportIn:
    rep, _sbom, _images = report_mod.parse(gz(doc))
    return rep


# ---------------------------------------------------------------- прием отчета
def test_windows_report_model_limits():
    rep = parsed(win_report())
    w = rep.windows
    assert report_mod.is_windows(rep) and report_mod.is_windows(rep.model_dump())
    assert w.build == 20348 and w.ubr == 4405 and w.installation_type == "Server"
    # KB: верхний регистр, без повторов и мусора
    assert [h.id for h in w.hotfixes] == ["KB5125000", "KB5012170"]
    # неизвестный ключ отброшен, неверное значение - unknown, число - строкой
    assert "secret_extra_key" not in w.security
    assert w.security["tls10_server"] == "unknown" and w.security["defender_signature_age_days"] == "3"
    assert set(w.security) <= set(report_mod.WIN_SECURITY_KEYS)

    odd = parsed(win_report(installation_type="Nano<script>", security={"smb1_enabled": True, "rdp_nla": None,
                                                                        "uac_enabled": "1234567"},
                            hotfixes=[{"id": f"KB{5000000 + i}"} for i in range(800)]))
    assert odd.windows.installation_type == ""  # неизвестный вид установки - пусто
    assert odd.windows.security == {"smb1_enabled": "true", "rdp_nla": "unknown", "uac_enabled": "unknown"}
    assert len(odd.windows.hotfixes) == report_mod.MAX_HOTFIXES
    with pytest.raises(report_mod.ReportError):
        parsed(win_report(build=10**7))

    # Linux: объекта windows нет, и это не Windows даже с os.id=windows без объекта
    linux = parsed(make_report())
    assert linux.windows is None and not report_mod.is_windows(linux)
    fake = make_report()
    fake["host"]["os"]["id"] = "windows"
    assert not report_mod.is_windows(parsed(fake))


async def test_windows_report_ingest(app, admin):
    a = await make_asset(admin, target="192.0.2.40")
    r = await admin.post(f"/api/assets/{a['id']}/report", content=gz(win_report()))
    assert r.status_code == 200, r.text

    state = (await admin.get(f"/api/assets/{a['id']}/host")).json()
    win = state["report"]["windows"]
    assert win["build"] == 20348 and win["hotfixes"][0]["id"] == "KB5125000"
    assert "secret_extra_key" not in win["security"]
    rules = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    # Windows: свои проверки, проверки Linux (uid0, ufw/nftables, docker, ASLR, unattended-upgrades) - нет
    assert rules == {"host.win_smb1", "host.win_rdp_no_nla", "host.win_firewall_off"}
    pkgs = (await admin.get(f"/api/assets/{a['id']}/packages")).json()
    assert pkgs["types"] == {"windows-program": 5}

    out = (await admin.get(f"/api/assets/{a['id']}/hardening")).json()
    by = {c["id"]: c for c in out["checks"]}
    assert set(by) == {c for c in hhost.EVALUATORS if c.startswith("win.")} | set(hhost.COMMON_CHECKS)
    assert by["win.smb1"]["status"] == "fail" and by["win.rdp_nla"]["status"] == "fail"
    assert by["win.firewall"]["status"] == "fail" and by["win.winrm"]["status"] == "fail"
    assert by["win.defender_realtime"]["status"] == "pass" and by["win.defender_signatures"]["status"] == "pass"
    # unknown - не нарушение
    assert by["win.llmnr"]["status"] == "unknown"
    assert by["win.last_update"]["status"] == "pass" and by["win.reboot"]["status"] == "pass"

    # перезагрузка ожидается - своя находка Windows (не host.reboot_required с командами Linux)
    rb = win_report()
    rb["host"]["reboot_required"] = True
    rb["windows"]["security"].update(smb1_enabled="false", rdp_nla="true", firewall_public="true")
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(rb))).status_code == 200
    rules = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    assert rules == {"host.win_reboot_required"}


async def test_windows_reboot_flag_not_collected(app, admin):
    """Регрессия: агент не прочитал разделы RebootRequired/RebootPending - win.reboot «не собрано», а не pass."""
    a = await make_asset(admin, target="192.0.2.41")

    async def reboot_check(flag: str | None, required: bool = False) -> str:
        rep = win_report()
        rep["host"]["reboot_required"] = required
        if flag is None:
            rep["windows"]["security"].pop("reboot_pending", None)
        else:
            rep["windows"]["security"]["reboot_pending"] = flag
        assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(rep))).status_code == 200
        out = (await admin.get(f"/api/assets/{a['id']}/hardening")).json()
        return {c["id"]: c for c in out["checks"]}["win.reboot"]["status"]

    assert await reboot_check("unknown") == "unknown"
    assert await reboot_check("garbage") == "unknown"  # непонятное значение схема делает unknown
    assert await reboot_check("false") == "pass"
    assert await reboot_check("true") == "fail"
    assert await reboot_check("unknown", required=True) == "fail"
    # агент до reboot_pending - как раньше, по host.reboot_required
    assert await reboot_check(None) == "pass"


async def test_linux_report_unchanged(app, admin):
    """Регрессия: в снимке Linux нет ключа windows, отпечаток входа без Windows, проверок win.* нет."""
    a = await make_asset(admin)
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(make_report()))).status_code == 200
    state = (await admin.get(f"/api/assets/{a['id']}/host")).json()
    assert "windows" not in state["report"]
    assert service._windows_digest(make_report()) == []
    out = (await admin.get(f"/api/assets/{a['id']}/hardening")).json()
    ids = {c["id"] for c in out["checks"]}
    assert not any(i.startswith("win.") for i in ids) and "files.shadow" in ids
    rules = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    assert "host.reboot_required" in rules and not any(r.startswith("host.win_") for r in rules)


# ---------------------------------------------------------------- эталоны с реальных машин (обезличены)
def _baseline(os_name: str, packages: list[tuple[str, str, str]], listening: list[tuple[str, int]], **win) -> dict:
    rep = win_report(**win)
    build, ubr = win["build"], win["ubr"]
    rep["host"]["hostname"] = "win-baseline.example.invalid"
    rep["host"]["os"].update(name="Windows", pretty_name=os_name, version_id=f"10.0.{build}",
                             version_codename=win["display_version"])
    rep["host"]["kernel"]["release"] = f"10.0.{build}.{ubr}"
    rep["packages"] = [{"name": n, "version": v, "type": "windows-program", "source": s} for n, v, s in packages]
    rep["listening"] = [{"proto": "tcp", "address": a, "port": port, "process": "svchost.exe"} for a, port in listening]
    return rep


def _rules_and_checks(rep: dict) -> tuple[set[str], dict[str, str]]:
    r = parsed(rep)
    rules = {f["rule_id"] for f in checks.host_findings(r, None, datetime.now(UTC))}
    res = hhost.evaluate(hhost.HostContext(report=r, today=date(2026, 12, 11)))
    return rules, {x["id"]: x["status"] for x in res}


def test_baseline_windows11_25h2_client():
    """Windows 11 Pro 25H2 (26200.8037, KB марта 2026): ProductName в реестре - «Windows 10 Pro», продукт MSRC -
    по сборке; RDP без NLA, UAC выключен, LSA PPL=2 (включен), LLMNR не отключен политикой, WinRM остановлен."""
    rep = _baseline(
        "Windows 11 Pro",
        [("Copilot", "158.0.4370.61", "Microsoft Corporation"), ("Google Chrome", "158.0.8127.109", "Google LLC"),
         ("Microsoft Edge", "158.0.4370.61", "Microsoft Corporation")],
        [("0.0.0.0", 3389), ("::", 3389), ("::", 445), ("0.0.0.0", 135)],  # noqa: S104
        installation_type="Client", edition_id="Professional", display_version="25H2", build=26200, ubr=8037,
        product_name_raw="Windows 10 Pro", last_update_at="2026-03-06T00:00:00Z", features=[],
        hotfixes=[{"id": k, "installed_on": "2026-03-06"} for k in ("KB5079473", "KB5083532", "KB5066128")],
        security={"smb1_enabled": "false", "rdp_enabled": "true", "rdp_nla": "false", "defender_realtime": "true",
                  "defender_signature_age_days": "1", "firewall_domain": "true", "firewall_private": "true",
                  "firewall_public": "true", "uac_enabled": "false", "lsa_ppl": "true", "llmnr_disabled": "false",
                  "winrm_listener": "false"})
    assert parsed(rep).windows.product_name_raw == "Windows 10 Pro"
    host, _ = msrc.host_of(rep)
    assert host.product == "Windows 11 Version 25H2 for x64-based Systems" and host.build == "10.0.26200.8037"
    assert msrc.keep_product(host.product)
    fix = [msrc.Fix("CVE-2099-0101", "KB5099001", "10.0.26200.9000", False, 7.8, "important", "t")]
    assert [m.fix for m in msrc.decide(host, fix).matches] == ["10.0.26200.9000 (KB5099001)"]

    rules, st = _rules_and_checks(rep)
    assert rules == {"host.win_rdp_no_nla"}
    assert st["win.rdp_nla"] == st["win.uac"] == st["win.llmnr"] == st["win.last_update"] == "fail"
    assert st["win.lsa_ppl"] == st["win.winrm"] == st["win.smb1"] == st["win.firewall"] == "pass"
    assert st["win.defender_signatures"] == "pass"
    progs = winapps.programs(parsed(rep).packages)
    assert sorted(p.product for p in progs) == ["chrome", "edge"]  # Copilot не из списка


def test_baseline_server2022_eval():
    """Windows Server 2022 Standard Evaluation 20348.587 (март 2022): сборка намного ниже FixedBuild - CVE открыты;
    WinRM слушает 5985 на всех адресах, сигнатуры Defender 2326 дней, Edge 86 из образа."""
    rep = _baseline(
        "Windows Server 2022 Standard Evaluation",
        [("Microsoft Edge", "86.0.622.38", "Microsoft Corporation")],
        [("::", 22), ("0.0.0.0", 3389), ("::", 3389), ("::", 445), ("::", 5985), ("::", 47001)],  # noqa: S104
        installation_type="Server", edition_id="ServerStandardEval", display_version="21H2", build=20348, ubr=587,
        last_update_at="", features=[],
        hotfixes=[{"id": k, "installed_on": "2022-03-03"} for k in ("KB5010523", "KB5011497", "KB5008882")],
        security={"smb1_enabled": "false", "rdp_enabled": "true", "rdp_nla": "false", "defender_realtime": "true",
                  "defender_signature_age_days": "2326", "firewall_domain": "true", "firewall_private": "true",
                  "firewall_public": "true", "uac_enabled": "false", "llmnr_disabled": "false",
                  "winrm_listener": "true"})
    host, _ = msrc.host_of(rep)
    assert host.product == "Windows Server 2022" and host.key == "windows:windows-server-2022"
    res = msrc.decide(host, _fixes(host.product))
    assert {m.vuln_id for m in res.matches} == {CVE_EOP, CVE_RCE}

    rules, st = _rules_and_checks(rep)
    assert rules == {"host.win_rdp_no_nla"}  # брандмауэр включен на всех профилях
    assert st["win.winrm"] == st["win.defender_signatures"] == st["win.uac"] == st["win.rdp_nla"] == "fail"
    assert st["win.last_update"] == "fail"  # по дате KB: 2022-03-03
    assert st["win.lsa_ppl"] == "unknown" and st["win.firewall"] == "pass"
    win = next(x for x in hhost.evaluate(hhost.HostContext(report=parsed(rep), today=date(2026, 12, 11)))
               if x["id"] == "win.winrm")
    assert "tcp/5985" in win["evidence"] and "47001" not in win["evidence"]
    progs = winapps.programs(parsed(rep).packages)
    assert [(p.product, p.cpe_version) for p in progs] == [("edge", "86.0.622.38")]
    doc = json.loads(winapps.sbom(progs))
    assert doc["components"][0]["cpe"] == "cpe:2.3:a:microsoft:edge_chromium:86.0.622.38:*:*:*:*:*:*:*"


# ---------------------------------------------------------------- MSRC: разбор и загрузка
def test_parse_msrc_fragment():
    doc_id, rows = parse.parse_msrc(fragment())
    assert doc_id == NOV and len(rows) == 24
    assert {r["cve"] for r in rows} == {CVE_EOP, CVE_RCE}  # CVE Office отсеяна
    assert not any("edge" in r["product"] or "arm64" in r["product"] for r in rows)
    by = {(r["cve"], r["product"], r["kb"]): r for r in rows}
    s22 = by[(CVE_EOP, "windows server 2022", "KB5131090")]
    assert s22["fixed_build"] == "10.0.20348.5870" and not s22["hotpatch"] and s22["doc"] == NOV
    assert s22["cvss"] == 7.8 and s22["severity"] == "important" and s22["impact"] == "Elevation of Privilege"
    assert by[(CVE_EOP, "windows server 2022 (server core installation)", "KB5131090")]
    hp = by[(CVE_RCE, "windows server 2025", "KB5131077")]
    assert hp["hotpatch"] and hp["fixed_build"] == "10.0.26100.33730" and hp["severity"] == "critical"
    assert by[(CVE_RCE, "windows server 2025", "KB5131080")]["fixed_build"] == "10.0.26100.33822"
    assert parse.parse_msrc({}) == ("", [])


def test_parse_msrc_updates():
    doc = {"value": [
        {"ID": "2026-Nov", "DocumentTitle": "November 2026 Security Updates",
         "InitialReleaseDate": "2026-11-10T08:00:00Z", "CurrentReleaseDate": "2026-11-20T08:00:00Z"},
        {"ID": "2026-Nov-MRN", "DocumentTitle": "Mariner Release Notes"},
        {"ID": "Dec-2026", "DocumentTitle": "December 2026 Security Updates"},
        {"ID": "2026-Oct", "DocumentTitle": "Out of band notes"},
        "junk",
    ]}
    assert parse.parse_msrc_updates(doc) == [("2026-Nov", "2026-11-10T08:00:00Z", "2026-11-20T08:00:00Z")]


async def test_store_msrc_upsert_and_prune(factory):
    _doc, rows = parse.parse_msrc(fragment())
    async with factory() as db:
        assert await store.upsert_msrc(db, NOV, rows) == 24
        await db.commit()
    async with factory() as db:
        assert await store.upsert_msrc(db, NOV, rows) == 0  # повтор ничего не меняет
        changed = copy.deepcopy(rows)
        changed[0]["cvss"] = 9.9
        assert await store.upsert_msrc(db, NOV, changed[:-1]) == 2  # одна строка изменена, одной больше нет
        await db.commit()
        assert await db.scalar(select(func.count()).select_from(MsrcFix)) == 23
        assert await store.prune_msrc(db, [NOV]) == 0
        assert await store.prune_msrc(db, ["2026-Dec"]) == 23
        await db.commit()


def _updates(n: int, nov_current: str = "2026-11-20T08:00:00Z") -> dict:
    start = datetime(2026, 11, 10, tzinfo=UTC)
    out = []
    for i in range(n):
        day = start - timedelta(days=31 * i)
        doc_id = NOV if i == 0 else day.strftime("%Y-%b")
        out.append({"ID": doc_id, "DocumentTitle": f"{doc_id} Security Updates",
                    "InitialReleaseDate": day.isoformat(),
                    "CurrentReleaseDate": nov_current if i == 0 else day.isoformat()})
    return {"value": out}


async def test_msrc_feed(app, factory, tmp_path, monkeypatch):
    calls: list[str] = []
    listing = {"doc": _updates(8)}
    empty = {"on": False}

    async def fake_get(ctx, url, path=None):
        calls.append(url.rsplit("/", 1)[-1])
        if path is None:
            return listing["doc"]
        doc_id = url.rsplit("/", 1)[-1]
        doc = fragment()
        if empty["on"]:
            doc["Vulnerability"] = []
        if doc_id != NOV:  # остальные месяцы - пустые документы
            doc = {"DocumentTracking": {"Identification": {"ID": {"Value": doc_id}}}, "Vulnerability": []}
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    monkeypatch.setattr(sources, "_msrc_get", fake_get)

    def ctx(cursor=""):
        return sources.Ctx(factory=factory, http=None, workdir=tmp_path, cursor=cursor, settings=None)

    total, cursor = await sources.msrc(ctx())
    assert total == 24 and len(calls) == 9  # список + 8 документов
    state = json.loads(cursor)
    assert state["parser"] == sources.MSRC_PARSER
    assert set(state["docs"]) == {d["ID"] for d in listing["doc"]["value"]}
    async with factory() as db:
        gen1 = await db.scalar(select(AppSetting.value).where(AppSetting.key == store.MSRC_GENERATION))
        assert gen1 and await msrc.loaded(db)

    # ничего не изменилось - документы не скачиваются, метка поколения прежняя
    calls.clear()
    assert (await sources.msrc(ctx(cursor)))[0] == 0 and calls == ["updates"]
    # переиздан свежий документ - скачивается он один; содержимое то же - метка не меняется
    listing["doc"] = _updates(8, nov_current="2026-11-25T08:00:00Z")
    calls.clear()
    total, cursor = await sources.msrc(ctx(cursor))
    assert calls == ["updates", NOV] and total == 24
    async with factory() as db:
        assert await db.scalar(select(AppSetting.value).where(AppSetting.key == store.MSRC_GENERATION)) == gen1

    # обрезанный список документов - ошибка, а не удаление исправлений
    good = cursor
    listing["doc"] = _updates(3)
    with pytest.raises(sources.FeedError):
        await sources.msrc(ctx(cursor))
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(MsrcFix)) == 24

    # переизданный документ вдруг пустой (сбой выгрузки) - сбой документа: строки на месте, метка прежняя
    listing["doc"] = _updates(8, nov_current="2026-11-30T08:00:00Z")
    empty["on"] = True
    with pytest.raises(sources.FeedError):  # единственный скачанный документ не удался
        await sources.msrc(ctx(good))
    empty["on"] = False
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(MsrcFix)) == 24
        assert await db.scalar(select(AppSetting.value).where(AppSetting.key == store.MSRC_GENERATION)) == gen1

    # курсор другой версии разбора (или старого формата) - документы окна перекачиваются все
    calls.clear()
    old_format = json.dumps(json.loads(good)["docs"])
    await sources.msrc(ctx(old_format))
    assert len(calls) == 9


# ---------------------------------------------------------------- MSRC: сопоставление по сборке
def _host(build: int, ubr: int, itype="Server", arch="amd64", hotfixes=(), reboot=False):
    rep = {"host": {"arch": arch, "reboot_required": reboot},
           "windows": {"build": build, "ubr": ubr, "installation_type": itype,
                       "hotfixes": [{"id": k} for k in hotfixes]}}
    return msrc.host_of(rep)


def _fixes(product: str) -> list[msrc.Fix]:
    _doc, rows = parse.parse_msrc(fragment())
    return [msrc.Fix(r["cve"], r["kb"], r["fixed_build"], r["hotpatch"], r["cvss"], r["severity"], r["title"])
            for r in rows if r["product"] == msrc.norm(product)]


def test_msrc_host_products():
    h, _ = _host(20348, 4405)
    assert h.product == "Windows Server 2022" and h.build == "10.0.20348.4405"
    assert h.key == "windows:windows-server-2022"
    assert _host(20348, 1, "Server Core")[0].product == "Windows Server 2022 (Server Core installation)"
    # 23H2 Edition - только Server Core, даже если агент прислал Server
    assert _host(25398, 1)[0].product == "Windows Server 2022, 23H2 Edition (Server Core installation)"
    assert _host(26100, 1)[0].product == "Windows Server 2025"
    assert _host(26100, 1, "Client")[0].product == "Windows 11 Version 24H2 for x64-based Systems"
    # ARM64, Server 2008 SP2 (сборка 6003), неизвестная сборка и вид установки - не сопоставляются;
    # 2008 R2 - 2012 R2 (6.x) - tests/test_windows_legacy.py
    assert _host(20348, 0) == (None, "Windows UBR is not known")
    for args in ((26100, 1, "Client", "arm64"), (6003, 1), (12345, 1), (20348, 1, ""), (0, 0), (20348, 0)):
        host, why = _host(*args)
        assert host is None and why, args
    for product in ("Windows Server 2022", "Windows Server 2025 (Server Core installation)",
                    "Windows 11 Version 24H2 for x64-based Systems"):
        assert msrc.keep_product(product)
    assert not msrc.keep_product("Windows 11 Version 24H2 for ARM64-based Systems")
    assert not msrc.keep_product("Windows Server 2008 for x64-based Systems Service Pack 2")


@pytest.mark.parametrize(("ubr", "open_"), [(4405, 2), (5869, 2), (5870, 0), (5871, 0), (10000, 0)])
def test_msrc_decide_by_build(ubr, open_):
    host, _ = _host(20348, ubr)
    res = msrc.decide(host, _fixes(host.product))
    assert len(res.matches) == open_
    if open_:
        m = next(x for x in res.matches if x.vuln_id == CVE_RCE)
        assert m.fix == "10.0.20348.5870 (KB5131090)" and m.engine == "msrc" and m.type == "windows"
        assert m.severity == "critical" and m.cvss == 8.1 and m.pkg_key == "windows:windows-server-2022"
        assert res.kbs[(host.key, CVE_RCE)] == "KB5131090" and not res.review


def test_msrc_decide_numeric_and_core():
    # сравнение по числам: 999 < 1000 (строкой было бы наоборот)
    fix = [msrc.Fix("CVE-2099-0001", "KB5000001", "10.0.20348.1000", False, 5.0, "important", "t")]
    assert len(msrc.decide(_host(20348, 999)[0], fix).matches) == 1
    assert not msrc.decide(_host(20348, 1000)[0], fix).matches
    # Server Core - свой продукт MSRC
    core, _ = _host(20348, 100, "Server Core")
    res = msrc.decide(core, _fixes(core.product))
    assert len(res.matches) == 2 and res.matches[0].pkg_key == "windows:windows-server-2022-server-core-installation"
    # без обычного исправления (только Hotpatch) или с битой сборкой - находки нет
    odd = [msrc.Fix("CVE-2099-0002", "KB5000002", "10.0.20348.900", True, None, "low", "t"),
           msrc.Fix("CVE-2099-0003", "KB5000003", "10.0.x.1", False, None, "low", "t")]
    assert not msrc.decide(_host(20348, 1)[0], odd).matches
    # CVE переиздана с новым KB - нужна самая новая сборка
    two = [msrc.Fix("CVE-2099-0004", "KB5000004", "10.0.20348.500", False, None, "moderate", "t"),
           msrc.Fix("CVE-2099-0004", "KB5000005", "10.0.20348.700", False, None, "moderate", "t")]
    res = msrc.decide(_host(20348, 600)[0], two)
    assert len(res.matches) == 1 and res.matches[0].fix == "10.0.20348.700 (KB5000005)"
    assert res.matches[0].severity == "medium"


def test_msrc_hotpatch_and_installed_kb():
    # Server 2025: сборка не ниже Hotpatch, но ниже обычной - находка на разборе
    host, _ = _host(26100, 33750)
    res = msrc.decide(host, _fixes(host.product))
    assert len(res.matches) == 2 and "Hotpatch 10.0.26100.33730 (KB5131077)" in res.review[(host.key, CVE_EOP)]
    assert res.matches[0].fix == "10.0.26100.33822 (KB5131080)"
    # ниже Hotpatch - обычная находка
    host, _ = _host(26100, 33000)
    assert not msrc.decide(host, _fixes(host.product)).review
    # KB исправления установлен - закрыто; но не до перезагрузки
    host, _ = _host(20348, 4405, hotfixes=("KB5131090",))
    assert not msrc.decide(host, _fixes(host.product)).matches
    host, _ = _host(20348, 4405, hotfixes=("KB5131090",), reboot=True)
    assert len(msrc.decide(host, _fixes(host.product)).matches) == 2
    # клиентская Windows 11 24H2 x64: свои сборки и KB
    host, _ = _host(26100, 9000, "Client")
    res = msrc.decide(host, _fixes(host.product))
    assert {m.fix for m in res.matches} == {"10.0.26100.9974 (KB5132061)"}


def test_msrc_texts():
    refs = msrc.references(CVE_EOP, "KB5131090")
    assert refs[1] == "https://support.microsoft.com/help/5131090" and refs[0].endswith(CVE_EOP)
    assert len(msrc.references(CVE_EOP, "")) == 2
    assert "KB5131090" in msrc.remediation("Windows Server 2022", "10.0.20348.5870 (KB5131090)", "KB5131090")


def test_covering_keeps_engines_apart():
    """msrc видит только ОС Windows, Grype - только программы: отсутствие находки у другого движка не делает
    находку спорной."""
    os_m = merge.Merged(vuln_id=CVE_EOP, pkg_key="windows:windows-server-2022", name="Windows Server 2022",
                        version="10.0.20348.1", type="windows", engines=["msrc"])
    app_m = merge.Merged(vuln_id="CVE-2099-7", pkg_key="windows-program:chrome (x64)", name="Google Chrome",
                         version="1", type="windows-program", engines=["grype"])
    ok = {"msrc", "grype", "osv"}
    assert merge.covering(os_m, ok) == ["msrc"]
    assert merge.covering(app_m, ok) == ["grype"]


# ---------------------------------------------------------------- программы Windows
def test_winapps_identify():
    p = winapps.identify("Google Chrome", "120.0.6099.110", "Google LLC")
    assert p.product == "chrome" and p.cpe_version == "120.0.6099.110"
    assert winapps.identify("Google Chrome", "120.0.6099.110", "Contoso Ltd.") is None  # чужой издатель
    assert winapps.identify("7-Zip 23.01 (x64)", "23.01.00.0", "Igor Pavlov").cpe_version == "23.01"
    assert winapps.identify("Python 3.12.1 (64-bit)", "3.12.1150.0",
                            "Python Software Foundation").cpe_version == "3.12.1"
    assert winapps.identify("PostgreSQL 16 ", "16.1-1", "PostgreSQL Global Development Group").cpe_version == "16.1"
    assert winapps.identify("Mozilla Firefox ESR (x64 en-US)", "115.6.0", "Mozilla").product == "firefox_esr"
    assert winapps.identify("Mozilla Firefox (x64 en-US)", "121.0", "Mozilla").product == "firefox"
    # неизвестные программы, Java 8, мусор в версии - не сопоставляются
    assert winapps.identify("Contoso Agent", "1.0", "Contoso") is None
    # Java 8 Oracle с 14.12.2026 - в списке (jre 1.8.0_391), см. test_winapps_new_products
    assert winapps.identify("Java 8 Update 391 (64-bit)", "8.0.3910.13", "Oracle Corporation").cpe_version \
        == "1.8.0_391"
    assert winapps.identify("Google Chrome", "120;rm -rf", "Google LLC") is None
    assert winapps.identify("Google Chrome", "", "Google LLC") is None


# Записи NVD из базы Grype (v6) и описания - как на стенде 12.12.2026 для Chrome 158.0.8127.109 на Windows 11:
# 9 из 81 находки были CVE Chrome для Android и iOS (конфигурация NVD AND с платформой android / iphone_os).
_RANGE = {"ranges": [{"version": {"constraint": "< 159.0.8154.58"}, "fix": {"version": "159.0.8154.58",
                                                                          "state": "fixed"}}]}
_NVD = {
    "CVE-2026-148064": ([{**_RANGE, "qualifiers": {"platform_cpes": ["cpe:2.3:o:apple:iphone_os:-:*:*:*:*:*:*:*"]}}],
                        "Use after free in Navigation in Google Chrome on on iOS prior to 159.0.8154.58 allowed..."),
    "CVE-2026-148036": ([{**_RANGE, "qualifiers": {"platform_cpes": ["cpe:2.3:o:google:android:-:*:*:*:*:*:*:*"]}}],
                        "Heap buffer overflow in WebView in Google Chrome on on Android prior to 159.0.8154.58..."),
    # узла платформы в NVD нет, но описание прямо про Android
    "CVE-2026-147970": ([_RANGE], "Buffer overflow in ShapeDetection in Google Chrome on on Android prior to "
                                  "159.0.8154.58 allowed a remote attacker to potentially execute arbitrary code"),
    "CVE-2026-147900": ([_RANGE], "Use after free in Blink in Google Chrome prior to 159.0.8154.58 allowed..."),
}


def test_winapps_other_platforms():
    def applies(cve):
        return winapps.windows_applies(*_NVD[cve])

    assert not applies("CVE-2026-148064") and not applies("CVE-2026-148036") and not applies("CVE-2026-147970")
    assert applies("CVE-2026-147900")
    win = {"qualifiers": {"platform_cpes": ["cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"]}}
    android = {"qualifiers": {"platform_cpes": ["cpe:2.3:o:google:android:-:*:*:*:*:*:*:*"]}}
    assert winapps.windows_applies([android, win], "")  # одна из конфигураций - Windows
    assert winapps.windows_applies([android, _RANGE], "")  # одна без платформы
    assert winapps.windows_applies([], "")
    # описания: только мобильная ОС - нет; есть Windows, десктоп или продукт без платформы - да
    assert not winapps.windows_applies([], "Microsoft Edge for Android Spoofing Vulnerability")
    assert not winapps.windows_applies([], "Long pressing... This vulnerability affects Firefox for iOS < 129.")
    assert not winapps.windows_applies([], "Privilege escalation in Firefox for Android. This vulnerability was "
                                           "fixed in Firefox 156.")
    assert not winapps.windows_applies([], "Clickjacking issue in the WebExtensions component in Firefox for Android. "
                                           "This vulnerability was fixed in Firefox 153.")
    assert winapps.windows_applies([], "Issue in Google Chrome on Windows and Android prior to 120")
    assert winapps.windows_applies([], "Crash on Android and desktop. This vulnerability affects Firefox < 133.")
    assert winapps.windows_applies([], "Spoofing. This vulnerability affects Firefox < 133 and Firefox for iOS < 133.")
    assert winapps.windows_applies([], "Spoofing on Android. This vulnerability affects Firefox < 133.")


def _grype_v6(path, rows, cpe=("google", "chrome")):
    """Маленькая база Grype той же схемы (таблицы и столбцы, которые читает winapps.nvd_records)."""
    import sqlite3

    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE blobs (id integer PRIMARY KEY AUTOINCREMENT, value text NOT NULL);
        CREATE TABLE vulnerability_handles (id integer PRIMARY KEY AUTOINCREMENT, name text NOT NULL,
            status text NOT NULL, provider_id text NOT NULL, blob_id integer);
        CREATE TABLE cpes (id integer PRIMARY KEY AUTOINCREMENT, part text NOT NULL, vendor text,
            product text NOT NULL, target_software text);
        CREATE TABLE affected_cpe_handles (id integer PRIMARY KEY AUTOINCREMENT, vulnerability_id integer NOT NULL,
            cpe_id integer, blob_id integer);
    """)
    con.execute("INSERT INTO cpes (part, vendor, product) VALUES ('a', ?, ?), ('a', 'other', 'x')", cpe)
    for cve, (records, desc) in rows.items():
        cur = con.execute("INSERT INTO blobs (value) VALUES (?)", (json.dumps({"id": cve, "description": desc}),))
        vid = con.execute("INSERT INTO vulnerability_handles (name, status, provider_id, blob_id) "
                          "VALUES (?, 'active', 'nvd', ?)", (cve, cur.lastrowid)).lastrowid
        for rec in records:
            b = con.execute("INSERT INTO blobs (value) VALUES (?)", (json.dumps(rec),)).lastrowid
            con.execute("INSERT INTO affected_cpe_handles (vulnerability_id, cpe_id, blob_id) VALUES (?, 1, ?)",
                        (vid, b))
        # запись чужого продукта с Android не влияет на Chrome
        b = con.execute("INSERT INTO blobs (value) VALUES (?)", (json.dumps(
            {"qualifiers": {"platform_cpes": ["cpe:2.3:o:google:android:-"]}}),)).lastrowid
        con.execute("INSERT INTO affected_cpe_handles (vulnerability_id, cpe_id, blob_id) VALUES (?, 2, ?)", (vid, b))
    con.commit()
    con.close()


async def test_winapps_drop_other_platforms(tmp_path, monkeypatch):
    db = tmp_path / "grype" / "current" / "6"
    db.mkdir(parents=True)
    _grype_v6(str(db / "vulnerability.db"), _NVD)
    monkeypatch.setattr(engines, "db_dir", lambda engine: tmp_path / engine / "current")
    recs = winapps.nvd_records(str(db / "vulnerability.db"), set(_NVD), {("google", "chrome")})
    assert len(recs["CVE-2026-148036"][0]) == 1 and "Android" in recs["CVE-2026-148036"][1]

    found = [Match(engine="grype", vuln_id=cve, pkg_key="x", name="winapp:chrome", version="158.0.8127.109",
                   type="application", fix="159.0.8154.58") for cve in _NVD]
    progs = [winapps.identify("Google Chrome", "158.0.8127.109", "Google LLC", "x64")]
    kept = await winapps.drop_other_platforms(found)
    assert [m.vuln_id for m in kept] == ["CVE-2026-147900"]
    assert [m.vuln_id for m in winapps.to_matches(kept, progs)] == ["CVE-2026-147900"]
    # базы Grype нет - совпадения как есть
    monkeypatch.setattr(engines, "db_dir", lambda engine: tmp_path / "none")
    assert len(await winapps.drop_other_platforms(found)) == 4


# Программы сервера Windows Server 2022 (рабочая панель, 14.12.2026) как их прислал агент: arch - вид реестра (у Burn и
# PowerShell 7 - x86 при 64-битной программе)
_WINSRV = (("Microsoft Edge", "159.0.4402.55", "Microsoft Corporation", "x86"),
          ("Microsoft Visual C++ 2015-2019 Redistributable (x64) - 14.27.29016", "14.27.29016.0",
           "Microsoft Corporation", "x86"),
          ("Microsoft Visual C++ 2015-2019 Redistributable (x86) - 14.27.29016", "14.27.29016.0",
           "Microsoft Corporation", "x86"),
          ("PowerShell 7.6.11.0-x64", "7.6.11.0", "Microsoft Corporation", "x86"),
          ("Contoso Log Agent", "4.1.12.519", "Contoso Ltd", "x64"),
          ("VMware Tools", "11.2.5.17337674", "VMware, Inc.", "x64"))
# что настоящий Grype 0.121.3 (база 14.12.2026) нашел для их CPE: Tools 11.2.5 - 10 CVE NVD, из них
# CVE-2023-34057 только для macOS; VC++ 14.27 - CVE-2024-43590; Edge 159 и PowerShell 7.6.11 - ничего
_WINSRV_TOOLS = {"CVE-2021-21997": "11.3.0", "CVE-2021-21999": "11.2.6", "CVE-2022-22943": "12.0.0",
                "CVE-2022-22977": "12.0.5", "CVE-2022-31676": "12.1.0", "CVE-2022-31693": "12.1.5",
                "CVE-2023-20867": "12.2.5", "CVE-2023-20900": "12.3.0", "CVE-2023-34058": "12.3.5",
                "CVE-2023-34057": "12.1.1"}
_WIN = {"qualifiers": {"platform_cpes": ["cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"]}}
_MAC = {"qualifiers": {"platform_cpes": ["cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"]}}


def test_winapps_server_programs():
    """Регрессия рабочей панели: VMware Tools, PowerShell 7 и Visual C++ 2015-2019 не сопоставлялись вовсе."""
    rows = [type("R", (), {"name": n, "version": v, "source": s, "arch": a, "type": "windows-program"})()
            for n, v, s, a in _WINSRV]
    progs = {p.key: p for p in winapps.programs(rows)}
    assert {k: p.cpe_version for k, p in progs.items()} == {
        "windows-program:edge (x86)": "159.0.4402.55",
        "windows-program:vcredist (x64)": "14.27.29016", "windows-program:vcredist (x86)": "14.27.29016",
        "windows-program:powershell (x64)": "7.6.11",
        "windows-program:vmware_tools (x64)": "11.2.5.17337674"}  # Contoso нет в списке - не сопоставляется
    cpes = {c["cpe"].split(":")[3] + ":" + c["cpe"].split(":")[4] + ":" + c["cpe"].split(":")[5]
            for c in json.loads(winapps.sbom(list(progs.values())))["components"]}
    assert cpes == {"microsoft:edge_chromium:159.0.4402.55", "microsoft:powershell:7.6.11",
                    "microsoft:visual_c\\+\\+_redistributable:14.27.29016", "vmware:tools:11.2.5.17337674"}
    # PowerShell 7 до 7.6 называется «PowerShell 7-x64»; предварительные выпуски и чужой издатель - нет
    assert winapps.identify("PowerShell 7-x64", "7.4.6.0", "Microsoft Corporation", "x64").cpe_version == "7.4.6"
    assert winapps.identify("PowerShell 7-preview-x64", "7.7.0.5", "Microsoft Corporation") is None
    assert winapps.identify("PowerShell 7-x64", "7.4.6.0", "Contoso") is None
    # VC++ 2015-2022 и v14 (2026) - да; 2010-2013 (версии 10-12) - нет
    assert winapps.identify("Microsoft Visual C++ 2015-2022 Redistributable (arm64) - 14.44.35211", "14.44.35211.0",
                            "Microsoft Corporation", "x86").key == "windows-program:vcredist (arm64)"
    assert winapps.identify("Microsoft Visual C++ v14 Redistributable (x64) - 14.50.35719", "14.50.35719.0",
                            "Microsoft Corporation").cpe_version == "14.50.35719"
    assert winapps.identify("Microsoft Visual C++ 2013 Redistributable (x64) - 12.0.40664", "12.0.40664.0",
                            "Microsoft Corporation") is None
    assert winapps.identify("Microsoft Visual C++ 2015-2019 Redistributable (x64) - 12.0", "12.0.1.0",
                            "Microsoft Corporation") is None
    # VMware Tools после покупки Broadcom; разрядность у Tools - из реестра, название без нее
    assert winapps.identify("VMware Tools", "13.0.5.24915695", "Broadcom Inc.", "x64").product == "vmware_tools"
    assert winapps.identify("VMware Tools", "12.3.5", "Contoso") is None


async def test_winapps_wap01_matches(tmp_path, monkeypatch):
    rows = [type("R", (), {"name": n, "version": v, "source": s, "arch": a, "type": "windows-program"})()
            for n, v, s, a in _WINSRV]
    progs = winapps.programs(rows)
    nvd = {cve: ([{"ranges": [{"version": {"constraint": f"< {fix}"}}], **(_MAC if cve == "CVE-2023-34057" else _WIN)}],
                 "VMware Tools contains a vulnerability.") for cve, fix in _WINSRV_TOOLS.items()}
    db = tmp_path / "grype" / "current" / "6"
    db.mkdir(parents=True)
    _grype_v6(str(db / "vulnerability.db"), nvd, ("vmware", "tools"))
    monkeypatch.setattr(engines, "db_dir", lambda engine: tmp_path / engine / "current")
    found = [Match(engine="grype", vuln_id=cve, pkg_key="x", name="winapp:vmware_tools", version="11.2.5.17337674",
                   type="application", fix=fix, fix_state="fixed", severity="high")
             for cve, fix in _WINSRV_TOOLS.items()]
    found.append(Match(engine="grype", vuln_id="CVE-2024-43590", pkg_key="x", name="winapp:vcredist",
                       version="14.27.29016", type="application", fix="14.40.33816", fix_state="fixed",
                       severity="high", cvss=7.8))

    async def fake_grype(doc):
        names = {c["name"] for c in json.loads(doc)["components"]}
        assert names == {"winapp:edge", "winapp:powershell", "winapp:vcredist", "winapp:vmware_tools"}
        return found

    monkeypatch.setattr(services, "run_grype", fake_grype)
    got = {(m.pkg_key, m.vuln_id): m for m in await winapps.match(progs)}
    tools = {cve for key, cve in got if key == "windows-program:vmware_tools (x64)"}
    assert tools == set(_WINSRV_TOOLS) - {"CVE-2023-34057"}  # macOS - отброшена
    assert got["windows-program:vmware_tools (x64)", "CVE-2022-31676"].name == "VMware Tools"
    # x64 и x86 одной версии - две находки, разрядность из названия
    vc = [got[k, "CVE-2024-43590"] for k in ("windows-program:vcredist (x64)", "windows-program:vcredist (x86)")]
    assert [m.name for m in vc] == [n for n, *_ in _WINSRV[1:3]] and vc[0].fix == "14.40.33816"
    assert len(got) == 11


def test_winapps_sbom_and_matches():
    rows = [type("R", (), {"name": n, "version": v, "source": s, "type": t})()
            for n, v, s, t in (("Google Chrome", "120.0.6099.110", "Google LLC", "windows-program"),
                               ("Notepad++ (64-bit x64)", "8.5.8", "Notepad++ Team", "windows-program"),
                               ("Contoso Agent", "4.2", "Contoso", "windows-program"),
                               ("openssl", "3.0.2", "openssl", "deb"))]
    progs = winapps.programs(rows)
    assert [p.product for p in progs] == ["chrome", "notepadpp"]
    doc = json.loads(winapps.sbom(progs))
    cpes = {c["name"]: c["cpe"] for c in doc["components"]}
    assert cpes["winapp:chrome"] == "cpe:2.3:a:google:chrome:120.0.6099.110:*:*:*:*:*:*:*"
    assert cpes["winapp:notepadpp"].startswith("cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.5.8:")
    assert winapps.sbom([]) is None
    found = [Match(engine="grype", vuln_id="CVE-2099-1", pkg_key="x", name="winapp:chrome", version="120.0.6099.110",
                   type="", fix="120.0.6099.200", fix_state="fixed", severity="high", cvss=8.8),
             Match(engine="grype", vuln_id="CVE-2099-2", pkg_key="x", name="winapp:vlc", version="1", type="")]
    got = winapps.to_matches(found, progs)
    assert len(got) == 1 and got[0].pkg_key == "windows-program:chrome"
    assert got[0].type == "windows-program" and got[0].fix == "120.0.6099.200"


async def test_winapps_without_known_programs_skips_grype(monkeypatch):
    async def boom(doc):
        raise AssertionError("Grype must not run")

    monkeypatch.setattr(services, "run_grype", boom)
    assert await winapps.match([]) == []


# ---------------------------------------------------------------- сервис целиком
async def test_windows_matcher_end_to_end(app, admin, factory, monkeypatch):
    grype_calls = []

    async def fake_grype(doc):
        grype_calls.append(json.loads(doc))
        return [Match(engine="grype", vuln_id="CVE-2099-5005", pkg_key="x", name="winapp:chrome",
                      version="120.0.6099.110", type="", fix="120.0.6099.200", fix_state="fixed", severity="high",
                      cvss=8.8)]

    async def no_external(*_a, **_k):
        raise AssertionError("SBOM engines must not run for Windows")

    monkeypatch.setattr(services, "run_grype", fake_grype)
    monkeypatch.setattr(service, "_run_external", no_external)
    monkeypatch.setattr(engines, "db_version", lambda engine: f"{engine}-db-1")

    a = await make_asset(admin, target="192.0.2.41")
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(win_report()))).status_code == 200
    # данных MSRC еще нет: сопоставление ждет, ошибки «ожидание»
    assert await service.tick(factory) == 1
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert "msrc" in (up["match"].get("errors") or {})

    _doc, rows = parse.parse_msrc(fragment())
    async with factory() as db:
        await store.upsert_msrc(db, NOV, rows)
        await store.bump_generation(db, store.MSRC_GENERATION)
        await db.commit()
    assert await service.tick(factory) == 1
    assert len(grype_calls) == 1  # Grype не перезапускается ради новых данных MSRC, если версии баз те же

    rows_ = (await admin.get("/api/findings?source=pkg")).json()
    by = {(f["location"], f["rule_id"]): f for f in rows_}
    rce = by[("windows:windows-server-2022", CVE_RCE)]
    assert rce["fix_version"] == "10.0.20348.5870 (KB5131090)" and rce["engines"] == ["msrc"]
    assert not rce["needs_review"] and rce["severity"] == "critical"
    assert ("windows:windows-server-2022", CVE_EOP) in by
    chrome = by[("windows-program:chrome", "CVE-2099-5005")]
    assert chrome["engines"] == ["grype"] and chrome["fix_version"] == "120.0.6099.200"
    # задачи ОС и программ - раздельно, у каждой своя команда (12.12.2026 программы были в задаче ОС с
    # командой Windows Update)
    tasks = (await admin.get(f"/api/assets/{a['id']}/tasks?lang=en")).json()
    by_kind = {t["kind"]: t for t in tasks["fix_tasks"] if t["kind"] in ("os", "winapp")}
    assert set(by_kind) == {"os", "winapp"} and by_kind["os"]["groups"] == ["pkg:os"]
    assert "Windows Update" in by_kind["os"]["code"] and "winget" not in by_kind["os"]["code"]
    assert "winget upgrade" in by_kind["winapp"]["code"] and by_kind["winapp"]["groups"] == ["pkg:winapp"]
    assert by_kind["winapp"]["title"] == "Update Windows programs" and by_kind["winapp"]["items"] == ["Google Chrome"]
    group = next(t for t in tasks["tasks"] if t["kind"] == "winapp")
    assert group["title"] == "Update Windows programs: 1 CVE in 1 program" and "winget" in group["code"]
    assert group["finding_ids"] == [chrome["id"]]
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert up["match"]["engines"]["msrc"] == 2 and not (up["match"].get("errors") or {})

    # повтор без изменений - ничего не делает
    assert await service.tick(factory) == 0

    # поставили накопительное обновление: сборка выше FixedBuild - находки MSRC закрываются
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(win_report(ubr=5870)))).status_code == 200
    assert await service.tick(factory) == 1
    open_ = {f["rule_id"] for f in (await admin.get("/api/findings?source=pkg")).json()}
    assert open_ == {"CVE-2099-5005"}
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?source=pkg&status=fixed")).json()}
    assert {CVE_EOP, CVE_RCE} <= fixed


# ---------------------------------------------------------------- доработки по ревью
def test_msrc_old_kb_and_other_branch():
    # CVE переиздана с новым KB: старый KB из прошлого документа не закрывает, если сборка ниже новой
    two = [msrc.Fix("CVE-2099-0201", "KB5000010", "10.0.20348.500", False, None, "important", "t"),
           msrc.Fix("CVE-2099-0201", "KB5000011", "10.0.20348.700", False, None, "important", "t")]
    host, _ = _host(20348, 600, hotfixes=("KB5000010",))
    assert [m.fix for m in msrc.decide(host, two).matches] == ["10.0.20348.700 (KB5000011)"]
    host, _ = _host(20348, 600, hotfixes=("KB5000011",))
    assert not msrc.decide(host, two).matches
    # Hotpatch-KB той же ветки закрывает (это и есть исправление на ветке Hotpatch)
    hot = [*two, msrc.Fix("CVE-2099-0201", "KB5000012", "10.0.20348.650", True, None, "important", "t")]
    host, _ = _host(20348, 600, hotfixes=("KB5000012",))
    assert not msrc.decide(host, hot).matches
    # FixedBuild другой ветки (10.0.20349) к серверу не относится и порог не поднимает
    other = [msrc.Fix("CVE-2099-0202", "KB5000020", "10.0.20348.100", False, None, "low", "t"),
             msrc.Fix("CVE-2099-0202", "KB5000021", "10.0.20349.9000", False, None, "low", "t"),
             msrc.Fix("CVE-2099-0203", "KB5000022", "10.0.20349.9000", False, None, "low", "t")]
    host, _ = _host(20348, 200)
    assert not msrc.decide(host, other).matches
    host, _ = _host(20348, 50)
    assert [m.fix for m in msrc.decide(host, other).matches] == ["10.0.20348.100 (KB5000020)"]


async def test_store_msrc_doc_stays_with_newest(factory):
    """Строка из двух документов принадлежит самому новому: перекачка старого месяца ее не перетягивает."""
    _doc, rows = parse.parse_msrc(fragment())
    older = [{**r, "doc": "2026-Oct", "month": date(2026, 10, 1)} for r in rows]
    newer = [{**r, "doc": "2026-Dec", "month": date(2026, 12, 1)} for r in rows]
    async with factory() as db:
        assert await store.upsert_msrc(db, NOV, rows) == 24
        assert await store.upsert_msrc(db, "2026-Oct", older) == 0
        assert await store.count_msrc_doc(db, NOV) == 24 and await store.count_msrc_doc(db, "2026-Oct") == 0
        assert await store.upsert_msrc(db, NOV, rows) == 0
        assert await store.upsert_msrc(db, "2026-Dec", newer) == 24
        assert await store.count_msrc_doc(db, "2026-Dec") == 24
        # перекачанный Nov не удаляет строки, которые теперь принадлежат Dec, и не переписывает их
        assert await store.upsert_msrc(db, NOV, rows[:3]) == 0
        assert await store.count_msrc_doc(db, "2026-Dec") == 24
        await db.commit()


async def test_msrc_product_gap(factory):
    _doc, rows = parse.parse_msrc(fragment())
    async with factory() as db:
        assert await msrc.product_gap(db, "Windows Server 2022") == msrc.NO_DATA
        await store.upsert_msrc(db, NOV, rows)
        assert await msrc.product_gap(db, "Windows Server 2022") == ""
        # три более новых документа без Server 2022 (снят с поддержки или не загрузился) - нет данных
        for doc, month in (("2026-Dec", 12), ("2027-Jan", 1), ("2027-Feb", 2)):
            y = 2026 if month == 12 else 2027
            moved = [{**r, "cve": f"CVE-2099-{month:04d}", "doc": doc, "month": date(y, month, 1)}
                     for r in rows if r["product"] == "windows server 2019"]
            await store.upsert_msrc(db, doc, moved)
        gap = await msrc.product_gap(db, "Windows Server 2022")
        assert gap.startswith("no MSRC data for product Windows Server 2022") and "2027-Feb" in gap
        assert await msrc.product_gap(db, "Windows Server 2019") == ""
        await db.commit()


def test_winapps_place_without_version():
    a = winapps.identify("Google Chrome", "120.0.6099.110", "Google LLC", "x64")
    b = winapps.identify("Google Chrome", "121.0.6167.85", "Google LLC", "amd64")
    assert a.key == b.key == "windows-program:chrome (x64)"
    x86 = winapps.identify("Google Chrome", "120.0.6099.110", "Google LLC", "x86")
    assert x86.key == "windows-program:chrome (x86)"
    assert winapps.identify("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov").key == "windows-program:7zip"
    # ветки, которые ставятся рядом, - разные места; обновление внутри ветки - то же место
    py311 = winapps.identify("Python 3.11.9 (64-bit)", "3.11.9150.0", "Python Software Foundation", "x64")
    py312 = winapps.identify("Python 3.12.1 (64-bit)", "3.12.1150.0", "Python Software Foundation", "x64")
    py312b = winapps.identify("Python 3.12.8 (64-bit)", "3.12.8150.0", "Python Software Foundation", "x64")
    assert py311.key == "windows-program:python-3.11 (x64)" and py312.key == py312b.key != py311.key


def test_windows_features_are_cut_not_rejected():
    rep = parsed(win_report(features=[f"Feature-{i}" for i in range(1500)]))
    assert len(rep.windows.features) == report_mod.MAX_FEATURES == 1000


def test_windows_tls_semantics():
    """tls10_server/tls11_server от агента: true - протокол включен (в т.ч. без ключа Schannel на сборках до
    26100), unknown - не собрано (26100+ без ключа): unknown - не нарушение."""
    def status(**sec):
        r = parsed(win_report(security=sec))
        return {x["id"]: x["status"] for x in hhost.evaluate(hhost.HostContext(report=r, today=date(2026, 12, 11)))}

    assert status(tls10_server="true", tls11_server="false")["win.tls_legacy"] == "fail"
    assert status(tls10_server="unknown", tls11_server="unknown")["win.tls_legacy"] == "unknown"
    assert status(tls10_server="false", tls11_server="false")["win.tls_legacy"] == "pass"


def test_windows_client_eol():
    rel = checks.windows_client_release
    assert rel(22631, "Professional") == "11-23h2-w" and rel(26100, "Enterprise") == "11-24h2-e"
    assert rel(26100, "IoTEnterpriseS") == "11-24h2-iot-lts" and rel(19044, "EnterpriseS") == "10-21h2-e-lts"
    assert rel(19045, "Core") == "10-22h2-w" and rel(12345, "Professional") == ""
    eol = EolProduct(name="windows", label="Windows", releases=[
        {"name": "11-23h2-w", "eolFrom": "2025-11-11"}, {"name": "11-23h2-e", "eolFrom": "2026-11-10"},
        {"name": "10-22h2", "eolFrom": "2025-10-14"}, {"name": "11-25h2-w", "eolFrom": "2027-10-12"},
        {"name": "11-24h2-e-lts", "eolFrom": "2029-10-09"}])

    def rules(build, edition, itype="Client"):
        rep = parsed(win_report(build=build, ubr=100, edition_id=edition, installation_type=itype))
        assert checks.eol_product("windows", rep) == ("windows" if itype == "Client" else "windows-server")
        return {f["rule_id"] for f in checks.host_findings(rep, eol, datetime(2026, 12, 11, tzinfo=UTC))}

    assert "host.os_eol" in rules(22631, "Professional")  # Windows 11 23H2 Pro
    assert "host.os_eol" in rules(22631, "Enterprise")  # 23H2 Enterprise - до 2026-11-10
    assert "host.os_eol" in rules(19045, "Professional")  # Windows 10 22H2: выпуск без суффикса
    assert not {"host.os_eol", "host.os_eol_soon"} & rules(26200, "Professional")
    assert not {"host.os_eol", "host.os_eol_soon"} & rules(26100, "EnterpriseS")


async def test_windows_waiting_keeps_os_findings(app, admin, factory, monkeypatch):
    """Ожидание MSRC (продукта нет в последних документах) не закрывает находки ОС, но не мешает закрывать
    находки программ: coverage только по местам windows-program:."""
    async def fake_grype(doc):
        return [Match(engine="grype", vuln_id="CVE-2099-5005", pkg_key="x", name="winapp:chrome",
                      version="120.0.6099.110", type="", fix="120.0.6099.200", fix_state="fixed", severity="high",
                      cvss=8.8)]

    monkeypatch.setattr(services, "run_grype", fake_grype)
    monkeypatch.setattr(engines, "db_version", lambda engine: f"{engine}-db-1")
    _doc, rows = parse.parse_msrc(fragment())
    async with factory() as db:
        await store.upsert_msrc(db, NOV, rows)
        await store.bump_generation(db, store.MSRC_GENERATION)
        await db.commit()
    a = await make_asset(admin, target="192.0.2.42")
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(win_report()))).status_code == 200
    assert await service.tick(factory) == 1
    open_ = {(f["location"], f["rule_id"]) for f in (await admin.get("/api/findings?source=pkg")).json()}
    assert open_ == {("windows:windows-server-2022", CVE_EOP), ("windows:windows-server-2022", CVE_RCE),
                     ("windows-program:chrome", "CVE-2099-5005")}

    # новые документы без Server 2022, Chrome удалили, UBR неизвестен - ОС ждет, программа закрывается
    async with factory() as db:
        for doc, y, m in (("2026-Dec", 2026, 12), ("2027-Jan", 2027, 1), ("2027-Feb", 2027, 2)):
            await store.upsert_msrc(db, doc, [{**r, "doc": doc, "month": date(y, m, 1), "cve": f"CVE-2099-{m:04d}"}
                                              for r in rows if r["product"] == "windows server 2019"])
        await store.bump_generation(db, store.MSRC_GENERATION)
        await db.commit()
    rep = win_report()
    rep["packages"] = [p for p in rep["packages"] if p["name"] != "Google Chrome"]
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(rep))).status_code == 200
    assert await service.tick(factory) == 1
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert up["match"]["errors"]["msrc"].startswith("no MSRC data for product Windows Server 2022")
    open_ = {(f["location"], f["rule_id"]) for f in (await admin.get("/api/findings?source=pkg")).json()}
    assert open_ == {("windows:windows-server-2022", CVE_EOP), ("windows:windows-server-2022", CVE_RCE)}
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?source=pkg&status=fixed")).json()}
    assert "CVE-2099-5005" in fixed

    # UBR неизвестен - тоже ожидание, находки ОС открыты
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(win_report(ubr=0)))).status_code == 200
    assert await service.tick(factory) == 1
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert up["match"]["errors"]["msrc"] == "Windows UBR is not known"
    open_ = {f["rule_id"] for f in (await admin.get("/api/findings?source=pkg")).json()}
    assert {CVE_EOP, CVE_RCE} <= open_


def _win_input(prev_inputs: dict, inputs: dict, cache: dict | None) -> service._Input:
    return service._Input(
        asset_id=1, snap_id=2, job_id=None, mode="agent", report={}, sbom=None, binary_to_source={}, images=[],
        inputs=inputs, prev=None, prev_snapshot=1, prev_versions={}, prev_inputs=prev_inputs, prev_stats={},
        host_cache=cache, image_cache={}, legacy_cache=False, windows=True)


async def test_windows_grype_cache_follows_rules(monkeypatch):
    """Кэш Grype программ Windows собран по старым правилам (до фильтра платформ CVE) - Grype перезапускается,
    при тех же правилах и программах берется кэш."""
    calls = []

    async def fake_match(progs):
        calls.append(progs)
        return []

    monkeypatch.setattr(winapps, "match", fake_match)
    cached = {"grype": [{"vuln_id": "CVE-2026-0001", "pkg_key": "windows-program:chrome", "name": "chrome",
                         "version": "158.0", "type": "windows-program", "severity": "high"}]}
    same = {"packages": "p1", "rules": service.rules_version()}
    inp = _win_input(dict(same), dict(same), copy.deepcopy(cached))
    assert await service._compute_windows(inp, False) is False
    assert calls == [] and [m.vuln_id for m in inp.results["grype"]] == ["CVE-2026-0001"]
    old = {"packages": "p1", "rules": "9/0.11.0"}
    inp = _win_input(old, dict(same), copy.deepcopy(cached))
    assert await service._compute_windows(inp, False) is True
    assert len(calls) == 1 and inp.results["grype"] == []


# ---------------------------------------------------------------- записи CNA и новые продукты
def _cna(cve: str, versions, platforms=(), product="vmware_tools", desc="VMware Tools contains a vulnerability."):
    return winapps.CnaEntry(cve=cve, product=product, vendor_name="VMware", product_name="Tools",
                            versions=tuple(versions), platforms=tuple(platforms), description=desc)


# записи CVE List для VMware Tools как в cvelistV5 (feeds.parse._version_text): CVE-2025-22230 / -22247 / -41246
_TOOLS_CNA = {"CVE-2025-22230": (["12.x.x, 11.x.x .. <12.5.1"], ["Windows"]),
              "CVE-2025-22247": (["12.x.x, 11.x.x .. <12.5.2"], ["Windows", "Linux"]),
              "CVE-2025-41246": (["13.x.x.x .. <13.0.5.0", "12.x.x .. <12.5.4", "11.x.x"], ["Windows"])}


def test_winapps_cna_hit():
    hit = winapps.cna_hit
    # VMware Tools: ветки шаблоном, граница - исправление; сборка в версии не мешает
    assert hit(["12.x.x, 11.x.x .. <12.5.1"], "11.2.5.17337674") == (True, "12.5.1")
    assert hit(["12.x.x, 11.x.x .. <12.5.1"], "12.5.1.24649672") == (False, "")
    assert hit(["12.x.x, 11.x.x .. <12.5.1"], "10.3.26") == (False, "")
    tools = _TOOLS_CNA["CVE-2025-41246"][0]
    assert hit(tools, "11.2.5.17337674") == (True, "12.5.4")  # ветка 11 без исправления - ближайшее выше
    assert hit(tools, "12.3.5.22544099") == (True, "12.5.4")
    assert hit(tools, "13.0.4.24000000") == (True, "13.0.5.0")
    # ловушка Grype: 13.0.5 не меньше 13.0.5.0, сборка 13.0.5 - тоже
    assert hit(tools, "13.0.5") == (False, "") and hit(tools, "13.0.5.24915695") == (False, "")
    assert hit(tools, "12.5.4.24937393") == (False, "")
    # ветка без исправления без веток с исправлением - не берется (CVE-2023-34058: «12.x.x», «11.x.x»)
    assert hit(["12.x.x", "11.x.x", "10.3.x"], "12.5.4") == (False, "")
    # «<=» - с точностью границы: 7.4.7.1736 - это 7.4.7, исправление неизвестно
    assert hit(["7.4.0 .. <=7.4.7", "7.2.0 .. <=7.2.14"], "7.4.7.1736") == (True, "")
    assert hit(["7.4.0 .. <=7.4.7"], "7.4.8") == (False, "")
    # Chrome: «X .. <X» - все версии ниже X; Mozilla: «unspecified .. <X»; ветки - исправление своей ветки
    assert hit(["159.0.8154.58 .. <159.0.8154.58"], "158.0.8127.109") == (True, "159.0.8154.58")
    assert hit(["unspecified .. <128.5"], "128.4.1") == (True, "128.5")
    assert hit(["4.6.0 .. <4.6.10", "4.4.0 .. <4.4.20"], "4.4.3") == (True, "4.4.20")
    assert hit(["4.6.0 .. <4.6.10", "4.4.0 .. <4.4.20"], "4.5.1") == (False, "")
    # исключение «unaffected» важнее; отдельные версии, текст и «*» - не затронуто
    assert hit(["0 .. <3.0.24", "3.0.23 (unaffected)"], "3.0.23") == (False, "")
    assert hit(["15.18.5.0"], "15.18.5.0") == (False, "") and hit(["see references"], "6.0.0") == (False, "")
    assert hit(["1.9.5 .. <*"], "1.9.6") == (False, "") and hit(["26.8 .. << 26.8.3"], "26.8.1") == (False, "")
    assert hit(["0 .. <1.0"], "1.0;rm") == (False, "")


def test_winapps_cna_decide():
    """Windows / не Windows, NVD уже разобрал, Grype уже нашел, граница исправления, исправленные версии."""
    progs = [winapps.identify("VMware Tools", "11.2.5.17337674", "VMware, Inc.", "x64")]
    entries = [_cna(cve, vs, pl) for cve, (vs, pl) in _TOOLS_CNA.items()]
    entries += [_cna("CVE-2099-0001", ["12.x.x, 11.x.x .. <12.5.0"], ["Linux"]),  # только Linux
                _cna("CVE-2099-0002", ["0 .. <12.0.0"], ["macOS", "64 bit"]),  # только macOS
                _cna("CVE-2099-0003", ["0 .. <12.0.0"], ["64 bit"]),  # только разрядность - все ОС
                _cna("CVE-2099-0004", ["0 .. <12.0.0"], desc="Issue in VMware Tools for macOS only."),
                _cna("CVE-2099-0005", ["0 .. <12.0.0"]),  # NVD уже разобрал (vmware:tools)
                _cna("CVE-2099-0006", ["0 .. <12.0.0"]),  # Grype уже нашел
                _cna("CVE-2099-0007", ["0 .. <12.0.0"], product="chrome")]  # другой продукт
    nvd = {"CVE-2099-0005": {("vmware", "tools")}, "CVE-2025-22230": {("vmware", "open-vm-tools")}}
    place = "windows-program:vmware_tools (x64)"
    found, notes, unsure = winapps.cna_decide(progs, entries, nvd, {(place, "CVE-2099-0006")})
    assert unsure == set()
    got = {m.vuln_id: m for m in found}
    assert {c: m.fix for c, m in got.items()} == {"CVE-2025-22230": "12.5.1", "CVE-2025-22247": "12.5.2",
                                                  "CVE-2025-41246": "12.5.4", "CVE-2099-0003": "12.0.0"}
    m = got["CVE-2025-41246"]
    assert (m.pkg_key, m.type, m.name, m.version, m.fix_state) == (place, "windows-program", "VMware Tools",
                                                                   "11.2.5.17337674", "fixed")
    assert "13.x.x.x .. <13.0.5.0" in notes[place, "CVE-2025-41246"] and "Windows" in notes[place, "CVE-2025-41246"]
    # исправленные версии - ничего
    for v in ("12.5.4.24937393", "13.0.5.24915695", "13.0.5"):
        p = winapps.identify("VMware Tools", v, "Broadcom Inc.", "x64")
        assert winapps.cna_decide([p], entries[:3], {}, set()) == ([], {}, set())


def test_winapps_cna_entries():
    """Явная таблица vendor/product: другой поставщик с тем же названием (7-Zip ZS) и форк не берутся."""
    rows = [("CVE-2026-1", [{"vendor": "VMware", "product": "VMware tools", "versions": ["12.5.x .. <12.5.4"],
                             "platforms": ["Windows"]},
                            {"vendor": "VMware", "product": "VCF operations", "versions": ["9.0.x .. <9.0.1.0"]}], "d"),
            ("CVE-2026-2", [{"vendor": "mcmilk", "product": "7-Zip", "versions": [">= 9.18, < 26.01"]}], "d"),
            ("CVE-2026-3", [{"vendor": "ipavlov", "product": "7-Zip", "versions": ["< 25.0.0"]}], "d"),
            ("CVE-2026-4", "not a list", "d")]
    got = winapps.cna_entries(rows)
    assert [(e.cve, e.product, e.platforms) for e in got] == [("CVE-2026-1", "vmware_tools", ("Windows",)),
                                                              ("CVE-2026-3", "7zip", ())]
    assert set(winapps.CNA_NAMES) <= {p.key for p in winapps.PRODUCTS}


async def test_winapps_cna_records(factory):
    """Записи CNA из vulns по продуктам программ сервера: только PUBLISHED и только продукты из таблицы."""
    def doc(cve, vendor, product, state="PUBLISHED"):
        return {"cveMetadata": {"cveId": cve, "state": state, "assignerShortName": "vmware",
                                "datePublished": "2025-03-25T10:00:00Z", "dateUpdated": "2025-03-26T10:00:00Z"},
                "containers": {"cna": {"descriptions": [{"lang": "en", "value": "VMware Tools issue"}],
                                       "affected": [{"vendor": vendor, "product": product, "platforms": ["Windows"],
                                                     "versions": [{"version": "12.x.x, 11.x.x", "lessThan": "12.5.1",
                                                                   "status": "affected"}]}]}}}
    async with factory() as db:
        await store.upsert_cna(db, [parse.parse_cve_record(d) for d in (
            doc("CVE-2025-22230", "n/a", "VMware Tools"), doc("CVE-2025-22231", "VMware", "VMware Aria"),
            doc("CVE-2025-22232", "VMware", "Tools", state="REJECTED"))])
        await db.commit()
        progs = [winapps.identify("VMware Tools", "11.2.5.17337674", "VMware, Inc.", "x64")]
        got, cut = await winapps.cna_records(db, progs)
        assert not cut
        assert [(e.cve, e.platforms, e.versions) for e in got] == [
            ("CVE-2025-22230", ("Windows",), ("12.x.x, 11.x.x .. <12.5.1",))]
        assert await winapps.cna_records(db, [winapps.identify("Git", "2.40.1", "The Git Development Community")]) \
            == ([], False)


async def test_windows_cna_merged_not_cached(tmp_path, monkeypatch):
    """Совпадения CNA - в находках вместе с Grype (тот же CVE не дублируется), но не в кэше Grype; при кэше Grype
    записи CNA сверяются заново."""
    db = tmp_path / "grype" / "current" / "6"
    db.mkdir(parents=True)
    _grype_v6(str(db / "vulnerability.db"), {"CVE-2022-31676": ([{"ranges": []}], "VMware Tools")}, ("vmware", "tools"))
    monkeypatch.setattr(engines, "db_dir", lambda engine: tmp_path / engine / "current")
    place = "windows-program:vmware_tools (x64)"
    grype_hit = Match(engine="grype", vuln_id="CVE-2023-20867", pkg_key=place, name="VMware Tools",
                      version="11.2.5.17337674", type="windows-program", fix="12.2.5", fix_state="fixed")

    async def fake_match(progs, ready=None):
        return [grype_hit]

    monkeypatch.setattr(winapps, "match", fake_match)
    progs = [winapps.identify("VMware Tools", "11.2.5.17337674", "VMware, Inc.", "x64")]
    entries = [_cna(cve, vs, pl) for cve, (vs, pl) in _TOOLS_CNA.items()]
    entries += [_cna("CVE-2023-20867", ["0 .. <12.2.6"]), _cna("CVE-2022-31676", ["0 .. <12.1.0"])]
    same = {"packages": "p1", "rules": service.rules_version()}
    for cache in (None, {"grype": service._cache([grype_hit])}):
        inp = _win_input({} if cache is None else dict(same), dict(same), copy.deepcopy(cache))
        inp.win_programs, inp.win_cna = progs, list(entries)
        inp.prev_versions = {"grype": "g1", "trivy": "t1"} if cache else {}
        out = await service._compute(inp, {"grype": "g1", "trivy": "t1"}, False)
        assert out.reran is (cache is None)
        by = {m.vuln_id: m for m in out.merged}
        assert set(by) == {"CVE-2023-20867", "CVE-2025-22230", "CVE-2025-22247", "CVE-2025-41246"}
        assert by["CVE-2023-20867"].fix == "12.2.5" and by["CVE-2025-41246"].fix == "12.5.4"
        assert all(m.engines == ["grype"] and m.pkg_key == place for m in out.merged)
        assert [m["vuln_id"] for m in out.host_cache["grype"]] == ["CVE-2023-20867"]
        assert out.counts["grype"] == 1
        assert set(inp.win_cna_notes) == {(place, c) for c in _TOOLS_CNA}


def test_winapps_new_products():
    """Acrobat (непрерывный трек), Java 8, AnyDesk, FortiClient, Veeam B&R, Zoom: названия и версии из Uninstall
    -> CPE; классический трек Acrobat и Zoom с номером сборки - нет."""
    def ident(name, version, publisher, arch="x64"):
        return winapps.identify(name, version, publisher, arch)

    j = ident("Java 8 Update 391 (64-bit)", "8.0.3910.13", "Oracle Corporation")
    assert (j.product, j.cpe_version, j.key) == ("oracle_jre8", "1.8.0_391", "windows-program:oracle_jre8 (x64)")
    assert ident("Java 8 Update 391", "8.0.3910.13", "Oracle Corporation", "x86").key.endswith("(x86)")
    assert ident("Java SE Development Kit 8 Update 401 (64-bit)", "8.0.4010.10", "Oracle Corporation").product \
        == "oracle_jdk8"
    assert ident("Java 8 Update 391 (64-bit)", "8.0.3910.13", "Eclipse Adoptium") is None
    for name in ("Adobe Acrobat Reader DC", "Adobe Acrobat (64-bit)", "Adobe Acrobat Reader - Russian",
                 "Adobe Acrobat DC (64-bit)", "Adobe Acrobat Reader DC - Russian"):
        assert ident(name, "25.001.20432", "Adobe Systems Incorporated").cpe_version == "25.001.20432", name
    assert ident("Adobe Acrobat (64-bit)", "24.001.30235", "Adobe") is None  # классический трек
    assert ident("Adobe Acrobat Reader 2020", "20.005.30636", "Adobe") is None
    assert ident("AnyDesk", "ad 8.0.9", "AnyDesk Software GmbH").cpe_version == "8.0.9"
    assert ident("AnyDesk", "9.0.4", "philandro Software GmbH").cpe_version == "9.0.4"
    assert ident("FortiClient VPN", "7.2.4.0972", "Fortinet Technologies Inc").cpe_version == "7.2.4"
    assert ident("FortiClient EMS", "7.2.4.0972", "Fortinet Technologies Inc") is None
    assert ident("Veeam Backup & Replication Server", "12.3.1.1139", "Veeam Software Group GmbH").cpe_version \
        == "12.3.1.1139"
    assert ident("Veeam Agent for Microsoft Windows", "6.3.0.177", "Veeam Software Group GmbH") is None
    assert ident("Zoom Workplace (64-bit)", "6.3.11 (60501)", "Zoom Video Communications, Inc.").cpe_version \
        == "6.3.11"
    assert ident("Zoom Workplace (64-bit)", "6.3.60501", "Zoom Video Communications, Inc.") is None
    cpes = {c["cpe"] for c in json.loads(winapps.sbom([
        ident("Adobe Acrobat (64-bit)", "25.001.20432", "Adobe"),
        ident("Veeam Backup & Replication Console", "12.3.1.1139", "Veeam Software Group GmbH"), j]))["components"]}
    assert cpes == {"cpe:2.3:a:adobe:acrobat_reader_dc:25.001.20432:*:*:*:continuous:*:*:*",
                    "cpe:2.3:a:adobe:acrobat_reader:25.001.20432:*:*:*:*:*:*:*",
                    "cpe:2.3:a:adobe:acrobat_dc:25.001.20432:*:*:*:continuous:*:*:*",
                    "cpe:2.3:a:adobe:acrobat:25.001.20432:*:*:*:*:*:*:*",
                    "cpe:2.3:a:veeam:veeam_backup_\\&_replication:12.3.1.1139:*:*:*:*:*:*:*",
                    "cpe:2.3:a:oracle:jre:1.8.0_391:*:*:*:*:*:*:*"}


def test_winapps_fix_line_and_target_software():
    """Java 8: граница «< 3.1.25» из CVE-2009-1103 (Grype сравнивает 1.8.0_391 с ней как с 3.x) отбрасывается;
    Acrobat: исправление классического трека у непрерывного - тоже. Записи NVD с target_software другой платформы
    (FortiClient для Linux, Zoom для iOS, расширение Acrobat для Chrome) - не про Windows."""
    j = winapps.identify("Java 8 Update 391 (64-bit)", "8.0.3910.13", "Oracle Corporation", "x64")
    a = winapps.identify("Adobe Acrobat Reader DC", "24.001.20604", "Adobe", "x86")
    found = [Match(engine="grype", vuln_id=cve, pkg_key="x", name=name, version=ver, type="", fix=fix)
             for cve, name, ver, fix in (("CVE-2009-1103", "winapp:oracle_jre8", "1.8.0_391", "3.1.25"),
                                         ("CVE-2026-91487", "winapp:oracle_jre8", "1.8.0_391", "1.8.0_511"),
                                         ("CVE-2024-30001", "winapp:acrobat", "24.001.20604", "24.001.30159"),
                                         ("CVE-2024-30002", "winapp:acrobat", "24.001.20604", "24.002.20759"))]
    assert sorted(m.vuln_id for m in winapps.to_matches(found, [j, a])) == ["CVE-2024-30002", "CVE-2026-91487"]
    win = {"_target_sw": "windows", "ranges": []}
    assert not winapps.windows_applies([{"_target_sw": "linux"}, {"_target_sw": "iphone_os"}], "")
    assert not winapps.windows_applies([{"_target_sw": "chrome"}], "")
    assert winapps.windows_applies([{"_target_sw": "linux"}, win], "")
    assert winapps.windows_applies([{"_target_sw": "maven"}], "")  # непонятное - остается
