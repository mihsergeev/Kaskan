"""Продукты Microsoft поверх Windows (app/match/msproducts.py): Exchange, SQL Server, .NET по MSRC.

Документ MSRC - синтетический, но в формате CVRF и с названиями продуктов, сборками и KB как в реальных документах
2026 (Exchange 2019 CU15 15.02.1748.055, SQL Server 2022 CU27/CU28/GDR, .NET 9.0 «9.0.319, 9.0.122»). CVE - вымышленные.
"""

import gzip
import json
from datetime import date, timedelta

from app.collector import checks
from app.collector import report as report_mod
from app.feeds import parse, store
from app.match import merge, msproducts, msrc, service
from app.match.msproducts import Collected, Fix, Item
from app.models import FeedState
from app.sessions import utcnow
from tests.conftest import make_asset
from tests.test_windows import win_report

EX19_15, EX19_14, EX_SE = ("Microsoft Exchange Server 2019 Cumulative Update 15",
                           "Microsoft Exchange Server 2019 Cumulative Update 14",
                           "Microsoft Exchange Server Subscription Edition RTM")
SQL_GDR, SQL_CU27, SQL_CU28 = ("Microsoft SQL Server 2022 for x64-based Systems (GDR)",
                               "Microsoft SQL Server 2022 for x64-based Systems (CU27)",
                               "Microsoft SQL Server 2022 for x64-based Systems (CU28)")
NET9, ASP8 = ".NET 9.0 runtime installed on Windows", "ASP.NET Core 8.0"


def cvrf(doc_id: str, vulns: list[tuple[str, list[tuple[str, str, str]]]]) -> dict:
    """Месячный документ CVRF: vulns - [(CVE, [(продукт, KB, FixedBuild)])]."""
    extra = {"Microsoft 365 Apps for Enterprise for 64-bit Systems",
             "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022"}
    names = sorted({p for _, rems in vulns for p, _, _ in rems} | extra)
    pid = {n: str(1000 + i) for i, n in enumerate(names)}
    out = []
    for cve, rems in vulns:
        ids = [pid[p] for p, _, _ in rems]
        out.append({
            "CVE": cve, "Title": {"Value": f"Synthetic {cve}"},
            "Threats": [{"Type": 3, "Description": {"Value": "Important"}, "ProductID": ids}],
            "CVSSScoreSets": [{"BaseScore": 8.8, "ProductID": ids}],
            "Remediations": [{"Type": 2, "SubType": "Security Update", "Description": {"Value": kb},
                              "FixedBuild": fb, "ProductID": [pid[p]]} for p, kb, fb in rems],
        })
    return {"DocumentTracking": {"Identification": {"ID": {"Value": doc_id}}},
            "ProductTree": {"FullProductName": [{"ProductID": pid[n], "Value": n} for n in names]},
            "Vulnerability": out}


DOC = cvrf("2026-Oct", [
    ("CVE-2099-0001", [(EX19_15, "5128896", "15.02.1748.055"), (EX19_14, "5128897", "15.02.1544.050"),
                       (EX_SE, "5128895", "15.02.2562.056")]),
    ("CVE-2099-0002", [(SQL_GDR, "5132747", "16.0.1220.3"), (SQL_CU27, "5129300", "16.0.4315.2")]),
    ("CVE-2099-0003", [(SQL_GDR, "5136059", "16.0.1230.4"), (SQL_CU28, "5133578", "16.0.4335.5")]),
    ("CVE-2099-0004", [(NET9, "5130035", "9.0.319, 9.0.122"), (NET9, "5130036", "9.0.21")]),
    ("CVE-2099-0005", [(ASP8, "5130034", "8.0.32")]),
    # Office и .NET Framework не хранятся: у Microsoft 365 Apps вместо сборки ссылка
    ("CVE-2099-0006", [("Microsoft 365 Apps for Enterprise for 64-bit Systems", "5000000",
                        "https://aka.ms/OfficeSecurityReleases")]),
    ("CVE-2099-0007", [("Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022", "5127693",
                        "2.0.50727.9188 AND 3.0.30729.9171 AND 4.8.9363.0")]),
])


def fixes() -> list[Fix]:
    _doc, rows = parse.parse_msrc(DOC)
    return [Fix(r["cve"], r["product"], r["kb"], msproducts.fixed_builds(r["product"], r["fixed_build"]), r["cvss"],
                r["severity"]) for r in rows]


def decide(*products: dict):
    return msproducts.decide(msproducts.collect({"windows": {"products": list(products)}}), fixes())


def found(*products: dict) -> set[tuple[str, str]]:
    return {(m.pkg_key, m.vuln_id) for m in decide(*products).matches}


# ---------------------------------------------------------------- разбор MSRC
def test_parse_keeps_products_and_drops_office():
    _doc, rows = parse.parse_msrc(DOC)
    by = {(r["cve"], r["product"]): r for r in rows}
    assert {r["cve"] for r in rows} == {f"CVE-2099-000{i}" for i in range(1, 6)}
    ex = by[("CVE-2099-0001", EX19_15.lower())]
    assert ex["kb"] == "KB5128896" and ex["fixed_build"] == "15.02.1748.055" and ex["severity"] == "important"
    assert by[("CVE-2099-0004", NET9.lower())]  # .NET списком версий, не сборкой из 4 частей
    assert msproducts.fixed_builds(NET9, "9.0.319, 9.0.122") == ["9.0.319", "9.0.122"]
    assert msproducts.fixed_builds(NET9, "11.0.0-rc.2") == []
    assert msproducts.fixed_builds(EX19_15, "15.02.1748.055") == ["15.02.1748.055"]
    assert msrc.PARSER >= msproducts.SINCE_PARSER


# ---------------------------------------------------------------- Exchange
def test_exchange_by_cu_branch():
    ex = "msapp:exchange"
    # 2019 CU15 до SU октября - открыта, с SU - закрыта (сравнение по числам: 15.2.1748.55 == 15.02.1748.055)
    assert found({"kind": "exchange", "version": "15.2.1748.53"}) == {(ex, "CVE-2099-0001")}
    assert found({"kind": "exchange", "version": "15.2.1748.55"}) == set()
    res = decide({"kind": "exchange", "version": "15.2.1748.10"})
    m = res.matches[0]
    assert m.name == "Exchange Server 2019 CU15" and m.fix == "15.02.1748.055 (KB5128896)" and m.type == "ms-product"
    # SE RTM - своя ветка, сборка 2019 CU15 к ней не относится
    assert found({"kind": "exchange", "version": "15.2.2562.40"}) == {(ex, "CVE-2099-0001")}
    # старый CU (2019 CU13) в окне MSRC не встречается: не «чисто», а не проверено
    res = decide({"kind": "exchange", "version": "15.2.1258.12"})
    assert not res.matches and res.unchecked == [ex] and "not in the MSRC data" in res.notes[0]


def test_exchange_not_collected_is_not_clean():
    res = decide({"kind": "exchange", "version": "", "base": "15.2.1748.10", "error": "ExSetup.exe: Access is denied."})
    assert not res.matches and res.unchecked == ["msapp:exchange"]
    assert "version is not collected" in res.notes[0] and "Access is denied" in res.notes[0]


# ---------------------------------------------------------------- SQL Server
def test_sql_branches():
    sql = "msapp:sqlserver-mssqlserver"

    def got(v):
        return {c for _, c in found({"kind": "sqlserver", "instance": "MSSQLSERVER", "version": v})}

    # GDR: исправление GDR не ниже сборки
    assert got("16.0.1210.3") == {"CVE-2099-0002", "CVE-2099-0003"}
    assert got("16.0.1220.3") == {"CVE-2099-0003"}
    assert got("16.0.1230.4") == set()
    # CU27 c SU ноября: 0002 закрыта своим SU, 0003 исправлена только для CU28 - открыта
    assert got("16.0.4315.2") == {"CVE-2099-0003"}
    # CU28 до своего SU выше SU CU27, но у 0003 есть исправление CU28 - открыта; 0002 закрыта (CU28 вышел позже)
    assert got("16.0.4325.1") == {"CVE-2099-0003"}
    assert got("16.0.4335.5") == set()
    # старый CU ниже всех исправлений - обе
    assert got("16.0.4175.1") == {"CVE-2099-0002", "CVE-2099-0003"}
    res = decide({"kind": "sqlserver", "instance": "MSSQLSERVER", "version": "16.0.4175.1"})
    by = {m.vuln_id: m for m in res.matches}
    assert by["CVE-2099-0003"].fix == "16.0.4335.5 (KB5133578)" and by["CVE-2099-0003"].pkg_key == sql
    assert by["CVE-2099-0003"].name == "SQL Server 2022 (MSSQLSERVER)"
    # выпуск без данных MSRC (2014) и 32-битный экземпляр - не проверены
    res = decide({"kind": "sqlserver", "instance": "OLD", "version": "12.0.6024.0"},
                 {"kind": "sqlserver", "instance": "X86", "version": "16.0.1000.6", "arch": "x86"})
    assert not res.matches and set(res.unchecked) == {"msapp:sqlserver-old", "msapp:sqlserver-x86"}


# ---------------------------------------------------------------- .NET
def test_dotnet_runtime_sdk_and_roll_forward():
    # среда 9.0.5: исправление среды 9.0.21; SDK 9.0.1xx: исправление 9.0.122, SDK 9.0.3xx - 9.0.319
    assert found({"kind": "dotnet", "version": "9.0.5", "arch": "x64"}) == {("msapp:dotnet-9.0-x64", "CVE-2099-0004")}
    assert found({"kind": "dotnet-sdk", "version": "9.0.110", "arch": "x64"}) == \
        {("msapp:dotnet-sdk-9.0.1xx-x64", "CVE-2099-0004")}
    assert found({"kind": "dotnet-sdk", "version": "9.0.122", "arch": "x64"}) == set()
    assert found({"kind": "dotnet-sdk", "version": "9.0.205", "arch": "x64"}) == set()  # у полосы 2xx исправления нет
    # старый патч рядом с новым не в счет: приложения переходят на последний
    assert found({"kind": "dotnet", "version": "9.0.5", "arch": "x64"},
                 {"kind": "dotnet", "version": "9.0.21", "arch": "x64"}) == set()
    assert found({"kind": "aspnetcore", "version": "8.0.11", "arch": "x64"}) == \
        {("msapp:aspnetcore-8.0-x64", "CVE-2099-0005")}
    # .NET 6 в окне MSRC нет - не проверен; Framework и Office - только список
    res = decide({"kind": "dotnet", "version": "6.0.36", "arch": "x64"}, {"kind": "dotnetfx", "version": "4.8.09032"},
                 {"kind": "office-c2r", "version": "16.0.19328.20190"})
    assert not res.matches and res.unchecked == ["msapp:dotnet-6.0-x64"]


def test_collect_absent_and_covering():
    col = msproducts.collect({"windows": {"hotfixes": []}})
    assert col.absent and col.unchecked == [msproducts.PLACE] and not col.notes
    assert msproducts.collect({"windows": {"products": []}}) == Collected([])
    m = merge.Merged(vuln_id="CVE-2099-0001", pkg_key="msapp:exchange", name="x", version="1", type="ms-product",
                     engines=["msrc"])
    assert merge.covering(m, {"msrc", "grype"}) == ["msrc"]
    it = Item("exchange", "msapp:exchange", "Exchange Server 2019 CU15", "15.2.1748.10")
    assert "Security Update KB1" in msproducts.remediation(it.place, it.label, "15.2.1748.55 (KB1)", "KB1")


# ---------------------------------------------------------------- отчет и сроки поддержки
def test_report_products_model():
    def parsed(rep):
        return report_mod.parse(gzip.compress(json.dumps(rep).encode()))[0]

    old = parsed(win_report())
    assert old.windows.products is None
    rep = parsed(win_report(products=[
        {"kind": "exchange", "version": "15.2.1748.55", "base": "15.2.1748.10", "source": "ExSetup.exe"},
        {"kind": "sqlserver", "instance": "SQLEXPRESS", "version": "16.0.4335.5<script>", "arch": "amd64"},
        {"kind": "unknown", "version": "1.0"}, "junk"]))
    ps = rep.windows.products
    assert [p.kind for p in ps] == ["exchange", "sqlserver"] and ps[0].version == "15.2.1748.55"
    assert ps[1].version == "" and ps[1].arch == ""  # не сборка - пусто


def test_ms_product_eol_findings():
    rep = report_mod.parse(gzip.compress(json.dumps(win_report(products=[
        {"kind": "exchange", "version": "15.2.1748.55"}, {"kind": "exchange", "version": "15.2.2562.56"},
        {"kind": "sqlserver", "instance": "A", "version": "13.0.6470.1"},
        {"kind": "sqlserver", "instance": "B", "version": "16.0.4335.5"},
        {"kind": "dotnet", "version": "8.0.22", "arch": "x64"}, {"kind": "dotnet", "version": "10.0.1", "arch": "x64"},
    ])).encode()))[0]
    got = {(f["rule_id"], f["location"]): f for f in checks.ms_product_findings(rep, date(2026, 12, 14))}
    assert set(got) == {("host.ms_product_eol", "ms-eol:exchange-server-2019"),
                        ("host.ms_product_eol", "ms-eol:sql-server-2016-a"),
                        ("host.ms_product_eol", "ms-eol:dotnet-8.0")}
    ev = got[("host.ms_product_eol", "ms-eol:exchange-server-2019")]["evidence"]
    assert "2025-10-14" in ev and "Extended Security Update program ended in October 2026" in ev
    soon = checks.ms_product_findings(rep, date(2027, 8, 1))
    assert not any(f["rule_id"] == "host.ms_product_eol_soon" for f in soon)
    rep17 = report_mod.parse(gzip.compress(json.dumps(win_report(products=[
        {"kind": "sqlserver", "instance": "C", "version": "14.0.3580.5"}])).encode()))[0]
    assert [f["rule_id"] for f in checks.ms_product_findings(rep17, date(2027, 8, 1))] == ["host.ms_product_eol_soon"]


# ---------------------------------------------------------------- весь путь: отчет -> находки -> задача
async def _load_msrc(factory, parser=msrc.PARSER):
    _doc, rows = parse.parse_msrc(DOC)
    async with factory() as db:
        await store.upsert_msrc(db, "2026-Oct", rows)
        db.add(FeedState(name="msrc", cursor=json.dumps({"parser": parser, "docs": {}})))
        await store.bump_generation(db, store.MSRC_GENERATION)
        await db.commit()


def _gz(rep) -> bytes:
    return gzip.compress(json.dumps(rep).encode())


async def test_msproducts_end_to_end(app, admin, factory, monkeypatch):
    from app.match import engines, services

    async def no_grype(doc):
        return []

    monkeypatch.setattr(services, "run_grype", no_grype)
    monkeypatch.setattr(engines, "db_version", lambda engine: f"{engine}-db-1")
    await _load_msrc(factory)
    a = await make_asset(admin, target="192.0.2.61")
    ex = {"kind": "exchange", "version": "15.2.1748.10", "base": "15.2.1748.10", "source": "ExSetup.exe"}
    sql = {"kind": "sqlserver", "instance": "MSSQLSERVER", "version": "16.0.4315.2", "arch": "x64"}
    r = await admin.post(f"/api/assets/{a['id']}/report", content=_gz(win_report(products=[ex, sql])))
    assert r.status_code == 200
    assert await service.tick(factory) >= 1
    open_ = {(f["location"], f["rule_id"]): f for f in (await admin.get("/api/findings?source=pkg")).json()
             if f["location"].startswith("msapp:")}
    assert set(open_) == {("msapp:exchange", "CVE-2099-0001"), ("msapp:sqlserver-mssqlserver", "CVE-2099-0003")}
    f = open_[("msapp:exchange", "CVE-2099-0001")]
    assert f["fix_version"] == "15.02.1748.055 (KB5128896)" and f["engines"] == ["msrc"] and not f["needs_review"]
    detail = (await admin.get(f"/api/findings/{f['id']}")).json()
    assert "Security Update KB5128896" in detail["remediation"]
    tasks = (await admin.get(f"/api/assets/{a['id']}/tasks?lang=en")).json()
    ms = next(t for t in tasks["fix_tasks"] if t["kind"] == "msapp")
    assert ms["title"] == "Update Microsoft products" and "ExSetup.exe" in ms["code"]
    assert set(ms["items"]) == {"Exchange Server 2019 CU15", "SQL Server 2022 (MSSQLSERVER)"}
    assert not any(t["kind"] == "os" and "msapp" in str(t.get("groups")) for t in tasks["fix_tasks"])

    # ExSetup.exe не прочитан: находка Exchange не закрывается, в ожидании - пояснение
    ex_err = {**ex, "version": "", "error": "ExSetup.exe: Access is denied."}
    assert (await admin.post(f"/api/assets/{a['id']}/report",
                             content=_gz(win_report(products=[ex_err, sql])))).status_code == 200
    assert await service.tick(factory) >= 1
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert "Access is denied" in up["match"]["errors"][msproducts.NOTES]
    assert msproducts.NOTES in up["match"]["waiting"]
    open_ = {(f["location"], f["rule_id"]) for f in (await admin.get("/api/findings?source=pkg")).json()}
    assert ("msapp:exchange", "CVE-2099-0001") in open_

    # SU поставлен, SQL на CU28 с SU: находки закрываются
    ok = [{**ex, "version": "15.2.1748.55"}, {**sql, "version": "16.0.4335.5"}]
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=_gz(win_report(products=ok)))).status_code \
        == 200
    assert await service.tick(factory) >= 1
    open_ = {f["location"] for f in (await admin.get("/api/findings?source=pkg")).json()}
    assert not any(x.startswith("msapp:") for x in open_)
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?source=pkg&status=fixed")).json()}
    assert {"CVE-2099-0001", "CVE-2099-0003"} <= fixed
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert msproducts.NOTES not in (up["match"].get("errors") or {})


async def test_msproducts_wait_for_new_parser(app, admin, factory, monkeypatch):
    """Окно MSRC загружено прежней версией разбора (без продуктов): не «чисто», а ожидание."""
    from app.match import engines, services

    async def no_grype(doc):
        return []

    monkeypatch.setattr(services, "run_grype", no_grype)
    monkeypatch.setattr(engines, "db_version", lambda engine: f"{engine}-db-1")
    await _load_msrc(factory, parser=3)
    a = await make_asset(admin, target="192.0.2.62")
    rep = win_report(products=[{"kind": "exchange", "version": "15.2.1748.10"}])
    rep["collected_at"] = (utcnow() - timedelta(seconds=5)).isoformat()
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=_gz(rep))).status_code == 200
    assert await service.tick(factory) >= 1
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert "being loaded" in up["match"]["errors"][msproducts.NOTES]
    assert not [f for f in (await admin.get("/api/findings?source=pkg")).json() if f["location"].startswith("msapp:")]
