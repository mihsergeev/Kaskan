"""Windows Server 2008 R2 SP1, 2012 и 2012 R2 (сборки 6.x, legacy-агент на Go 1.20).

Фрагменты MSRC - сокращенные реальные документы CVRF (tests/msrc_2026_*_legacy_fragment.json):
- 2026-Jan: CVE-2026-0386 - Monthly Rollup и Security Only у 2008 / 2008 R2 (6.1.7601.28117), Monthly Rollup у
  2012 / 2012 R2; Server 2008 SP2 (агент его не поддерживает) должен отсеяться;
- 2026-Sep: CVE-2026-50349 - сентябрьский Monthly Rollup KB5123066 у 2012 R2 (6.3.9600.23398);
- 2026-Oct: тот же KB5123066 у CVE-2026-69354 помечен уже Security Update; CVE-2026-69950 - октябрьский rollup
  KB5126836 (6.3.9600.23470) и Servicing Stack Update KB5127356; CVE-2026-59116 - старый rollup KB5099444. У Server
  2012 октябрьский накопительный KB5126835 помечен Security Update.
Отчеты - синтетические (tests/windows_report.json со значениями эталонов lab/windows/baseline-server2012r2.txt).
"""

import base64
import gzip
import hashlib
import json
import re
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import delete, func, select

from app.api import collector as collector_api
from app.collector import checks
from app.collector import dist as dist_mod
from app.collector import report as report_mod
from app.collector import service as coll_service
from app.config import get_settings
from app.feeds import parse, sources, store
from app.hardening import host as hhost
from app.match import engines, msrc, service, services
from app.models import FeedState, MsrcFix
from app.sessions import utcnow
from tests.conftest import make_asset, make_client
from tests.test_collector import PANEL, _connection, _kv

HERE = Path(__file__).parent
DOCS = ("2026-Jan", "2026-Sep", "2026-Oct")
S2012R2, S2012 = "Windows Server 2012 R2", "Windows Server 2012"
S2008R2 = "Windows Server 2008 R2 for x64-based Systems Service Pack 1"
CVE_JAN, CVE_SEP, CVE_OLD, CVE_RELABEL, CVE_OCT = (
    "CVE-2026-0386", "CVE-2026-50349", "CVE-2026-59116", "CVE-2026-69354", "CVE-2026-69950")
ALL_2012R2 = {CVE_JAN, CVE_SEP, CVE_OLD, CVE_RELABEL, CVE_OCT}
# эталон 2012 R2 без обновлений (lab/windows/baseline-server2012r2.txt)
RTM_KBS = ("KB2919355", "KB2919442", "KB2937592", "KB2938439", "KB2938772", "KB2939471", "KB2949621")


def fragment(doc: str) -> dict:
    name = f"msrc_{doc.replace('-', '_').lower()}_legacy_fragment.json"
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def rows(*docs: str) -> list[dict]:
    out = []
    for d in docs or DOCS:
        _id, r = parse.parse_msrc(fragment(d))
        out += r
    return out


def fixes(product: str, *docs: str) -> list[msrc.Fix]:
    # строка из нескольких документов принадлежит самому новому, как в store.upsert_msrc
    newest: dict = {}
    for r in rows(*docs):
        if r["product"] == msrc.norm(product):
            newest[(r["cve"], r["kb"])] = r
    return [msrc.Fix(r["cve"], r["kb"], r["fixed_build"], r["hotpatch"], r["cvss"], r["severity"], r["title"],
                     r["kind"], r["month"]) for r in newest.values()]


def host(build=9600, kernel="6.3.9600.17031", itype="Server", arch="amd64", kbs=RTM_KBS, reboot=False,
         installed: dict | None = None, collected="", uptime=0):
    rep = {"host": {"arch": arch, "reboot_required": reboot, "uptime_s": uptime},
           "windows": {"build": build, "ubr": 0, "version": "6.3", "kernel_build": kernel, "installation_type": itype,
                       "hotfixes": [{"id": k, "installed_on": (installed or {}).get(k, "")} for k in kbs]}}
    if collected:
        rep["collected_at"] = collected
    return msrc.host_of(rep)


def win_report(**over) -> dict:
    rep = json.loads((HERE / "windows_report.json").read_text(encoding="utf-8"))
    rep["collected_at"] = utcnow().isoformat()
    rep["host"]["os"].update(pretty_name="Windows Server 2012 R2 Standard Evaluation", version_id="6.3.9600",
                             version_codename="")
    rep["host"]["kernel"]["release"] = "6.3.9600.17031"
    rep["windows"].update(edition_id="ServerStandardEval",
                          product_name_raw="Windows Server 2012 R2 Standard Evaluation",
                          installation_type="Server", display_version="", version="6.3", build=9600, ubr=0,
                          kernel_build="6.3.9600.17031", last_update_at="2014-03-21T19:11:34Z", features=[],
                          hotfixes=[{"id": k, "installed_on": "2014-03-21"} for k in RTM_KBS])
    rep["windows"]["security"].update(
        smb1_enabled="true", rdp_enabled="true", rdp_nla="false", defender_realtime="unknown",
        defender_signature_age_days="unknown", tls10_server="true", tls11_server="true", uac_enabled="false",
        lsa_ppl="false", credential_guard="unknown", auto_update="false", winrm_listener="true")
    for k, v in over.items():
        rep["windows"][k] = v
    return rep


def gz(doc) -> bytes:
    return gzip.compress(json.dumps(doc).encode())


# ---------------------------------------------------------------- разбор MSRC
def test_parse_legacy_fragments():
    by = {(r["cve"], r["product"], r["kb"]): r for r in rows()}
    s08 = msrc.norm(S2008R2)
    mr, so = by[(CVE_JAN, s08, "KB5073695")], by[(CVE_JAN, s08, "KB5073699")]
    assert mr["kind"] == "rollup" and so["kind"] == "security_only"
    assert mr["fixed_build"] == so["fixed_build"] == "6.1.7601.28117" and not mr["hotpatch"]
    assert (CVE_JAN, s08 + " (server core installation)", "KB5073695") in by
    # Server 2008 SP2: агента для него нет - строк нет
    assert not any("2008 for" in p for _c, p, _k in by)
    r2 = msrc.norm(S2012R2)
    assert by[(CVE_SEP, r2, "KB5123066")]["kind"] == "rollup"
    assert by[(CVE_RELABEL, r2, "KB5123066")]["kind"] == "security_update"
    assert by[(CVE_OCT, r2, "KB5127356")]["kind"] == "ssu"
    assert by[(CVE_OCT, msrc.norm(S2012), "KB5126835")]["kind"] == "security_update"
    for name in (S2008R2, S2012, S2012R2, S2012R2 + msrc.CORE_SUFFIX, S2008R2 + msrc.CORE_SUFFIX):
        assert msrc.keep_product(name), name
    for name in ("Windows Server 2008 for x64-based Systems Service Pack 2", "Windows 7 for x64-based Systems "
                 "Service Pack 1", "Windows 8.1 for x64-based systems"):
        assert not msrc.keep_product(name), name
    assert [msrc.kind_of(s) for s in ("Monthly Rollup", "Security Only", "Servicing Stack Update", "IE Cumulative",
                                      "Security Update", "Security Hotpatch Update", "")] == [
        "rollup", "security_only", "ssu", "ie", "security_update", "hotpatch", ""]


# ---------------------------------------------------------------- продукт
def test_legacy_host_products():
    h, _ = host()
    assert h.product == S2012R2 and h.legacy and h.kernel == h.build == "6.3.9600.17031"
    assert h.key == "windows:windows-server-2012-r2"
    assert host(9200, "6.2.9200.16384")[0].product == S2012
    assert host(7601, "6.1.7601.17514")[0].product == S2008R2
    assert host(7601, "", "Server Core")[0].product == S2008R2 + msrc.CORE_SUFFIX
    # версия ядра чужой ветки или мусор - не берется, сборка без ревизии
    for bad in ("6.1.7601.17514", "10.0.20348.1", "x", ""):
        h, _ = host(kernel=bad)
        assert h.kernel == "" and h.build == "6.3.9600.0", bad
    # Server 2008 SP2, клиентские 7 / 8.1, x86, неизвестная сборка 6.x - не сопоставляются
    for args in ({"build": 6003}, {"build": 7601, "itype": "Client"}, {"itype": "Client"}, {"arch": "386"},
                 {"build": 9601}, {"itype": ""}):
        h, why = host(**args)
        assert h is None and why, args


# ---------------------------------------------------------------- решение по KB
def _open(h, fx) -> set[str]:
    return {m.vuln_id for m in msrc.decide(h, fx).matches}


def test_legacy_rtm_and_rollups():
    fx = fixes(S2012R2)
    h, _ = host()
    res = msrc.decide(h, fx)
    assert {m.vuln_id for m in res.matches} == ALL_2012R2 and not res.review
    oct_ = next(m for m in res.matches if m.vuln_id == CVE_OCT)
    # SSU не исправление: рекомендуется rollup
    assert oct_.fix == "6.3.9600.23470 (KB5126836)" and res.kbs[(h.key, CVE_OCT)] == "KB5126836"
    assert oct_.version == "6.3.9600.17031" and oct_.pkg_key == "windows:windows-server-2012-r2"
    # сентябрьский rollup: закрывает все, что не новее его сборки, и CVE, где он помечен Security Update
    assert _open(host(kbs=(*RTM_KBS, "KB5123066"))[0], fx) == {CVE_OCT}
    # октябрьский - все
    assert _open(host(kbs=("KB5126836",))[0], fx) == set()
    # только Servicing Stack Update - ничего не закрывает
    assert _open(host(kbs=("KB5127356",))[0], fx) == ALL_2012R2
    # до перезагрузки установленный rollup не работает: дня установки или загрузки нет - не в счет ни один KB
    assert _open(host(kbs=("KB5126836",), reboot=True)[0], fx) == ALL_2012R2


def test_legacy_pending_reboot_keeps_earlier_updates():
    """Сервер ждет окна перезагрузки: KB, поставленные до последней загрузки, работают - не все CVE окна сразу."""
    fx = fixes(S2012R2)
    # загрузка 2026-11-02 (collected_at - uptime_s); сентябрьский rollup стоит с октября, октябрьский - после загрузки
    at, up = "2026-12-01T10:00:00+00:00", 29 * 86400 + 3600
    kw = dict(reboot=True, collected=at, uptime=up, kbs=("KB5123066", "KB5126836"))
    h, _ = host(**kw, installed={"KB5123066": "2026-10-01", "KB5126836": "2026-11-20"})
    assert h.boot_day == date(2026, 11, 2) and msrc.working_kbs(h) == {"KB5123066"}
    assert _open(h, fx) == {CVE_OCT}
    # поставлен в день загрузки - мог встать и после нее: не в счет
    h, _ = host(**kw, installed={"KB5123066": "2026-11-02", "KB5126836": "2026-11-20"})
    assert _open(h, fx) == ALL_2012R2
    # без перезагрузки в счет все
    assert _open(host(kbs=("KB5123066", "KB5126836"))[0], fx) == set()
    # отпечаток входа сопоставления меняется с загрузкой: тот же список KB, но после перезагрузки KB5126836 в счет
    rep = win_report(hotfixes=[{"id": "KB5123066", "installed_on": "2026-10-01"},
                               {"id": "KB5126836", "installed_on": "2026-11-20"}])
    rep["host"]["reboot_required"], rep["collected_at"], rep["host"]["uptime_s"] = True, at, up
    before = service._windows_digest(rep)
    rep["host"]["uptime_s"] = 3600
    assert service._windows_digest(rep) != before


def test_boot_day_uses_clamped_snapshot_time():
    """Регрессия: день загрузки считался от report.collected_at как прислал агент; панель при приеме прижимает время
    снимка (не из будущего), а boot_day - нет: часы сервера на год вперед - загрузка «в будущем», и KB, поставленные
    до настоящей загрузки, при ожидании перезагрузки переставали работать (или наоборот)."""
    rep = {"collected_at": "2027-12-01T10:00:00+00:00", "host": {"uptime_s": 29 * 86400 + 3600}}
    assert msrc.boot_day(rep) == date(2027, 11, 2)
    clamped = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    assert msrc.boot_day(rep, clamped) == date(2026, 11, 2)
    # снимок без времени от агента: время снимка все равно есть
    assert msrc.boot_day({"host": {"uptime_s": 86400}}, clamped) == date(2026, 11, 30)
    # и отпечаток входа сопоставления, и сам сервер (host_of) - по тому же времени
    rep = win_report(hotfixes=[{"id": "KB5123066", "installed_on": "2026-10-01"},
                               {"id": "KB5126836", "installed_on": "2026-11-20"}])
    rep["host"]["reboot_required"], rep["collected_at"] = True, "2027-12-01T10:00:00+00:00"
    rep["host"]["uptime_s"] = 29 * 86400 + 3600
    host_, _ = msrc.host_of(rep, clamped)
    assert host_.boot_day == date(2026, 11, 2) and msrc.working_kbs(host_) == {"KB5123066"}
    assert service._windows_digest(rep, clamped) != service._windows_digest(rep)


def test_legacy_kernel_only_is_review():
    fx = fixes(S2012R2)
    # ядро октября, а KB в списке нет: находки остаются, но на разборе
    h, _ = host(kernel="6.3.9600.23470", kbs=())
    res = msrc.decide(h, fx)
    assert {m.vuln_id for m in res.matches} == ALL_2012R2
    assert set(res.review) == {(h.key, c) for c in ALL_2012R2}
    assert "KB5126836" in res.review[(h.key, CVE_OCT)]
    # у 2012 R2 ntoskrnl.exe бывает на единицу ниже FixedBuild того же rollup: тогда это просто открытая находка
    h, _ = host(kernel="6.3.9600.23469", kbs=())
    assert (h.key, CVE_OCT) not in msrc.decide(h, fx).review


def test_legacy_relabel_needs_rollup_doc():
    # без сентябрьского документа KB5123066 не известен как накопительный: закрывает только CVE со своим KB
    fx = fixes(S2012R2, "2026-Jan", "2026-Oct")
    assert _open(host(kbs=("KB5123066",))[0], fx) == {CVE_JAN, CVE_OLD, CVE_OCT}


def test_legacy_security_only_is_not_cumulative():
    older = msrc.Fix("CVE-2099-0601", "KB5000601", "6.1.7601.27000", False, 7.5, "important", "t", "rollup")
    fx = [*fixes(S2008R2, "2026-Jan"), older]
    assert _open(host(7601, "6.1.7601.17514")[0], fx) == {CVE_JAN, "CVE-2099-0601"}
    # Security Only закрывает только свою CVE
    assert _open(host(7601, "6.1.7601.17514", kbs=("KB5073699",))[0], fx) == {"CVE-2099-0601"}
    # Monthly Rollup января - и старые тоже
    assert _open(host(7601, "6.1.7601.28117", kbs=("KB5073695",))[0], fx) == set()


def _fix(cve, kb, build, kind, month):
    return msrc.Fix(cve, kb, build, False, 7.5, "important", "t", kind, date(2026, month, 1))


def test_legacy_reissued_cve_needs_newest_kb():
    """CVE переиздана с новым KB: старый KB из раннего документа ее не закрывает (регрессия ревью)."""
    cve = "CVE-2099-1000"
    base = [_fix("CVE-2099-0001", "KB1000001", "6.3.9600.23000", "rollup", 3),
            _fix("CVE-2099-0002", "KB1000002", "6.3.9600.23100", "rollup", 4)]
    # rollup марта, переиздана в апреле с rollup апреля: на сервере только мартовский - открыта
    fx = [*base, _fix(cve, "KB1000001", "6.3.9600.23000", "rollup", 3),
          _fix(cve, "KB1000002", "6.3.9600.23100", "rollup", 4)]
    assert cve in _open(host(kbs=("KB1000001",))[0], fx)
    assert cve not in _open(host(kbs=("KB1000002",))[0], fx)
    # Security Only марта и апреля: стоит только мартовский - открыта
    fx = [*base, _fix(cve, "KB2000001", "6.3.9600.23000", "security_only", 3),
          _fix(cve, "KB2000002", "6.3.9600.23100", "security_only", 4)]
    assert cve in _open(host(kbs=("KB2000001",))[0], fx)
    assert cve not in _open(host(kbs=("KB2000002",))[0], fx)
    # после rollup вышел более новый отдельный Security Update: rollup'а (и даже более нового) мало
    fx = [*base, _fix(cve, "KB1000001", "6.3.9600.23000", "rollup", 3),
          _fix(cve, "KB3000002", "6.3.9600.23050", "security_update", 4)]
    assert cve in _open(host(kbs=("KB1000001",))[0], fx)
    assert cve in _open(host(kbs=("KB1000002",))[0], fx)
    assert cve not in _open(host(kbs=("KB3000002",))[0], fx)


def test_legacy_rollup_builds_min_and_max():
    """У строк одного rollup бывает разный FixedBuild: установленный - по наименьшему, нужный - по наибольшему."""
    cve = "CVE-2099-2000"
    fx = [_fix("CVE-2099-0001", "KB1000001", "6.3.9600.23000", "rollup", 3),
          _fix("CVE-2099-0003", "KB1000001", "6.3.9600.23005", "security_update", 3),
          _fix(cve, "KB1000002", "6.3.9600.23006", "rollup", 4),
          _fix("CVE-2099-0004", "KB1000002", "6.3.9600.23010", "rollup", 4)]
    # мартовский rollup дает 23000 (не 23005), апрельское исправление требует 23010 (не 23006)
    assert _open(host(kbs=("KB1000001",))[0], fx) == {cve, "CVE-2099-0004"}
    # апрельский: его 23006 не ниже мартовских 23005 - закрыто и старое; его собственные CVE - потому что стоит он сам,
    # хоть его наименьшая сборка ниже наибольшей
    assert _open(host(kbs=("KB1000002",))[0], fx) == set()


def test_legacy_server2012_security_update_label():
    fx = fixes(S2012)
    h, _ = host(9200, "6.2.9200.16384")
    assert _open(h, fx) == ALL_2012R2
    # KB5126835 в этих документах ни разу не помечен Monthly Rollup: закрывает только свои CVE (безопасная сторона)
    assert _open(host(9200, "6.2.9200.26434", kbs=("KB5126835",))[0], fx) == {CVE_JAN, CVE_SEP, CVE_OLD,
                                                                              CVE_RELABEL}
    # если бы был помечен - закрывал бы все, что не новее
    marked = [*fx, msrc.Fix("CVE-2099-0602", "KB5126835", "6.2.9200.26434", False, None, "low", "t", "rollup")]
    assert _open(host(9200, "6.2.9200.26434", kbs=("KB5126835",))[0], marked) == set()


def test_legacy_texts():
    text = msrc.remediation(S2012R2, "6.3.9600.23470 (KB5126836)", "KB5126836")
    assert "KB5126836" in text and "Monthly Rollup" in text and "ESU" in text
    assert "cumulative update" in msrc.remediation("Windows Server 2022", "10.0.20348.5870 (KB5131090)", "KB5131090")


async def test_legacy_product_gap(factory):
    async with factory() as db:
        for doc in DOCS:
            doc_id, r = parse.parse_msrc(fragment(doc))
            await store.upsert_msrc(db, doc_id, r)
        assert await msrc.product_gap(db, S2012R2) == ""
        # 2008 R2 есть только в январе; в трех свежих документах его нет, но последний месяц загружен
        newer = [{**r, "cve": f"CVE-2099-{m:04d}", "doc": doc, "month": date(2026, m, 1)}
                 for doc, m in (("2026-Nov", 11), ("2026-Dec", 12)) for r in rows("2026-Oct")]
        for doc in ("2026-Nov", "2026-Dec"):
            await store.upsert_msrc(db, doc, [r for r in newer if r["doc"] == doc])
        assert await msrc.product_gap(db, S2008R2) == ""
        assert await msrc.product_gap(db, S2008R2 + msrc.CORE_SUFFIX) == ""
        # январь вышел из общего окна, но он в замороженном окне 2008 R2: строки остаются, сопоставление по ним
        await store.prune_msrc(db, ["2026-Sep", "2026-Oct", "2026-Nov", "2026-Dec"])
        assert await msrc.product_gap(db, S2008R2) == ""
        assert await db.scalar(select(func.count()).select_from(MsrcFix).where(MsrcFix.doc == "2026-Jan")) > 0
        # строк продукта нет совсем: до перекачки с новой версией разбора - «данные не загружены»
        await db.execute(delete(MsrcFix).where(MsrcFix.product.like("windows server 2008 r2%")))
        gap = await msrc.product_gap(db, S2008R2)
        assert gap.startswith(f"MSRC data for {S2008R2} is not loaded yet"), gap
        # окно загружено этой версией разбора, а исправлений нет: не «чисто» и не «ждем данных», а ОС вне поддержки
        db.add(FeedState(name="msrc", cursor=json.dumps({"parser": msrc.PARSER, "docs": {}})))
        await db.flush()
        gap = await msrc.product_gap(db, S2008R2)
        assert gap.startswith(f"{S2008R2} is out of support") and "2026-01" in gap and "end-of-life" in gap
        # документа последнего месяца нет, но строки продукта в окне есть: сопоставление по ним, без ожидания
        older = [{**r, "doc": "2025-Dec", "month": date(2025, 12, 1)} for r in rows("2026-Jan")]
        await store.upsert_msrc(db, "2025-Dec", older)
        assert await msrc.product_gap(db, S2008R2) == ""
        # продукт с поддержкой, которого нет в свежих документах, по-прежнему ждет данных
        assert (await msrc.product_gap(db, "Windows Server 2022")).startswith("no MSRC data for product")
        await db.commit()


# ---------------------------------------------------------------- отчет, проверки, EOL
def test_legacy_report_fields():
    rep, _s, _i = report_mod.parse(gz(win_report()))
    assert rep.windows.version == "6.3" and rep.windows.kernel_build == "6.3.9600.17031"
    rep, _s, _i = report_mod.parse(gz(win_report(version="7.9", kernel_build="6.3.9600.x; rm")))
    assert rep.windows.version == "" and rep.windows.kernel_build == ""
    # старый агент без полей - по-прежнему
    old = win_report()
    del old["windows"]["version"], old["windows"]["kernel_build"]
    rep, _s, _i = report_mod.parse(gz(old))
    assert rep.windows.version == rep.windows.kernel_build == ""
    # отпечаток сопоставления: версия ядра есть только у 6.x
    digest = service._windows_digest(win_report())
    assert digest[0][-1] == "6.3.9600.17031"
    new10 = win_report(version="10.0", build=20348, ubr=587, kernel_build="")
    assert len(service._windows_digest(new10)[0]) == 7


def test_legacy_checks_and_eol():
    r, _s, _i = report_mod.parse(gz(win_report()))
    res = {x["id"]: x for x in hhost.evaluate(hhost.HostContext(report=r, today=date(2026, 12, 12)))}
    assert res["win.defender_realtime"]["status"] == res["win.defender_signatures"]["status"] == "na"
    assert res["win.credential_guard"]["status"] == "na" and res["win.lsa_ppl"]["status"] == "fail"
    assert res["win.tls_legacy"]["status"] == res["win.smb1"]["status"] == res["win.auto_update"]["status"] == "fail"
    assert "6.3.9600.17031" in res["win.reboot"]["evidence"]
    # 2008 R2: RunAsPPL еще нет
    r08, _s, _i = report_mod.parse(gz(win_report(build=7601, version="6.1", kernel_build="6.1.7601.17514")))
    st = {x["id"]: x["status"] for x in hhost.evaluate(hhost.HostContext(report=r08, today=date(2026, 12, 12)))}
    assert st["win.lsa_ppl"] == st["win.credential_guard"] == "na"
    # выпуск endoflife.date по сборке
    assert checks.eol_version(r) == "2012-r2" and checks.eol_version(r08) == "2008-r2-sp1"
    assert checks.eol_product("windows", r) == "windows-server"


def test_legacy_dist_artifact():
    L = dist_mod.WINDOWS_LEGACY
    assert dist_mod.artifact_name("amd64-legacy", L) == "kaskan-agent-windows-amd64-legacy.exe.gz"
    assert dist_mod.MANIFEST_FILES[L] == ("manifest-windows-legacy.txt", "manifest-windows-legacy.sig")
    text = dist_mod.build_manifest("0.12.0", "2026-12-12T10:00:00Z", {"amd64-legacy": b"MZ old"}, platform=L).decode()
    assert "\nwindows-amd64-legacy " in text and "\nwindows-amd64 " not in text
    _v, _r, _m, arts = dist_mod.parse_manifest_full(text, L)
    assert set(arts) == {"amd64-legacy"}
    # свой манифест: ни install.ps1 (manifest-windows.txt), ни агенты Linux строку legacy не видят и не принимают
    for platform in (dist_mod.WINDOWS, dist_mod.LINUX):
        with pytest.raises(dist_mod.DistError):
            dist_mod.parse_manifest_full(text, platform)
    win = dist_mod.build_manifest("0.12.0", "2026-12-12T10:00:00Z", {"amd64": b"MZ new"}, platform=dist_mod.WINDOWS)
    with pytest.raises(dist_mod.DistError):
        dist_mod.parse_manifest_full(win.decode(), L)
    for arch, platform in (("amd64-legacy", dist_mod.WINDOWS), ("amd64", L), ("amd64-legacy", dist_mod.LINUX)):
        with pytest.raises(dist_mod.DistError):
            dist_mod.artifact_name(arch, platform)
        with pytest.raises(dist_mod.DistError):
            dist_mod.build_manifest("0.12.0", "2026-12-12T10:00:00Z", {arch: b"MZ"}, platform=platform)


def test_installer_sends_legacy_to_exe():
    text = (Path(dist_mod.__file__).parent / "install.ps1").read_text(encoding="utf-8")
    assert "$Arch = 'amd64'" in text and "amd64-legacy" not in text and '"os_version":"10.0.' in text
    # 2008 R2 SP1 - 2012 R2: exe с панели, сверка с -LegacySha256, токен через KASKAN_TOKEN, не в аргументах
    assert "@(7601, 9200, 9600) -contains $build) { return 'legacy' }" in text
    assert "'/api/collector/kaskan-agent-legacy.exe'" in text and "$got -ne $want" in text
    assert "& $exe install --panel $Ctx.Panel 2>&1" in text and "$env:KASKAN_TOKEN = $Ctx.Token" in text


def test_installer_parses_in_powershell2():
    """Весь install.ps1 разбирается до выполнения, а на Server 2008 R2 - PowerShell 2.0: синтаксис и вызовы
    PowerShell 3+ / .NET 4 допустимы только в ветке 2016+ после Initialize-Modern (живая проверка разбора - на
    ВМ 2008 R2, здесь - страховка от возврата известных конструкций)."""
    text = (Path(dist_mod.__file__).parent / "install.ps1").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for bad in (r"-shl\b", r"-shr\b", r"\s-in\s", r"-notin\b", r"::new\(", r"\[ordered\]", r"\.ForEach\(",
                r"\.Where\(", r"Invoke-RestMethod", r"Invoke-WebRequest", r"ConvertFrom-Json", r"\$PSItem",
                r"\$PSScriptRoot", r"Is64BitOperatingSystem", r"Is64BitProcess"):
        assert not re.search(bad, code), bad
    # .NET 4: System.Numerics и SecurityProtocolType.Tls12 - только внутри Initialize-Modern
    modern = text[text.index("function Initialize-Modern"):text.index("# текст самого установщика")]
    rest = text.replace(modern, "")
    assert "System.Numerics" in modern and "Add-Type" not in rest and "[Net.SecurityProtocolType]::Tls12" not in rest
    # токен из команды панели убирается из сессии до любых проверок, история чистится в finally
    assert text.index("Remove-Item Env:\\KASKAN_TOKEN") < text.index("function Get-WinKind")
    # история чистится и от токена из -Token, набранного руками (раньше - только от KASKAN_TOKEN)
    assert "} finally {\n    Clear-TokenHistory @($Ctx.EnvToken, $Token)" in text


def test_windows_install_command():
    sha = "a" * 64
    cmd = coll_service.windows_install_command("https://panel.example.invalid/", "kse_tok-EN_1", sha)
    assert cmd.startswith("$env:KASKAN_TOKEN='kse_tok-EN_1'; ")
    assert "-bor 3072; " in cmd and "(New-Object Net.WebClient).DownloadString(" in cmd
    assert "'https://panel.example.invalid/api/collector/install.ps1').TrimStart([char]0xFEFF)" in cmd
    assert f"-Panel 'https://panel.example.invalid' -LegacySha256 '{sha}'; $env:KASKAN_TOKEN=$null" in cmd
    # PowerShell 2.0: без Invoke-RestMethod и -UseBasicParsing
    assert "Invoke-RestMethod" not in cmd and "UseBasicParsing" not in cmd
    assert "-LegacySha256" not in coll_service.windows_install_command("https://p.example.invalid", "kse_x", "")
    assert "-LegacySha256" not in coll_service.windows_install_command("https://p.example.invalid", "kse_x", "zz")
    for panel, token in (("https://p.example.invalid/'x", "kse_x"), ("https://p.example.invalid", "kse_'x"),
                         ("https://p.example.invalid", "kse_x;y")):
        with pytest.raises(ValueError):
            coll_service.windows_install_command(panel, token)


# ---------------------------------------------------------------- от отчета до находок
async def test_legacy_matcher_end_to_end(app, admin, factory, monkeypatch):
    async def no_grype(doc):
        return []

    async def no_external(*_a, **_k):
        raise AssertionError("SBOM engines must not run for Windows")

    monkeypatch.setattr(services, "run_grype", no_grype)
    monkeypatch.setattr(service, "_run_external", no_external)
    monkeypatch.setattr(engines, "db_version", lambda engine: f"{engine}-db-1")
    async with factory() as db:
        for doc in DOCS:
            doc_id, r = parse.parse_msrc(fragment(doc))
            await store.upsert_msrc(db, doc_id, r)
        await store.bump_generation(db, store.MSRC_GENERATION)
        await db.commit()

    a = await make_asset(admin, target="192.0.2.42")
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(win_report()))).status_code == 200
    assert await service.tick(factory) == 1
    found = {f["rule_id"]: f for f in (await admin.get("/api/findings?source=pkg")).json()
             if f["location"] == "windows:windows-server-2012-r2"}
    assert set(found) == ALL_2012R2
    oct_ = found[CVE_OCT]
    assert oct_["fix_version"] == "6.3.9600.23470 (KB5126836)" and oct_["engines"] == ["msrc"]
    assert not oct_["needs_review"]
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    assert up["match"]["engines"]["msrc"] == len(ALL_2012R2) and not (up["match"].get("errors") or {})
    # задача ОС снятой с поддержки Windows: обновления только по ESU, план - миграция (не «Windows Update»)
    tasks = (await admin.get(f"/api/assets/{a['id']}/tasks?lang=en")).json()
    os_task = next(t for t in tasks["fix_tasks"] if t["kind"] == "os")
    assert os_task["title"] == "Windows is out of support: updates only with ESU"
    assert "ESU" in os_task["fix"] and "migration" in os_task["fix"] and "ESU" in os_task["code"]
    group = next(t for t in tasks["tasks"] if t["kind"] == "os")
    assert group["title"].startswith("Windows is out of support: ") and "migration" in group["fix"]

    # поставили октябрьский rollup и перезагрузились: все закрыто
    after = win_report(kernel_build="6.3.9600.23470", last_update_at=(utcnow() - timedelta(days=1)).isoformat(),
                       hotfixes=[{"id": "KB5126836", "installed_on": datetime.now(UTC).date().isoformat()}])
    assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(after))).status_code == 200
    assert await service.tick(factory) == 1
    still = {f["rule_id"] for f in (await admin.get("/api/findings?source=pkg")).json()
             if f["location"].startswith("windows:")}
    assert still == set()
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?source=pkg&status=fixed")).json()}
    assert ALL_2012R2 <= fixed


# ---------------------------------------------------------------- раздача legacy-сборки
LEGACY_EXE = b"MZ synthetic legacy kaskan-agent.exe " * 50


@pytest.fixture
def legacy_dist(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    for platform, arch, data in ((dist_mod.WINDOWS, "amd64", b"MZ synthetic kaskan-agent.exe"),
                                 (dist_mod.WINDOWS_LEGACY, "amd64-legacy", LEGACY_EXE)):
        m = dist_mod.build_manifest("0.12.0", "2026-12-12T10:00:00Z", {arch: data}, platform=platform)
        mname, sname = dist_mod.MANIFEST_FILES[platform]
        (tmp_path / mname).write_bytes(m)
        (tmp_path / sname).write_text(dist_mod.sign_manifest(key, m) + "\n")
        (tmp_path / dist_mod.artifact_name(arch, platform)).write_bytes(gzip.compress(data))
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    settings = get_settings()
    monkeypatch.setattr(settings, "collector_dist", str(tmp_path))
    monkeypatch.setattr(settings, "collector_pubkey", base64.b64encode(pub).decode())
    collector_api._legacy_exe.clear()
    return tmp_path


async def test_legacy_distribution(app, client, legacy_dist):
    r = await client.get("/api/collector/manifest-windows-legacy.txt")
    assert r.status_code == 200 and "\nwindows-amd64-legacy " in r.text and "\nwindows-amd64 " not in r.text
    assert len(base64.b64decode((await client.get("/api/collector/manifest-windows-legacy.sig")).text)) == 64
    # exe без сжатия: администратор скачивает его и запускает kaskan-agent.exe install
    r = await client.get("/api/collector/kaskan-agent-legacy.exe")
    assert r.status_code == 200 and r.content == LEGACY_EXE
    assert r.headers["content-type"] == "application/octet-stream"
    assert 'filename="kaskan-agent.exe"' in r.headers["content-disposition"]
    r = await client.get("/api/collector/download/windows-amd64-legacy")
    assert r.status_code == 200 and gzip.decompress(r.content) == LEGACY_EXE
    # install.ps1 и его манифест legacy-сборку не видят
    assert "legacy" not in (await client.get("/api/collector/manifest-windows.txt")).text
    assert (await client.get("/api/collector/download/windows-amd64")).status_code == 200


async def test_connection_windows_command(app, admin, legacy_dist):
    """Одна команда для всех Windows: токен и адрес панели внутри, SHA-256 legacy-сборки - для 2008 R2 - 2012 R2."""
    a = await make_asset(admin)
    created = await _connection(admin, a["id"], "agent")
    cmd = created["windows_command"]
    sha = hashlib.sha256(LEGACY_EXE).hexdigest()
    assert cmd.startswith(f"$env:KASKAN_TOKEN='{created['token']}'; ") and created["token"].startswith("kse_")
    assert f"-Panel '{PANEL}' -LegacySha256 '{sha}'" in cmd and f"'{PANEL}/api/collector/install.ps1'" in cmd
    # у SSH и разового сбора агента Windows нет
    b = await make_asset(admin, target="192.0.2.11")
    assert (await _connection(admin, b["id"], "ssh"))["windows_command"] == ""
    # без legacy-сборки - команда без -LegacySha256, без сборки Windows - команды нет
    for name in ("manifest-windows-legacy.txt", "manifest-windows-legacy.sig"):
        (legacy_dist / name).unlink()
    c = await make_asset(admin, target="192.0.2.12")
    cmd = (await _connection(admin, c["id"], "agent"))["windows_command"]
    assert cmd and "-LegacySha256" not in cmd
    (legacy_dist / "manifest-windows.txt").unlink()
    d = await make_asset(admin, target="192.0.2.13")
    assert (await _connection(admin, d["id"], "agent"))["windows_command"] == ""


async def test_legacy_exe_must_match_manifest(app, client, legacy_dist):
    # архив не совпал с подписанным манифестом (размер или SHA-256) - exe не отдается
    (legacy_dist / "kaskan-agent-windows-amd64-legacy.exe.gz").write_bytes(gzip.compress(LEGACY_EXE[:-1] + b"X"))
    collector_api._legacy_exe.clear()
    r = await client.get("/api/collector/kaskan-agent-legacy.exe")
    assert r.status_code == 503 and r.json()["detail"]["code"] == "collector_unavailable"
    (legacy_dist / "kaskan-agent-windows-amd64-legacy.exe.gz").write_bytes(b"not gzip")
    collector_api._legacy_exe.clear()
    assert (await client.get("/api/collector/kaskan-agent-legacy.exe")).status_code == 503
    # без legacy-манифеста - 503, сборка для Windows Server 2016+ раздается как раньше
    for name in ("manifest-windows-legacy.txt", "manifest-windows-legacy.sig"):
        (legacy_dist / name).unlink()
    for url in ("/api/collector/manifest-windows-legacy.txt", "/api/collector/kaskan-agent-legacy.exe",
                "/api/collector/download/windows-amd64-legacy"):
        assert (await client.get(url)).status_code == 503, url
    assert (await client.get("/api/collector/manifest-windows.txt")).status_code == 200


# ---------------------------------------------------------------- замороженное окно снятых с поддержки
def test_frozen_ranges():
    r = msrc.frozen_ranges()
    assert r[msrc.norm(S2008R2)] == (date(2024, 2, 1), date.max)
    assert r[msrc.norm(S2012 + msrc.CORE_SUFFIX)] == (date(2024, 11, 1), date.max)
    assert msrc.frozen_keep(S2012R2, date(2025, 3, 1)) and not msrc.frozen_keep(S2012R2, date(2024, 10, 1))
    # исправления после ожидаемого последнего месяца (у 2012 R2 есть строки за ноябрь и декабрь 2026) - тоже
    assert msrc.frozen_keep(S2012R2, date(2026, 11, 1)) and msrc.frozen_keep(S2012R2, date(2026, 12, 1))
    assert not msrc.frozen_keep("Windows Server 2022", date(2025, 3, 1))


async def test_prune_keeps_rows_after_final_month(factory):
    """Регрессия: FINAL_MONTH 2012 R2 - 2026-10, а строки MSRC есть и за ноябрь и декабрь 2026. Около 2028 общее
    окно ушло дальше: эти строки должны остаться, иначе находки закрылись бы как исправленные."""
    late = []
    for doc, month in (("2026-Nov", date(2026, 11, 1)), ("2026-Dec", date(2026, 12, 1))):
        late += [{**r, "cve": f"CVE-2026-9{month.month:02d}" + r["cve"][-5:], "doc": doc, "month": month}
                 for r in rows("2026-Jan") if r["product"] == msrc.norm(S2012R2)]
    assert late
    async with factory() as db:
        for doc in ("2026-Nov", "2026-Dec"):
            await store.upsert_msrc(db, doc, [r for r in late if r["doc"] == doc])
        await store.prune_msrc(db, ["2028-Nov", "2028-Dec"])
        left = set((await db.scalars(select(MsrcFix.doc).distinct())).all())
        await db.commit()
    assert left == {"2026-Nov", "2026-Dec"}


async def test_prune_keeps_frozen_window(factory):
    """Общее окно сдвинулось: строки 2008 R2 из его замороженного окна остаются (иначе необновленный сервер каждый
    месяц терял бы часть CVE - они закрывались бы как исправленные), строки остальных продуктов - удаляются."""
    jan = rows("2026-Jan")
    old = [{**r, "cve": "CVE-2023-9" + r["cve"][-4:], "doc": "2023-Dec", "month": date(2023, 12, 1)}
           for r in jan if r["product"] == msrc.norm(S2008R2)]
    other = [{**r, "product": "windows server 2022", "doc": "2026-Jan"} for r in jan[:3]]
    async with factory() as db:
        await store.upsert_msrc(db, "2026-Jan", jan + other)
        await store.upsert_msrc(db, "2023-Dec", old)
        await store.prune_msrc(db, ["2026-Nov", "2026-Dec"])
        left = {(p, d) for p, d in (await db.execute(select(MsrcFix.product, MsrcFix.doc).distinct())).all()}
        await db.commit()
    # остаются ровно строки замороженных окон (январь 2026 - и у 2008 R2, и у 2012 / 2012 R2), Server 2022 - нет
    for r in jan + other:
        assert ((r["product"], "2026-Jan") in left) == msrc.frozen_keep(r["product"], r["month"]), r["product"]
    # до замороженного окна - удаляется
    assert all(d != "2023-Dec" for _p, d in left)


async def test_msrc_feed_fetches_frozen_documents(factory, tmp_path, monkeypatch):
    """Документы старше общего окна, но в замороженном окне 2008 R2 скачиваются один раз; из них берутся только
    строки снятых с поддержки продуктов своих месяцев."""
    calls: list[str] = []
    start = date(2026, 11, 1)
    ids = []
    for i in range(30):
        m = start.year * 12 + start.month - 1 - i
        ids.append(date(m // 12, m % 12 + 1, 1).strftime("%Y-%b"))
    listing = {"value": [{"ID": d, "DocumentTitle": f"{d} Security Updates", "InitialReleaseDate": f"{d[:4]}-01-01",
                          "CurrentReleaseDate": "2026-11-20T08:00:00Z"} for d in ids]}
    # порядок по дате выпуска - самые новые первыми
    for i, item in enumerate(listing["value"]):
        item["InitialReleaseDate"] = (datetime(2026, 11, 10, tzinfo=UTC) - timedelta(days=31 * i)).isoformat()

    async def fake_get(ctx, url, path=None):
        doc_id = url.rsplit("/", 1)[-1]
        calls.append(doc_id)
        if path is None:
            return listing
        doc = fragment("2026-Jan")
        doc["DocumentTracking"]["Identification"]["ID"]["Value"] = doc_id
        if doc_id in ids[:sources.MSRC_MONTHS]:
            doc["Vulnerability"] = []
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    monkeypatch.setattr(sources, "_msrc_get", fake_get)

    def ctx(cursor=""):
        return sources.Ctx(factory=factory, http=None, workdir=tmp_path, cursor=cursor, settings=None)

    extra = [d for d in ids[sources.MSRC_MONTHS:] if msrc.frozen_keep(S2008R2, msrc.doc_month(d))]
    assert extra  # 2024-Oct ... 2024-May: часть в замороженном окне 2008 R2 (с 2024-02)
    _total, cursor = await sources.msrc(ctx())
    assert calls == ["updates", *ids[:sources.MSRC_MONTHS], *extra]
    async with factory() as db:
        got = (await db.execute(select(MsrcFix.product, MsrcFix.month).distinct())).all()
    assert got and all(msrc.frozen_keep(p, m) for p, m in got)
    assert msrc.norm(S2008R2) in {p for p, _m in got}
    # второй раз старые документы не скачиваются, даже если Microsoft их переиздала
    for item in listing["value"]:
        item["CurrentReleaseDate"] = "2026-11-25T08:00:00Z"
    calls.clear()
    await sources.msrc(ctx(cursor))
    assert not set(calls) & set(extra)


# ---------------------------------------------------------------- legacy-агент и настоящий API
async def test_legacy_agent_enroll_poll_report(app, admin):
    """Регрессия: legacy-агент шлет arch windows-amd64-legacy (20 символов) - опрос отвечал 422, сбора не было."""
    a = await make_asset(admin, target="192.0.2.43")
    created = await _connection(admin, a["id"], "agent")
    async with make_client(app) as c:
        r = await c.post("/api/collector/enroll", headers={"authorization": f"Bearer {created['token']}"},
                         json={"mode": "agent", "hostname": "WIN2008R2", "os_id": "windows",
                               "os_version": "6.1.7601", "arch": "amd64-legacy", "host_keys": []})
        assert r.status_code == 200, r.text
        hdr = {"authorization": f"Bearer {_kv(r.text)['agent_token']}"}
        r = await c.post("/api/collector/agent/poll", headers=hdr,
                         json={"version": "0.11.0", "hostname": "WIN2008R2", "arch": "windows-amd64-legacy",
                               "build": "0" * 64, "released": "2026-12-12T10:00:00Z", "max_images": 0})
        assert r.status_code == 200, r.text
        assert r.json()["collect"] is True
        # arch сохраняется (был пустым: панель принимала только amd64 и arm64, столбец - 8 символов)
        conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
        assert conn["arch"] == "windows-amd64-legacy"
        rep = win_report(build=7601, version="6.1", kernel_build="6.1.7601.17514")
        rep["host"]["os"]["version_id"], rep["host"]["kernel"]["release"] = "6.1.7601", "6.1.7601.17514"
        r = await c.post("/api/collector/report", content=gz(rep), headers=hdr)
        assert r.status_code == 200, r.text
        r = await c.post("/api/collector/agent/poll", headers=hdr, json={"arch": "windows-amd64-legacy"})
        assert r.status_code == 200 and r.json()["collect"] is False
        # предел поля - с запасом, но не без него
        r = await c.post("/api/collector/agent/poll", headers=hdr, json={"arch": "x" * 33})
        assert r.status_code == 422

