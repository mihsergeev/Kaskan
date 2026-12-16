"""Продукты Microsoft поверх Windows по данным MSRC: Exchange Server, SQL Server, .NET (Core/5+) и ASP.NET Core.

Агент Windows присылает windows.products (collector/winparse.go MSProduct): вид, сборку и откуда она взята.
Исправления - те же месячные документы MSRC, что у ОС (таблица msrc_fixes, app/match/msrc.py): у каждой CVE для
продукта MSRC есть FixedBuild и KB. Продукт сервера сопоставляется, только если его ветку обновлений можно
однозначно найти в данных MSRC; иначе находок нет, а в ожидании сопоставления (ключ NOTES) - пояснение, и прошлые
находки этого продукта не закрываются (место в unchecked).

Exchange Server 2016, 2019 и Subscription Edition. Сборка - версия файла Bin\\ExSetup.exe: раздел реестра Setup знает
только накопительное обновление (CU), обновления безопасности (SU) его не меняют. Продукт MSRC - на каждый CU
(«Exchange Server 2019 Cumulative Update 15», «Subscription Edition CU1»), SU накопительны внутри CU. Ветка - первые
три части сборки (15.2.1748 = 2019 CU15). CVE открыта, если сборка ниже всех исправлений своей ветки. CU, которого
нет в окне MSRC (старый, без SU), не сопоставляется: «не проверено». Exchange 2016 и 2019 сняты с поддержки
14.10.2025, программа ESU закончилась в октябре 2026 (последние SU - 13.10.2026): о сроке говорит находка
host.ms_product_eol, а новых CVE для них MSRC не публикует.

SQL Server 2016 - 2025 (по экземплярам, версия - PatchLevel). У каждого выпуска две ветки: GDR (только исправления
безопасности, сборки 16.0.1xxx у 2022) и CU (16.0.4xxx). Ветка сервера - по тысячам третьей части: выше полосы
известных сборок GDR - CU. GDR линейна: CVE закрыта любым исправлением GDR не выше сборки. CU: продукт MSRC - на
номер CU («(CU28)», «(CU 31)», «CU10» - написание гуляет). CU сервера - первый CU, чья наибольшая известная сборка не
ниже сборки сервера (сборки CU не пересекаются, CU без SU - между сборками соседних CU). Есть исправление для CU
сервера - решает оно; нет - закрыто, если есть исправление более старого CU не выше сборки (CU, вышедший после
исправления, его содержит: Microsoft выпускает SU только для текущего CU). Пример: CU28 до своего SU (16.0.4325)
выше SU CU27 (16.0.4315.2), но у CVE есть исправление CU28 (16.0.4335.5) - открыта.

.NET 6+ и ASP.NET Core: общие среды из dotnet\\shared (версия 8.0.11) и SDK (8.0.404). Приложения переходят на
последний установленный патч своей версии (roll forward), поэтому сравнивается наибольший патч каждой x.y.
FixedBuild у MSRC бывает списком («9.0.319, 9.0.122»): патч < 100 - среда выполнения, иначе - SDK своей полосы
(8.0.4xx). Самодостаточные приложения (своя копия среды) агент не видит.

Не сопоставляются (только список на панели): .NET Framework - у MSRC FixedBuild это версии файлов через «AND»/«&»
(«2.0.50727.9188 AND 3.0.30729.9171 AND 4.8.4811.0»), сборка самого Framework по реестру им не соответствует, а
исправления - отдельные накопительные KB .NET (не LCU Windows), которые агент видит не всегда (staged-пакеты CBS);
Office и Microsoft 365 Apps - у Microsoft 365 Apps вместо сборки ссылка на заметки о выпуске, у MSI-версий
исправления по компонентам (свой KB на каждую DLL).
"""

import re
from dataclasses import dataclass, field
from datetime import date

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.match.osv_engine import Match
from app.models import MsrcFix

ENGINE = "msrc"
TYPE = "ms-product"
PREFIX = "msapp"
PLACE = f"{PREFIX}:"
# ключ ожидания и ошибок сопоставления (service.WINDOWS_PLACES): пояснение по несопоставленным продуктам
NOTES = "msapps"
# версия разбора MSRC, с которой в msrc_fixes есть продукты (app/match/msrc.py PARSER)
SINCE_PARSER = 4
SEVERITY = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}

# продукты MSRC, которые хранит источник msrc (названия в нижнем регистре)
_EXCHANGE = re.compile(r"^microsoft exchange server (?:(2016|2019) cumulative update (\d+)"
                       r"|subscription edition (rtm|cu\d+))$")
_SQL = re.compile(r"^microsoft sql server (20\d\d) for x64-based systems (.+)$")
_DOTNET = re.compile(r"^\.net (\d{1,2}\.\d) (?:runtime )?installed on windows$")
_ASPNET = re.compile(r"^asp\.net core (\d{1,2}\.\d)$")
SQL_YEARS = {13: "2016", 14: "2017", 15: "2019", 16: "2022", 17: "2025"}
_BUILD = re.compile(r"^\d{1,5}(?:\.\d{1,6}){1,3}$")
_DOTNET_VER = re.compile(r"^\d{1,2}\.\d{1,2}\.\d{1,4}$")


def keep_product(name: str) -> bool:
    n = _norm(name)
    return bool(_EXCHANGE.match(n) or _SQL.match(n) or _DOTNET.match(n) or _ASPNET.match(n))


def fixed_builds(product: str, raw: str) -> list[str]:
    """FixedBuild строки MSRC -> сборки для сравнения: Exchange и SQL - одна сборка из 4 частей («15.02.1748.055»),
    .NET - список версий x.y.z («9.0.319, 9.0.122»), превью и RC отбрасываются. Не разобрать - []."""
    n = _norm(product)
    parts = [p.strip() for p in re.split(r"[,;]| and ", str(raw or "").strip().lower()) if p.strip()]
    if _DOTNET.match(n) or _ASPNET.match(n):
        return [p for p in parts if _DOTNET_VER.match(p)]
    return [p for p in parts[:1] if re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,6}\.\d{1,7}", p)]


def _norm(name: str) -> str:
    return " ".join(str(name or "").split()).lower()


def key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


# ---------------------------------------------------------------- что прислал агент
@dataclass
class Item:
    """Продукт сервера для сопоставления: место находки, название для показа, сборка."""

    kind: str  # exchange | sqlserver | dotnet | aspnetcore | dotnet-sdk
    place: str  # msapp:exchange, msapp:sqlserver-sqlexpress, msapp:dotnet-8.0-x64 ...
    label: str
    version: str
    note: str = ""  # не сопоставлен: почему (для ожидания NOTES)


@dataclass
class Collected:
    items: list[Item]
    # места продуктов, которые не проверены (не собраны, не сопоставлены): их находки не закрываются
    unchecked: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # агент продуктов не собирает (старый): не проверено ничего
    absent: bool = False


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9.]+", "-", s.lower()).strip("-")


def products(report: dict) -> list[dict]:
    win = report.get("windows") if isinstance(report.get("windows"), dict) else {}
    got = win.get("products")
    return [p for p in got if isinstance(p, dict)] if isinstance(got, list) else []


def collect(report: dict) -> Collected:
    """Продукты отчета для сопоставления. .NET - наибольший патч каждой x.y (и полосы SDK) на разрядность."""
    win = report.get("windows") if isinstance(report.get("windows"), dict) else {}
    if not isinstance(win.get("products"), list):
        # агент до сбора продуктов: проверять нечего, но и закрывать нечего - без пояснения в ожидании (о версии
        # агента говорит карточка сервера), иначе оно висело бы у каждого Windows до обновления агента
        return Collected([], [PLACE], [], absent=True)
    out = Collected([])
    best: dict[str, Item] = {}
    for p in products(report):
        kind, ver, err = str(p.get("kind") or ""), str(p.get("version") or ""), str(p.get("error") or "")
        arch = str(p.get("arch") or "x64")
        if kind == "exchange":
            it = Item(kind, f"{PLACE}exchange", "Exchange Server", ver)
        elif kind == "sqlserver":
            inst = str(p.get("instance") or p.get("name") or "")
            it = Item(kind, f"{PLACE}sqlserver-{_slug(inst) or 'unknown'}"[:300], f"SQL Server ({inst})", ver)
            if arch == "x86":
                it.note = f"{it.label}: 32-bit instances are not in MSRC data"
        elif kind in ("dotnet", "aspnetcore") and _DOTNET_VER.match(ver):
            xy = ".".join(ver.split(".")[:2])
            name = ".NET" if kind == "dotnet" else "ASP.NET Core"
            it = Item(kind, f"{PLACE}{kind}-{xy}-{arch}", f"{name} {xy} runtime ({arch})", ver)
        elif kind == "dotnet-sdk" and _DOTNET_VER.match(ver):
            x, y, z = ver.split(".")
            band = f"{x}.{y}.{int(z) // 100}xx"
            it = Item(kind, f"{PLACE}dotnet-sdk-{band}-{arch}", f".NET SDK {band} ({arch})", ver)
        else:
            continue  # .NET Framework, Office, Windows Desktop: только список (описание модуля)
        if err or not _BUILD.match(ver):
            it.note = f"{it.label}: version is not collected ({err or 'no version'})"
        if it.kind in ("dotnet", "aspnetcore", "dotnet-sdk"):
            cur = best.get(it.place)
            if cur is None or key(it.version) > key(cur.version):
                best[it.place] = it
            continue
        _add(out, it)
    for it in best.values():
        _add(out, it)
    return out


def _add(out: Collected, it: Item) -> None:
    if it.note:
        out.unchecked.append(it.place)
        out.notes.append(it.note)
    else:
        out.items.append(it)


# ---------------------------------------------------------------- сопоставление
@dataclass
class Fix:
    cve: str
    product: str  # название MSRC в нижнем регистре
    kb: str
    builds: list[str]
    cvss: float | None
    severity: str
    month: date | None = None


@dataclass
class Result:
    matches: list[Match]
    kbs: dict[tuple[str, str], str]
    notes: list[str]
    unchecked: list[str]


def _match(it: Item, cve: str, fix: Fix, need: str, lst: list[Fix]) -> Match:
    cvss = max((f.cvss for f in lst if f.cvss is not None), default=None)
    return Match(engine=ENGINE, vuln_id=cve, pkg_key=it.place, name=it.label, version=it.version, type=TYPE,
                 fix=f"{need} ({fix.kb})", fix_state="fixed", severity=SEVERITY.get(fix.severity, ""), cvss=cvss,
                 advisory=fix.kb)


def _by_cve(fixes: list[Fix]) -> dict[str, list[Fix]]:
    out: dict[str, list[Fix]] = {}
    for f in fixes:
        out.setdefault(f.cve, []).append(f)
    return out


def decide_exchange(it: Item, fixes: list[Fix]) -> tuple[list[Match], dict, str]:
    """Exchange: ветка - первые три части сборки; SU накопительны внутри CU, и CVE открыта, если сборка ниже самого
    нового исправления ветки, как у Windows (msrc.decide): CVE переиздана с новым SU - старый ее уже не закрывает.
    Раньше бралось самое старое (min), и сервер на первом SU считался исправленным. Ветки нет в данных - (пусто,
    пояснение)."""
    have = key(it.version)
    branch = [f for f in fixes if _EXCHANGE.match(f.product) and any(key(b)[:3] == have[:3] for b in f.builds)]
    if not branch:
        return [], {}, (f"Exchange Server build {it.version}: its cumulative update is not in the MSRC data (out of "
                        "support or unknown), not checked")
    product = branch[0].product
    it.label = _exchange_label(product)
    out, kbs = [], {}
    for cve, lst in sorted(_by_cve(branch).items()):
        cand = [(key(b), b, f) for f in lst for b in f.builds if key(b)[:3] == have[:3]]
        top, need, fix = max(cand, key=lambda x: x[0])
        if have >= top:
            continue
        out.append(_match(it, cve, fix, need, lst))
        kbs[(it.place, cve)] = fix.kb
    return out, kbs, ""


def _exchange_label(product: str) -> str:
    m = _EXCHANGE.match(product)
    if m is None:
        return "Exchange Server"
    if m.group(1):
        return f"Exchange Server {m.group(1)} CU{m.group(2)}"
    return f"Exchange Server SE {m.group(3).upper()}"


def _sql_label(suffix: str) -> tuple[str, int] | None:
    """Суффикс продукта SQL MSRC -> (ветка, номер CU): «(gdr)», «(gdr) on windows», «service pack 3 (gdr)» - gdr;
    «(cu 31)», «(cu31)», «cu10» - (cu, 31); «service pack 3 azure connect feature pack» - (cu, 0)."""
    if "gdr" in suffix:
        return "gdr", 0
    if m := re.search(r"\bcu ?(\d{1,3})\b", suffix):
        return "cu", int(m.group(1))
    if "azure connect" in suffix:
        return "cu", 0
    return None


def decide_sql(it: Item, fixes: list[Fix]) -> tuple[list[Match], dict, str]:
    """SQL Server: см. описание модуля (ветки GDR и CU, CU сервера по известным сборкам)."""
    have = key(it.version)
    year = SQL_YEARS.get(have[0])
    if year is None or len(have) != 4:
        return [], {}, f"{it.label} version {it.version} is not covered by MSRC data (out of support), not checked"
    rows: list[tuple[str, int, Fix]] = []
    for f in fixes:
        m = _SQL.match(f.product)
        if m is None or m.group(1) != year or (lab := _sql_label(m.group(2))) is None:
            continue
        rows.append((*lab, f))
    gdr = [key(b) for br, _, f in rows if br == "gdr" for b in f.builds]
    if not rows or not gdr:
        return [], {}, f"{it.label}: no MSRC data for SQL Server {year}, not checked"
    it.label = f"SQL Server {year} ({it.label.removeprefix('SQL Server (').removesuffix(')')})"
    band = max(gdr)[2] // 1000
    branch = "cu" if have[2] >= (band + 1) * 1000 else "gdr"
    rows = [r for r in rows if r[0] == branch]
    # CU сервера: первый CU, чья наибольшая известная сборка не ниже сборки сервера
    hi: dict[int, tuple[int, ...]] = {}
    for _, n, f in rows:
        for b in f.builds:
            hi[n] = max(hi.get(n, key(b)), key(b))
    mine = next((n for n in sorted(hi) if have <= hi[n]), None) if branch == "cu" else None
    by_cve: dict[str, list[tuple[int, str, Fix]]] = {}
    for _, n, f in rows:
        for b in f.builds:
            by_cve.setdefault(f.cve, []).append((n, b, f))
    out, kbs = [], {}
    for cve, lst in sorted(by_cve.items()):
        own = [x for x in lst if x[0] == mine] if mine is not None else []
        if own:
            n, need, fix = min(own, key=lambda x: key(x[1]))
            if have >= key(need):
                continue
        else:
            if any(key(b) <= have for _, b, _ in lst):
                continue
            # исправить можно только переходом на CU с исправлением: самое новое
            n, need, fix = max(lst, key=lambda x: key(x[1]))
        out.append(_match(it, cve, fix, need, [f for _, _, f in lst]))
        kbs[(it.place, cve)] = fix.kb
    return out, kbs, ""


def decide_dotnet(it: Item, fixes: list[Fix]) -> tuple[list[Match], dict, str]:
    """.NET и ASP.NET Core: x.y продукта MSRC совпадает с x.y версии; среда (патч < 100) сравнивается с
    исправлениями среды, SDK - с исправлениями своей полосы. Любое исправление не выше версии закрывает CVE."""
    have = key(it.version)
    xy = ".".join(it.version.split(".")[:2])
    pat = _ASPNET if it.kind == "aspnetcore" else _DOTNET
    sdk = it.kind == "dotnet-sdk"
    rel = [f for f in fixes if (m := pat.match(f.product)) and m.group(1) == xy]
    if not rel:
        return [], {}, f"{it.label}: no MSRC data for this version (out of support or not published), not checked"
    out, kbs = [], {}
    for cve, lst in sorted(_by_cve(rel).items()):
        cand = []
        for f in lst:
            for b in f.builds:
                k = key(b)
                if (k[2] >= 100) != sdk or (sdk and k[2] // 100 != have[2] // 100):
                    continue
                cand.append((k, b, f))
        if not cand or any(k <= have for k, _, _ in cand):
            continue
        _, need, fix = min(cand, key=lambda x: x[0])
        out.append(_match(it, cve, fix, need, lst))
        kbs[(it.place, cve)] = fix.kb
    return out, kbs, ""


DECIDE = {"exchange": decide_exchange, "sqlserver": decide_sql, "dotnet": decide_dotnet,
          "aspnetcore": decide_dotnet, "dotnet-sdk": decide_dotnet}


def decide(col: Collected, fixes: list[Fix]) -> Result:
    res = Result([], {}, list(col.notes), list(col.unchecked))
    for it in col.items:
        found, kbs, note = DECIDE[it.kind](it, fixes)
        if note:
            res.notes.append(note)
            res.unchecked.append(it.place)
            continue
        res.matches += found
        res.kbs.update(kbs)
    return res


async def load(db: AsyncSession) -> list[Fix]:
    names = [p for p in (await db.scalars(select(MsrcFix.product).distinct())).all() if keep_product(p)]
    if not names:
        return []
    rows = (await db.execute(
        select(MsrcFix.cve, MsrcFix.product, MsrcFix.kb, MsrcFix.fixed_build, MsrcFix.cvss, MsrcFix.severity,
               MsrcFix.month).where(MsrcFix.product.in_(names)))).all()
    out = []
    for cve, product, kb, raw, cvss, sev, month in rows:
        if builds := fixed_builds(product, raw):
            out.append(Fix(cve, _norm(product), kb, builds, cvss, sev, month))
    return out


# ---------------------------------------------------------------- для находки
def references(cve: str, kb: str) -> list[str]:
    out = [f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"]
    if re.fullmatch(r"KB\d{4,8}", kb or ""):
        out.append(f"https://support.microsoft.com/help/{kb[2:]}")
    out.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
    return out


def remediation(place: str, name: str, fix: str, kb: str) -> str:
    build = fix.split(" ", 1)[0]
    kind = place.removeprefix(PLACE).split("-", 1)[0]
    if kind == "exchange":
        return (f"Install the Exchange Server Security Update {kb} for {name} (build {build}) or a later one. "
                "Security Updates are cumulative within a cumulative update (CU); a server on an older CU first "
                "needs the latest CU. Exchange 2016 and 2019 are out of support: plan the move to Exchange Server "
                "Subscription Edition.")
    if kind == "sqlserver":
        return (f"Install the SQL Server update {kb} for {name} (build {build}) or a later one of the same branch "
                "(GDR or CU), then restart the instance. An instance on an older CU needs the latest CU with its "
                "security update.")
    return (f"Install the .NET update {kb} ({name} {build} or later) from Microsoft Update or dotnet.microsoft.com "
            "and restart the applications that use it. Older patch versions of the same release can stay installed: "
            "applications roll forward to the latest patch.")


# ---------------------------------------------------------------- срок поддержки
# Даты Microsoft Lifecycle: конец расширенной поддержки (Exchange, SQL Server) и поддержки .NET
@dataclass(frozen=True)
class Eol:
    label: str
    end: date
    note: str = ""


def eol_of(p: dict) -> Eol | None:
    """Срок поддержки продукта из отчета или None (поддерживается, не известен)."""
    kind, ver = str(p.get("kind") or ""), str(p.get("version") or p.get("base") or "")
    if not _BUILD.match(ver):
        return None
    k = key(ver)
    if kind == "exchange":
        if k[0] == 14:
            return Eol("Exchange Server 2010", date(2020, 10, 13))
        if k[:2] == (15, 0):
            return Eol("Exchange Server 2013", date(2023, 4, 11))
        esu = ("the Extended Security Update program ended in October 2026, the last Security Updates were "
               "released on 2026-10-13")
        if k[:2] == (15, 1):
            return Eol("Exchange Server 2016", date(2025, 10, 14), esu)
        if k[:2] == (15, 2) and len(k) > 2 and k[2] < 2000:
            return Eol("Exchange Server 2019", date(2025, 10, 14), esu)
        return None
    if kind == "sqlserver":
        sql = {9: ("SQL Server 2005", date(2016, 4, 12)), 10: ("SQL Server 2008", date(2019, 7, 9)),
               11: ("SQL Server 2012", date(2022, 7, 12)), 12: ("SQL Server 2014", date(2024, 7, 9)),
               13: ("SQL Server 2016", date(2026, 7, 14)), 14: ("SQL Server 2017", date(2027, 10, 12))}
        if k[0] == 10 and len(k) > 1 and k[1] == 50:
            return Eol("SQL Server 2008 R2", date(2019, 7, 9))
        if k[0] in sql:
            label, end = sql[k[0]]
            note = "security updates only with an Extended Security Updates (ESU) subscription" \
                if k[0] in (12, 13) else ""
            return Eol(label, end, note)
        return None
    if kind in ("dotnet", "aspnetcore", "dotnet-sdk", "windowsdesktop"):
        dn = {(3, 1): date(2022, 12, 13), (5, 0): date(2022, 5, 10), (6, 0): date(2024, 11, 12),
              (7, 0): date(2024, 5, 14), (8, 0): date(2026, 11, 10), (9, 0): date(2026, 11, 10),
              (10, 0): date(2028, 11, 14)}
        end = dn.get(k[:2]) if len(k) >= 2 else None
        return Eol(f".NET {k[0]}.{k[1]}", end) if end else None
    return None


def eol_items(products_: list[dict], today: date, soon_days: int = 90) -> list[tuple[str, Eol, str, bool]]:
    """(место, срок, версия, уже закончился) по продуктам отчета: одна находка на продукт и место."""
    out: dict[str, tuple[str, Eol, str, bool]] = {}
    for p in products_:
        e = eol_of(p)
        if e is None or (e.end - today).days > soon_days:
            continue
        # своя приставка: не место пакета (msapp:), находка - проверка сервера, а не уязвимость пакета
        place = f"ms-eol:{_slug(e.label.replace('.NET', 'dotnet'))}"
        if str(p.get("kind")) == "sqlserver":
            place += f"-{_slug(str(p.get('instance') or ''))}"
        out.setdefault(place, (place, e, str(p.get("version") or p.get("base") or ""), e.end <= today))
    return list(out.values())
