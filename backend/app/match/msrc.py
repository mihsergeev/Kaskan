"""Уязвимости Windows по данным Microsoft (MSRC CVRF API, таблица msrc_fixes).

Microsoft выпускает накопительные обновления: каждое следующее содержит все прошлые исправления, а номер
сборки 10.0.<build>.<ubr> растет. У каждой CVE в документе MSRC для продукта есть FixedBuild - сборка
обновления с исправлением и KB. Уязвимость открыта, если сборка сервера ниже FixedBuild (сравнение по
числам, не строкой: 10.0.20348.999 < 10.0.20348.1000).

Продукт сервера выбирается по номеру сборки и виду установки из отчета агента (windows.build,
windows.installation_type), а не по названию из реестра: ProductName пишут по-разному, а сборка однозначна.
- Windows Server 2016/2019/2022/2025 и Windows Server 2022, 23H2 Edition; Server Core - отдельный продукт
  MSRC «(Server Core installation)», у части CVE его нет (компонент рабочего стола) - и находки нет;
- клиентские Windows 10/11 x64 - по сборке (у 1607, 1809, 21H2, 22H2, 22H2/23H2, 24H2, 25H2, 26H1, 26H2 сборки
  свои), разрядность - из host.arch (32-bit и ARM64 не сопоставляются);
- Windows Server 2008 R2 SP1, 2012 и 2012 R2 (сборки 6.x, legacy-агент) - по установленным KB, см. ниже;
- Windows Server 2008 SP2, клиентские 7 и 8.1 (в MSRC их уже нет), неизвестные сборки - не сопоставляются:
  ошибка «ожидание», находки по ним не закрываются.

Windows 6.x (decide_legacy): UBR нет, а FixedBuild у них - наибольшая версия файла в пакете обновления, а не
версия ядра (у 2012 R2 ntoskrnl.exe бывает на единицу ниже FixedBuild того же месяца). Поэтому решает KB:
- в счет идут только исправления самого нового месяца CVE (month): CVE переиздана с новым KB - старый KB из
  раннего документа ее уже не закрывает;
- Monthly Rollup накопительный: решает сравнение сборок - самый новый установленный rollup (наименьший FixedBuild
  его строк) не ниже исправления CVE (наибольший FixedBuild строк ее rollup'а); или стоит сам этот rollup.
  Накопительным считается KB, который у продукта хоть раз помечен Monthly Rollup: у Server 2012 тот же
  накопительный KB в части CVE помечен Security Update;
- Security Only, IE Cumulative и отдельные Security Update закрывают только свои CVE (по KB); вышел после rollup
  более новый отдельный Security Update - нужен он, rollup'а мало;
- Servicing Stack Update ничего не исправляет и в решении не участвует;
- ожидается перезагрузка: KB, поставленные в день последней загрузки или позже, еще не работают и не в счет;
  поставленные раньше - работают (ожидание окна перезагрузки не открывает все CVE окна);
- версия ядра (windows.kernel_build) не ниже исправления, а KB в списке нет (очистка компонентов, установка в
  обход CBS) - находка остается «на разборе».
Снятые с поддержки продукты (FINAL_MONTH) после последнего выпуска обновлений в свежих документах MSRC не
появляются: они сопоставляются по всему, что есть о них в окне, без ожидания новых документов (о сроке поддержки
говорит находка host.os_eol). Их окно заморожено (frozen_since): строки документов за EOL_WINDOW месяцев до
последнего выпуска и все более поздние не удаляются, когда общее окно уходит дальше, и докачиваются на новой
панели - иначе каждый месяц часть CVE необновленного сервера пропадала бы из данных и закрывалась как
исправленная. Конец окна открыт: Microsoft выпускает исправления и после ожидаемого FINAL_MONTH (2012 R2 в
ноябре и декабре 2026), и они тоже не должны пропасть.

Hotpatch (Windows Server 2025 Datacenter: Azure Edition и серверы Azure Arc): у CVE есть еще и обновление
Hotpatch со своей сборкой ниже обычной. Сборка сервера не ниже сборки Hotpatch, но ниже обычной - не ясно,
стоит ли сервер на ветке Hotpatch: находка остается, но «на разборе» (review). Установленный KB
исправления из списка windows.hotfixes закрывает уязвимость независимо от сборки, если перезагрузка не
ожидается (до нее обновление не работает).

Находка - на CVE, место - windows:<продукт> (одно на сервер, без сборки: обновление до еще уязвимой
сборки не плодит новые находки), исправление - «сборка (KB)», движок msrc. CVSS - из MSRC; KEV, EPSS и
эксплойты - из общей базы vulns, как у остальных находок (merge.finding).
"""

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.match import msproducts
from app.match.osv_engine import Match
from app.models import FeedState, MsrcFix

ENGINE = "msrc"
TYPE = "windows"
NO_DATA = "MSRC data is not loaded yet, Windows is not checked"
# продукт должен быть в последних документах окна: Microsoft выпускает исправления Windows каждый месяц, и
# продукт без строк в последних RECENT_DOCS документах либо снят с поддержки, либо загружен не полностью -
# это не «чисто», а «не проверено» (ожидание, находки ОС не закрываются)
RECENT_DOCS = 3
_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                      "Dec"), 1)}

# сборка -> название продукта MSRC без «(Server Core installation)»
SERVER_PRODUCTS = {
    14393: "Windows Server 2016",
    17763: "Windows Server 2019",
    20348: "Windows Server 2022",
    25398: "Windows Server 2022, 23H2 Edition",
    26100: "Windows Server 2025",
}
CORE_SUFFIX = " (Server Core installation)"
# 23H2 Edition выходил только как Server Core
CORE_ONLY = {25398}
CLIENT_PRODUCTS = {
    14393: "Windows 10 Version 1607",
    17763: "Windows 10 Version 1809",
    19044: "Windows 10 Version 21H2",
    19045: "Windows 10 Version 22H2",
    22621: "Windows 11 Version 22H2",
    22631: "Windows 11 Version 23H2",
    26100: "Windows 11 Version 24H2",
    26200: "Windows 11 Version 25H2",
    28000: "Windows 11 Version 26H1",
    26300: "Windows 11 Version 26H2",
}
# Windows 6.x с legacy-агентом (Go 1.20: Windows 7 / Server 2008 R2 и новее) - только серверы x64: Server 2008
# SP2 агент не поддерживает, клиентских 7 и 8.1 в документах MSRC окна уже нет
LEGACY_SERVER_PRODUCTS = {
    7601: "Windows Server 2008 R2 for x64-based Systems Service Pack 1",
    9200: "Windows Server 2012",
    9600: "Windows Server 2012 R2",
}
WIN10_BUILD = 10240
LEGACY_VERSIONS = {7601: "6.1", 9200: "6.2", 9600: "6.3"}
# последний ожидаемый месяц исправлений продукта, снятого с поддержки (включая ESU): от него отсчитывается начало
# замороженного окна; строки более поздних месяцев (вышли позже ожидаемого) тоже хранятся - конец окна открыт
FINAL_MONTH = {
    "windows server 2008 r2 for x64-based systems service pack 1": date(2026, 1, 1),
    "windows server 2012": date(2026, 10, 1),
    "windows server 2012 r2": date(2026, 10, 1),
}
# месяцев замороженного окна снятого с поддержки продукта: столько же, сколько общее окно источника (MSRC_MONTHS)
EOL_WINDOW = 24
# версия разбора документов MSRC (app/feeds/sources.py MSRC_PARSER): 3 - Windows 6.x и вид исправления (kind);
# 4 - продукты Microsoft поверх ОС: Exchange, SQL Server, .NET, ASP.NET Core (app/match/msproducts.py)
PARSER = 4
# вид исправления (SubType MSRC): kind в msrc_fixes
ROLLUP, SECURITY_ONLY, SSU = "rollup", "security_only", "ssu"
_KINDS = {"monthly rollup": ROLLUP, "security only": SECURITY_ONLY, "servicing stack update": SSU,
          "ie cumulative": "ie", "security update": "security_update"}
# клиентские Windows - только x64: серверы и рабочие места администраторов; 32-bit и ARM64 удвоили бы таблицу
CLIENT_ARCH = {"amd64": "x64-based Systems", "x64": "x64-based Systems"}
# продукты, которые хранит источник msrc (названия MSRC в нижнем регистре)
_KEEP = re.compile(
    r"^windows server (?:2016|2019|2022|2025)(?: \(server core installation\))?$"
    r"|^windows server 2022, 23h2 edition \(server core installation\)$"
    r"|^windows 1[01] version [0-9a-z]{4} for x64-based systems$"
    r"|^windows server 2008 r2 for x64-based systems service pack 1(?: \(server core installation\))?$"
    r"|^windows server 2012(?: r2)?(?: \(server core installation\))?$"
)
BUILD_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,6}\.\d{1,7}$")


def _months_back(d: date, n: int) -> date:
    m = d.year * 12 + d.month - 1 - n
    return date(m // 12, m % 12 + 1, 1)


def frozen_ranges() -> dict[str, tuple[date, date]]:
    """Замороженные окна снятых с поддержки продуктов: продукт MSRC (нижний регистр, и Server Core) -> (первый,
    последний месяц). Строки этих месяцев хранятся, когда общее окно ушло дальше (store.prune_msrc, sources.msrc).
    Последний месяц - date.max: исправления, вышедшие после FINAL_MONTH, - тоже данные продукта, их не удалять."""
    out: dict[str, tuple[date, date]] = {}
    for base, final in FINAL_MONTH.items():
        span = (_months_back(final, EOL_WINDOW - 1), date.max)
        out[base] = out[norm(base + CORE_SUFFIX)] = span
    return out


def frozen_keep(product: str, month: date | None) -> bool:
    """Строка продукта, снятого с поддержки, из его замороженного окна."""
    span = frozen_ranges().get(norm(product))
    return span is not None and month is not None and span[0] <= month <= span[1]


def keep_product(name: str) -> bool:
    """Продукт хранится источником msrc: Windows (_KEEP) или продукт поверх ОС (msproducts.keep_product)."""
    return keep_os(name) or msproducts.keep_product(name)


def keep_os(name: str) -> bool:
    return bool(_KEEP.match(norm(name)))


def kind_of(subtype: str) -> str:
    """SubType исправления MSRC -> kind: rollup, security_only, ssu, ie, security_update, hotpatch или ""."""
    s = norm(subtype)
    if "hotpatch" in s:
        return "hotpatch"
    return _KINDS.get(s, "")


def norm(name: str) -> str:
    return " ".join(str(name or "").split()).lower()


def doc_month(doc: str) -> date | None:
    """2026-Nov -> 2026-11-01 (без локали: %b зависит от нее); не месячный документ - None."""
    m = re.fullmatch(r"(\d{4})-([A-Z][a-z]{2})", doc or "")
    if m is None or m.group(2) not in _MONTHS:
        return None
    return date(int(m.group(1)), _MONTHS[m.group(2)], 1)


def build_key(build: str) -> tuple[int, ...] | None:
    """10.0.20348.2849 -> (10, 0, 20348, 2849); не сборка - None."""
    if not BUILD_RE.match(build or ""):
        return None
    return tuple(int(x) for x in build.split("."))


@dataclass
class Host:
    """Windows сервера: продукт MSRC и сборка."""

    product: str  # название MSRC, как в документе
    build: str  # 10.0.<build>.<ubr>; у 6.x - версия ядра (6.1.7601.28117) или 6.x.<build>.0
    hotfixes: set[str] = field(default_factory=set)
    # ожидается перезагрузка: установленный KB может еще не работать - решает только сборка
    pending_reboot: bool = False
    # Windows 6.x: решение по KB (decide_legacy); kernel - версия ntoskrnl.exe из отчета или ""
    legacy: bool = False
    kernel: str = ""
    # день установки KB (windows.hotfixes[].installed_on) и день последней загрузки (collected_at - uptime_s):
    # при ожидании перезагрузки у 6.x в счет только KB, поставленные до загрузки
    installed_on: dict[str, date] = field(default_factory=dict)
    boot_day: date | None = None

    @property
    def key(self) -> str:
        """Место находки: windows:<продукт в нижнем регистре, пробелы - «-»>."""
        slug = re.sub(r"[^a-z0-9]+", "-", norm(self.product)).strip("-")
        return f"{TYPE}:{slug}"[:300]


def host_of(report: dict, collected_at: datetime | None = None) -> tuple[Host | None, str]:
    """(Windows сервера, причина, если продукт не определен) по отчету снимка (dict). collected_at - время сбора снимка,
    прижатое панелью при приеме (HostSnapshot.collected_at): для дня последней загрузки (boot_day)."""
    win = report.get("windows") if isinstance(report.get("windows"), dict) else {}
    host = report.get("host") if isinstance(report.get("host"), dict) else {}
    try:
        build, ubr = int(win.get("build") or 0), int(win.get("ubr") or 0)
    except (TypeError, ValueError):
        build, ubr = 0, 0
    if not build:
        return None, "Windows build is not known"
    itype = str(win.get("installation_type") or "")
    hotfixes = {str(h.get("id") or "").upper() for h in win.get("hotfixes") or [] if isinstance(h, dict)} - {""}
    if build < WIN10_BUILD:
        return _legacy_host(build, itype, win, host, hotfixes, boot_day(report, collected_at))
    # без UBR сборка 10.0.<build>.0 ниже любого исправления: были бы все CVE окна сразу
    if not ubr:
        return None, "Windows UBR is not known"
    if itype in ("Server", "Server Core"):
        base = SERVER_PRODUCTS.get(build)
        if base is None:
            return None, f"Windows Server build {build} is not covered by MSRC matching"
        core = itype == "Server Core" or build in CORE_ONLY
        product = base + (CORE_SUFFIX if core else "")
    elif itype == "Client":
        base = CLIENT_PRODUCTS.get(build)
        arch = CLIENT_ARCH.get(str(host.get("arch") or "").lower())
        if base is None or arch is None:
            return None, f"Windows build {build} is not covered by MSRC matching"
        product = f"{base} for {arch}"
    else:
        return None, "Windows installation type is not known"
    return Host(product=product, build=f"10.0.{build}.{ubr}", hotfixes=hotfixes,
                pending_reboot=bool(host.get("reboot_required"))), ""


def boot_day(report: dict, collected_at: datetime | None = None) -> date | None:
    """День последней загрузки: время сбора - host.uptime_s (UTC); не известно - None. Время сбора - прижатое панелью
    при приеме (collected_at снимка: не из будущего); report.collected_at - как прислал агент, только без него."""
    host = report.get("host") if isinstance(report.get("host"), dict) else {}
    try:
        up = int(host.get("uptime_s") or 0)
        at = collected_at or datetime.fromisoformat(str(report.get("collected_at") or ""))
    except (TypeError, ValueError):
        return None
    if up <= 0 or up > 20 * 365 * 86400:
        return None
    at = at if at.tzinfo else at.replace(tzinfo=UTC)
    return (at.astimezone(UTC) - timedelta(seconds=up)).date()


def _installed_on(win: dict) -> dict[str, date]:
    out: dict[str, date] = {}
    for h in win.get("hotfixes") or []:
        if not isinstance(h, dict):
            continue
        kb = str(h.get("id") or "").upper()
        try:
            day = date.fromisoformat(str(h.get("installed_on") or "")[:10])
        except ValueError:
            continue
        # KB в списке дважды - в счет более поздняя установка (безопасная сторона)
        if kb and (kb not in out or day > out[kb]):
            out[kb] = day
    return out


def _legacy_host(build: int, itype: str, win: dict, host: dict, hotfixes: set[str],
                 boot: date | None = None) -> tuple[Host | None, str]:
    """Windows Server 2008 R2 SP1 / 2012 / 2012 R2: продукт MSRC и версия ядра из отчета legacy-агента."""
    base = LEGACY_SERVER_PRODUCTS.get(build)
    if itype not in ("Server", "Server Core") or base is None:
        return None, f"Windows build {build} is not covered by MSRC matching"
    if str(host.get("arch") or "").lower() not in ("amd64", "x64"):
        return None, f"Windows build {build} is matched only for x64"
    ver = LEGACY_VERSIONS[build]
    kernel = str(win.get("kernel_build") or "")
    if (k := build_key(kernel)) is None or k[:3] != (*map(int, ver.split(".")), build):
        kernel = ""
    product = base + (CORE_SUFFIX if itype == "Server Core" else "")
    return Host(product=product, build=kernel or f"{ver}.{build}.0", hotfixes=hotfixes,
                pending_reboot=bool(host.get("reboot_required")), legacy=True, kernel=kernel,
                installed_on=_installed_on(win), boot_day=boot), ""


def working_kbs(host: Host) -> set[str]:
    """KB, которые уже работают. Без ожидания перезагрузки - все установленные. С ожиданием - только поставленные
    раньше дня последней загрузки (день загрузки не в счет: KB мог встать после нее); дня загрузки или установки
    нет - ни один."""
    if not host.pending_reboot:
        return set(host.hotfixes)
    if host.boot_day is None:
        return set()
    return {kb for kb in host.hotfixes if (d := host.installed_on.get(kb)) is not None and d < host.boot_day}


@dataclass
class Fix:
    cve: str
    kb: str
    fixed_build: str
    hotpatch: bool
    cvss: float | None
    severity: str
    title: str
    kind: str = ""
    # месяц документа строки (самый новый документ, где она есть); None - не известен
    month: date | None = None


@dataclass
class Result:
    matches: list[Match]
    # (место, CVE) -> пояснение: «на разборе» (Hotpatch) и KB исправления для находки
    review: dict[tuple[str, str], str]
    kbs: dict[tuple[str, str], str]


# Важность MSRC -> наша; без CVSS у CVE в общей базе - по ней
SEVERITY = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


def decide(host: Host, fixes: list[Fix]) -> Result:
    """Открытые уязвимости сервера по исправлениям его продукта.

    Берутся только исправления ветки сборки сервера (10.0.<build>, первые три части): FixedBuild другой ветки
    к серверу не относится. Закрывает CVE установленный KB только самого нового обычного исправления (CVE
    переиздана - нужен новый KB, старый из прошлого документа уже не в счет) или самого нового Hotpatch той же
    ветки; более новое накопительное обновление видно по сборке."""
    if host.legacy:
        return decide_legacy(host, fixes)
    have = build_key(host.build)
    by_cve: dict[str, list[Fix]] = {}
    for f in fixes:
        by_cve.setdefault(f.cve, []).append(f)
    out: list[Match] = []
    review: dict[tuple[str, str], str] = {}
    kbs: dict[tuple[str, str], str] = {}
    if have is None:
        return Result(out, review, kbs)
    branch = have[:3]
    for cve, lst in sorted(by_cve.items()):
        same = [(f, k) for f in lst if (k := build_key(f.fixed_build)) is not None and k[:3] == branch]
        regular = [(f, k) for f, k in same if not f.hotpatch]
        hot = [(f, k) for f, k in same if f.hotpatch]
        if not regular:
            continue
        # несколько обычных исправлений (CVE переиздана с новым KB) - нужна самая новая сборка
        fix, need = max(regular, key=lambda x: x[1])
        best_hot = max(hot, key=lambda x: x[1]) if hot else None
        closing = {fix.kb} | ({best_hot[0].kb} if best_hot else set())
        # исправление уже стоит; до перезагрузки установленный KB еще не работает - решает только сборка
        if not host.pending_reboot and closing & host.hotfixes:
            continue
        if have >= need:
            continue
        key = (host.key, cve)
        if best_hot is not None and have >= best_hot[1]:
            hp = best_hot[0]
            review[key] = (f"the build is not lower than Hotpatch {hp.fixed_build} ({hp.kb}): fixed if the server "
                           "gets Hotpatch updates")
        kbs[key] = fix.kb
        cvss = max((f.cvss for f in lst if f.cvss is not None), default=None)
        out.append(Match(engine=ENGINE, vuln_id=cve, pkg_key=host.key, name=host.product, version=host.build,
                         type=TYPE, fix=f"{fix.fixed_build} ({fix.kb})", fix_state="fixed",
                         severity=SEVERITY.get(fix.severity, ""), cvss=cvss, advisory=fix.kb))
    return Result(out, review, kbs)


def decide_legacy(host: Host, fixes: list[Fix]) -> Result:
    """Открытые уязвимости Windows 6.x по установленным KB (см. описание модуля).

    Сборка, до которой сервер обновлен накопительно, - наибольшая среди установленных накопительных KB продукта
    (у KB - наименьший FixedBuild его строк). Для CVE в счет только исправления ее самого нового месяца: закрыта,
    если стоит ее отдельный KB (не накопительный, кроме Servicing Stack Update), ее накопительный KB или сборка
    сервера не ниже исправления (у KB - наибольший FixedBuild строк). KB, поставленный после последней загрузки,
    при ожидании перезагрузки еще не работает (working_kbs)."""
    lo: dict[str, tuple[int, ...]] = {}
    hi: dict[str, tuple[int, ...]] = {}
    cumulative_kbs = {f.kb for f in fixes if f.kind == ROLLUP}
    # FixedBuild накопительного KB берется и из строк, где он помечен Security Update
    for f in fixes:
        if f.kb in cumulative_kbs and (k := build_key(f.fixed_build)) is not None:
            lo[f.kb] = min(lo.get(f.kb, k), k)
            hi[f.kb] = max(hi.get(f.kb, k), k)
    installed = working_kbs(host)
    have = max((k for kb, k in lo.items() if kb in installed), default=None)
    kernel = build_key(host.kernel)
    by_cve: dict[str, list[Fix]] = {}
    for f in fixes:
        if f.kind != SSU and not f.hotpatch:
            by_cve.setdefault(f.cve, []).append(f)
    out: list[Match] = []
    review: dict[tuple[str, str], str] = {}
    kbs: dict[tuple[str, str], str] = {}
    for cve, lst in sorted(by_cve.items()):
        # CVE переиздана с новым KB: в счет только исправления самого нового документа
        newest = max((f.month for f in lst if f.month is not None), default=None)
        latest = [f for f in lst if f.month == newest] if newest is not None else lst
        if {f.kb for f in latest if f.kb not in hi} & installed:
            continue
        cumulative = [(f, hi[f.kb]) for f in latest if f.kb in hi]
        if cumulative:
            fix, need = max(cumulative, key=lambda x: x[1])
            if fix.kb in installed:
                continue
        else:
            fix, need = max(latest, key=lambda f: build_key(f.fixed_build) or ()), None
        if need is not None and have is not None and have[:3] == need[:3] and have >= need:
            continue
        key = (host.key, cve)
        if need is not None and kernel is not None and kernel[:3] == need[:3] and kernel >= need:
            review[key] = (f"the kernel {host.kernel} is not older than the fix, but the update {fix.kb} or a later "
                           "Monthly Rollup is not in the installed updates list")
        kbs[key] = fix.kb
        cvss = max((f.cvss for f in lst if f.cvss is not None), default=None)
        out.append(Match(engine=ENGINE, vuln_id=cve, pkg_key=host.key, name=host.product, version=host.build,
                         type=TYPE, fix=f"{fix.fixed_build} ({fix.kb})", fix_state="fixed",
                         severity=SEVERITY.get(fix.severity, ""), cvss=cvss, advisory=fix.kb))
    return Result(out, review, kbs)


async def loaded(db: AsyncSession) -> bool:
    return bool(await db.scalar(select(func.count()).select_from(select(MsrcFix.id).limit(1).subquery())))


async def _parser(db: AsyncSession) -> int | None:
    """Версия разбора, которой загружено окно MSRC (курсор источника msrc); не известна - None."""
    raw = await db.scalar(select(FeedState.cursor).where(FeedState.name == ENGINE))
    try:
        cursor = json.loads(raw or "")
    except ValueError:
        return None
    return cursor.get("parser") if isinstance(cursor, dict) else None


async def product_gap(db: AsyncSession, product: str) -> str:
    """Пусто - у продукта есть исправления в последних RECENT_DOCS документах окна; иначе причина ожидания."""
    docs = [d for d in (await db.scalars(select(MsrcFix.doc).distinct())).all() if doc_month(d)]
    recent = sorted(docs, key=doc_month, reverse=True)[:RECENT_DOCS]
    if not recent:
        return NO_DATA
    found = await db.scalar(select(MsrcFix.id).where(MsrcFix.product == norm(product), MsrcFix.doc.in_(recent))
                            .limit(1))
    final = FINAL_MONTH.get(norm(product).removesuffix(norm(CORE_SUFFIX)).strip())
    if found is None and final is not None:
        # продукт снят с поддержки и в свежих документах его нет: сопоставление по тому, что есть в окне, без
        # ожидания (новых исправлений не будет, о сроке поддержки говорит находка host.os_eol). Окно ушло дальше
        # его последних исправлений - не ожидание данных, а их отсутствие: находки ОС не закрываются
        if await db.scalar(select(MsrcFix.id).where(MsrcFix.product == norm(product)).limit(1)) is not None:
            return ""
        # до первой загрузки с версией разбора, знающей Windows 6.x, строк нет не потому, что исправлений нет
        if await _parser(db) != PARSER:
            return (f"MSRC data for {product} is not loaded yet: the MSRC documents are being downloaded again with "
                    "support for this Windows version")[:300]
        return (f"{product} is out of support (its last fixes are from {final:%Y-%m}): the loaded MSRC documents "
                "have no fixes for it, see the end-of-life finding; operating system findings stay open")[:300]
    if found is None:
        return f"no MSRC data for product {product} in the latest documents ({', '.join(recent)})"[:300]
    return ""


async def match(db: AsyncSession, host: Host) -> Result:
    rows = (await db.execute(
        select(MsrcFix.cve, MsrcFix.kb, MsrcFix.fixed_build, MsrcFix.hotpatch, MsrcFix.cvss, MsrcFix.severity,
               MsrcFix.title, MsrcFix.kind, MsrcFix.month)
        .where(MsrcFix.product == norm(host.product)))).all()
    return decide(host, [Fix(*r) for r in rows])


def references(cve: str, kb: str) -> list[str]:
    out = [f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"]
    if re.fullmatch(r"KB\d{4,8}", kb or ""):
        out.append(f"https://support.microsoft.com/help/{kb[2:]}")
    out.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
    return out


def remediation(product: str, fix: str, kb: str) -> str:
    build = fix.split(" ", 1)[0]
    if build.startswith("6."):
        return (f"Install the update {kb or ''} for {product} or any later Monthly Rollup via Windows Update or "
                "WSUS, then reboot. Monthly Rollups include all earlier fixes; Security Only updates do not. Updates "
                "after the end of support need Extended Security Updates (ESU).").replace("  ", " ")
    return (f"Install the cumulative update {kb or ''} for {product} (build {build}) or any later cumulative update "
            "via Windows Update or WSUS, then reboot. Later updates include this fix.").replace("  ", " ")
