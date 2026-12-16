"""Задачи к исправлению: то, что администратор реально делает руками, а не число CVE.

Тысяча CVE в ядре, Docker и snapd закрывается одним обновлением пакетов ОС с перезагрузкой - это одна
задача, двадцать образов на сервере - тоже одна. Задача собирается из групп tasks.py (tasks.Group) одного
объекта, классификация одна на всю панель (classify): ее считают строка списка объектов, плитка и блок
«Что сделать» обзора и вкладка «Задачи» карточки объекта.

Виды задач (одна на объект, если не сказано иное):
- os - «Обновить пакеты ОС и перезагрузить»: ядро, пакеты ОС и приложения со вшитыми зависимостями,
  которые стоят пакетом ОС (pkg_where: ospkg, syspy, snap);
- images - «Обновить образы контейнеров», внутри список образов; panel - образы самой панели (Kaskan);
- svc - уязвимые версии служб, доступных из интернета (внешний скан, правила svc.*: группы svc.update и
  svc.likely) и уязвимые JS-библиотеки сайта (weblib.*: группа weblib.update) - обновить, а не настройка;
- app - по задаче на приложение или бинарник вне пакетов (группа app:<ключ>); lang - зависимости без
  известного приложения (pkg:lang);
- stale - «Удалить старые копии бинарников»: приложения, все пути которых похожи на резервную копию или
  остаток обновления или отката (STALE);
- oldkernel - «Удалить старые ядра»;
- rule - по задаче на правило (находки сканов и сервера, группа rule);
- mitigate - «Исправления нет: ограничить доступ».
«Ждем исправления» (nofix) - не задача: обновлять нечего.

Уровень задачи - лучший уровень ее групп. «К исправлению» - задачи уровня 0 и 1 (P1/P2, критичные и
высокие: vuln_overview.FIX_NOW); группа ниже этого уровня входит в ту же задачу, если такая задача у объекта
уже есть (P3 пакета ОС закроет то же обновление), иначе это задача вне счета: уровня 2 (P3, средние) -
«запланировать», ниже (P4, низкие, информационные) - «низкий приоритет» (tier). Так их делят плитки общей картины
обзора и раздел ниже «к исправлению» на вкладке «Задачи».
"""

import re
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import pkg_where, reports, selfcheck
from app import tasks as tk
from app.models import Finding

# уровень «к исправлению»: 0 - срочно, 1 - важно (tasks.level)
FIX_LEVEL = 1
# задача вне счета этого уровня (P3, средние) - «запланировать», ниже - «низкий приоритет»
PLAN_LEVEL = 2
TIERS = ("fix", "plan", "low")
# приложения из пакетов ОС: обновляются вместе с пакетами ОС
OS_HINTS = (pkg_where.OS_PACKAGE, pkg_where.SYSTEM_PYTHON, pkg_where.SNAP)
SECTION = {"os": "updates", "winapp": "updates", "msapp": "updates", "panel": "updates", "images": "updates",
           "svc": "updates", "app": "updates", "lang": "updates", "stale": "cleanup", "oldkernel": "cleanup",
           "rule": "settings", "mitigate": "nofix"}
_ORDER = {k: i for i, k in enumerate(SECTION)}
MAX_ITEMS = 50
# группы находок внешнего скана по версиям служб (guides.rule_key для svc.*)
# weblib.update - JS-библиотеки сайта, tech.update - CMS, плагины WordPress, веб-приложения
SVC_KEYS = ("svc.update", "svc.likely", "weblib.update", "tech.update")

# Резервная копия или остаток обновления и отката. Только явные признаки, обычные пути не захватывать:
# каталоги before, old-root, backup(s), backup-2025..., rollback, upgrade-2025...; файл или каталог с
# суффиксом .bak, .orig, .old (и .bak.1, .old-2). Имя приложения со словом backup (backup-agent) - не копия.
STALE = re.compile(
    r"(?:^|/)before(?:[-_.][\w.-]*)?/"
    r"|(?:^|/)old[-_]?root[\w.-]*/"
    r"|(?:^|/)backups?(?:[-_.]\d[\w.-]*)?/"
    r"|(?:^|/)(?:[\w.-]+[-_.])?rollback(?:[-_.]\d[\w.-]*)?/"
    r"|upgrade[-_.]?20\d\d"
    r"|\.(?:bak|orig|old)(?:[-_.~]?\d+)?(?:/|$)",
    re.I)


def is_stale(path: str) -> bool:
    return bool(STALE.search(path or ""))


def place_stale(p: tk.Place | None) -> bool:
    """Все пути приложения похожи на старые копии (если рядом есть живой бинарник - это обновление)."""
    if p is None:
        return False
    paths = p.paths or [p.key]
    return bool(paths) and all(is_stale(x) for x in paths)


def task_of(g: tk.Group) -> tuple[str, str] | None:
    """(ключ задачи, вид) для группы; None - не задача (ждет исправления)."""
    k = g.kind
    if k == tk.WAITING:
        return None
    if k in ("kernel", "os"):
        return "os", "os"
    if k == tk.WINAPP:
        return "winapp", "winapp"
    if k == tk.MSAPP:
        return "msapp", "msapp"
    if k in ("oldkernel", tk.MITIGATE):
        return k, k
    if k == "image":
        return ("panel", "panel") if selfcheck.is_panel_image(g.image) else ("images", "images")
    if k == "lang":
        if g.key == tk.LANG_KEY:
            return "lang", "lang"
        if place_stale(g.place):
            return "stale", "stale"
        if g.place is not None and g.place.hint in OS_HINTS:
            return "os", "os"
        return g.key, "app"
    if g.key in SVC_KEYS:
        return f"svc:{g.key}", "svc"
    return f"rule:{g.key}", "rule"


@dataclass
class FixTask:
    key: str
    kind: str  # os | winapp | msapp | panel | images | svc | app | lang | stale | oldkernel | rule | mitigate
    groups: list[tk.Group] = field(default_factory=list)

    @property
    def level(self) -> int:
        return min(g.level for g in self.groups)

    @property
    def counted(self) -> bool:
        """Входит в «к исправлению»."""
        return self.level <= FIX_LEVEL

    @property
    def tier(self) -> str:
        """fix - к исправлению, plan - запланировать (вне счета, уровень 2), low - низкий приоритет (ниже)."""
        if self.counted:
            return "fix"
        return "plan" if self.level <= PLAN_LEVEL else "low"

    @property
    def section(self) -> str:
        return SECTION[self.kind]

    @property
    def count(self) -> int:
        return sum(g.count for g in self.groups)

    @property
    def cves(self) -> int:
        return sum(g.cves for g in self.groups)

    @property
    def kernel(self) -> bool:
        return any(g.kind == "kernel" for g in self.groups)

    @property
    def p1(self) -> int:
        return sum(g.p1 for g in self.groups)

    @property
    def overdue(self) -> int:
        """Уязвимостей пакетов с вышедшим сроком исправления (плитка «Просрочено»)."""
        return sum(g.overdue for g in self.groups)

    @property
    def p2(self) -> int:
        return sum(g.p2 for g in self.groups)


def classify(groups: list[tk.Group]) -> list[FixTask]:
    """Задачи одного объекта из его групп: сначала «к исправлению» (по разделам, затем срочные и крупные),
    потом «запланировать» и «низкий приоритет» (tier), в каждом - так же по разделам. Группы ниже уровня
    «к исправлению» входят в уже собранную задачу того же ключа."""
    out: dict[str, FixTask] = {}
    for g in groups:
        tk_ = task_of(g)
        if tk_ is None:
            continue
        key, kind = tk_
        out.setdefault(key, FixTask(key=key, kind=kind)).groups.append(g)
    return sorted(out.values(), key=lambda t: (TIERS.index(t.tier), _ORDER[t.kind], t.level, -t.count, t.key))


def fix_now(tasks: list[FixTask]) -> list[FixTask]:
    return [t for t in tasks if t.counted]


# ---------------------------------------------------------------- тексты
TEXT = {
    "ru": {
        "os": "Обновить пакеты ОС и перезагрузить",
        "os_plain": "Обновить пакеты ОС",
        "os_fix": ("Одной командой обновляются ядро, пакеты ОС и приложения, поставленные пакетами ОС. Новое ядро "
                   "работает только после перезагрузки: перезагрузите сервер в окно обслуживания."),
        "os_fix_plain": ("Одной командой обновляются пакеты ОС и приложения, поставленные пакетами ОС. После "
                         "обновления перезапустите службы, которые их используют."),
        "kernel": "ядро Linux",
        "packages": "пакеты ОС: {n}",
        "winapp": "Обновить программы Windows",
        "msapp": "Обновить продукты Microsoft",
        "msapp_fix": ("Exchange Server, SQL Server и .NET обновляются своими пакетами, не накопительным обновлением "
                      "Windows: SU для Exchange, GDR или CU для SQL Server, новый выпуск среды .NET. KB и сборка - "
                      "в каждой находке."),
        "os_windows": "Установить обновления Windows и перезагрузить",
        "os_windows_fix": ("Установите последнее накопительное обновление через Windows Update или WSUS и "
                           "перезагрузите сервер в окно обслуживания."),
        "os_esu": "Windows снята с поддержки: обновления только по ESU",
        "os_esu_fix": ("Эта версия Windows снята с поддержки: обновления безопасности выходят только по подписке ESU "
                       "(Extended Security Updates). С ESU установите последний ежемесячный накопительный пакет и "
                       "перезагрузите сервер; без ESU исправлений не будет. План - миграция на поддерживаемую "
                       "Windows Server."),
        "winapp_fix": ("Программы обновляются установщиком производителя или через winget, где он есть, а не "
                       "Windows Update. Программу, которая не нужна, удалите."),
        "images": "Обновить образы контейнеров",
        "images_fix": ("Возьмите новые версии образов: обновите теги в compose (или пересоберите образ на "
                       "обновленной базе) и пересоздайте контейнеры."),
        "panel": "Обновить Kaskan",
        "stale": "Удалить старые копии бинарников",
        "stale_fix": ("Похоже на старые копии после обновления или отката. Если они не нужны - удалите их, "
                      "уязвимости уйдут вместе с файлами. Панель ничего не удаляет."),
        "app": "Обновить {app}",
        "lang": "Обновить зависимости приложений",
        "oldkernel": "Удалить старые ядра",
        "mitigate": "Исправления нет: ограничить доступ",
    },
    "en": {
        "os": "Update OS packages and reboot",
        "os_plain": "Update OS packages",
        "os_fix": ("One command updates the kernel, the OS packages and the applications installed as OS packages. "
                   "The new kernel works only after a reboot: reboot the server in a maintenance window."),
        "os_fix_plain": ("One command updates the OS packages and the applications installed as OS packages. Restart "
                         "the services that use them after the update."),
        "kernel": "Linux kernel",
        "packages": "OS packages: {n}",
        "winapp": "Update Windows programs",
        "msapp": "Update Microsoft products",
        "msapp_fix": ("Exchange Server, SQL Server and .NET are updated with their own packages, not by the Windows "
                      "cumulative update: the Security Update for Exchange, the GDR or CU update for SQL Server, "
                      "a newer .NET runtime. Each finding names the KB and the build."),
        "os_windows": "Install Windows updates and restart",
        "os_windows_fix": ("Install the latest cumulative update with Windows Update or WSUS and restart the server in "
                           "a maintenance window."),
        "os_esu": "Windows is out of support: updates only with ESU",
        "os_esu_fix": ("This Windows version is out of support: security updates come only with an Extended Security "
                       "Updates (ESU) subscription. With ESU install the latest monthly rollup and restart the "
                       "server; without ESU there will be no fixes. Plan the migration to a supported Windows "
                       "Server."),
        "winapp_fix": ("The programs are updated with the vendor installer or with winget where it is installed, not "
                       "by Windows Update. Remove a program that is not needed."),
        "images": "Update container images",
        "images_fix": ("Take newer image versions: update the tags in compose (or rebuild the image on an updated "
                       "base) and recreate the containers."),
        "panel": "Update Kaskan",
        "stale": "Remove old binary copies",
        "stale_fix": ("These look like old copies left after an update or a rollback. If they are not needed, remove "
                      "them and the vulnerabilities go away with the files. The panel removes nothing."),
        "app": "Update {app}",
        "lang": "Update application dependencies",
        "oldkernel": "Remove old kernels",
        "mitigate": "No fix: limit access",
    },
}
# «Как сделать» для пакетов ОС по менеджеру пакетов (tasks._command строит так же по os_type); панель команды
# не выполняет
OS_UPGRADE = {"deb": "sudo apt update && sudo apt full-upgrade", "rpm": "sudo dnf upgrade --refresh",
              "apk": "sudo apk update && sudo apk upgrade", **tk.WINDOWS_UPDATE}
IMAGES_CODE = "# update the image tags in compose.yml, then\ndocker compose pull && docker compose up -d"


def short_image(ref: str) -> str:
    """Образ коротко: без дайджеста, голый дайджест - началом."""
    ref = ref or ""
    if ref.startswith("sha256:"):
        return ref[:19] + "…"
    return ref.split("@", 1)[0] or ref


def _t(lang: str) -> dict:
    return TEXT["ru" if lang == "ru" else "en"]


def items(task: FixTask, lang: str) -> list[str]:
    """Что внутри задачи коротко: образы, пути старых копий, «ядро Linux», приложения из пакетов ОС."""
    t = _t(lang)
    out: list[str] = []

    def add(x: str) -> None:
        if x and x not in out:
            out.append(x)
    for g in task.groups:
        if task.kind == "os":
            if g.kind == "kernel":
                add(t["kernel"])
            elif g.kind == "os":
                add(t["packages"].format(n=g.packages))
            elif g.place is not None:
                add(g.place.app)
        elif task.kind in ("images", "panel"):
            img = g.image.removeprefix(selfcheck.IMAGE_PREFIX) if task.kind == "panel" else g.image
            add(short_image(img))
        elif task.kind in ("winapp", "msapp"):
            for it in g.items:
                add(it.package)
        elif task.kind == "svc":
            # продукт и версия с адресом (улики группы), без них - адрес
            for ev in g.evidence:
                product = " ".join(x for x in (ev.name, ev.value) if x)
                if product and (ev.seen or ev.likely):
                    # версия скрыта: последняя известная не подтверждена (или ее нет)
                    product = tk.EV_TEXT["ru" if lang == "ru" else "en"]["hidden"].format(x=product)
                add(tk.clip(f"{product} · {ev.where}" if product else ev.where, 120))
            if not g.evidence:
                for w in g.where:
                    add(w)
        elif task.kind == "stale" and g.place is not None:
            for p in g.place.paths or [g.place.key]:
                add(p)
    return out[:MAX_ITEMS]


# задача ОС Windows: свои название и «как сделать» (у 2008 R2 - 2012 R2 обновления только по ESU)
_WIN_TEXT = {"windows": "os_windows", tk.ESU: "os_esu"}


def os_code(os_type: str, kernel: bool) -> str:
    cmd = OS_UPGRADE.get(os_type, "")
    return cmd + "\nsudo reboot" if cmd and kernel and os_type not in tk.WINDOWS_UPDATE else cmd


def describe(task: FixTask, lang: str, os_type: str = "") -> dict:
    """Название, «как сделать» и команда задачи на языке интерфейса. У задачи из одной группы (приложение,
    правило, старые ядра) название - как у группы (tasks.describe), подробности - в самой группе."""
    t = _t(lang)
    if task.kind == "os":
        ot = os_type or next((g.os_type for g in task.groups if g.os_type), "")
        if ot in _WIN_TEXT:
            return {"title": t[_WIN_TEXT[ot]], "fix": t[_WIN_TEXT[ot] + "_fix"], "code": os_code(ot, task.kernel)}
        return {"title": t["os" if task.kernel else "os_plain"], "fix": t["os_fix" if task.kernel else "os_fix_plain"],
                "code": os_code(ot, task.kernel)}
    if task.kind == "images":
        return {"title": t["images"], "fix": t["images_fix"], "code": IMAGES_CODE}
    if task.kind == "winapp":
        return {"title": t["winapp"], "fix": t["winapp_fix"], "code": tk.WINDOWS_UPDATE["windows-program"]}
    if task.kind == "msapp":
        return {"title": t["msapp"], "fix": t["msapp_fix"], "code": tk.WINDOWS_UPDATE["msapp"]}
    if task.kind == "stale":
        return {"title": t["stale"], "fix": t["stale_fix"], "code": ""}
    if task.kind == "panel" and len(task.groups) > 1:
        return {"title": t["panel"], "fix": "", "code": ""}
    return {"title": tk.describe(task.groups[0], lang)["title"], "fix": "", "code": ""}


def row_title(kind: str, lead: tk.Group, lang: str, kernel: bool) -> str:
    """Название строки «Что сделать» обзора: одно действие на нескольких объектах, без чисел объекта."""
    t = _t(lang)
    if kind == "os":
        return t["os" if kernel else "os_plain"]
    if kind == "app":
        return t["app"].format(app=lead.place.app if lead.place else lead.key.removeprefix(tk.APP_PREFIX))
    if kind in ("rule", "svc"):
        return tk.describe(lead, lang)["title"]
    return t[kind]


# ---------------------------------------------------------------- пакетом на много объектов
async def fix_now_by_asset(db: AsyncSession, ids: list[int], now: datetime) -> dict[int, list[FixTask]]:
    """Задачи «к исправлению» каждого объекта - несколькими запросами на всю область, без запроса на объект.

    Находки сканов читаются только уровня «к исправлению» и свои правила, о которых пишут и чужие инструменты
    (tasks.SAME_AS): их хватает, чтобы ключи и уровни групп к исправлению совпали; ниже этого уровня - не нужны
    (строка списка объектов). Все задачи, с «запланировать» и «низким приоритетом», - all_by_asset."""
    return {aid: fix_now(ts) for aid, ts in (await _by_asset(db, ids, now, below=False)).items()}


async def all_by_asset(db: AsyncSession, ids: list[int], now: datetime) -> dict[int, list[FixTask]]:
    """Все задачи каждого объекта (classify, с вне счета): те же запросы, что у fix_now_by_asset, но находки
    сканов - всех уровней, как на вкладке «Задачи». Пакеты и так читаются агрегатами всех приоритетов."""
    return await _by_asset(db, ids, now, below=True)


async def _by_asset(db: AsyncSession, ids: list[int], now: datetime, below: bool) -> dict[int, list[FixTask]]:
    """Группы здесь облегченные (без строк пакетов), но с p1/p2 - сколько находок уровня 0 и 1 закроет каждая;
    группировка и уровни те же, что на вкладке «Задачи» (reports.asset_task_groups). below=False - находки
    сканов только к исправлению (и SAME_AS, testssl), True - все открытые видимые."""
    if not ids:
        return {}
    groups: dict[int, dict[str, tk.Group]] = {}

    def group(aid: int, key: str, kind: str, **kw) -> tk.Group:
        by = groups.setdefault(aid, {})
        g = by.get(key)
        if g is None:
            g = by[key] = tk.Group(asset_id=aid, key=key, kind=kind, level=9, **kw)
        return g

    def take(g: tk.Group, level: int, count: int, p1: int, p2: int, overdue: int = 0) -> None:
        g.level = min(g.level, level)
        g.count += count
        g.p1 += p1
        g.p2 += p2
        g.overdue += overdue  # уязвимости пакетов с вышедшим сроком (плитка «Просрочено»)

    is_open = reports._open(ids, now, False)
    scan = Finding.source.notin_(reports.PACKAGE_SOURCES)
    fix = or_(reports.URGENT, reports.IMPORTANT)
    which = [] if below else [or_(fix, Finding.rule_id.in_(sorted(tk.SAME_AS)), Finding.rule_id.like("testssl.%"))]
    rows = (await db.execute(
        select(Finding.asset_id, Finding.source, Finding.rule_id, Finding.location, Finding.severity,
               Finding.priority, Finding.title)
        .where(*is_open, scan, *which)
        .order_by(Finding.asset_id, Finding.id))).all()
    per: dict[int, list] = {}
    for r in rows:
        per.setdefault(r.asset_id, []).append(r)
    for aid, lst in per.items():
        for r, (key, _tool) in zip(lst, tk.rule_keys(lst), strict=True):
            lvl = tk.level(r.source, r.severity, r.priority)
            g = group(aid, key, "rule", title=r.title, severity=r.severity)
            if lvl < g.level:
                g.title, g.severity = r.title, r.severity
            take(g, lvl, 1, int(lvl == 0), int(lvl == 1))
    kind, image, os_pkg = reports._pkg_kind_sql()
    prio = func.min(func.nullif(Finding.priority, ""))
    late = and_(Finding.due_at.is_not(None), Finding.due_at < now)
    for aid, k, img, n, best, p1, p2, pkgs, otype, n_late in (await db.execute(
            select(Finding.asset_id, kind, image, func.count(), prio, func.count().filter(Finding.priority == "P1"),
                   func.count().filter(Finding.priority == "P2"), func.count(func.distinct(Finding.package)),
                   func.min(reports.os_type_sql()).filter(os_pkg), func.count().filter(late))
            .where(*is_open, ~scan, kind.notin_(("lang", tk.WAITING)))
            .group_by(Finding.asset_id, kind, image).order_by(Finding.asset_id, kind, image))).all():
        key = f"image:{img}" if k == "image" else f"pkg:{k}"
        g = group(aid, key, k, image=img or "", os_type=otype or "", kernel=k == "kernel")
        g.packages = int(pkgs)
        take(g, tk.PRIO_LEVEL.get(best or "", 3), int(n), int(p1), int(p2), int(n_late))
    for aid, (by, places, _ws) in (await reports.lang_split(db, ids, now)).items():
        for key, lst in by.items():
            g = group(aid, key, "lang", place=places.get(key) if key != tk.LANG_KEY else None)
            best = min((tk.PRIO_LEVEL.get(r.priority or "", 3) for r in lst), default=3)
            take(g, best, len(lst), sum(1 for r in lst if r.priority == "P1"),
                 sum(1 for r in lst if r.priority == "P2"),
                 sum(1 for r in lst if r.due_at is not None and r.due_at < now))
            if key == tk.LANG_KEY:
                g.names = list(dict.fromkeys(r.package or r.location.split("@", 1)[0] for r in lst))[:5]
    return {aid: classify(list(by.values())) for aid, by in groups.items()}


@dataclass
class Row:
    """Строка «Что сделать» обзора и отчета: одно действие (вид задачи) на нескольких объектах."""
    key: str
    kind: str
    lead: tk.Group
    hint: str = ""
    items: list[str] = field(default_factory=list)
    items_total: int = 0
    kernel: bool = False
    assets: dict[int, int] = field(default_factory=dict)  # объект -> закроет находок к исправлению
    p1: int = 0
    p2: int = 0
    total: int = 0
    level: int = 9
    # задачи строки по объектам (по одной на объект) - для названия, «как сделать» и сроков в отчете
    tasks: list[FixTask] = field(default_factory=list)

    @property
    def groups(self) -> list[tk.Group]:
        return [g for t in self.tasks for g in t.groups]

    @property
    def due(self) -> datetime | None:
        dues = [g.due for g in self.groups if g.due is not None]
        return min(dues) if dues else None

    @property
    def overdue(self) -> int:
        return sum(g.overdue for g in self.groups)


def _row_key(task: FixTask, aid: int) -> str:
    # pkg:lang - разные бинарники на разных серверах: одним действием через серверы не обновить
    if task.kind == "lang":
        return f"lang:{aid}"
    return task.key


def _row_items(task: FixTask, lang: str) -> list[str]:
    if task.kind == "app":
        p = task.groups[0].place
        return (p.parts or p.paths)[:MAX_ITEMS] if p is not None else []
    if task.kind == "lang":
        return task.groups[0].names
    return items(task, lang)


def rows(by_asset: dict[int, list[FixTask]], lang: str) -> list[Row]:
    """Одно и то же действие на нескольких объектах - одна строка; больше всего P1/P2 - первыми."""
    out: dict[str, Row] = {}
    seen: dict[str, set[str]] = {}
    for aid, tasks in by_asset.items():
        for task in tasks:
            key = _row_key(task, aid)
            row = out.get(key)
            if row is None:
                lead = task.groups[0]
                row = out[key] = Row(key=key, kind=task.kind, lead=lead,
                                     hint=lead.place.hint if task.kind == "app" and lead.place else "")
            have = seen.setdefault(key, set())
            for x in _row_items(task, lang):
                if x not in have:
                    have.add(x)
                    if len(row.items) < MAX_ITEMS:
                        row.items.append(x)
            row.items_total = len(have)
            row.tasks.append(task)
            row.kernel = row.kernel or task.kernel
            row.assets[aid] = row.assets.get(aid, 0) + task.p1 + task.p2
            row.p1 += task.p1
            row.p2 += task.p2
            row.total += task.count
            row.level = min(row.level, task.level)
    return sorted(out.values(), key=lambda r: (-(r.p1 + r.p2), -r.p1, -r.total, r.key))


def report_rows(by_asset: dict[int, list[FixTask]], lang: str) -> list[Row]:
    """Строки «Что сделать» отчета: те же, что в обзоре, но по порядку вкладки «Задачи» (разделы, уровень,
    крупные первыми). На одном объекте порядок и номера совпадают с вкладкой (classify)."""
    return sorted(rows(by_asset, lang), key=lambda r: (_ORDER[r.kind], r.level, -len(r.assets), -r.total, r.key))


# менеджер пакетов в подписи команды, когда в строке серверы с разными дистрибутивами
OS_FAMILY = {"deb": "Debian, Ubuntu", "rpm": "RHEL, Fedora", "apk": "Alpine", "windows": "Windows",
             tk.ESU: "Windows Server 2008 R2 - 2012 R2 (ESU)",
             "windows-program": "Windows programs", "msapp": "Microsoft products"}


def task_os_type(task: FixTask, fallback: dict[int, str]) -> str:
    """Менеджер пакетов задачи: из ее групп, иначе - по пакетам ОС снимка объекта (reports.os_types)."""
    got = next((g.os_type for g in task.groups if g.os_type), "")
    return got or (fallback.get(task.groups[0].asset_id, "") if task.groups else "")


def row_text(row: Row, lang: str, os_types: dict[int, str] | None = None) -> dict:
    """Название, «как сделать» и команда строки отчета. Строка одного объекта - как задача на вкладке
    (describe; у задачи из одной группы «как» - от группы), строка нескольких - общим действием: у пакетов ОС
    команда по менеджеру пакетов каждого дистрибутива строки. Команды - подсказка, панель их не выполняет."""
    os_types = os_types or {}
    t = _t(lang)
    if len(row.tasks) == 1:
        task = row.tasks[0]
        d = describe(task, lang, task_os_type(task, os_types))
        if not d["fix"]:
            g = tk.describe(task.groups[0], lang)
            d = {"title": d["title"], "fix": g["fix"], "code": d["code"] or g["code"]}
        return d
    title = row_title(row.kind, row.lead, lang, row.kernel)
    if row.kind == "os":
        types = sorted({tp for tp in (task_os_type(x, os_types) for x in row.tasks) if tp in OS_UPGRADE})
        cmds = [os_code(tp, row.kernel) for tp in types]
        code = "\n".join(cmds) if len(cmds) < 2 else \
            "\n".join(f"# {OS_FAMILY[tp]}\n{c}" for tp, c in zip(types, cmds, strict=True))
        return {"title": title, "fix": t["os_fix" if row.kernel else "os_fix_plain"], "code": code}
    if row.kind == "images":
        return {"title": title, "fix": t["images_fix"], "code": IMAGES_CODE}
    if row.kind == "stale":
        return {"title": title, "fix": t["stale_fix"], "code": ""}
    g = tk.describe(row.lead, lang)
    return {"title": title, "fix": g["fix"], "code": g["code"]}


# ---------------------------------------------------------------- числа словами (отчеты, задание для ИИ)
FORMS = {
    "fix": (("задача к исправлению", "задачи к исправлению", "задач к исправлению"), ("task to fix", "tasks to fix")),
    "tasks": (("задача", "задачи", "задач"), ("task", "tasks")),
    # уязвимости пакетов P1/P2 и находки сканов критичные и высокие («срочно» и «важно» панели)
    "vulns": (("уязвимость P1/P2", "уязвимости P1/P2", "уязвимостей P1/P2"),
              ("P1/P2 vulnerability", "P1/P2 vulnerabilities")),
    # у сайта и подсети это находки сканов, не уязвимости пакетов
    "findings": (("критичная или высокая находка", "критичные или высокие находки", "критичных или высоких находок"),
                 ("critical or high finding", "critical or high findings")),
    "on_assets": (("объекте", "объектах", "объектах"), ("asset", "assets")),
}


def say(n: int, what: str, lang: str) -> str:
    """«3 задачи к исправлению», «12 уязвимостей P1/P2», «5 критичных или высоких находок»."""
    ru, en = FORMS[what]
    return tk.count_text(n, ru, en, lang)


def vulns_word(kind: str) -> str:
    """Чем считать «срочно и важно» объекта: у сайта и подсети - находки сканов, у остальных - уязвимости."""
    return "findings" if kind in ("site", "network") else "vulns"
