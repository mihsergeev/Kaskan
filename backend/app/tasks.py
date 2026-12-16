"""Задачи: одинаковые находки собираются в одну задачу, плюс выводы первой страницы отчета.

Общий модуль для HTML-отчета (app/reports) и вкладки «Задачи» карточки объекта
(GET /api/assets/{id}/tasks): обе показывают одни и те же группы.

Группа - одна задача в пределах объекта:
- находки сканов и сервера - по правилу (guides.rule_key): «порты контейнеров открыты в
  обход файрвола» на четырех контейнерах - одна задача со списком контейнеров;
- уязвимости пакетов сервера - «обновить пакеты ОС» (с исправлением), «обновить
  зависимости приложений» (пакеты языков), «удалить старые ядра» (пакеты неработающих
  ядер, app/match/kernels.py);
- без исправления (match/merge.py) - не задача: делать нечего, только ждать. Такие пакеты -
  группа nofix, блок «Ждем исправления» без срока (WAITING, split_waiting) с подсказками, что
  можно сделать уже сейчас: удалить лишний пакет (app/extras.py), закрыть службу, открытую
  наружу, и статус поставщика (wont_fix, deferred, eol). Опасное без исправления (KEV или
  эксплойт при открытой наружу службе, P1/P2) - задача mitigate «ограничьте доступ»;
- уязвимости образов - по образу: «обновить образ X» (с контейнерами образа и проектами compose).

Зависимости приложений (пакеты языков из SBOM) - задача на каждое приложение, в которое они собраны
(app/pkg_where.py): «Обновить k0s: 120 CVE в 30 пакетах (containerd, runc, kubelet)». Почему не одна
задача с разделами: чинят их по-разному и разными людьми (k0s - обновлением кластера, kaskan-agent -
выпуском панели, свой проект - пересборкой), срок и «принять риск» у каждого свои, а владелец закрывает
задачи по одной. Одно приложение на нескольких серверах - одна строка первой страницы (link_same).
Пакет без пути в SBOM - прежняя задача pkg:lang; если приложений больше MAX_APP_TASKS, менее срочные
тоже уходят в нее, а у каждого пакета в ней видно, где он лежит.

Здесь только логика над уже собранными данными, без базы; тексты на языке отчета
строятся при выводе (describe, highlights), поэтому предпросмотр и файл совпадают.
"""

import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime
from functools import cmp_to_key

from app import extras, guides, pkg_where, selfcheck
from app.match.versions import dpkg_compare

SEV_LEVEL = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PRIO_LEVEL = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
PACKAGE_SOURCES = ("pkg", "image")
TOP_TASKS = 5
MAX_HIGHLIGHTS = 5
_PORTS = re.compile(r"\b(?:tcp|udp)/(\d{1,5})\b")


def level(source: str, severity: str, priority: str) -> int:
    """0 - срочно (критичные, P1), 1 - важно (высокие, P2), дальше по убыванию."""
    if source in PACKAGE_SOURCES:
        return PRIO_LEVEL.get(priority or "", 3)
    return SEV_LEVEL.get(severity, 4)


CATEGORIES = ("containers", "packages", "network", "access", "rules")
_NETWORK = ("docker.port_bypass_firewall", "docker.host_network", "docker.tcp_api", "host.firewall_inactive",
            "k8s.no_network_policy")
_NETWORK_PREFIXES = ("exposure.", "service.", "http.", "tls.", "testssl.", "dns.", "nuclei.", "nuclei_network.",
                     "panel.", "web.", "bitrix.", "onec.", "edge.",
                     "storage.", "apidocs.", "wayback.", "jsapi.")
_ACCESS = ("host.uid0_extra", "host.empty_password", "host.sudo_nopasswd", "host.docker_group",
           "k8s.anonymous_access", "k8s.cluster_admin", "k8s.wildcard_role", "k8s.plain_secret_env")
_UPDATES = ("host.reboot_required", "host.auto_updates_off")
_CONTAINERS = ("k8s.privileged", "k8s.dangerous_caps", "k8s.hostpath", "k8s.host_namespaces", "k8s.image_latest")


def category(g: "Group") -> str:
    """Раздел задачи для фильтра карточки объекта: контейнеры, пакеты, сеть, доступ, правила."""
    key = g.key
    if g.kind != "rule" or key in _UPDATES or key.startswith(("svc.", "weblib.", "tech.")) or key == "bitrix.modules":
        return "packages"
    if key in _NETWORK or key.startswith(_NETWORK_PREFIXES):
        return "network"
    if key.startswith(("host.ssh_", "ssh.")) or key in _ACCESS:
        return "access"
    if key.startswith("docker.") or key in _CONTAINERS:
        return "containers"
    return "rules"


def clip(s, n: int) -> str:
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


_DPKG_KEY = cmp_to_key(dpkg_compare)


def version_key(v: str):
    """Ключ сравнения версий пакетов по правилам dpkg: 7.0.0-43.43 > 7.0.0-9.9 (числа - числами), 1.2~rc1 < 1.2,
    эпоха 1:1.0 > 2.0. Раньше сравнение было «натуральным», и «обновить до» в задаче мог указать пре-релиз
    (~rc1) или версию без эпохи как самую новую. rpm и apk в обычных случаях упорядочиваются так же."""
    return _DPKG_KEY(v or "")


# пакеты ядра: исходный пакет linux и его бинарные, kernel* у rpm; не ядро - прошивки и заголовки libc
NOT_KERNEL = ("linux-firmware", "linux-libc-dev", "linux-base", "linux-tools-common", "linux-sound-base")


def is_kernel_package(name: str) -> bool:
    n = (name or "").lower()
    return (n in ("linux", "kernel") or n.startswith("kernel-")
            or (n.startswith("linux-") and n not in NOT_KERNEL))


def hostport(loc: str) -> str:
    """Хост и порт места находки: «192.0.2.1:6379» из «192.0.2.1:6379» и из «https://host/path» (443)."""
    s = (loc or "").strip().split(" ", 1)[0].lower()
    m = re.match(r"^(https?)://([^/:?#]+)(?::(\d{1,5}))?", s)
    if m:
        return f"{m.group(2)}:{m.group(3) or ('443' if m.group(1) == 'https' else '80')}"
    m = re.match(r"^\[?([0-9a-z.:-]+?)\]?:(\d{1,5})(?:/.*)?$", s)
    return f"{m.group(1)}:{m.group(2)}" if m else ""


# Одно и то же от разных источников: свое правило и шаблоны Nuclei или проверки testssl.sh на том же
# хосте и порту - одна задача, второй источник - строкой «подтверждено также»
SAME_AS = {
    "service.redis_noauth": r"redis",
    "service.memcached_open": r"memcache",
    "service.docker_api": r"docker",
    "service.etcd_open": r"etcd",
    "service.elasticsearch_open": r"elastic",
    "service.kubelet_open": r"kubelet",
    "tls.cert_expired": r"expired|cert_expiration",
    "tls.cert_self_signed": r"self.?signed",
    "http.hsts_missing": r"hsts|strict-transport",
    "testssl.old_tls": r"(deprecated|weak|old).?tls|tls.?1[._-]?[01]\b",
}
# dast - активные проверки веб-приложения (DAST-шаблоны nuclei), rule_id тоже nuclei.<шаблон>;
# nuclei_panels - страницы входа в панели управления (шаблоны nuclei), rule_id panel.<шаблон>;
# nuclei_expose - открытые файлы и API сайта (шаблоны nuclei уровня info), rule_id web.<группа>.<шаблон>
OTHER_TOOLS = {"nuclei": "nuclei", "nuclei_network": "nuclei", "dast": "nuclei", "nuclei_panels": "nuclei",
               "nuclei_expose": "nuclei", "testssl": "testssl.sh"}


@dataclass
class PkgItem:
    package: str
    version: str
    fix: str
    cves: list[str] = field(default_factory=list)  # примеры, самые срочные первыми
    total: int = 0  # всего CVE у пакета
    # где лежит пакет: у задачи приложения - его бинарники (containerd, runc), у общей задачи pkg:lang -
    # приложения («k0s (containerd)», путь)
    where: list[str] = field(default_factory=list)
    # только в блоке «Ждем исправления» (nofix): статус поставщика, служба открыта наружу,
    # подсказка «похоже, лишний» (app/extras.py)
    state: str = ""
    exposed: bool = False
    extra: extras.Extra | None = None


# группа без исправления: не задача, а блок «Ждем исправления»
WAITING = "nofix"
# опасное без исправления (P1/P2: KEV, эксплойт при открытой службе) - задача «ограничьте доступ»
MITIGATE = "mitigate"
# программы Windows (windows-program:...): обновляются установщиком производителя или winget
WINAPP = "winapp"
# продукты Microsoft поверх Windows (msapp:...): Exchange, SQL Server, .NET - их собственные обновления
MSAPP = "msapp"
# os_type задач ОС Windows, снятой с поддержки (2008 R2 - 2012 R2): обновления только по ESU
ESU = "windows-esu"


# зависимости приложений: задача на приложение (app:<ключ>) и общая - без пути или сверх MAX_APP_TASKS
LANG_KEY = "pkg:lang"
APP_PREFIX = "app:"
MAX_APP_TASKS = 10
MAX_PLACE_PATHS = 20


@dataclass
class Place:
    """Где лежат пакеты задачи: приложение (app/pkg_where.py) или образ и его контейнеры."""
    kind: str  # binary | library | project | image
    key: str
    app: str  # имя крупно: k0s, kaskan-agent, shop, путь, образ
    hint: str = ""  # как обновлять (pkg_where: distro, kaskan, snap, ospkg, env, syspy, project, npm_global, app, path)
    parts: list[str] = field(default_factory=list)  # бинарники приложения: containerd, runc, kubelet
    paths: list[str] = field(default_factory=list)  # пути файлов или корень проекта (окружения)
    os_packages: list[str] = field(default_factory=list)  # пакеты ОС, из которых приложение
    containers: list[str] = field(default_factory=list)  # образ: запущенные на нем контейнеры
    compose: list[str] = field(default_factory=list)  # образ: проекты compose этих контейнеров


def app_key(w: pkg_where.Where) -> str:
    return APP_PREFIX + w.key[:300]


def add_where(places: dict[str, Place], w: pkg_where.Where) -> None:
    """Добавляет путь к месту своего приложения (бинарники и пути без повторов)."""
    p = places.get(app_key(w))
    if p is None:
        p = places[app_key(w)] = Place(kind=w.kind, key=w.key, app=w.app, hint=w.hint)
    if w.part and w.part not in p.parts:
        p.parts.append(w.part)
    if w.path and w.path not in p.paths and len(p.paths) < MAX_PLACE_PATHS:
        p.paths.append(w.path)
    for x in w.os_packages:
        if x not in p.os_packages:
            p.os_packages.append(x)


def split_apps(rows: list, wheres: dict[str, list[pkg_where.Where]],
               limit: int = MAX_APP_TASKS) -> tuple[dict[str, list], dict[str, Place]]:
    """Находки зависимостей приложений одного объекта по задачам: ключ задачи -> находки, и места.

    rows - находки (location, rule_id, priority); wheres - место находки (pkg_key) -> пути из SBOM.
    Находка в двух приложениях (один модуль в k0s и kaskan-agent) входит в обе задачи: обновлять надо
    оба. Без пути - LANG_KEY. Приложений больше limit - менее срочные (по приоритету, затем по числу
    CVE) уходят в LANG_KEY; места остаются у всех, чтобы у пакетов было видно, где они."""
    by: dict[str, list] = {}
    places: dict[str, Place] = {}
    for r in rows:
        ws = wheres.get(r.location) or []
        keys = list(dict.fromkeys(app_key(w) for w in ws))
        for w in ws:
            add_where(places, w)
        for k in keys or [LANG_KEY]:
            by.setdefault(k, []).append(r)
    apps = [k for k in by if k != LANG_KEY]
    if len(apps) > limit:
        def rank(k: str) -> tuple:
            return (min(PRIO_LEVEL.get(r.priority or "", 3) for r in by[k]), -len({r.rule_id for r in by[k]}), k)
        for k in sorted(apps, key=rank)[limit:]:
            rest = by.setdefault(LANG_KEY, [])
            have = {id(r) for r in rest}
            rest.extend(r for r in by.pop(k) if id(r) not in have)
    for p in places.values():
        p.parts.sort()
    return by, places


def where_labels(key: str, ws: list[pkg_where.Where]) -> list[str]:
    """«Где» строки пакета: в задаче приложения - его бинарники, в общей - приложения."""
    if key.startswith(APP_PREFIX):
        own = [w for w in ws if app_key(w) == key]
        return list(dict.fromkeys(w.part for w in own if w.part))
    return list(dict.fromkeys(pkg_where.label(w) for w in ws))


def lang_items(key: str, rows: list, wheres: dict[str, list[pkg_where.Where]]) -> list[PkgItem]:
    """Строки пакетов задачи зависимостей: пакет, «было -> станет», CVE и где он лежит.

    rows - находки задачи (location, rule_id, priority, package, package_version, fix_version), срочные
    первыми; строки - самые срочные и с большим числом CVE первыми."""
    acc: dict[str, dict] = {}
    for r in rows:
        name = r.package or r.location
        it = acc.setdefault(name, {"vers": set(), "fixes": set(), "ids": [], "prio": 9, "where": []})
        it["vers"].add(r.package_version or "")
        it["fixes"].add(r.fix_version or "")
        it["ids"].append(r.rule_id)
        it["prio"] = min(it["prio"], PRIO_LEVEL.get(r.priority or "", 3))
        for w in where_labels(key, wheres.get(r.location) or []):
            if w not in it["where"]:
                it["where"].append(w)
    out = []
    for name, it in sorted(acc.items(), key=lambda kv: (kv[1]["prio"], -len(set(kv[1]["ids"])), kv[0])):
        vers = sorted((v for v in it["vers"] if v), key=version_key)
        fix = max((v for v in it["fixes"] if v), key=version_key, default="")
        ids = list(dict.fromkeys(it["ids"]))
        out.append(PkgItem(name, vers[0] if vers else "", fix, ids[:2], len(ids), where=it["where"][:20]))
    return out


def image_places_of(imgs: list, report: dict | None) -> dict[str, Place]:
    """(образ, контейнеры) из image_sboms и отчет снимка -> место образа с проектами compose."""
    compose: dict[str, str] = {}
    docker = report.get("docker") if isinstance(report, dict) else None
    containers = docker.get("containers") if isinstance(docker, dict) else None
    for c in containers if isinstance(containers, list) else []:
        if isinstance(c, dict) and c.get("name") and c.get("compose_project"):
            compose[str(c["name"])] = str(c["compose_project"])[:64]
    out: dict[str, Place] = {}
    for image, names in imgs:
        p = out.setdefault(image, Place(kind=pkg_where.IMAGE, key=image, app=image))
        p.containers = sorted(set(p.containers) | {str(c)[:128] for c in names or []})[:50]
        p.compose = sorted({compose[n] for n in p.containers if n in compose})[:20]
    return out


def split_waiting(groups: list["Group"]) -> tuple[list["Group"], "Group | None"]:
    """Задачи и группа «Ждем исправления» (или None)."""
    waiting = next((g for g in groups if g.kind == WAITING), None)
    return [g for g in groups if g.kind != WAITING], waiting


@dataclass
class Evidence:
    """Что именно нашла проверка в одном месте группы: улика находки (недоверенные данные скана).

    kind: header - заголовок раскрывает версию (name: value); service - уязвимая версия службы (name - продукт,
    value - версия, cves - самые серьезные, total - сколько всего, fix - версия с исправлением); ciphers - слабые
    наборы шифров по адресу (items, text - что сказал testssl.sh); missing - нет заголовка name; text - доказательство
    находки как есть; place - место без улики (рядом с местами, где она есть); lib - уязвимая JS-библиотека сайта
    (как service, text - адрес файла). Выводится через evidence_parts и
    экранирование каждого вывода."""
    kind: str
    where: str
    name: str = ""
    value: str = ""
    fix: str = ""
    cves: list[str] = field(default_factory=list)
    total: int = 0
    items: list[str] = field(default_factory=list)
    text: str = ""
    likely: bool = False  # служба со скрытой версией: «вероятно затронута»
    # служба со скрытой версией, value - последняя известная, не подтвержденная (seen - когда видели, «?» - неизвестно)
    seen: str = ""


@dataclass
class Group:
    asset_id: int
    key: str
    kind: str  # rule | kernel | oldkernel | os | winapp | msapp | lang | mitigate | nofix | image
    level: int
    severity: str = ""  # лучшая важность (находки сканов)
    priority: str = ""  # лучший приоритет (пакеты)
    count: int = 0  # находок в группе
    containers: int = 0  # для правил по контейнерам
    packages: int = 0
    cves: int = 0
    due: datetime | None = None
    overdue: int = 0
    kernel: bool = False
    os_type: str = ""
    image: str = ""
    # для находок сканов: исходные тексты первой (самой важной) находки и места
    lead: int = 0  # номер этой первой находки (reports.scan_groups догружает по нему описание и рекомендацию)
    title: str = ""
    remediation: str = ""
    description: str = ""
    where: list[str] = field(default_factory=list)
    items: list[PkgItem] = field(default_factory=list)
    names: list[str] = field(default_factory=list)  # пакеты ОС для команды обновления (удаления у oldkernel)
    old_kernels: list[str] = field(default_factory=list)  # сборки старых ядер: 6.8.0-100
    also: list[str] = field(default_factory=list)  # те же задачи на других объектах
    confirmed: list[str] = field(default_factory=list)  # другие источники о том же (nuclei, testssl.sh)
    dupes: int = 0  # из count - находок других источников о том же месте
    place: Place | None = None  # зависимости приложения или образ: где лежат пакеты
    # из count - находок уровня 0 и 1 (P1/критичные, P2/высокие): заполняет app/fix_tasks.py для списка
    # объектов и обзора («сколько закроет»), у групп вкладки и отчета - 0
    p1: int = 0
    p2: int = 0
    # что именно найдено по местам группы (улики находок): заголовок с версией, служба с CVE, шифры
    evidence: list[Evidence] = field(default_factory=list)


# ---------------------------------------------------------------- улики находок группы
MAX_EVIDENCE = 50
EVIDENCE_CVES = 5
MAX_EVIDENCE_ITEMS = 40
# mail - почта домена из DNS (SPF глубже, DMARC sp/pct, DKIM, запись MTA-STS, TLS-RPT), mta_sts - политика MTA-STS;
# ct - сертификаты из журналов CT против CAA, dns_dangling - висящие MX и NS, dns_lame - NS не отвечают за зону;
# apidocs - документация API (OpenAPI, GraphQL) и служебные эндпоинты (Actuator, страницы отладки)
# storage - облачные хранилища из ссылок сайта; wayback - старые адреса сайта из веб-архива; jsapi - пути API из
# JS-файлов сайта
SCAN_SOURCES = ("http", "tls_cert", "testssl", "service", "ports", "ssh", "dns", "nuclei", "nuclei_network",
                "dast", "nuclei_panels", "dns_axfr", "takeover", "security_txt", "nuclei_expose", "webcrawl", "bitrix",
                "onec", "mail", "mta_sts", "edge", "ct", "dns_dangling", "dns_lame",
                "storage", "apidocs", "wayback", "jsapi")
# заголовки, которых нет: какой именно (по правилу; в группе из нескольких правил, как http.security_headers, -
# по правилу находки)
MISSING_HEADER = {
    "http.csp_missing": "Content-Security-Policy",
    "http.hsts_missing": "Strict-Transport-Security",
    "http.clickjacking": "X-Frame-Options / Content-Security-Policy frame-ancestors",
    "http.nosniff_missing": "X-Content-Type-Options",
    "http.referrer_policy_missing": "Referrer-Policy",
}
CIPHER_KEYS = ("testssl.cbc", "testssl.3des", "testssl.rc4", "testssl.weak_ciphers", "testssl.beast")
SVC_KEYS = ("svc.update", "svc.likely", "tech.update")  # tech.update - CMS, плагины, веб-приложения
LIB_KEY = "weblib.update"  # уязвимые JS-библиотеки сайта (guides.rule_key для weblib.*)
_ADVISORY = re.compile(r"^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})$")
_LIB_FILE = re.compile(r"(?:^|; )file (https?://[^\s,;]{1,300})")
_CIPHER = re.compile(r"\b[A-Z0-9]+(?:-[A-Z0-9]+)+\b")
_CIPHERS_TAIL = re.compile(r";\s*ciphers:\s*(.*)$", re.S)
_HEADER = re.compile(r"^([A-Za-z0-9-]{1,64}):\s*(.+)$", re.S)
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
# находка svc по последней известной версии (match/services.finding): «... was last seen on 2026-12-14: ...»
HIDDEN_TITLE = "(version hidden)"
_LAST_SEEN = re.compile(r"was last seen on (\d{4}-\d\d-\d\d|\?)")


def header_name(name: str) -> str:
    """Имя заголовка в привычном виде: server -> Server, x-powered-by -> X-Powered-By."""
    return "-".join(p[:1].upper() + p[1:] for p in name.split("-"))


def _ciphers(text: str) -> tuple[str, list[str]]:
    """(что сказал testssl.sh, наборы шифров) из доказательства: «offered; ciphers: A, B» (сканер с 0.x) или
    сами имена в тексте (BEAST: «TLS1: ECDHE-RSA-AES256-SHA AES256-SHA»)."""
    m = _CIPHERS_TAIL.search(text)
    if m:
        head, tail = text[:m.start()], m.group(1)
    else:
        head, tail = text, text
    names = [n for n in _CIPHER.findall(tail) if n.endswith(("SHA", "SHA256", "SHA384", "MD5")) or "CBC" in n]
    if not m and names:
        head = ""  # текст и есть список шифров
    return clip(head, 200), list(dict.fromkeys(names))


def _add(out: list[Evidence], ev: Evidence) -> None:
    """Добавляет улику; одно место с тем же видом и именем - одна строка (CVE и шифры складываются).
    Текстовые улики одного места с разным текстом - разные строки (два ключа на одной странице)."""
    for x in out:
        if (x.kind, x.where, x.name, x.value) == (ev.kind, ev.where, ev.name, ev.value) and (
                ev.kind != "text" or x.text == ev.text):
            if ev.kind in ("service", "lib"):
                x.text = x.text or ev.text  # lib: адрес файла - из первой находки, где он есть
                x.total += ev.total
                x.cves.extend(c for c in ev.cves if c not in x.cves)
                if ev.fix and (not x.fix or version_key(ev.fix) > version_key(x.fix)):
                    x.fix = ev.fix
            elif ev.kind == "ciphers":
                x.items.extend(i for i in ev.items if i not in x.items)
                if ev.text and ev.text not in x.text:
                    x.text = clip(f"{x.text}; {ev.text}" if x.text else ev.text, 400)
            return
    if len(out) < MAX_EVIDENCE:
        out.append(ev)


def evidence_of(key: str, f) -> Evidence | None:
    """Улика одной находки группы key (f - строка находки: location, evidence, rule_id; у служб - package,
    package_version, fix_version). None - показывать нечего, кроме места (оно уже в where)."""
    loc = f.location or ""
    where = clip(loc, 200)
    ev = (getattr(f, "evidence", "") or "").strip()
    if key in SVC_KEYS:
        cve = f.rule_id.rsplit(".", 1)[-1]
        seen = ""
        if key == "svc.update" and (getattr(f, "title", "") or "").endswith(HIDDEN_TITLE):
            m = _LAST_SEEN.search(ev)
            seen = m.group(1) if m else "?"
        return Evidence(kind="service", where=hostport(loc) or where, name=clip(getattr(f, "package", "") or "", 100),
                        value=clip(getattr(f, "package_version", "") or "", 100),
                        fix=clip(getattr(f, "fix_version", "") or "", 100),
                        cves=[cve] if _CVE.match(cve) else [], total=1, likely=key == "svc.likely", seen=seen)
    if key == LIB_KEY:
        adv = f.rule_id.removeprefix("weblib.")
        file = _LIB_FILE.search(ev)
        return Evidence(kind="lib", where=hostport(loc) or where, name=clip(getattr(f, "package", "") or "", 100),
                        value=clip(getattr(f, "package_version", "") or "", 100),
                        fix=clip(getattr(f, "fix_version", "") or "", 100),
                        cves=[adv] if _ADVISORY.match(adv) else [], total=1,
                        text=clip(file.group(1), 200) if file else "")
    if key.startswith("http.version_disclosure."):
        m = _HEADER.match(ev)
        if m:
            return Evidence(kind="header", where=where, name=header_name(m.group(1)), value=clip(m.group(2), 200))
    if f.rule_id in MISSING_HEADER or key in MISSING_HEADER:
        return Evidence(kind="missing", where=where, name=MISSING_HEADER.get(f.rule_id) or MISSING_HEADER[key])
    if (((key.startswith("web.") and key != "web.sourcemap")
            or key.startswith(("bitrix.", "onec.", "edge.", "apidocs.", "wayback.", "jsapi.")))
            and f.source in SCAN_SOURCES):
        # группа из разных шаблонов, типов ключей, проверок 1С-Битрикс, 1С и устройств: в строке - что именно (название
        # находки)
        # и улика, если есть (у секрета - замаскированный ключ); где - адрес совпадения
        title = clip(getattr(f, "title", "") or "", 120)
        shown = ev if ev and ev not in loc else ""
        # улика шаблонов nuclei начинается с его названия («Nginx Config - Detect; ...»): не повторяем его
        if title and shown.startswith(title):
            shown = shown[len(title):].lstrip("; ")
        text = " · ".join(x for x in (title, shown) if x)
        return Evidence(kind="text", where=where, text=clip(text, 300)) if text else None
    if key in CIPHER_KEYS and ev:
        text, names = _ciphers(ev)
        tid = f.rule_id.removeprefix("testssl.")
        return Evidence(kind="ciphers", where=hostport(loc) or where, items=names[:MAX_EVIDENCE_ITEMS],
                        text=clip(f"{tid}: {text}", 200) if text else "")
    if ev and f.source in SCAN_SOURCES and ev not in loc:
        return Evidence(kind="text", where=where, text=clip(ev, 300))
    return None


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def group_evidence(key: str, findings: list) -> list[Evidence]:
    """Улики группы по ее находкам (свои правила, без подтверждений другими инструментами). У служб CVE
    самые серьезные первыми (важность, затем CVSS), не больше EVIDENCE_CVES в строке."""
    ordered = sorted(findings, key=lambda f: (_SEV_RANK.get(f.severity, 9), -(getattr(f, "cvss", None) or 0),
                                              f.rule_id))
    out: list[Evidence] = []
    bare: list[str] = []
    for f in ordered:
        ev = evidence_of(key, f)
        if ev is not None:
            _add(out, ev)
        else:
            bare.append(_where(f))
    if not out:
        return []  # улик нет ни у одной находки: группа показывает места (where), как раньше
    for w in dict.fromkeys(bare):
        # место без улики не теряется рядом с местами с уликами
        _add(out, Evidence(kind="place", where=w))
    for ev in out:
        ev.cves = ev.cves[:EVIDENCE_CVES]
        ev.items = ev.items[:MAX_EVIDENCE_ITEMS]
    return out


EV_TEXT = {
    "ru": {
        "header": "заголовок {x}",
        "missing": "нет заголовка {x}",
        "hidden": "{x} (версия скрыта)",
        "hidden_known": "{x} (версия скрыта, последняя известная от {d}, не подтверждена)",
        "cves": "CVE ({n}): {list}",
        "fixed": "исправлено в {x}",
        "update": "обновите {name} с {old} до {new} или закройте порт {port} от интернета",
        "update_nofix": "обновите {name} до версии с исправлением из бюллетеня или закройте порт {port} от интернета",
        "check": "проверьте установленную версию {name} на сервере и обновите, если она затронута",
        "ciphers": "слабые наборы шифров ({n}): {list}",
        "more": " +{n}",
        "lib_update": "обновите {name} с {old} до {new} или новее",
        "lib_update_nofix": "обновите {name} до версии с исправлением из бюллетеня",
        "file": "файл {x}",
    },
    "en": {
        "header": "header {x}",
        "missing": "no {x} header",
        "hidden": "{x} (version hidden)",
        "hidden_known": "{x} (version hidden, last known on {d}, not confirmed)",
        "cves": "CVE ({n}): {list}",
        "fixed": "fixed in {x}",
        "update": "upgrade {name} from {old} to {new} or close port {port} to the internet",
        "update_nofix": "upgrade {name} to the fixed version from the advisory or close port {port} to the internet",
        "check": "check the installed {name} version on the server and upgrade it if it is affected",
        "ciphers": "weak cipher suites ({n}): {list}",
        "more": " +{n}",
        "lib_update": "upgrade {name} from {old} to {new} or later",
        "lib_update_nofix": "upgrade {name} to the fixed version from the advisory",
        "file": "file {x}",
    },
}


def _same(s: str) -> str:
    return s


def evidence_parts(ev: Evidence, lang: str, wrap=_same) -> tuple[str, str]:
    """(что найдено, что сделать) одной строкой на языке вывода. Данные скана идут только через wrap: в HTML -
    как есть (вся строка затем экранируется), в «Передать ИИ» - кодом. Шаблоны - свои, без разметки."""
    t = EV_TEXT["ru" if lang == "ru" else "en"]
    if ev.kind == "header":
        return t["header"].format(x=wrap(f"{ev.name}: {ev.value}")), ""
    if ev.kind == "missing":
        return t["missing"].format(x=ev.name), ""
    if ev.kind == "service":
        product = " ".join(x for x in (ev.name, ev.value) if x) or "-"
        what = [t["hidden"].format(x=wrap(ev.name or "-")) if ev.likely
                else t["hidden_known"].format(x=wrap(product), d=wrap(ev.seen)) if ev.seen else wrap(product)]
        if ev.cves:
            more = t["more"].format(n=ev.total - len(ev.cves)) if ev.total > len(ev.cves) else ""
            what.append(t["cves"].format(n=ev.total, list=", ".join(wrap(c) for c in ev.cves) + more))
        if ev.fix:
            what.append(t["fixed"].format(x=wrap(ev.fix)))
        port = ev.where.rpartition(":")[2] if ":" in ev.where else ev.where
        name = wrap(ev.name or "-")
        if ev.likely or ev.seen:
            act = t["check"].format(name=name)
        elif ev.fix and ev.value:
            act = t["update"].format(name=name, old=wrap(ev.value), new=wrap(ev.fix), port=wrap(port))
        else:
            act = t["update_nofix"].format(name=name, port=wrap(port))
        return " · ".join(what), act
    if ev.kind == "lib":
        what = [wrap(" ".join(x for x in (ev.name, ev.value) if x) or "-")]
        if ev.cves:
            more = t["more"].format(n=ev.total - len(ev.cves)) if ev.total > len(ev.cves) else ""
            what.append(t["cves"].format(n=ev.total, list=", ".join(wrap(c) for c in ev.cves) + more))
        if ev.fix:
            what.append(t["fixed"].format(x=wrap(ev.fix)))
        if ev.text:
            what.append(t["file"].format(x=wrap(ev.text)))
        name = wrap(ev.name or "-")
        act = (t["lib_update"].format(name=name, old=wrap(ev.value), new=wrap(ev.fix)) if ev.fix and ev.value
               else t["lib_update_nofix"].format(name=name))
        return " · ".join(what), act
    if ev.kind == "ciphers":
        parts = []
        if ev.items:
            parts.append(t["ciphers"].format(n=len(ev.items), list=", ".join(wrap(i) for i in ev.items)))
        if ev.text:
            parts.append(wrap(ev.text))
        return " · ".join(parts), ""
    if ev.kind == "place" or not ev.text:
        return "", ""
    return wrap(ev.text), ""


def _where(f) -> str:
    """Короткое «где» для находки: имя контейнера с портами, сервис с портом, место."""
    loc = f.location or ""
    if loc.startswith("container:"):
        name = loc.removeprefix("container:")
        if f.rule_id == "docker.port_bypass_firewall":
            ports = list(dict.fromkeys(_PORTS.findall(f.evidence or "")))
            return clip(f"{name} " + " ".join(f":{p}" for p in ports), 80) if ports else name
        ev = f.evidence or ""
        detail = ev.split(": ", 1)[1] if ": " in ev else ""
        return clip(f"{name}: {detail}", 80) if detail else name
    if f.rule_id.startswith("exposure.public_port."):
        svc = (f.title or "").replace(" reachable from the internet", "")
        return clip(f"{svc} {loc}", 80)
    if loc and f.evidence and f.source == "host" and f.evidence not in loc:
        return clip(f"{loc}: {f.evidence}", 80)
    return clip(loc or f.evidence or "-", 80)


def rule_keys(findings: list) -> list[tuple[str, str]]:
    """Для каждой находки сканов и сервера: (ключ группы, имя инструмента, если находка подтверждает
    свое правило). Те же ключи у rule_groups и у списка находок задачи (карточка объекта)."""
    # места своих правил, о которых могут писать и чужие инструменты
    own = {(guides.rule_key(f.rule_id), hostport(f.location)) for f in findings
           if f.source not in OTHER_TOOLS and guides.rule_key(f.rule_id) in SAME_AS}

    def key_of(f) -> tuple[str, str]:
        if f.source in OTHER_TOOLS and own:
            hp = hostport(f.location)
            ident = f.rule_id.split(".", 1)[-1]
            for k, rx in SAME_AS.items():
                if (k, hp) in own and re.search(rx, ident, re.I):
                    return k, OTHER_TOOLS[f.source]
        return guides.rule_key(f.rule_id), ""

    return [key_of(f) for f in findings]


def rule_groups(asset_id: int, findings: list, now: datetime) -> list[Group]:
    """Группы находок сканов и сервера одного объекта (findings - открытые, видимые)."""
    out: dict[str, Group] = {}
    keys = {id(f): k for f, k in zip(findings, rule_keys(findings), strict=True)}
    # группа начинается со своей находки: ее название, места и рекомендация
    ordered = sorted(findings, key=lambda f: (bool(keys[id(f)][1]), SEV_LEVEL.get(f.severity, 9), f.title,
                                              f.id or 0))
    for f in ordered:
        key, tool = keys[id(f)]
        lvl = level(f.source, f.severity, f.priority)
        g = out.get(key)
        if g is None:
            g = out[key] = Group(asset_id=asset_id, key=key, kind="rule", level=lvl, severity=f.severity,
                                 priority=f.priority or "", lead=f.id or 0, title=f.title,
                                 remediation=f.remediation, description=f.description)
        g.count += 1
        if lvl < g.level:
            g.level, g.severity = lvl, f.severity
        if f.due_at is not None:
            g.due = f.due_at if g.due is None else min(g.due, f.due_at)
            if f.due_at < now:
                g.overdue += 1
        if tool:
            g.dupes += 1
            if tool not in g.confirmed:
                g.confirmed.append(tool)
            continue
        w = _where(f)
        if w not in g.where:
            g.where.append(w)
    own: dict[str, list] = {}
    for f in ordered:
        key, tool = keys[id(f)]
        if not tool:
            own.setdefault(key, []).append(f)
    for g in out.values():
        conts = {f.location for f in findings if keys[id(f)][0] == g.key
                 and (f.location or "").startswith("container:")}
        if conts and len(conts) == g.count:
            g.containers = len(conts)
        g.evidence = group_evidence(g.key, own.get(g.key, []))
    return list(out.values())


def package_group(asset_id: int, row: dict) -> Group:
    """Группа уязвимостей пакетов из агрегата (reports.package_aggregates)."""
    prio = row["priority"] or ""
    kind = row["kind"]
    key = row.get("key") or (f"image:{row['image']}" if kind == "image" else f"pkg:{kind}")
    return Group(asset_id=asset_id, key=key, kind=kind, level=PRIO_LEVEL.get(prio, 3), priority=prio,
                 count=row["count"], cves=row["cves"], packages=row["packages"], due=row["due"],
                 overdue=row["overdue"], kernel=kind == "kernel", os_type=row["os_type"] or "",
                 image=row["image"] or "", place=row.get("place"))


def order(groups: list[Group], crit: dict[int, str] | None = None) -> list[Group]:
    crit = crit or {}

    def k(g: Group):
        return (g.level, g.overdue == 0, g.due is None, g.due.timestamp() if g.due else 0,
                {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(crit.get(g.asset_id, "medium"), 2),
                -g.count, g.key)
    return sorted(groups, key=k)


def link_same(groups: list[Group], names: dict[int, str]) -> None:
    """Отмечает у каждой группы объекты, где есть такая же задача (правило, ядро, тот же образ)."""
    by_key: dict[str, list[Group]] = {}
    for g in groups:
        by_key.setdefault(g.key, []).append(g)
    for same in by_key.values():
        if len(same) > 1:
            for g in same:
                g.also = sorted(names[o.asset_id] for o in same if o.asset_id != g.asset_id)


@dataclass
class Task:
    """Строка «Что сделать и до какого срока»: группа или одинаковые группы на разных объектах."""
    groups: list[Group]

    @property
    def lead(self) -> Group:
        return self.groups[0]

    @property
    def level(self) -> int:
        return min(g.level for g in self.groups)

    @property
    def due(self) -> datetime | None:
        dues = [g.due for g in self.groups if g.due is not None]
        return min(dues) if dues else None

    @property
    def overdue(self) -> int:
        return sum(g.overdue for g in self.groups)

    @property
    def count(self) -> int:
        return sum(g.count for g in self.groups)


def top_tasks(groups: list[Group], crit: dict[int, str] | None = None, limit: int = TOP_TASKS,
              max_level: int = 2) -> list[Task]:
    """Главные задачи области: одна и та же задача на разных объектах (правило, ядро, пакеты ОС,
    тот же образ) - одна строка со списком объектов."""
    tasks: list[Task] = []
    seen: dict[str, Task] = {}
    for g in order([g for g in groups if g.level <= max_level], crit):
        if g.key in seen:
            seen[g.key].groups.append(g)
            continue
        t = seen[g.key] = Task([g])
        tasks.append(t)
    return tasks[:limit]


# ---------------------------------------------------------------- тексты
def plural(n: int, forms: tuple[str, str, str]) -> str:
    """Русское число: 1 находка, 2 находки, 5 находок."""
    n10, n100 = n % 10, n % 100
    if n10 == 1 and n100 != 11:
        return forms[0]
    if 2 <= n10 <= 4 and not 12 <= n100 <= 14:
        return forms[1]
    return forms[2]


def count_text(n: int, ru: tuple[str, str, str], en: tuple[str, str], lang: str) -> str:
    if lang == "ru":
        return f"{n} {plural(n, ru)}"
    return f"{n} {en[0] if n == 1 else en[1]}"


FINDINGS = (("находка", "находки", "находок"), ("finding", "findings"))
CONTAINERS = (("контейнер", "контейнера", "контейнеров"), ("container", "containers"))
TASKS = (("задаче", "задачам", "задачам"), ("task", "tasks"))
NODES = (("узел", "узла", "узлов"), ("node", "nodes"))


def _in_packages(n: int, lang: str, programs: bool = False) -> str:
    if programs:
        if lang == "ru":
            return f"{n} {'программе' if n % 10 == 1 and n % 100 != 11 else 'программах'}"
        return f"{n} program{'' if n == 1 else 's'}"
    if lang == "ru":
        return f"{n} {'пакете' if n % 10 == 1 and n % 100 != 11 else 'пакетах'}"
    return f"{n} package{'' if n == 1 else 's'}"


PKG_TEXT = {
    "ru": {
        "kernel": ("Обновить ядро Linux и перезагрузить: {k}",
                   "Установите новое ядро из репозитория ОС и перезагрузите сервер в окно обслуживания: исправления "
                   "ядра работают только после перезагрузки. После перезагрузки удалите старые ядра."),
        "os": ("Обновить пакеты: {k} в {n}", "Обновите пакеты до исправленных версий из репозитория ОС."),
        "os_windows": ("Обновить Windows: {k}",
                       "Установите последнее накопительное обновление через Windows Update или WSUS и перезагрузите "
                       "сервер."),
        "os_esu": ("Windows снята с поддержки: {k}",
                   "Эта версия Windows снята с поддержки: обновления безопасности выходят только по подписке ESU "
                   "(Extended Security Updates). С ESU установите последний ежемесячный накопительный пакет и "
                   "перезагрузите сервер; без ESU исправлений не будет - план: миграция на поддерживаемую "
                   "Windows Server."),
        "winapp": ("Обновить программы Windows: {k} в {n}",
                   "Обновите программы до исправленных версий установщиком производителя или через winget, где он "
                   "есть. Windows Update их не обновляет. Программу, которая не нужна, удалите."),
        "msapp": ("Обновить продукты Microsoft: {k} в {n}",
                  "Установите обновления безопасности продуктов: SU для Exchange Server, обновление GDR или CU для "
                  "SQL Server, новый выпуск среды .NET. Номер KB и сборка - в каждой находке. Exchange 2016/2019 "
                  "сняты с поддержки: план - переход на Exchange Server Subscription Edition."),
        "lang": ("Обновить зависимости приложений: {k} в {n}",
                 "Обновите зависимости в проекте приложения до исправленных версий и пересоберите его."),
        "oldkernel": ("Удалить старые ядра: {k}",
                      "Удалите пакеты старых ядер: apt-get purge с их именами (autoremove не берет поставленные "
                      "вручную), затем apt-get autoremove --purge; в RHEL - dnf remove --oldinstallonly. "
                      "Работающее ядро не затрагивается, перезагрузка не нужна."),
        "nofix": ("Ждем исправления от вендора: {k} в {n}",
                  "Исправлений пока нет; уведомим, когда выйдут."),
        "mitigate": ("Исправления нет: ограничьте доступ к {svc}",
                     "Обновить пока не на что. Закройте доступ к службе снаружи фаерволом или привяжите ее к "
                     "127.0.0.1 (блок «Что видно из интернета»), отключите ее, если она не нужна, и следите за "
                     "бюллетенем поставщика. Когда исправление выйдет, панель пришлет событие «Вышло исправление», "
                     "и задача станет обычным обновлением."),
        "why_mitigate": ("Исправления от поставщика нет, а уязвимость опасна уже сейчас: она в каталоге KEV "
                         "(ее используют в атаках) или для нее есть эксплойт, а служба открыта наружу."),
        "image": ("Обновить образ {image}: {k} в {n}",
                  "Пересоберите образ на обновленной базе или возьмите новый тег, затем пересоздайте контейнеры."),
        # компонент самой панели (app/selfcheck): обновляется Kaskan целиком
        "panel": ("Обновить Kaskan ({image}): {k} в {n}",
                  "Установите свежий выпуск Kaskan: компоненты панели обновляются вместе с ней. Если исправления "
                  "еще нет ни в одном выпуске, сообщите о нем в проект Kaskan."),
        # зависимости одного приложения (app/pkg_where.py): как обновлять - по подсказке места
        "app": "Обновить {app}: {k} в {n}",
        "app_fix": {
            "distro": ("Зависимости вшиты в бинарники {app}, отдельно их не обновить: обновите {app} до выпуска "
                       "с исправленными компонентами. В кластере - по одному узлу, по инструкции обновления {app}."),
            "kaskan": ("Это агент Kaskan: установите свежий выпуск панели, и агент обновится сам. Если исправления "
                       "еще нет ни в одном выпуске, сообщите о нем в проект Kaskan."),
            "snap": "Зависимости вшиты в snap-пакет {app}: обновите его (snap refresh {app}).",
            "ospkg": ("Бинарники из пакета ОС {pkgs}: обновите пакет из репозитория ОС или поставщика, когда выйдет "
                      "сборка с исправленными зависимостями."),
            "env": ("Обновите пакеты в окружении {path} до исправленных версий (pip install -U) и перезапустите "
                    "приложение, которое его использует."),
            "syspy": ("Каталог системного Python {path}: обычно его наполняют пакеты ОС (python3-*) - тогда "
                      "обновите их из репозитория ОС; поставленное через pip обновите pip."),
            "project": ("Обновите зависимости проекта {path} до исправленных версий (lock-файл), пересоберите "
                        "и перезапустите приложение."),
            "npm_global": "Глобальный пакет npm {app}: обновите его (npm install -g) до версии с исправлениями.",
            "app": ("Зависимости вшиты в {app}: обновите его до выпуска, собранного с исправленными версиями, "
                    "или пересоберите из исходников с обновленными зависимостями, затем перезапустите."),
            "path": ("Пакеты найдены в {path}: обновите приложение, которому принадлежит этот файл, до версии с "
                     "исправленными зависимостями."),
        },
        "why": "У этих версий есть известные уязвимости; исправленные версии уже вышли.",
        "why_old": ("Эти ядра не работают: их пакеты остались на диске после обновления ядра. Их {k} опасны, "
                    "только если загрузить сервер в старое ядро (откат в меню загрузчика), поэтому приоритет "
                    "низкий. apt по умолчанию оставляет одно предыдущее ядро для отката: если оно нужно, "
                    "примите риск по задаче."),
    },
    "en": {
        "kernel": ("Update the Linux kernel and reboot: {k}",
                   "Install the new kernel from the OS repository and reboot the server in a maintenance window: "
                   "kernel fixes work only after a reboot. Remove the old kernels after the reboot."),
        "os": ("Update packages: {k} in {n}", "Upgrade the packages to the fixed versions from the OS repository."),
        "os_windows": ("Update Windows: {k}",
                       "Install the latest cumulative update with Windows Update or WSUS and restart the server."),
        "os_esu": ("Windows is out of support: {k}",
                   "This Windows version is out of support: security updates come only with an Extended Security "
                   "Updates (ESU) subscription. With ESU install the latest monthly rollup and restart the server; "
                   "without ESU there will be no fixes - plan the migration to a supported Windows Server."),
        "winapp": ("Update Windows programs: {k} in {n}",
                   "Update the programs to the fixed versions with the vendor installer or with winget where it is "
                   "installed. Windows Update does not update them. Remove a program that is not needed."),
        "msapp": ("Update Microsoft products: {k} in {n}",
                  "Install the product security updates: the Security Update for Exchange Server, the GDR or CU "
                  "update for SQL Server, a newer .NET runtime. Each finding names the KB and the build. Exchange "
                  "2016/2019 are out of support: plan the move to Exchange Server Subscription Edition."),
        "lang": ("Update application dependencies: {k} in {n}",
                 "Upgrade the dependencies in the application project to the fixed versions and rebuild it."),
        "oldkernel": ("Remove old kernels: {k}",
                      "Remove the packages of the old kernels: apt-get purge with their names (autoremove keeps "
                      "manually installed ones), then apt-get autoremove --purge; on RHEL - dnf remove "
                      "--oldinstallonly. The running kernel is not touched, no reboot is needed."),
        "nofix": ("Waiting for a vendor fix: {k} in {n}",
                  "No fixes yet; you will be notified when they are out."),
        "mitigate": ("No fix: limit access to {svc}",
                     "There is nothing to update to yet. Block the service from the outside with a firewall or bind "
                     "it to 127.0.0.1 (the \"What the internet sees\" block), turn it off if it is not needed, and "
                     "track the vendor advisory. When the fix is out, the panel sends a \"Fix available\" event "
                     "and the task becomes a regular update."),
        "why_mitigate": ("There is no fix from the vendor, and the vulnerability is dangerous right now: it is in "
                         "the KEV catalog (exploited in attacks) or has an exploit while the service is exposed."),
        "image": ("Update image {image}: {k} in {n}",
                  "Rebuild the image on an updated base or take a newer tag, then recreate the containers."),
        "panel": ("Update Kaskan ({image}): {k} in {n}",
                  "Install a fresh Kaskan release: the panel components are updated together with it. If no "
                  "release ships the fix yet, report it to the Kaskan project."),
        "app": "Update {app}: {k} in {n}",
        "app_fix": {
            "distro": ("The dependencies are built into the {app} binaries and cannot be updated separately: "
                       "update {app} to a release with fixed components. In a cluster - one node at a time, "
                       "following the {app} upgrade guide."),
            "kaskan": ("This is the Kaskan agent: install a fresh panel release and the agent updates itself. If no "
                       "release ships the fix yet, report it to the Kaskan project."),
            "snap": "The dependencies are built into the {app} snap: refresh it (snap refresh {app}).",
            "ospkg": ("Binaries from the OS package {pkgs}: update the package from the OS or vendor repository once "
                      "a build with fixed dependencies is out."),
            "env": ("Upgrade the packages in the environment {path} to the fixed versions (pip install -U) and "
                    "restart the application that uses it."),
            "syspy": ("The system Python directory {path}: OS packages (python3-*) usually fill it - then update them "
                      "from the OS repository; upgrade what pip installed with pip."),
            "project": ("Upgrade the dependencies of the project {path} to the fixed versions (the lock file), "
                        "rebuild and restart the application."),
            "npm_global": "A global npm package {app}: update it (npm install -g) to a fixed version.",
            "app": ("The dependencies are built into {app}: update it to a release built with the fixed versions, "
                    "or rebuild it from source with updated dependencies, then restart it."),
            "path": ("The packages were found in {path}: update the application that owns this file to a version "
                     "with fixed dependencies."),
        },
        "why": "These versions have known vulnerabilities, and fixed versions are out.",
        "why_old": ("These kernels are not running: their packages stayed on disk after a kernel upgrade. Their "
                    "{k} matter only if the server boots into an old kernel (a rollback in the boot menu), so the "
                    "priority is low. apt keeps one previous kernel for a rollback by default: if you need it, "
                    "accept the risk for this task."),
    },
}


def _panel(g: Group) -> bool:
    return g.kind == "image" and selfcheck.is_panel_image(g.image)


_SNAP_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
# Имена пакетов и образов в командах «как исправить» приходят от агента (недоверенные данные): в команду - только
# имена такого вида и в кавычках shell. Пакет с другим именем (пробел, ;, $()) в команду не попадает
_PKG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_:~-]{0,199}$")
_IMAGE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,299}$")


def _shell_names(names: list[str]) -> str:
    return " ".join(shlex.quote(n) for n in names if _PKG_NAME.match(n))


def is_app(g: Group) -> bool:
    """Задача одного приложения (зависимости в его бинарниках или проекте)."""
    return g.kind == "lang" and g.place is not None and g.key.startswith(APP_PREFIX)


def _parts(p: Place, limit: int = 3) -> str:
    if not p.parts:
        return ""
    return " (" + ", ".join(p.parts[:limit]) + (f" +{len(p.parts) - limit}" if len(p.parts) > limit else "") + ")"


def _app_fix(g: Group, t: dict) -> tuple[str, str]:
    """Как обновить приложение и команда (только для snap: имя проходит белый список)."""
    p = g.place
    assert p is not None
    hint = p.hint if p.hint in t["app_fix"] else "path"
    path = p.paths[0] if len(p.paths) == 1 or hint in ("env", "syspy", "project") else p.app
    fix = t["app_fix"][hint].format(app=p.app, path=path or p.app, pkgs=", ".join(p.os_packages[:5]))
    code = f"snap refresh {p.app}" if hint == "snap" and _SNAP_NAME.match(p.app) else ""
    return fix, code


def _command(g: Group) -> str:
    if _panel(g):
        return "# install the latest Kaskan release\ndocker compose pull\ndocker compose up -d"
    if g.kind == "image":
        if not _IMAGE_REF.match(g.image or ""):
            return "# rebuild on an updated base image or pull a newer tag\ndocker compose up -d"
        return ("# rebuild on an updated base image or pull a newer tag\n"
                f"docker pull {shlex.quote(g.image)}\ndocker compose up -d")
    if g.kind == "oldkernel":
        # сначала точные пакеты старых ядер (autoremove не берет поставленные вручную), затем остатки
        old = _shell_names(g.names)
        return {"deb": "\n".join(([f"apt-get purge {old}"] if old else []) + ["apt-get autoremove --purge"]),
                "rpm": "dnf remove --oldinstallonly"}.get(g.os_type, "")
    if g.kind == "kernel":
        # deb: метапакеты ядра (linux-image-generic и т.п.) тянут новый ABI; без них - полное обновление
        meta = _shell_names(g.names)
        cmd = {"deb": (f"apt-get update && apt-get install --only-upgrade {meta}" if meta
                       else "apt-get update && apt-get dist-upgrade"),
               "apk": f"apk update && apk upgrade {meta or 'linux-lts'}",
               "rpm": "dnf upgrade --refresh kernel"}.get(g.os_type, "")
        if not cmd:
            return ""
        # пояснения - в тексте задачи на языке отчета, в самой команде без комментариев
        cmd += "\nsystemctl reboot"
        if g.os_type == "deb":
            cmd += "\napt-get autoremove --purge"
        return cmd
    if g.kind == WINAPP:
        return WINDOWS_UPDATE["windows-program"]
    if g.kind == MSAPP:
        return WINDOWS_UPDATE["msapp"]
    if g.kind == "os" and g.os_type in WINDOWS_UPDATE:
        return WINDOWS_UPDATE[g.os_type]
    names = _shell_names(g.names) if g.kind == "os" else ""
    if not names:
        return ""
    return {"deb": f"apt-get update && apt-get install --only-upgrade {names}",
            "apk": f"apk update && apk upgrade {names}",
            "rpm": f"dnf upgrade --refresh {names}"}.get(g.os_type, "")


# Windows: что делать, текстом (панель ничего не выполняет). Тип места находки -> «как сделать»
WINDOWS_UPDATE = {
    "windows": ("# Windows Update or WSUS: install the latest cumulative update\n"
                "# Server Core: sconfig, then 6 (Install updates)\n"
                "Restart-Computer"),
    # Windows Server 2008 R2 - 2012 R2 сняты с поддержки: обновления только по подписке ESU (reports.os_type_sql)
    ESU: ("# out of support: security updates come only with an Extended Security Updates (ESU) subscription\n"
          "# with ESU: Windows Update or WSUS, install the latest monthly rollup, then Restart-Computer\n"
          "# without ESU there will be no fixes: plan the migration to a supported Windows Server"),
    "windows-program": ("# update each program with its vendor installer, or with winget where it is installed:\n"
                        "winget upgrade --all"),
    # продукты Microsoft: команды нет - у каждого свой пакет обновления (KB в находке)
    "msapp": ("# Exchange Server: run the Security Update (.msp) from an elevated prompt, then check the build:\n"
              "Get-Command ExSetup.exe | ForEach-Object { $_.FileVersionInfo }\n"
              "# SQL Server: install the GDR or CU update from the KB, then check the build:\n"
              "# SELECT SERVERPROPERTY('ProductVersion')\n"
              "# .NET: install the newer runtime (Microsoft Update or dotnet.microsoft.com), then:\n"
              "dotnet --list-runtimes"),
}


SEE_DESCRIPTION = {"ru": "см. описание находки.", "en": "see the finding description."}


def _cves(n: int, lang: str) -> str:
    return f"{n} CVE" if lang == "ru" or n == 1 else f"{n} CVEs"


def describe(g: Group, lang: str, merged: list[Group] | None = None) -> dict:
    """Название, «почему», «как исправить» и пример правки группы на языке отчета.

    merged - та же задача на нескольких объектах (первая страница): у пакетов в названии
    наибольшее число CVE на одном объекте («до 327 CVE на объекте»)."""
    if g.kind == "rule":
        own = guides.text(g.key, lang, g.title)
        title, fix = own if own else (g.title, g.remediation)
        why = guides.why(g.key, lang, g.title) or clip(g.description, 300)
        if not (fix or "").strip():
            # у инструмента нет рекомендации, а своего гайда нет - отсылаем к описанию, если оно есть
            fix = SEE_DESCRIPTION["ru" if lang == "ru" else "en"] if g.description else ""
        code = guides.CODE.get(g.key, "")
        if g.key.startswith("http.version_disclosure.") and g.evidence:
            # строки для того ПО, которое нашел сканер (nginx, IIS, HTTP.sys...), а не общий совет
            code = guides.version_code([(e.name, e.value) for e in g.evidence if e.kind == "header"])
        if g.key == LIB_KEY and g.evidence:
            code = guides.weblib_code([(e.name, e.fix) for e in g.evidence if e.kind == "lib"])
        if g.key == "tech.update" and g.evidence:
            code = guides.tech_code([e.name for e in g.evidence if e.kind == "service"])
        return {"title": title, "why": why, "fix": clip(fix, 500), "code": code}
    t = PKG_TEXT["ru" if lang == "ru" else "en"]
    panel = _panel(g)
    head, fix = t["panel" if panel else _WIN_TEXT.get(g.os_type, g.kind) if g.kind == "os" else g.kind]
    if g.kind == "oldkernel":
        # «Удалить старые ядра: 6.8.0-100»; без снимка (сводный отчет) - числом CVE
        k = ", ".join(g.old_kernels[:5]) + (" …" if len(g.old_kernels) > 5 else "") or _cves(g.cves, lang)
        return {"title": head.format(k=k), "why": t["why_old"].format(k=_cves(g.cves, lang)), "fix": fix,
                "code": _command(g)}
    if g.kind == MITIGATE:
        names = list(dict.fromkeys(i.package for i in g.items))
        if names:
            svc = ", ".join(names[:3]) + (f" (+{len(names) - 3})" if len(names) > 3 else "")
        else:
            svc = ("уязвимым службам" if lang == "ru" else "the vulnerable services") + f" ({_cves(g.cves, lang)})"
        return {"title": head.format(svc=svc), "why": t["why_mitigate"], "fix": fix, "code": ""}
    image = g.image.removeprefix(selfcheck.IMAGE_PREFIX) if panel else g.image
    code = _command(g)
    app, parts = "", ""
    if is_app(g):
        assert g.place is not None
        head, app, parts = t["app"], g.place.app, _parts(g.place)
        fix, code = _app_fix(g, t)
    if merged and len(merged) > 1:
        top = max(x.cves for x in merged)
        k = f"до {top} CVE на объекте" if lang == "ru" else f"up to {_cves(top, lang)} per asset"
        title = head.split(": ")[0].format(image=image, app=app) + ": " + k
    else:
        n = _in_packages(g.packages, lang, g.kind in (WINAPP, MSAPP))
        title = head.format(k=_cves(g.cves, lang), n=n, image=image, app=app) + parts
    return {"title": title, "why": t["why"] if g.kind != WAITING else "", "fix": fix, "code": code}


_WIN_TEXT = {"windows": "os_windows", ESU: "os_esu"}


def amount(g: Group, lang: str) -> str:
    """Сколько мест у группы: «4 контейнера» или «3 находки»; у пакетов и одиночных - пусто."""
    n = g.count - g.dupes  # подтверждения другим инструментом - то же место, не еще одна находка
    if g.kind != "rule" or n == 1:
        return ""
    if g.containers:
        return count_text(g.containers, CONTAINERS[0], CONTAINERS[1], lang)
    return count_text(n, FINDINGS[0], FINDINGS[1], lang)


# ---------------------------------------------------------------- «Ждем исправления»
WAIT_SECTIONS = ("waiting", "vendor", "eol", "foreign")
# third_party - сторонняя сборка пакета ОС, записи апстрима о версии нет (app/match/thirdparty.py): не «ждем»
_SECTION_OF = {"wont_fix": "vendor", "deferred": "vendor", "eol": "eol", "third_party": "foreign"}

WAIT_TEXT = {
    "ru": {
        "title": "Ждем исправления от вендора · {k} в {n}",
        "note": "исправлений пока нет; уведомим, когда выйдут",
        "waiting": "Ждут исправления",
        "vendor": "Поставщик не будет исправлять (won't fix, deferred)",
        "vendor_note": ("Поставщик решил не выпускать исправление или отложил его: обычно риск низкий или "
                        "уязвимость не затрагивает типичную настройку. Ждать здесь нечего: если пакет не нужен - "
                        "удалите его, если нужен - ограничьте доступ к службе или примите риск."),
        "eol": "Выпуск ОС больше не поддерживается",
        "eol_note": ("Для этого выпуска ОС исправлений не будет: обновите ОС до поддерживаемого выпуска "
                     "(задача про окончание поддержки ОС)."),
        "foreign": "Сторонняя сборка: решение дистрибутива не применимо",
        "foreign_note": ("Пакет поставлен не из архива дистрибутива (например, nginx из nginx.org), а «исправления "
                         "нет» дистрибутива - о его собственном пакете. Записи апстрима об этой версии нет: проверьте "
                         "бюллетень того, кто собрал пакет, и обновляйте из его репозитория."),
        "state": {"wont_fix": "не будет исправлено", "deferred": "отложено", "eol": "выпуск без поддержки",
                  "affected": "ждем исправления", "": "ждем исправления",
                  "third_party": "сторонняя сборка"},
        "exposed": ("Служба пакета слушает на всех интерфейсах: ограничьте доступ - фаервол или bind на "
                    "127.0.0.1 (блок «Что видно из интернета»)."),
        "extra": {
            "qemu": "Похоже, лишний: эмулятор qemu стоит без libvirt и виртуальных машин. {unused}",
            "build": "Похоже, лишний: инструменты сборки на рабочем сервере обычно не нужны. {unbuilt}",
            "dev": "Похоже, лишний: заголовки для сборки ({dev}) на рабочем сервере обычно не нужны. {unbuilt}",
            "vm_firmware": ("Похоже, лишний: это виртуальная машина, прошивки и микрокод процессора загружает "
                            "гипервизор. Можно удалить."),
            "vm_firmware_meta": ("На виртуальной машине прошивки и микрокод не нужны, но их тянет пакет ядра "
                                 "{meta}: убрать их можно только вместе с переходом на ядро {kernel} - в окно "
                                 "обслуживания и с перезагрузкой. Проверьте, кто от них зависит."),
            "busybox": "Похоже, лишний: initramfs-tools нет, busybox для загрузки не нужен. {unused}",
            "busybox_extras": ("Сам busybox системный, его не удалить: уязвимость в нем останется до исправления. "
                               "Но busybox-extras (telnet, telnetd, ftpd, httpd, tftp) на сервере обычно лишний - "
                               "это отдельная копия busybox с сетевыми программами. {unused}"),
            "legacy_net": "Похоже, лишний: устаревший клиент без шифрования (telnet, ftp, rsh). {unused}",
        },
        "unused": "Можно удалить, если не используется.",
        "unbuilt": "Можно удалить, если здесь ничего не собирают.",
        # по менеджеру пакетов: apt, dnf (и yum), apk
        "extra_note": {
            "apt": ("Панель ничего не удаляет: проверьте зависимости и удаляйте сами. apt покажет, что удалится "
                    "вместе с пакетом."),
            "dnf": ("Панель ничего не удаляет: проверьте зависимости и удаляйте сами. {pm} покажет, что удалится "
                    "вместе с пакетом, и спросит подтверждение: если в списке ядро (kernel-core) или нужное - "
                    "откажитесь."),
            "apk": ("Панель ничего не удаляет: проверьте зависимости и удаляйте сами. apk del не спрашивает "
                    "подтверждения, но не удалит пакет, от которого зависят другие, и назовет их."),
        },
    },
    "en": {
        "title": "Waiting for a vendor fix · {k} in {n}",
        "note": "no fixes yet; you will be notified when they are out",
        "waiting": "Waiting for a fix",
        "vendor": "The vendor will not fix (won't fix, deferred)",
        "vendor_note": ("The vendor decided not to ship a fix or deferred it: usually the risk is low or a typical "
                        "setup is not affected. There is nothing to wait for: remove the package if it is not needed, "
                        "otherwise limit access to the service or accept the risk."),
        "eol": "The OS release is no longer supported",
        "eol_note": ("This OS release gets no more fixes: upgrade the OS to a supported release (see the OS "
                     "end-of-life task)."),
        "foreign": "Third-party build: the distribution's decision does not apply",
        "foreign_note": ("The package does not come from the distribution archive (for example, nginx from "
                         "nginx.org), and the distribution's \"no fix\" is about its own package. There is no "
                         "upstream record for this version: check the advisory of whoever built the package and "
                         "update from their repository."),
        "state": {"wont_fix": "won't fix", "deferred": "deferred", "eol": "end of life",
                  "affected": "waiting for a fix", "": "waiting for a fix", "third_party": "third-party build"},
        "exposed": ("The package service listens on all interfaces: limit access with a firewall or bind it to "
                    "127.0.0.1 (the \"What the internet sees\" block)."),
        "extra": {
            "qemu": "Looks unneeded: the qemu emulator is installed without libvirt or virtual machines. {unused}",
            "build": "Looks unneeded: build tools are rarely needed on a production server. {unbuilt}",
            "dev": "Looks unneeded: build headers ({dev}) are rarely needed on a production server. {unbuilt}",
            "vm_firmware": ("Looks unneeded: this is a virtual machine, the hypervisor loads firmware and CPU "
                            "microcode. Can be removed."),
            "vm_firmware_meta": ("A virtual machine does not need firmware and microcode, but the kernel package "
                                 "{meta} pulls them in: they go away only with a switch to the {kernel} kernel, "
                                 "in a maintenance window with a reboot. Check what depends on them."),
            "busybox": "Looks unneeded: there is no initramfs-tools, busybox is not needed for boot. {unused}",
            "busybox_extras": ("busybox itself is a system package and cannot be removed: the vulnerability stays "
                               "until a fix. But busybox-extras (telnet, telnetd, ftpd, httpd, tftp) is rarely "
                               "needed on a server - it is a separate busybox copy with network programs. {unused}"),
            "legacy_net": "Looks unneeded: a legacy client without encryption (telnet, ftp, rsh). {unused}",
        },
        "unused": "Remove it if it is not used.",
        "unbuilt": "Remove it if nothing is built here.",
        "extra_note": {
            "apt": ("The panel removes nothing: check the dependencies and remove it yourself. apt shows what goes "
                    "with it."),
            "dnf": ("The panel removes nothing: check the dependencies and remove it yourself. {pm} shows what goes "
                    "with it and asks to confirm: if the list has the kernel (kernel-core) or something you need, "
                    "say no."),
            "apk": ("The panel removes nothing: check the dependencies and remove it yourself. apk del does not ask "
                    "to confirm, but it keeps a package other packages depend on and names them."),
        },
    },
}
_GREP = {"qemu": "libvirt|qemu", "legacy_net": "telnet|ftp|rsh|talk",
         "busybox_extras": "telnetd|ftpd|httpd|tftpd|inetd"}
# ядро без прошивок для ВМ, на которое переходить (vm_firmware_meta)
_VIRT_KERNEL = {"apt": "linux-virtual", "apk": "linux-virt"}


def wait_section(it: PkgItem) -> str:
    return _SECTION_OF.get(it.state, "waiting")


def waiting_head(g: Group, lang: str) -> dict:
    """Заголовок и подпись блока «Ждем исправления» на языке отчета."""
    t = WAIT_TEXT["ru" if lang == "ru" else "en"]
    return {"title": t["title"].format(k=_cves(g.cves, lang), n=_in_packages(g.packages, lang)), "note": t["note"]}


def extra_commands(x: extras.Extra) -> str:
    """Команды проверки и удаления лишнего пакета по менеджеру пакетов - только подсказка, панель их не
    выполняет: apt (Debian, Ubuntu), dnf или yum (RHEL и производные), apk (Alpine; службы - OpenRC)."""
    names = _shell_names(x.binaries)  # имена от агента: только безопасные и в кавычках shell
    if not names:
        return ""
    if x.pm in ("dnf", "yum"):
        lines = [f"rpm -q --whatrequires {names}"]
        remove = f"{x.pm} remove {names}"
    elif x.pm == "apk":
        lines = [f"apk info -r {names}"]
        remove = "apk del " + _shell_names([*x.also, *x.binaries])
    else:
        lines = [f"apt-cache rdepends --installed {names}"]
        remove = f"apt purge {names}"
    if x.rule in _GREP:
        units = "rc-status -a" if x.init == "openrc" else "systemctl list-units"
        lines.append(f"{units} | grep -E '{_GREP[x.rule]}'")
    if x.rule != "vm_firmware_meta":
        lines.append(remove)
    return "\n".join(lines)


def item_hints(it: PkgItem, lang: str) -> list[dict]:
    """Что можно сделать уже сейчас с пакетом без исправления: удалить лишний, закрыть службу."""
    t = WAIT_TEXT["ru" if lang == "ru" else "en"]
    out = []
    if it.extra is not None:
        x = it.extra
        rpm = x.pm in ("dnf", "yum")
        text = t["extra"][x.rule].format(meta=", ".join(x.meta), unused=t["unused"], unbuilt=t["unbuilt"],
                                         kernel=_VIRT_KERNEL.get(x.pm, "linux-virtual"),
                                         dev="-devel" if rpm else "-dev")
        note = t["extra_note"]["dnf" if rpm else x.pm if x.pm in t["extra_note"] else "apt"]
        out.append({"kind": "extra", "rule": x.rule, "text": text, "note": note.format(pm=x.pm),
                    "code": extra_commands(x)})
    if it.exposed:
        out.append({"kind": "exposed", "rule": "", "text": t["exposed"], "note": "", "code": ""})
    return out


# ---------------------------------------------------------------- вывод первой страницы


def verdict(*, assets: int, scanned: bool, score: int | None, urgent: int, important: int, overdue: int,
            urgent_overdue: int, kev: int) -> str:
    """Состояние защищенности одной фразой.

    критично - просрочены срочные задачи, или срочное есть вместе с уязвимостями KEV, или оценка ниже 40 (E);
    требует внимания - есть срочное, важное или просроченное, или оценка ниже 75 (C и ниже);
    в порядке - ничего из этого; нет данных - нет объектов или ни проверок, ни находок, ни оценки."""
    if assets == 0 or (not scanned and score is None):
        return "nodata"
    if urgent_overdue > 0 or (urgent > 0 and kev > 0) or (score is not None and score < 40):
        return "critical"
    if urgent > 0 or important > 0 or overdue > 0 or (score is not None and score < 75):
        return "attention"
    return "ok"


HL = {
    "ru": {
        "task": "{title}",
        "where": " - {where}",
        "more": " и еще {n}",
        "due": " Срок: до {d}.",
        "late": " Срок вышел {d}.",
        "kev": "Уязвимости из каталога KEV на объектах: {n}",
        "kev_t": " - их уже используют в атаках, закрывать в первую очередь ({ids}; {assets}).",
        "overdue": "Просрочено по сроку исправления: {n}",
        "overdue_t": " ({assets}).",
        "hist": "За {days} дней исправлено находок: {fixed}, появилось новых: {new}.",
        "first": "; на объектах, добавленных за период, при первой проверке найдено: {n}.",
        "no_overdue": " Просроченных по сроку нет.",
        "clean": "Срочных и важных проблем нет.",
    },
    "en": {
        "task": "{title}",
        "where": " - {where}",
        "more": " and {n} more",
        "due": " Due {d}.",
        "late": " Was due {d}.",
        "kev": "KEV vulnerabilities on assets: {n}",
        "kev_t": " - already exploited in attacks, fix them first ({ids}; {assets}).",
        "overdue": "Overdue by the fix deadline: {n}",
        "overdue_t": " ({assets}).",
        "hist": "In the last {days} days {fixed} findings were fixed and {new} new ones appeared.",
        "first": "; the first checks of assets added in this period found {n}.",
        "no_overdue": " Nothing is overdue.",
        "clean": "No urgent or important problems.",
    },
}


def _names(names: list[str], lang: str, limit: int = 3) -> str:
    t = HL["ru" if lang == "ru" else "en"]
    shown = ", ".join(names[:limit])
    return shown + (t["more"].format(n=len(names) - limit) if len(names) > limit else "")


def compact_addrs(addrs: list[str]) -> str:
    """Адреса через запятую, подряд идущие IPv4 одной /24 - диапазоном: 192.0.2.120-122."""
    out: list[str] = []
    run: list[tuple[str, int]] = []

    def flush():
        if run:
            out.append(f"{run[0][0]}.{run[0][1]}" + (f"-{run[-1][1]}" if len(run) > 1 else ""))
            run.clear()
    for a in addrs:
        m = re.fullmatch(r"(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})", a)
        if m and run and run[-1][0] == m.group(1) and run[-1][1] + 1 == int(m.group(2)):
            run.append((m.group(1), int(m.group(2))))
            continue
        flush()
        if m:
            run.append((m.group(1), int(m.group(2))))
        else:
            out.append(a)
    flush()
    return ", ".join(out)


def where_text(task: Task, names: dict[int, str], addrs: dict[int, str], lang: str, limit: int = 5) -> str:
    """Объекты задачи: «edge (192.0.2.45)» или «server-1, server-2, server-3 (192.0.2.120-122)»."""
    t = HL["ru" if lang == "ru" else "en"]
    shown = task.groups[:limit]
    more = len(task.groups) - limit
    tail = t["more"].format(n=more) if more > 0 else ""
    if len(shown) == 1:
        g = shown[0]
        a = addrs.get(g.asset_id, "")
        return (f"{names.get(g.asset_id, '')} ({a})" if a else names.get(g.asset_id, "")) + tail
    ips = compact_addrs([addrs.get(g.asset_id, "") for g in shown if addrs.get(g.asset_id)])
    return ", ".join(names.get(g.asset_id, "") for g in shown) + tail + (f" ({ips})" if ips else "")


def highlights(*, tasks: list[Task], names: dict[int, str], addrs: dict[int, str], kev: dict[str, list[int]],
               overdue_assets: list[tuple[int, int]], overdue: int, with_due: int, fixed: int, new: int,
               days: int, now: datetime, lang: str, fmt_date, first: int = 0) -> list[tuple[str, str]]:
    """«Главное за месяц»: пары (выделенное, остальное) - только из данных, без выдуманных фраз.

    1-2 срочные задачи (или одна важная, если срочных нет): что, где с адресом, сколько, почему, срок;
    уязвимости KEV на объектах; просроченное по сроку; исправлено и появилось за период (first - найдено
    при первой проверке объектов, добавленных за период: это не новые проблемы, а новые объекты)."""
    t = HL["ru" if lang == "ru" else "en"]
    out: list[tuple[str, str]] = []
    urgent = [x for x in tasks if x.level == 0][:2] or [x for x in tasks if x.level == 1][:1]
    for task in urgent:
        g = task.lead
        d = describe(g, lang, task.groups)
        n = amount(g, lang) if len(task.groups) == 1 else ""
        rest = t["where"].format(where=where_text(task, names, addrs, lang)) + (f", {n}" if n else "") + "."
        if d["why"]:
            rest += " " + clip(d["why"], 220)
        if task.due is not None:
            rest += (t["late"] if task.due < now else t["due"]).format(d=fmt_date(task.due))
        out.append((d["title"], rest))
    if kev:
        ids = sorted(kev)
        assets = sorted({names[i] for c in ids for i in kev[c] if i in names})
        out.append((t["kev"].format(n=len(ids)),
                    t["kev_t"].format(ids=_names(ids, lang), assets=_names(assets, lang))))
    if overdue:
        assets = [names[i] for i, _ in sorted(overdue_assets, key=lambda r: (-r[1], names.get(r[0], "")))
                  if i in names]
        out.append((t["overdue"].format(n=overdue), t["overdue_t"].format(assets=_names(assets, lang))))
    hist = t["hist"].format(days=days, fixed=fixed, new=new)
    if first:
        hist = hist[:-1] + t["first"].format(n=first)
    if with_due and not overdue:
        hist += t["no_overdue"]
    if not tasks or tasks[0].level > 1:
        out.append(("", t["clean"]))
    out.append(("", hist))
    return out[:MAX_HIGHLIGHTS]
