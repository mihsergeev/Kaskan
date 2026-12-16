"""Самодостаточный HTML-отчет: резюме, паспорта объектов и техническое приложение.

Состав по аудиториям (AUDIENCES, параметр sections меняет набор):
- первая страница «Резюме» (summary - вывод, оценка, главное, плитки, объекты; top - задачи к исправлению
  со сроками);
- details - паспорт каждого объекта с новой страницы: задачи к исправлению (app/fix_tasks.py), внутри -
  их группы (для руководства - короткий: только задачи к исправлению, без групп);
- tasks - техническое приложение: те же задачи с номерами, внутри - группы одинаковых находок с командами,
  дальше - полный список находок с доказательствами;
- fixed и accepted - исправленное за период, принятые риски и исключения.

Правила:
- ни одного внешнего ресурса (шрифты, стили, картинки, скрипты) - отчет
  открывается офлайн и не сообщает никуда, что его открыли;
- скриптов нет вовсе, и Content-Security-Policy в самом файле запрещает их,
  внешние загрузки и формы: даже если строка из баннера окажется
  неэкранированной, браузер ее не выполнит;
- каждая строка из сканов и с серверов проходит через html.escape, в атрибуте
  style - только числа.
"""

import html
import re
from datetime import datetime

from app import fix_tasks, selfcheck, vendor_fix
from app import tasks as tk
from app.branding import MEDIA, ReportBrand
from app.hardening.catalog import CATEGORIES, CHECKS
from app.hardening.score import grade
from app.models import Finding
from app.reports import HISTORY_DAYS, AssetReport, Report, Summary, extra_hostname

# в <meta> браузеры не принимают frame-ancestors - он только в заголовке ответа (api/reports.py)
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

# разделы отчета и наборы по умолчанию для аудитории (api/reports.py, конструктор на странице «Отчеты»)
SECTIONS = ("summary", "top", "details", "tasks", "fixed", "accepted")
AUDIENCES = {
    "exec": ("summary", "top", "details"),
    "ops": ("summary", "top", "details", "tasks"),
    "audit": ("summary", "top", "details", "tasks", "fixed", "accepted"),
}
OBJECTS_ON_FIRST_PAGE = 20
PASSPORT_GROUPS = 10
EXEC_PASSPORT_GROUPS = 5
WHERE_CHIPS = 40
TASK_ASSETS = 5
# задач к исправлению: на первой странице, в паспорте (для руководства - меньше), чипов «что внутри»
FIRST_PAGE_TASKS = 10
PASSPORT_TASKS = 12
EXEC_PASSPORT_TASKS = 5
TASK_ITEMS = 6
# групп внутри задачи в паспорте (остальные - в техническом приложении) и строк задач ниже уровня
PASSPORT_TASK_GROUPS = 4
PASSPORT_LATER = 8

TEXT = {
    "ru": {
        "title": "Kaskan: отчет о защищенности", "scope_all": "Все объекты", "scope_group": "Группа",
        "scope_asset": "Объект", "data_at": "данные на", "version": "Kaskan",
        "verdict": {"critical": "Состояние защищенности: критично",
                    "attention": "Состояние защищенности: требует внимания",
                    "ok": "Состояние защищенности: в порядке",
                    "nodata": "Состояние защищенности: нет данных"},
        "score_of": "{s} / 100", "no_score": "без оценки", "delta_month": "{d} за месяц (было {p})",
        "same_month": "без изменений за месяц", "was": "было {n}",
        "main": "Главное за месяц", "tile_urgent": "Срочно (P1 и критичные)", "tile_important": "Важные (P2 и высокие)",
        "tile_sla": "В срок по SLA", "tile_kev": "Атакуются в мире (KEV)", "kev_sub": "на ваших объектах",
        "overdue_n": "просрочено: {n}", "no_due": "сроков нет", "tasks": "Что сделать и до какого срока",
        "no_tasks": "Задач к исправлению нет.", "severity": "Важность",
        "tasks_more": "Еще задач к исправлению: {n} - в паспортах объектов.",
        "tasks_more_no": "Еще задач к исправлению: {n}.",
        "hl_on": " на {on}", "hl_vulns": " Срочных и важных находок в них: {n}.", "fix_col": "К исправлению",
        # задачи вне счета по ступеням (fix_tasks.FixTask.tier), как на вкладке «Задачи»
        "tier": {"plan": "Запланировать: P3 и средние, в счет не входят",
                 "low": "Низкий приоритет: P4 и ниже, в счет не входят"},
        "later_n": {"plan": "Еще запланировать: {n}.", "low": "Еще с низким приоритетом: {n}.",
                    "both": "Еще вне счета: запланировать {p}, низкий приоритет {l}."},
        "parts": "Из чего состоит",
        "groups_more": "Еще частей задачи: {n} - в техническом приложении.", "what": "Что сделать", "where": "Где",
        "due": "Срок", "late": "просрочено с {d}", "objects": "Объекты", "asset": "Объект", "address": "Адрес",
        "what_is": "Что это", "score": "Оценка", "urgent": "Срочно", "important": "Важно",
        "last_check": "Последняя проверка", "more": "и еще {n}", "more_pass": "и еще {n} - в паспортах объектов",
        "legend": "Срочно - критичные находки и уязвимости P1, важно - высокие и P2. Сроки - по политике "
                  "исправления панели: P1 - 48 часов, P2 - 7 дней, P3 - 30 дней, P4 - по плану; у находок сканов "
                  "без приоритета срока нет. Отчет не содержит скриптов и внешних ресурсов.",
        "kinds": {"site": "Сайт", "host": "Сервер", "network": "Подсеть", "cluster": "Кластер",
                  "panel": "Панель Kaskan"},
        "kinds_l": {"site": "сайт", "host": "сервер", "network": "подсеть", "cluster": "кластер", "panel": "панель"},
        "sev": {"critical": "критично", "high": "высокая", "medium": "средняя", "low": "низкая", "info": "инфо"},
        "crit": {"critical": "критичный", "high": "высокий", "medium": "средний", "low": "низкий"},
        "obj_n": "Объект {i} из {n}", "rating": "оценка защищенности", "facts": "Что это",
        "f_addr": "Адреса на сервере", "f_system": "Система", "f_kernel": "ядро", "f_group": "Группа",
        "f_crit": "Критичность", "f_owner": "Ответственный", "f_tags": "Теги", "f_packages": "Пакетов",
        "f_pkg_vuln": "{n}, из них с уязвимостями {v}", "f_containers": "Контейнеров", "f_collect": "Сбор данных",
        "f_external": "скан снаружи", "f_last": "Последняя проверка", "f_muted": "Порог показа",
        "f_k8s": "Kubernetes {v}",
        "modes": {"agent": "агент", "ssh": "SSH", "once": "разовый сбор", "k8s": "API кластера"},
        "by_section": "Оценка по разделам", "by_kind": "Находки по видам", "no_hardening": "Проверок защищенности "
        "изнутри нет: оценка по разделам появится после сбора данных с сервера.",
        "no_open": "Открытых находок нет.", "packages_src": "Уязвимости пакетов",
        "exposed": "Что видно из интернета", "ports_legend": "Красное - служба, которой не место в интернете (база, "
        "очередь или API без входа по находкам панели); оранжевое - порт контейнера, открытый в обход фаервола; "
        "серое - открыт, замечаний у панели нет.",
        "problems": "Что сделать", "why": "Почему важно", "how": "Как исправить", "how_do": "Как сделать",
        "place_app": "Что обновлять", "place_cont": "Контейнеры", "place_in": "в {list}",
        "no_problems": "Открытых проблем нет.", "exec_rest": "Еще находок средней и низкой важности: {n}.",
        "ops_rest": "Еще задач: {n} - в техническом приложении.", "ops_rest_no": "Еще задач: {n}.",
        "accepted_n": "Принятых рисков по объекту: {n}.", "to": "до {d}",
        "wait_h": "Ждут исправления", "wait_n": "Ждут исправления от вендора (без срока, не задачи): {k} в {n}.",
        "wait_cols": ("Пакет", "Версия", "CVE", "Статус", "Что можно сделать сейчас"),
        "ap_head": "{f} - это {t}",
        "ap_later": {"plan": " и еще {n} - запланировать (P3 и средние)",
                     "low": " и еще {n} - низкий приоритет (P4 и ниже)",
                     "both": " и еще {n} вне счета: запланировать {p}, низкий приоритет {l}"},
        "ap_note": "Задача - то, что делается одним действием: одно обновление пакетов ОС закрывает сотни CVE. Внутри "
        "задачи - группы одинаковых находок на разных контейнерах и пакетах: одна правка - закрыто все в группе. "
        "Команды - подсказка для ручного выполнения, панель их не выполняет.", "why_l": "Почему",
        "how_l": "Как исправить", "also": "То же на объектах: {list}",
        "confirmed": "Подтверждено также: {list}",
        "found_l": "Что найдено", "ev_do": "что сделать",
        "evidence_h": "Приложение: все находки с доказательствами",
        "tech": "Технические детали",
        "kind": "Тип", "finding": "Находка", "fix": "Что сделать", "check": "Проверка", "evidence": "Факт",
        "findings": "Открытые находки", "packages": "Уязвимости пакетов", "priority": "Приоритет",
        "package": "Пакет", "installed": "Установлено", "fixed_in": "Исправлено в", "ports": "Открытые порты",
        "scanned": "скан", "port": "Порт", "service": "Служба", "seen": "Что видно", "product": "Продукт и версия",
        "scan_kind": {"standard": "Стандартный скан", "deep": "Глубокий скан", "discovery": "Скан портов"},
        "scan_checked": "проверено {n}", "scan_open": "открыто {n}", "scan_partial": "не все: кончилось время скана",
        "scan_unknown": "сколько портов проверено, неизвестно", "ver_hidden": "версия скрыта",
        "cdn": "{name} (CDN)", "scan_more": "и еще {n}", "ports_n": ("порт", "порта", "портов"),
        "checks": "Невыполненные проверки", "no_findings": "Открытых находок нет.", "no_ports": "Данных о портах нет.",
        "total": "всего", "overdue": "Просрочено по SLA", "truncated": "Показаны первые 500 объектов.",
        "audience": {"exec": "Для руководства", "ops": "Для команды эксплуатации", "audit": "Для аудитора"},
        "fixed_h": "Исправлено за {n} дней", "fixed_n": "Исправлено", "new_n": "Появилось новых",
        "fixed_at": "Исправлено", "no_fixed": "За период ничего не исправлено.",
        "accepted_h": "Принятые риски и исключения", "status": "Статус", "by": "Кто", "until": "До",
        "reason": "Причина", "when": "Когда",
        "accepted_f": ("Находки: риск принят, ложное срабатывание, не затронуто (VEX, решение Ubuntu) "
                       "или исправлено поставщиком"),
        "waivers": "Исключения проверок защищенности", "no_accepted": "Принятых рисков нет.",
        "no_waivers": "Исключений нет.", "st": {"accepted": "риск принят", "false_positive": "ложное срабатывание",
               "not_affected": "не затронуто (VEX, Ubuntu)", "vendor_fix": "исправлено поставщиком"},
        "vf_artifact": "артефакт", "vf_bound": "сборка",
        "muted_h": "Порог показа и пауза", "muted_mode": "Что видно", "muted_hidden": "Скрыто находок",
        "muted_src": "Откуда",
        "show_lv": {"all": "видно все", "medium": "видны средние и выше, P1-P3",
                    "high": "видны высокие и выше, P1-P2", "critical": "видны только критичные и P1",
                    "pause": "пауза: не видно ничего"},
        "show_src": {"own": "свой порог объекта", "group": "порог группы {g}", "global": "общий порог"},
        "muted_global": "общий порог ({what}): скрыто {n} у объектов: {k}",
        "forever": "бессрочно", "until_d": "до {d}", "muted_out": "Скрытые находки в отчет не вошли.",
        "muted_in": "Скрытые находки включены в отчет.", "muted_reason": "причина", "muted_n": "скрыто: {n}",
        "sources": {"nuclei": "Nuclei", "nuclei_network": "Nuclei (сеть)",
                    "nuclei_panels": "Nuclei (панели управления)",
                    "dns_axfr": "DNS (передача зоны)", "takeover": "DNS (захват поддоменов)",
                    "security_txt": "security.txt",
                    "nuclei_expose": "Nuclei (открытые файлы и API)",
                    "webcrawl": "Обход сайта (секреты и source maps)", "bitrix": "1С-Битрикс",
                    "onec": "1С:Предприятие", "edge": "Пограничные устройства и почта",
                    "dast": "Nuclei DAST (активные проверки)", "testssl": "testssl.sh",
                    "ssh": "ssh-audit", "http": "HTTP", "tls_cert": "Сертификат", "service": "Сервисы",
                    "svc": "Версии служб", "ports": "Порты", "dns": "DNS", "host": "Сервер изнутри",
                    "k8s": "Kubernetes", "mail": "Почта домена (DNS)", "mta_sts": "Политика MTA-STS",
                    "ct": "Журналы сертификатов (CT)", "dns_dangling": "DNS (висящие MX и NS)",
                    "dns_lame": "DNS (NS не отвечают за зону)",
                    "storage": "Облачные хранилища сайта",
                    "apidocs": "Документация API и служебные эндпоинты",
                    "wayback": "Старые адреса из веб-архива",
                    "jsapi": "Пути API из JS-файлов сайта"},
    },
    "en": {
        "title": "Kaskan: security report", "scope_all": "All assets", "scope_group": "Group",
        "scope_asset": "Asset", "data_at": "data as of", "version": "Kaskan",
        "verdict": {"critical": "Security posture: critical", "attention": "Security posture: needs attention",
                    "ok": "Security posture: good", "nodata": "Security posture: no data"},
        "score_of": "{s} / 100", "no_score": "no rating", "delta_month": "{d} over a month (was {p})",
        "same_month": "no change over a month", "was": "was {n}",
        "main": "This month in brief", "tile_urgent": "Urgent (P1 and critical)",
        "tile_important": "Important (P2 and high)", "tile_sla": "On time by SLA",
        "tile_kev": "Exploited in the wild (KEV)", "kev_sub": "on your assets", "overdue_n": "overdue: {n}",
        "no_due": "no deadlines", "tasks": "What to do and by when", "no_tasks": "No tasks to fix.",
        "tasks_more": "More tasks to fix: {n} - see the asset passports.", "tasks_more_no": "More tasks to fix: {n}.",
        "hl_on": " on {on}", "hl_vulns": " Urgent and important findings in them: {n}.", "fix_col": "To fix",
        "tier": {"plan": "Plan: P3 and medium, not counted", "low": "Low priority: P4 and lower, not counted"},
        "later_n": {"plan": "More to plan: {n}.", "low": "More of low priority: {n}.",
                    "both": "More not counted: {p} to plan, {l} of low priority."},
        "parts": "What it consists of",
        "groups_more": "More parts of the task: {n} - see the technical appendix.",
        "severity": "Severity", "what": "What to do", "where": "Where", "due": "Due", "late": "overdue since {d}",
        "objects": "Assets", "asset": "Asset", "address": "Address", "what_is": "What it is", "score": "Rating",
        "urgent": "Urgent", "important": "Important", "last_check": "Last check", "more": "and {n} more",
        "more_pass": "and {n} more - see the asset passports",
        "legend": "Urgent: critical findings and P1 vulnerabilities; important: high and P2. Deadlines follow the "
                  "panel's fix policy: P1 - 48 hours, P2 - 7 days, P3 - 30 days, P4 - planned; scan findings without "
                  "a priority have no deadline. The report has no scripts and no external resources.",
        "kinds": {"site": "Site", "host": "Server", "network": "Network", "cluster": "Cluster",
                  "panel": "Kaskan panel"},
        "kinds_l": {"site": "site", "host": "server", "network": "network", "cluster": "cluster",
                    "panel": "Kaskan panel"},
        "sev": {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"},
        "crit": {"critical": "critical", "high": "high", "medium": "medium", "low": "low"},
        "obj_n": "Asset {i} of {n}", "rating": "security rating", "facts": "What it is",
        "f_addr": "Addresses on the server", "f_system": "System", "f_kernel": "kernel", "f_group": "Group",
        "f_crit": "Criticality", "f_owner": "Owner", "f_tags": "Tags", "f_packages": "Packages",
        "f_pkg_vuln": "{n}, {v} of them vulnerable", "f_containers": "Containers", "f_collect": "Data collection",
        "f_external": "external scan", "f_last": "Last check", "f_muted": "Display threshold",
        "f_k8s": "Kubernetes {v}",
        "modes": {"agent": "agent", "ssh": "SSH", "once": "one-off collection", "k8s": "cluster API"},
        "by_section": "Rating by section", "by_kind": "Findings by kind", "no_hardening": "No hardening checks from "
        "inside yet: the rating by section appears after data is collected from the server.",
        "no_open": "No open findings.", "packages_src": "Package vulnerabilities",
        "exposed": "What is visible from the internet", "ports_legend": "Red: a service that should not be on the "
        "internet (a database, a queue or an API without login, per the panel's findings); orange: a container port "
        "open past the firewall; grey: open, no remarks from the panel.",
        "problems": "What to do", "why": "Why it matters", "how": "How to fix", "how_do": "How to do it",
        "place_app": "What to update", "place_cont": "Containers", "place_in": "in {list}",
        "no_problems": "No open problems.", "exec_rest": "Medium and low findings not shown: {n}.",
        "ops_rest": "More tasks: {n} - see the technical appendix.", "ops_rest_no": "More tasks: {n}.",
        "accepted_n": "Accepted risks on this asset: {n}.", "to": "by {d}",
        "wait_h": "Waiting for a fix", "wait_n": "Waiting for a vendor fix (no deadline, not tasks): {k} in {n}.",
        "wait_cols": ("Package", "Version", "CVE", "Status", "What can be done now"),
        "ap_head": "{f} come down to {t}",
        "ap_later": {"plan": " and {n} more to plan (P3 and medium)",
                     "low": " and {n} more of low priority (P4 and lower)",
                     "both": " and {n} more not counted: {p} to plan, {l} of low priority"},
        "ap_note": "A task is what is done in one action: one OS package update closes hundreds of CVEs. Inside a "
        "task are groups of identical findings on different containers and packages: one change closes the whole "
        "group. Commands are hints to run by hand; the panel does not run them.", "why_l": "Why",
        "how_l": "How to fix", "also": "Same on assets: {list}",
        "confirmed": "Also confirmed by: {list}",
        "found_l": "What was found", "ev_do": "what to do",
        "evidence_h": "Appendix: all findings with evidence",
        "tech": "Technical details",
        "kind": "Type", "finding": "Finding", "fix": "What to do", "check": "Check", "evidence": "Fact",
        "findings": "Open findings", "packages": "Package vulnerabilities", "priority": "Priority",
        "package": "Package", "installed": "Installed", "fixed_in": "Fixed in", "ports": "Open ports",
        "scanned": "scan", "port": "Port", "service": "Service", "seen": "Seen", "checks": "Failed checks",
        "scan_kind": {"standard": "Standard scan", "deep": "Deep scan", "discovery": "Port scan"},
        "scan_checked": "{n} checked", "scan_open": "{n} open", "scan_partial": "not all: the scan ran out of time",
        "scan_unknown": "number of checked ports unknown", "ver_hidden": "version hidden",
        "cdn": "{name} (CDN)", "scan_more": "and {n} more", "ports_n": ("port", "ports"),
        "product": "Product and version",
        "no_findings": "No open findings.", "no_ports": "No port data.", "total": "total",
        "overdue": "Overdue by SLA", "truncated": "Only the first 500 assets are shown.",
        "audience": {"exec": "For management", "ops": "For the operations team", "audit": "For the auditor"},
        "fixed_h": "Fixed in the last {n} days", "fixed_n": "Fixed", "new_n": "New", "fixed_at": "Fixed",
        "no_fixed": "Nothing was fixed in this period.",
        "accepted_h": "Accepted risks and exceptions", "status": "Status", "by": "By", "until": "Until",
        "reason": "Reason", "when": "When",
        "accepted_f": ("Findings: risk accepted, false positive, not affected (VEX, Ubuntu decision) "
                       "or fixed by the vendor"),
        "waivers": "Hardening check exceptions", "no_accepted": "No accepted risks.", "no_waivers": "No exceptions.",
        "st": {"accepted": "risk accepted", "false_positive": "false positive",
               "not_affected": "not affected (VEX, Ubuntu)", "vendor_fix": "fixed by the vendor"},
        "vf_artifact": "artifact", "vf_bound": "build",
        "muted_h": "Display threshold and pause", "muted_mode": "Shown", "muted_hidden": "Hidden findings",
        "muted_src": "Set by",
        "show_lv": {"all": "everything shown", "medium": "medium and above, P1-P3 shown",
                    "high": "high and above, P1-P2 shown", "critical": "only critical and P1 shown",
                    "pause": "paused: nothing shown"},
        "show_src": {"own": "asset's own threshold", "group": "threshold of group {g}", "global": "default threshold"},
        "muted_global": "default threshold ({what}): {n} hidden on {k} assets",
        "forever": "indefinitely", "until_d": "until {d}", "muted_out": "Hidden findings are not in this report.",
        "muted_in": "Hidden findings are included in this report.", "muted_reason": "reason",
        "muted_n": "hidden: {n}",
        "sources": {"nuclei": "Nuclei", "nuclei_network": "Nuclei (network)",
                    "nuclei_panels": "Nuclei (admin panels)",
                    "dns_axfr": "DNS (zone transfer)", "takeover": "DNS (subdomain takeover)",
                    "security_txt": "security.txt",
                    "nuclei_expose": "Nuclei (exposed files and APIs)",
                    "webcrawl": "Site crawl (secrets and source maps)", "bitrix": "1C-Bitrix",
                    "onec": "1C:Enterprise", "edge": "Edge devices and mail",
                    "dast": "Nuclei DAST (active tests)", "testssl": "testssl.sh",
                    "ssh": "ssh-audit", "http": "HTTP", "tls_cert": "Certificate", "service": "Services",
                    "svc": "Service versions", "ports": "Ports", "dns": "DNS", "host": "Inside the server",
                    "k8s": "Kubernetes", "mail": "Domain mail (DNS)", "mta_sts": "MTA-STS policy",
                    "ct": "Certificate logs (CT)", "dns_dangling": "DNS (dangling MX and NS)",
                    "dns_lame": "DNS (lame delegation)",
                    "storage": "Cloud storage of the site",
                    "apidocs": "API documentation and service endpoints",
                    "wayback": "Old addresses from the web archive",
                    "jsapi": "API paths from the site JavaScript"},
    },
}

STYLE = """
:root{--bg:#e9ecea;--paper:#fff;--fg:#192028;--muted:#52616c;--line:#d8dedf;--soft:#edf1f2;--head:#f7f8f6;
--accent:#233e58;--code-bg:#192028;--code-fg:#e8eef3;
--crit:#a8172f;--crit-b:#e7a3ae;--crit-bg:#fdf0f2;--high:#9a3d05;--high-b:#f0c09b;--high-bg:#fdf4ec;
--med:#7a5409;--med-b:#e8d29c;--med-bg:#fcf7e8;--low:#2a5d8c;--low-b:#a9c4de;--low-bg:#eef4fa;
--ok:#05664a;--ok-b:#9fd6c3;--ok-bg:#edf8f3;--info:#52616c;--info-b:#d8dedf;--info-bg:#f4f6f6;
--gA:#047857;--gB:#2a5d8c;--gC:#8a5f0b;--gD:#b84a06;--gE:#a8172f;color-scheme:light}
@media screen and (prefers-color-scheme:dark){:root{--bg:#0b1118;--paper:#121a24;--fg:#e8eef3;--muted:#a3b1bd;
--line:#2a3746;
--soft:#1b2633;--head:#17212c;--accent:#9cc0e4;--code-bg:#0b1118;--code-fg:#e8eef3;
--crit:#ff8a9c;--crit-b:#7a2a38;--crit-bg:#2a1219;--high:#ffb27a;--high-b:#6e3a17;--high-bg:#2a1a0e;
--med:#e8c46a;--med-b:#5e4a17;--med-bg:#241d0c;--low:#8fbaf0;--low-b:#2b4a6e;--low-bg:#122033;
--ok:#5fd3a6;--ok-b:#1f5a46;--ok-bg:#0e241c;--info:#a3b1bd;--info-b:#2a3746;--info-bg:#17212c;
--gA:#0f8a64;--gB:#3a72a8;--gC:#9a6c10;--gD:#c25a12;--gE:#b82640;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 'Segoe UI',system-ui,-apple-system,sans-serif}
.doc{padding:24px 12px 48px}
.paper{max-width:1000px;margin:0 auto 24px;background:var(--paper);border-radius:6px;
box-shadow:0 10px 40px rgba(25,32,40,.12);padding:40px 48px;display:flex;flex-direction:column;gap:24px}
.muted{color:var(--muted)}.small{font-size:12.5px}
.mono,code,pre{font-family:ui-monospace,'Cascadia Mono',Consolas,monospace}
.mono{font-size:.92em;overflow-wrap:anywhere}
h1{font-size:clamp(21px,3.6vw,26px);margin:0;letter-spacing:-.01em;line-height:1.25}
h2{font-size:17px;margin:0 0 10px;padding-bottom:6px;border-bottom:2px solid var(--fg)}
h3{font-size:16px;margin:0 0 10px}
h4{font-size:14px;margin:14px 0 6px}
p{margin:0}
.chip{display:inline-block;padding:2px 9px;border-radius:999px;background:var(--accent);color:var(--paper);
font-size:11.5px;font-weight:600;letter-spacing:.03em;text-transform:uppercase;justify-self:start}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:600;border:1px solid;
white-space:nowrap}
.l0{color:var(--crit);border-color:var(--crit-b);background:var(--crit-bg)}
.l1{color:var(--high);border-color:var(--high-b);background:var(--high-bg)}
.l2{color:var(--med);border-color:var(--med-b);background:var(--med-bg)}
.l3{color:var(--low);border-color:var(--low-b);background:var(--low-bg)}
.l4{color:var(--info);border-color:var(--info-b);background:var(--info-bg)}
.t-crit{color:var(--crit)}.t-high{color:var(--high)}.t-ok{color:var(--ok)}
.grade{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:6px;font-weight:700;color:#fff;
vertical-align:middle;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.gA{background:var(--gA)}.gB{background:var(--gB)}.gC{background:var(--gC)}.gD{background:var(--gD)}
.gE{background:var(--gE)}.g-{background:var(--muted)}
.head{display:flex;justify-content:space-between;gap:20px;flex-wrap:wrap;align-items:flex-start}
.head>div:first-child{display:grid;gap:6px;min-width:0}
.org{display:flex;align-items:center;gap:12px;min-width:0;font-weight:600}
.org img{display:block;height:44px;width:auto;max-width:220px;object-fit:contain;background:#fff;padding:4px 8px;
border-radius:6px;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.gradebox{display:flex;gap:14px;align-items:center;padding:12px 16px;border:1px solid var(--line);border-radius:10px}
.gradebox .grade{width:52px;height:52px;font-size:28px;border-radius:10px}
.gradebox strong{font-size:22px;display:block}
ol.main{margin:0;padding-left:20px;display:grid;gap:8px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
.tile{border:1px solid var(--line);border-radius:8px;padding:12px}
.tile b{display:block;font-size:26px;font-weight:600;line-height:1.3}
.tbl{overflow-x:auto}
table{width:100%;border-collapse:collapse;min-width:560px}
th{font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);text-align:left;font-weight:600;
padding:7px 8px;border-bottom:1px solid var(--line)}
td{padding:8px;border-bottom:1px solid var(--soft);vertical-align:top;overflow-wrap:anywhere}
tr:last-child td{border-bottom:0}
.num{font-weight:600}.nw{white-space:nowrap}
.foot{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;border-top:1px solid var(--line);
padding-top:10px}
.mutes{border-left:3px solid var(--med);padding:6px 10px;background:var(--med-bg)}
.pp-head{display:flex;justify-content:space-between;gap:20px;flex-wrap:wrap;border-bottom:2px solid var(--fg);
padding-bottom:14px}
.pp-head>div{display:grid;gap:4px;min-width:0}
.pp-head h2{border:0;padding:0;margin:0;font-size:23px}
.addr{font-size:15px}
.pp-grade{text-align:right}
.pp-grade b{font-size:34px;line-height:1}
.two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px}
.facts{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 16px;margin:0}
.facts dt{color:var(--muted)}.facts dd{margin:0;overflow-wrap:anywhere}
.bars{display:grid;grid-template-columns:minmax(90px,170px) minmax(0,1fr) 36px;gap:8px 10px;align-items:center}
.bar{height:8px;border-radius:4px;background:var(--soft);overflow:hidden;-webkit-print-color-adjust:exact;
print-color-adjust:exact}
.bar i{display:block;height:100%}
.ports{display:flex;gap:8px;flex-wrap:wrap}
.port{display:inline-flex;gap:6px;align-items:center;padding:3px 9px;border-radius:6px;border:1px solid var(--line);
font-family:ui-monospace,Consolas,monospace;font-size:12.5px;overflow-wrap:anywhere}
.dot{width:8px;height:8px;border-radius:50%;flex:none;background:var(--muted);-webkit-print-color-adjust:exact;
print-color-adjust:exact}
.dot.bad{background:var(--crit)}.dot.warn{background:var(--gD)}
.prob{border:1px solid var(--line);border-radius:10px;padding:12px 14px;display:grid;gap:5px;break-inside:avoid}
.prob-h,.gh{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.right{margin-left:auto}
.grp{border:1px solid var(--line);border-radius:10px;overflow:hidden;break-inside:avoid}
.gh{padding:10px 14px;background:var(--head);border-bottom:1px solid var(--line)}
.gb{padding:12px 14px;display:grid;gap:8px}
.where{display:flex;flex-wrap:wrap;gap:6px}
.where span{font-family:ui-monospace,Consolas,monospace;font-size:12px;padding:2px 8px;border-radius:6px;
background:var(--soft);overflow-wrap:anywhere}
.wait td{vertical-align:top}.wait pre.code{margin-top:6px}
.lbl{font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);font-weight:600}
pre.code{background:var(--code-bg);color:var(--code-fg);border-radius:6px;padding:10px 12px;font-size:12.5px;
line-height:1.6;white-space:pre-wrap;overflow-wrap:anywhere;margin:0}
.ap-head{border-bottom:2px solid var(--fg);padding-bottom:14px}
.ports+p{margin-top:8px}
.ap-asset{margin-top:8px;padding-top:12px;border-top:1px solid var(--line)}
.stack{display:grid;gap:10px}
.sub{display:grid;gap:8px;margin-left:14px;padding-left:12px;border-left:2px solid var(--line)}
.evid{display:grid;gap:4px}
ul.ev{margin:2px 0 0;padding-left:18px;display:grid;gap:3px}ul.ev li{overflow-wrap:anywhere}
@media (max-width:700px){.paper{padding:22px 16px;border-radius:0;box-shadow:none}.doc{padding:0}
.two{grid-template-columns:1fr}.pp-grade{text-align:left}}
@media print{:root{--bg:#fff;--paper:#fff;--fg:#111;--muted:#444;--line:#bbb;--soft:#e6e6e6;--head:#f2f2f2;
--code-bg:#f2f2f2;--code-fg:#111;color-scheme:light}
.doc{padding:0}.paper{max-width:none;box-shadow:none;border-radius:0;padding:0;margin:0;gap:18px}
.page{break-before:page}tr{break-inside:avoid}.tbl{overflow:visible}table{min-width:0}
a{color:inherit;text-decoration:none}}
"""


def e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _date(d: datetime | None) -> str:
    return d.strftime("%Y-%m-%d %H:%M UTC") if d else "-"


def _day(d: datetime | None) -> str:
    return d.strftime("%d.%m.%Y") if d else "-"


def _short(d: datetime | None) -> str:
    return d.strftime("%d.%m.%Y %H:%M") if d else "-"


def _dd(d: datetime | None, time: bool = False) -> str:
    """Дата для узкой колонки таблицы: 25.11.26 (полная - в паспорте)."""
    return d.strftime("%d.%m.%y %H:%M" if time else "%d.%m.%y") if d else "-"


_clip = tk.clip


def _table(head: list[str], rows: list[list[str]]) -> str:
    """rows - уже экранированные ячейки."""
    th = "".join(f"<th>{e(h)}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="tbl"><table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def _sev(sev: str, t: dict) -> str:
    s = sev if sev in t["sev"] else "info"
    return f'<span class="sev l{tk.SEV_LEVEL[s]}">{e(t["sev"][s])}</span>'


def _pill(g: tk.Group, t: dict) -> str:
    """Важность группы: у находок сканов - словом, у пакетов - приоритетом."""
    if g.kind == "rule":
        return _sev(g.severity, t)
    return f'<span class="sev l{min(g.level, 4)}">{e(g.priority or "-")}</span>'


def _grade(score: int | None) -> str:
    g = grade(score)
    return f'<span class="grade g{g or "-"}">{e(g or "-")}</span>'


def _show_level(level: str, t: dict) -> str:
    return t["show_lv"].get(level, level)


def _show_until(until: datetime | None, t: dict) -> str:
    return t["until_d"].format(d=_date(until)) if until else t["forever"]


def _show_source(m: dict, t: dict) -> str:
    return t["show_src"].get(m["source"], "").format(g=m.get("group") or "")


def _muted_line(rep: Report, t: dict) -> str:
    """Строка в начале отчета: у каких объектов что-то скрыто порогом показа или паузой.
    Читатель должен видеть, что что-то скрыто. Объекты под общим порогом - одной фразой."""
    items = []
    for m in rep.muted:
        if m["source"] == "global":
            continue
        reason = f"; {e(t['muted_reason'])}: {e(_clip(m['reason'], 200))}" if m["reason"] else ""
        items.append(f"<b>{e(m['asset'])}</b> ({e(_show_level(m['level'], t))}, {e(_show_source(m, t))}, "
                     f"{e(_show_until(m['until'], t))}, {e(t['muted_n'].format(n=m['hidden']))}{reason})")
    common = [m for m in rep.muted if m["source"] == "global"]
    if common:
        items.append(e(t["muted_global"].format(what=_show_level(common[0]["level"], t),
                                                n=sum(m["hidden"] for m in common), k=len(common))))
    tail = t["muted_in"] if rep.include_muted else t["muted_out"]
    return f'<p class="small mutes"><b>{e(t["muted_h"])}:</b> {"; ".join(items)}. {e(tail)}</p>'


def _muted_table(rep: Report, t: dict) -> str:
    rows = [[e(m["asset"]), e(_show_level(m["level"], t)), e(_show_source(m, t)), e(_show_until(m["until"], t)),
             e(m["hidden"]), e(m["by"] or "-"), e(_date(m["at"])[:10] if m["at"] else "-"),
             e(_clip(m["reason"], 300) or "-")]
            for m in rep.muted]
    return (f"<h3>{e(t['muted_h'])} ({len(rep.muted)})</h3>"
            + _table([t["asset"], t["muted_mode"], t["muted_src"], t["until"], t["muted_hidden"], t["by"], t["when"],
                      t["reason"]], rows))


# ---------------------------------------------------------------- первая страница
def fix_rows(s: Summary, lang: str) -> list[fix_tasks.Row]:
    """Задачи к исправлению области строками «Что сделать»: одно действие на нескольких объектах - одна строка,
    по порядку вкладки «Задачи» (на одном объекте номера совпадают с ней)."""
    return fix_tasks.report_rows({aid: own for aid, ts in s.fix.items() if (own := fix_tasks.fix_now(ts))}, lang)


def _lead(groups: list[tk.Group], t: dict) -> tuple[tk.Group, str]:
    """Самая срочная группа и ее важность словом: у находок сканов - по важности, у пакетов - приоритетом."""
    g = min(groups, key=lambda x: x.level)
    return g, (t["sev"].get(g.severity, g.severity) if g.kind == "rule" else g.priority or "-")


def _lower(row: fix_tasks.Row, title: str) -> str:
    """Свое название действия внутри фразы - со строчной («обновить пакеты ОС»); название правила («Redis без
    пароля», «SSH: ...») - как есть."""
    if row.kind == "rule" or len(title) < 2 or not title[1].islower():
        return title
    return title[:1].lower() + title[1:]


def _hl_tasks(s: Summary, rows: list[fix_tasks.Row], lang: str) -> tuple[str, str]:
    """Первая строка «Главного»: сколько задач к исправлению и какие, число находок - справочно."""
    t = TEXT.get(lang, TEXT["ru"])
    n = sum(len(fix_tasks.fix_now(ts)) for ts in s.fix.values())
    on = sum(1 for ts in s.fix.values() if fix_tasks.fix_now(ts))
    names = [_lower(r, fix_tasks.row_text(r, lang, s.os_types)["title"]) for r in rows[:3]]
    more = tk.HL["ru" if lang == "ru" else "en"]["more"].format(n=len(rows) - 3) if len(rows) > 3 else ""
    rest = t["hl_on"].format(on=fix_tasks.say(on, "on_assets", lang)) if len(s.names) > 1 else ""
    rest += ": " + ", ".join(names) + more + "."
    rest += t["hl_vulns"].format(n=s.totals["urgent"] + s.totals["important"])
    return fix_tasks.say(n, "fix", lang), rest


def first_page_data(s: Summary, lang: str, now: datetime) -> dict:
    """Тексты первой страницы: общие для файла и предпросмотра на странице «Отчеты». «Что сделать» - задачи
    к исправлению (app/fix_tasks.py) с номерами: что внутри, как сделать, где и до какого срока."""
    t = TEXT.get(lang, TEXT["ru"])
    hl = tk.highlights(tasks=s.tasks, names=s.names, addrs=s.addrs, kev=s.kev, overdue_assets=s.overdue_assets,
                       overdue=s.totals["overdue"], with_due=s.totals["with_due"], fixed=s.fixed_total,
                       new=s.new_total, days=HISTORY_DAYS, now=now, lang=lang, fmt_date=_day, first=s.first_total)
    fix = fix_rows(s, lang)
    if fix:
        hl = [_hl_tasks(s, fix, lang), *hl]
    rows = []
    for i, row in enumerate(fix[:FIRST_PAGE_TASKS], 1):
        g, label = _lead(row.groups, t)
        d = fix_tasks.row_text(row, lang, s.os_types)
        # объекты строки: самые срочные и просроченные первыми
        on = sorted(row.tasks, key=lambda x: (x.level, -sum(y.overdue for y in x.groups),
                                              s.names.get(x.groups[0].asset_id, "")))
        due = row.due
        rows.append({"number": i, "level": row.level, "label": label,
                     # тип группы - для значка в строке «Что сделать» на обзоре, task - вид задачи к исправлению
                     "kind": g.kind, "category": tk.category(g), "key": g.key, "task": row.kind,
                     "title": d["title"], "fix": _clip(d["fix"], 220), "code": d["code"],
                     "items": row.items[:TASK_ITEMS], "items_more": max(0, row.items_total - TASK_ITEMS),
                     "amount": tk.amount(row.lead, lang) if len(row.groups) == 1 else "",
                     "where": [{"id": x.groups[0].asset_id, "asset": s.names.get(x.groups[0].asset_id, ""),
                                "address": s.addrs.get(x.groups[0].asset_id, "")} for x in on[:TASK_ASSETS]],
                     "more": max(len(on) - TASK_ASSETS, 0), "due": due,
                     "overdue": due is not None and due < now})
    return {"verdict": t["verdict"][s.verdict], "highlights": hl, "tasks": rows,
            "tasks_more": max(len(fix) - FIRST_PAGE_TASKS, 0)}


def _score_box(s: Summary, t: dict) -> str:
    if s.score is None:
        return (f'<div class="gradebox">{_grade(None)}<div><strong>-</strong>'
                f'<span class="small muted">{e(t["no_score"])}</span></div></div>')
    delta = ""
    if s.score_prev is not None:
        d = s.score - s.score_prev
        if d:
            cls = "t-ok" if d > 0 else "t-crit"
            delta = (f'<span class="small {cls}">'
                     f'{e(t["delta_month"].format(d=f"{d:+d}", p=s.score_prev))}</span>')
        else:
            delta = f'<span class="small muted">{e(t["same_month"])}</span>'
    return (f'<div class="gradebox">{_grade(s.score)}<div><strong>{e(t["score_of"].format(s=s.score))}</strong>'
            f"{delta}</div></div>")


def _tiles(s: Summary, t: dict) -> str:
    tot = s.totals
    prev = s.prev or {}

    def was(key):
        return e(t["was"].format(n=prev[key])) if key in prev else "&nbsp;"
    sla = f"{s.sla}%" if s.sla is not None else "-"
    sla_sub = t["overdue_n"].format(n=tot["overdue"]) if tot["with_due"] else t["no_due"]
    tiles = [
        (t["tile_urgent"], e(tot["urgent"]), "t-crit" if tot["urgent"] else "", was("urgent")),
        (t["tile_important"], e(tot["important"]), "t-high" if tot["important"] else "", was("important")),
        (t["tile_sla"], e(sla), "t-ok" if s.sla == 100 else ("t-high" if s.sla is not None else ""), e(sla_sub)),
        (t["tile_kev"], e(len(s.kev)), "t-crit" if s.kev else "", e(t["kev_sub"])),
    ]
    return '<section class="tiles">' + "".join(
        f'<div class="tile"><span class="small muted">{e(k)}</span><b class="{c}">{v}</b>'
        f'<span class="small muted">{sub}</span></div>' for k, v, c, sub in tiles) + "</section>"


def _where_cell(where: list[dict], more: int, t: dict) -> str:
    out = "".join(f'<div>{e(w["asset"])}<div class="small muted mono nw">{e(w["address"])}</div></div>'
                  for w in where)
    return out + (f'<div class="small muted">{e(t["more"].format(n=more))}</div>' if more else "")


def _due_cell(due: datetime | None, overdue: bool, t: dict) -> str:
    if due is None:
        return "-"
    if overdue:
        return f'<span class="t-crit nw">{e(t["late"].format(d=_dd(due)))}</span>'
    return f'<span class="nw">{e(_dd(due))}</span>'


def _items(items: list[str], more: int, t: dict) -> str:
    """Что внутри задачи чипами: образы, пути, «ядро Linux», приложения."""
    if not items:
        return ""
    return ('<div class="where">' + "".join(f"<span>{e(x)}</span>" for x in items)
            + (f'<span class="muted">{e(t["more"].format(n=more))}</span>' if more > 0 else "") + "</div>")


def _tasks_table(page: dict, t: dict, brief: bool = False, passports: bool = False) -> str:
    """«Что сделать и до какого срока»: задачи к исправлению с номерами. Команда - кроме варианта для
    руководства."""
    if not page["tasks"]:
        return f'<p class="muted">{e(t["no_tasks"])}</p>'
    rows = []
    for x in page["tasks"]:
        what = (f"<b>{e(x['number'])}. {e(x['title'])}</b>"
                + (f' <span class="small muted">· {e(x["amount"])}</span>' if x["amount"] else "")
                + _items(x["items"], x["items_more"], t)
                + (f'<div class="small muted">{e(x["fix"])}</div>' if x["fix"] else "")
                + (f'<pre class="code">{e(x["code"])}</pre>' if x["code"] and not brief else ""))
        rows.append([f'<span class="sev l{min(x["level"], 4)}">{e(x["label"])}</span>', what,
                     _where_cell(x["where"], x["more"], t), _due_cell(x["due"], x["overdue"], t)])
    out = _table([t["severity"], t["what"], t["where"], t["due"]], rows)
    if page["tasks_more"]:
        more = (t["tasks_more"] if passports else t["tasks_more_no"]).format(n=page["tasks_more"])
        out += f'<p class="small muted">{e(more)}</p>'
    return out


def _fix_cell(a: AssetReport, lang: str) -> str:
    """«3 задачи» и мелко - сколько в них уязвимостей P1/P2 (у сайта - критичных и высоких находок): одно
    обновление закрывает много уязвимостей, главное - число действий."""
    own = fix_tasks.fix_now(a.fix)
    vulns = a.counts.get("urgent", 0) + a.counts.get("important", 0)
    if not own and not vulns:
        return "0"
    tone = "t-crit" if any(x.level == 0 for x in own) else ""
    sub = fix_tasks.say(vulns, fix_tasks.vulns_word(a.asset.kind), lang) if vulns else ""
    return (f'<span class="num nw {tone}">{e(fix_tasks.say(len(own), "tasks", lang))}</span>'
            + (f'<div class="small muted">{e(sub)}</div>' if sub else ""))


def _what_is(a: AssetReport, t: dict, lang: str) -> str:
    x, h = a.asset, a.host or {}
    parts = [t["kinds"].get(selfcheck.kind_of(x), x.kind)]
    if h.get("os"):
        parts.append(h["os"])
    if h.get("k8s"):
        parts.append(t["f_k8s"].format(v=h["k8s"]))
    if h.get("nodes"):
        parts.append(tk.count_text(h["nodes"], tk.NODES[0], tk.NODES[1], lang))
    if h.get("containers"):
        parts.append(tk.count_text(h["containers"], tk.CONTAINERS[0], tk.CONTAINERS[1], lang))
    return " · ".join(parts)


def _by_risk(rep: Report) -> list[AssetReport]:
    """Объекты в порядке первой страницы: больше срочного и важного - раньше."""
    return sorted(rep.assets, key=lambda a: (-a.counts.get("urgent", 0), -a.counts.get("important", 0),
                                             a.asset.name))


def _objects(rep: Report, t: dict, lang: str, passports: bool) -> str:
    items = _by_risk(rep)
    rows = []
    for a in items[:OBJECTS_ON_FIRST_PAGE]:
        h = a.hardening
        name = f"<b>{e(a.asset.name)}</b>"
        if passports:
            name = f'<a href="#a{a.asset.id}">{name}</a>'
        rows.append([name, f'<span class="mono nw">{e(a.address)}</span>', e(_what_is(a, t, lang)),
                     f"{_grade(h['score'])} {e(h['score'])}" if h else "-", _fix_cell(a, lang),
                     f'<span class="small nw">{e(_dd(a.asset.last_job_at, True))}</span>'])
    out = _table([t["asset"], t["address"], t["what_is"], t["score"], t["fix_col"], t["last_check"]], rows)
    rest = len(items) - OBJECTS_ON_FIRST_PAGE
    if rest > 0:
        out += f'<p class="small muted">{e((t["more_pass"] if passports else t["more"]).format(n=rest))}</p>'
    return out


def _org(brand: ReportBrand | None) -> str:
    """Логотип и название организации над заголовком. Картинка - только data URI из проверенного
    файла и только через <img>: SVG в разметку отчета не попадает."""
    if brand is None:
        return ""
    media = brand.logo_uri[5:].split(";", 1)[0] if brand.logo_uri.startswith("data:") else ""
    img = (f'<img src="{e(brand.logo_uri)}" alt="{e(brand.title or brand.company_name)}">'
           if media in MEDIA and ";base64," in brand.logo_uri else "")
    name = f"<span>{e(brand.company_name)}</span>" if brand.company_name else ""
    return f'<div class="org">{img}{name}</div>' if img or name else ""


def _first_page(rep: Report, t: dict, lang: str, audience: str, secs: set[str],
                brand: ReportBrand | None = None) -> str:
    s = rep.summary
    page = first_page_data(s, lang, rep.generated_at)
    scope = {"all": f"{t['scope_all']} ({len(rep.assets)})", "group": f"{t['scope_group']}: {rep.title}",
             "asset": f"{t['scope_asset']}: {rep.title}"}[rep.scope]
    title = page["verdict"] if "summary" in secs else t["title"]
    out = ['<article class="paper" id="summary"><header class="head"><div>', _org(brand),
           f'<span class="chip">{e(t["audience"][audience])}</span><h1>{e(title)}</h1>',
           f'<span class="muted">{e(scope)} · {e(t["data_at"])} {e(_date(rep.generated_at))} · '
           f'{e(t["version"])} {e(rep.version)}</span></div>']
    if "summary" in secs:
        out.append(_score_box(s, t))
    out.append("</header>")
    if rep.truncated:
        out.append(f'<p class="small muted">{e(t["truncated"])}</p>')
    if rep.muted:
        # во всех вариантах отчета: скрытое порогом показа или паузой не должно пропадать молча
        out.append(_muted_line(rep, t))
    if "summary" in secs:
        items = "".join(f"<li>{f'<b>{e(a)}</b>' if a else ''}{e(b)}</li>" for a, b in page["highlights"])
        out.append(f'<section class="main-sec"><h2>{e(t["main"])}</h2><ol class="main">{items}</ol></section>')
        out.append(_tiles(s, t))
    if "top" in secs:
        out.append(f'<section><h2>{e(t["tasks"])}</h2>'
                   f'{_tasks_table(page, t, audience == "exec", "details" in secs)}</section>')
    if "summary" in secs:
        out.append(f'<section><h2>{e(t["objects"])}</h2>{_objects(rep, t, lang, "details" in secs)}</section>')
    out.append(f'<footer class="foot small muted"><span>{e(t["legend"])}</span></footer></article>')
    return "".join(out)


# ---------------------------------------------------------------- паспорт объекта
def _flagged_ports(a: AssetReport) -> dict[int, str]:
    """Порты, о которых у панели есть находка: bad - служба не для интернета, warn - в обход фаервола."""
    out: dict[int, str] = {}
    for f in a.findings:
        if f.rule_id.startswith("exposure.public_port.") and f.rule_id.rsplit(".", 1)[1].isdigit():
            out[int(f.rule_id.rsplit(".", 1)[1])] = "bad"
        elif f.rule_id.startswith("service."):
            m = re.search(r":(\d{1,5})$", f.location or "")
            if m:
                out[int(m.group(1))] = "bad"
        elif f.rule_id == "docker.port_bypass_firewall":
            for p in re.findall(r"\b(?:tcp|udp)/(\d{1,5})\b", f.evidence or ""):
                out.setdefault(int(p), "warn")
    return out


def _num(n: int, lang: str) -> str:
    return f"{n:,}".replace(",", " " if lang == "ru" else ",")


def scan_line(scan: dict | None, at: datetime | None, t: dict, lang: str) -> str:
    """«Глубокий скан 01.12.2026 21:35: проверено 65 535 портов, открыто 2 (80 http, 443 https · nginx,
    версия скрыта)». Пустая строка - скана портов не было."""
    if not scan:
        return ""
    kinds = t["scan_kind"]
    head = kinds.get(scan.get("profile") if scan.get("kind") == "external" else "discovery") or kinds["discovery"]
    checked = scan.get("checked")
    if checked is None:
        parts = [t["scan_unknown"]]
    else:
        forms = t["ports_n"]
        word = tk.plural(checked, forms) if lang == "ru" else forms[0] if checked == 1 else forms[1]
        ports = f"{_num(checked, lang)} {word}"
        parts = [t["scan_checked"].format(n=ports) + ("" if scan.get("complete") else f" ({t['scan_partial']})")]
    svcs = []
    for x in scan.get("services") or []:
        label = f"{x['port']} {x['service'] or '?'}"
        product = x.get("product") or ""
        if product:
            label += " · " + (f"{product} {x['version']}" if x.get("version")
                              else f"{product}, {t['ver_hidden']}" if x.get("version_hidden") else product)
        if x.get("cdn"):
            label += " · " + t["cdn"].format(name=x["cdn"])
        svcs.append(label)
    if scan.get("more"):
        svcs.append(t["scan_more"].format(n=scan["more"]))
    opened = t["scan_open"].format(n=scan.get("open", 0)) + (f" ({', '.join(svcs)})" if svcs else "")
    return f"{head} {_short(at)}: {', '.join([*parts, opened])}"


def _ports_block(a: AssetReport, t: dict, lang: str) -> str:
    line = scan_line(a.port_scan, a.port_scan_at, t, lang)
    if not a.ports:
        return f'<section><h3>{e(t["exposed"])}</h3><p class="small">{e(line)}</p></section>' if line else ""
    flags = _flagged_ports(a)
    seen, chips = set(), []
    for p in a.ports:
        port = p["port"] if isinstance(p["port"], int) else None
        key = (port, p["service"])
        if key in seen:
            continue
        seen.add(key)
        label = f"{p['port']}/{p['service'] or '?'}"
        extra = p.get("product") or p["http_server"] or (_clip(p["http_title"], 30) if p["http_title"] else "")
        if p.get("product") and p.get("version_hidden"):
            extra += f", {t['ver_hidden']}"
        if extra:
            label += f" · {_clip(extra, 40)}"
        cls = flags.get(port, "") if port is not None else ""
        chips.append(f'<span class="port"><span class="dot {cls}"></span>{e(label)}</span>')
    when = f' <span class="small muted">· {e(t["scanned"])} {e(_short(a.port_scan_at))}</span>'
    return (f'<section><h3>{e(t["exposed"])}{when}</h3>'
            + (f'<p class="small">{e(line)}</p>' if line else "")
            + f'<div class="ports">{"".join(chips[:60])}</div>'
            f'<p class="small muted">{e(t["ports_legend"])}</p></section>')


def _facts(a: AssetReport, t: dict, lang: str) -> str:
    x, h = a.asset, a.host
    rows: list[tuple[str, str]] = []
    if h and h.get("addresses"):
        rows.append((t["f_addr"], f'<span class="mono">{e(", ".join(h["addresses"]))}</span>'))
    if h and (h.get("os") or h.get("k8s")):
        system = h["os"] or t["f_k8s"].format(v=h["k8s"])
        if h.get("kernel"):
            system += f", {t['f_kernel']} {h['kernel']}"
        if h.get("nodes"):
            system += ", " + tk.count_text(h["nodes"], tk.NODES[0], tk.NODES[1], lang)
        rows.append((t["f_system"], e(system)))
    if a.group:
        rows.append((t["f_group"], e(a.group)))
    rows.append((t["f_crit"], e(t["crit"].get(x.criticality, x.criticality))))
    if x.owner:
        rows.append((t["f_owner"], e(x.owner)))
    if x.tags:
        rows.append((t["f_tags"], e(", ".join(x.tags))))
    if h and h.get("packages"):
        rows.append((t["f_packages"], e(t["f_pkg_vuln"].format(n=f"{h['packages']:,}".replace(",", " "),
                                                               v=a.vuln_packages))))
    if h and h.get("containers") is not None:
        rows.append((t["f_containers"], e(f"{h['containers']}" + (f" (Docker {h['docker']})" if h.get("docker")
                                                                  else ""))))
    collect = []
    if h:
        collect.append(f"{t['modes'].get(h['mode'], h['mode'])}, {_short(h['collected_at'])}")
    if a.port_scan_at:
        collect.append(f"{t['f_external']} {_short(a.port_scan_at)}")
    if collect:
        rows.append((t["f_collect"], e(" · ".join(collect))))
    rows.append((t["f_last"], e(_short(x.last_job_at))))
    m = a.show
    if m is not None:
        reason = f"; {t['muted_reason']}: {_clip(m['reason'], 200)}" if m["reason"] else ""
        rows.append((t["f_muted"], e(f"{_show_level(m['level'], t)}, {_show_source(m, t)}, "
                                     f"{_show_until(m['until'], t)}{reason}")))
    return '<dl class="facts">' + "".join(f"<dt>{e(k)}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


def _sections_block(a: AssetReport, t: dict, lang: str) -> str:
    if a.hardening:
        idx = 0 if lang == "ru" else 1
        rows = []
        for c in a.hardening.get("categories", []):
            if c.get("score") is None or c["id"] not in CATEGORIES:
                continue
            score = int(c["score"])
            rows.append(f'<span>{e(CATEGORIES[c["id"]][idx])}</span><span class="bar">'
                        f'<i class="g{e(grade(score))}" style="width:{score}%"></i></span>'
                        f'<span class="small">{score}</span>')
        if rows:
            return f'<section><h3>{e(t["by_section"])}</h3><div class="bars">{"".join(rows)}</div></section>'
    # без проверок изнутри - открытые находки по видам
    by: dict[str, int] = {}
    for f in a.findings:
        label = t["sources"].get(f.source, f.source)
        by[label] = by.get(label, 0) + 1
    if a.package_total:
        by[t["packages_src"]] = a.package_total
    # у объекта панели проверок изнутри не бывает: это SBOM компонентов, а не сервер
    inside = a.asset.kind in ("host", "cluster") and not selfcheck.is_panel(a.asset)
    note = f'<p class="small muted">{e(t["no_hardening"])}</p>' if inside else ""
    if not by:
        return f'<section><h3>{e(t["by_kind"])}</h3><p class="muted">{e(t["no_open"])}</p>{note}</section>'
    peak = max(by.values())
    rows = [f'<span>{e(k)}</span><span class="bar"><i class="g-" style="width:{round(100 * v / peak)}%"></i></span>'
            f'<span class="small">{v}</span>' for k, v in sorted(by.items(), key=lambda r: (-r[1], r[0]))]
    return f'<section><h3>{e(t["by_kind"])}</h3><div class="bars">{"".join(rows)}</div>{note}</section>'


def _chips(g: tk.Group, limit: int, t: dict | None = None) -> list[str]:
    if g.kind == "rule":
        return g.where[:limit]
    out = []
    for it in g.items[:limit]:
        ver = f"{it.version} → {it.fix}" if it.fix else it.version
        ex = ", ".join(it.cves) + (", …" if it.total > len(it.cves) else "")
        where = f" · {t['place_in'].format(list=', '.join(it.where[:3]))}" if t and it.where else ""
        out.append(_clip(f"{it.package} {ver} · {it.total} CVE ({ex}){where}", 160))
    return out


def _evidence(g: tk.Group, t: dict, lang: str, limit: int) -> str:
    """Что найдено по местам группы (tasks.Evidence): адрес и улика, у служб - что сделать. Данные скана -
    только через e()."""
    if not g.evidence:
        return ""
    rows = []
    for ev in g.evidence[:limit]:
        what, act = tk.evidence_parts(ev, lang)
        rows.append(f'<li><span class="mono">{e(ev.where)}</span>' + (f" - {e(what)}" if what else "")
                    + (f'<br><span class="small">{e(t["ev_do"])}: {e(act)}</span>' if act else "") + "</li>")
    more = len(g.evidence) - limit
    if more > 0:
        rows.append(f'<li class="muted">{e(t["more"].format(n=more))}</li>')
    return f'<div><span class="lbl">{e(t["found_l"])}</span><ul class="ev">{"".join(rows)}</ul></div>'


def _place(g: tk.Group, t: dict) -> str:
    """Где лежат пакеты задачи: приложение с бинарниками и путями или контейнеры образа."""
    p = g.place
    if p is None:
        return ""
    if p.kind == "image":
        if not p.containers:
            return ""
        text = ", ".join(p.containers[:10]) + (f" +{len(p.containers) - 10}" if len(p.containers) > 10 else "")
        if p.compose:
            text += f" · compose: {', '.join(p.compose[:5])}"
        return f"<span><b>{e(t['place_cont'])}:</b> {e(text)}</span>"
    paths = ", ".join(p.paths[:3]) + (f" +{len(p.paths) - 3}" if len(p.paths) > 3 else "")
    return (f"<span><b>{e(t['place_app'])}:</b> {e(p.app)}"
            + (f' <span class="small muted mono">{e(paths)}</span>' if paths and paths != p.app else "") + "</span>")


def _chips_total(g: tk.Group) -> int:
    return len(g.where) if g.kind == "rule" else g.packages


def _problem(g: tk.Group, t: dict, lang: str, number: int | None = None) -> str:
    d = tk.describe(g, lang)
    n = tk.amount(g, lang)
    due = (f'<span class="small right {"t-crit" if g.overdue else "muted"}">{e(t["to"].format(d=_day(g.due)))}'
           f"</span>" if g.due else "")
    num = f"{number}. " if number else ""
    out = [f'<div class="prob"><div class="prob-h">{_pill(g, t)}<strong>{e(num + d["title"])}</strong>'
           + (f'<span class="small muted">{e(n)}</span>' if n else "") + f"{due}</div>"]
    place = _place(g, t)
    if place:
        out.append(place)
    if d["why"]:
        out.append(f"<span><b>{e(t['why'])}:</b> {e(_clip(d['why'], 300))}</span>")
    if d["fix"]:
        out.append(f"<span><b>{e(t['how'])}:</b> {e(_clip(d['fix'], 300))}</span>")
    if g.confirmed:
        out.append(f'<span class="small muted">{e(t["confirmed"].format(list=", ".join(g.confirmed)))}</span>')
    found = _evidence(g, t, lang, 6)
    chips = [] if found else _chips(g, 6, t)
    if found:
        out.append(found)
    if chips:
        rest = _chips_total(g) - len(chips)
        out.append(f'<span class="small muted mono">{e(" · ".join(chips))}'
                   + (f' {e(t["more"].format(n=rest))}' if rest > 0 else "") + "</span>")
    out.append("</div>")
    return "".join(out)


def _passport(a: AssetReport, i: int, n: int, t: dict, lang: str, brief: bool, appendix: bool,
              os_types: dict[int, str] | None = None) -> str:
    """Паспорт объекта: что это, оценка, что видно снаружи и «Что сделать» - задачи к исправлению с номерами
    (как на вкладке «Задачи»), внутри - их группы; вне счета - списком после, по ступеням «запланировать» и
    «низкий приоритет»."""
    x, h = a.asset, a.host or {}
    hard = a.hardening
    addr = [selfcheck.display_target(x, lang)]
    if extra_hostname(x, a.host):
        addr.append(h["hostname"])
    rating = ""
    if hard:
        g = grade(hard["score"])
        was = f" · {t['was'].format(n=a.score_prev)}" if a.score_prev is not None else ""
        tone = "t-ok" if g in ("A", "B") else "t-high" if g in ("C", "D") else "t-crit"
        rating = (f'<div class="pp-grade"><b class="{tone}">{e(g)} {e(hard["score"])}</b>'
                  f'<div class="small muted">{e(t["rating"] + was)}</div></div>')
    out = [f'<article class="paper page passport" id="a{x.id}"><header class="pp-head"><div>',
           f'<span class="small muted">{e(t["obj_n"].format(i=i, n=n))} · '
           f'{e(t["kinds_l"].get(selfcheck.kind_of(x), x.kind))}'
           f"</span>",
           f'<h2>{e(x.name)}</h2><span class="mono addr">{e(" · ".join(addr))}</span></div>{rating}</header>',
           f'<div class="two"><section><h3>{e(t["facts"])}</h3>{_facts(a, t, lang)}</section>'
           f"{_sections_block(a, t, lang)}</div>",
           _ports_block(a, t, lang)]
    counted = fix_tasks.fix_now(a.fix)
    later = [x for x in a.fix if not x.counted]
    limit = EXEC_PASSPORT_TASKS if brief else PASSPORT_TASKS
    vulns = a.counts.get("urgent", 0) + a.counts.get("important", 0)
    sub = " · ".join(p for p in (fix_tasks.say(len(counted), "fix", lang) if counted else "",
                                 fix_tasks.say(vulns, fix_tasks.vulns_word(a.asset.kind), lang) if vulns else "") if p)
    out.append(f'<section class="stack"><h3>{e(t["problems"])}'
               + (f' <span class="small muted">· {e(sub)}</span>' if sub else "") + "</h3>")
    for k, task in enumerate(counted[:limit], 1):
        out.append(_fix_task(task, k, t, lang, fix_tasks.task_os_type(task, os_types or {}), brief))
    if not counted:
        out.append(f'<p class="muted">{e(t["no_tasks"] if later else t["no_problems"])}</p>')
    notes = []
    if brief:
        rest = sum(g.count for g in a.groups if g.level > 1)
        if rest:
            notes.append(t["exec_rest"].format(n=rest))
        if len(counted) > limit:
            notes.append(t["ops_rest_no"].format(n=len(counted) - limit))
    else:
        if len(counted) > limit:
            notes.append((t["ops_rest"] if appendix else t["ops_rest_no"]).format(n=len(counted) - limit))
        # вне счета: «запланировать», затем «низкий приоритет»; строк на оба раздела - PASSPORT_LATER
        room = PASSPORT_LATER
        rest: dict[str, int] = {}
        for tier, tasks in _later(a.fix):
            groups = [g for x in tasks for g in x.groups]
            if room:
                out.append(f'<h4>{e(t["tier"][tier])}</h4>')
                out += [_problem(g, t, lang) for g in groups[:room]]
            if len(groups) > room:
                rest[tier] = len(groups) - room
            room = max(room - len(groups), 0)
        if rest:
            notes.append(_by_tier(t["later_n"], rest))
    out.append("</section>")
    if a.accepted:
        notes.append(t["accepted_n"].format(n=a.accepted))
    if a.waiting is not None:
        notes.append(t["wait_n"].format(k=tk._cves(a.waiting.cves, lang), n=tk._in_packages(a.waiting.packages, lang)))
    if notes:
        out.append(f'<footer class="foot small muted"><span>{e(" ".join(notes))}</span></footer>')
    out.append("</article>")
    return "".join(out)


def _later(tasks: list[fix_tasks.FixTask]) -> list[tuple[str, list[fix_tasks.FixTask]]]:
    """Задачи вне счета по ступеням: «запланировать», затем «низкий приоритет»; пустых ступеней нет."""
    out = [(tier, [x for x in tasks if x.tier == tier]) for tier in fix_tasks.TIERS if tier != "fix"]
    return [(tier, xs) for tier, xs in out if xs]


def _by_tier(texts: dict, n: dict[str, int]) -> str:
    """Строка о задачах вне счета: одна ступень - своей фразой, обе - общим числом и разбивкой."""
    plan, low = n.get("plan", 0), n.get("low", 0)
    if plan and low:
        return texts["both"].format(n=plan + low, p=plan, l=low)
    return texts["plan"].format(n=plan) if plan else texts["low"].format(n=low)


def _task_head(task: fix_tasks.FixTask, number: int | None, t: dict, lang: str, os_type: str,
               code: bool = True) -> str:
    """Шапка задачи к исправлению из нескольких групп (пакеты ОС, образы, старые копии): номер, важность,
    название, что внутри, срок, как сделать и команда-подсказка."""
    d = fix_tasks.describe(task, lang, os_type)
    g, _label = _lead(task.groups, t)
    dues = [x.due for x in task.groups if x.due is not None]
    late = any(x.overdue for x in task.groups)
    due = (f'<span class="small right {"t-crit" if late else "muted"}">{e(t["to"].format(d=_day(min(dues))))}'
           "</span>" if dues else "")
    num = f"{number}. " if number else ""
    items = fix_tasks.items(task, lang)
    out = [f'<div class="prob"><div class="prob-h">{_pill(g, t)}<strong>{e(num + d["title"])}</strong>{due}</div>',
           _items(items[:TASK_ITEMS], len(items) - TASK_ITEMS, t)]
    if d["fix"]:
        out.append(f"<span><b>{e(t['how_do'])}:</b> {e(d['fix'])}</span>")
    if code and d["code"]:
        out.append(f'<pre class="code">{e(d["code"])}</pre>')
    out.append("</div>")
    return "".join(out)


def _single(task: fix_tasks.FixTask, lang: str) -> tk.Group | None:
    """Задача из одной группы без своего «как сделать» (правило, приложение): показывается самой группой."""
    if len(task.groups) == 1 and not fix_tasks.describe(task, lang)["fix"]:
        return task.groups[0]
    return None


def _fix_task(task: fix_tasks.FixTask, number: int, t: dict, lang: str, os_type: str, brief: bool) -> str:
    """Задача в паспорте. Для руководства - только шапка; для эксплуатации - еще ее группы (не больше
    PASSPORT_TASK_GROUPS, все - в техническом приложении)."""
    one = _single(task, lang)
    if one is not None:
        return _problem(one, t, lang, number)
    out = [_task_head(task, number, t, lang, os_type, code=not brief)]
    if not brief:
        out.append(f'<div class="sub"><span class="lbl">{e(t["parts"])}</span>')
        out += [_problem(g, t, lang) for g in task.groups[:PASSPORT_TASK_GROUPS]]
        if len(task.groups) > PASSPORT_TASK_GROUPS:
            out.append(f'<p class="small muted">{e(t["groups_more"].format(n=len(task.groups) - PASSPORT_TASK_GROUPS))}'
                       "</p>")
        out.append("</div>")
    return "".join(out)


# ---------------------------------------------------------------- техническое приложение
def _waiting_block(w: tk.Group, t: dict, lang: str) -> str:
    """«Ждут исправления»: пакеты без исправления по статусу поставщика и что можно сделать уже сейчас."""
    wt = tk.WAIT_TEXT["ru" if lang == "ru" else "en"]
    head = tk.waiting_head(w, lang)
    out = [f'<section class="grp wait"><div class="gh"><strong>{e(head["title"])}</strong>'
           f'<span class="small muted">{e(head["note"])}</span></div><div class="gb">']
    for sec in tk.WAIT_SECTIONS:
        items = [i for i in w.items if tk.wait_section(i) == sec]
        if not items:
            continue
        out.append(f'<p><span class="lbl">{e(wt[sec])} ({len(items)})</span>'
                   + (f'<br><span class="small muted">{e(wt[sec + "_note"])}</span>' if sec != "waiting" else "")
                   + "</p>")
        rows = []
        for i in items[:WAIT_ROWS]:
            hints = "".join(f'<div class="small">{e(h["text"])}</div>'
                            + (f'<pre class="code">{e(h["code"])}</pre>' if h["code"] else "")
                            for h in tk.item_hints(i, lang)) or '<span class="muted">-</span>'
            ex = ", ".join(i.cves) + (", …" if i.total > len(i.cves) else "")
            rows.append([f'<span class="mono">{e(i.package)}</span>',
                         f'<span class="mono">{e(i.version or "-")}</span>',
                         f'{i.total} <span class="small muted mono">{e(ex)}</span>',
                         e(wt["state"].get(i.state, i.state)), hints])
        out.append(_table(list(t["wait_cols"]), rows))
        if len(items) > WAIT_ROWS:
            out.append(f'<p class="small muted">{e(t["more"].format(n=len(items) - WAIT_ROWS))}</p>')
    out.append("</div></section>")
    return "".join(out)


WAIT_ROWS = 40


def _group_block(g: tk.Group, t: dict, lang: str, number: int | None = None) -> str:
    d = tk.describe(g, lang)
    n = tk.amount(g, lang)
    due = (f'<span class="small right {"t-crit" if g.overdue else ""}">{e(t["to"].format(d=_day(g.due)))}</span>'
           if g.due else "")
    num = f"{number}. " if number else ""
    out = [f'<section class="grp"><div class="gh">{_pill(g, t)}<strong>{e(num + d["title"])}</strong>'
           + (f'<span class="small muted">{e(n)}</span>' if n else "") + f'{due}</div><div class="gb">']
    found = _evidence(g, t, lang, WHERE_CHIPS)
    chips = [] if found else _chips(g, WHERE_CHIPS)
    if found:
        out.append(found)
    if chips:
        rest = _chips_total(g) - len(chips)
        out.append('<div class="where">' + "".join(f"<span>{e(c)}</span>" for c in chips)
                   + (f'<span class="muted">{e(t["more"].format(n=rest))}</span>' if rest > 0 else "") + "</div>")
    if d["why"]:
        out.append(f'<p><span class="lbl">{e(t["why_l"])}</span><br>{e(d["why"])}</p>')
    if d["fix"]:
        out.append(f'<p><span class="lbl">{e(t["how_l"])}</span><br>{e(d["fix"])}</p>')
    if g.confirmed:
        out.append(f'<p class="small muted">{e(t["confirmed"].format(list=", ".join(g.confirmed)))}</p>')
    if d["code"]:
        out.append(f'<pre class="code">{e(d["code"])}</pre>')
    if g.also:
        out.append(f'<p class="small muted">{e(t["also"].format(list=", ".join(g.also[:10])))}</p>')
    out.append("</div></section>")
    return "".join(out)


def _appendix(rep: Report, t: dict, lang: str, audience: str) -> str:
    s = rep.summary
    nf = s.findings_total
    counted = sum(len(fix_tasks.fix_now(ts)) for ts in s.fix.values())
    later: dict[str, int] = {}
    for ts in s.fix.values():
        for tier, xs in _later(ts):
            later[tier] = later.get(tier, 0) + len(xs)
    head = (t["ap_head"].format(f=tk.count_text(nf, tk.FINDINGS[0], tk.FINDINGS[1], lang),
                                t=fix_tasks.say(counted, "fix", lang))
            + (_by_tier(t["ap_later"], later) if later else ""))
    out = ['<article class="paper page" id="tasks"><header class="head ap-head"><div>',
           f'<span class="chip">{e(t["audience"][audience])}</span><h1>{e(head)}</h1>',
           f'<span class="muted">{e(t["ap_note"])}</span></div></header>']
    for a in _by_risk(rep):
        if not a.groups and a.waiting is None:
            continue
        sub = [a.address] + ([a.host["os"]] if a.host and a.host.get("os") else [])
        out.append(f'<h3 class="ap-asset">{e(a.asset.name)} <span class="small muted mono">· '
                   f'{e(" · ".join(sub))}</span></h3>')
        out += _asset_tasks(a, t, lang, s.os_types)
        if a.waiting is not None:
            out.append(_waiting_block(a.waiting, t, lang))
    out.append("</article>")
    out.append(f'<article class="paper page" id="evidence"><h2>{e(t["evidence_h"])}</h2>')
    out += [_asset(a, t, lang) for a in _by_risk(rep)]
    out.append("</article>")
    return "".join(out)


def _asset_tasks(a: AssetReport, t: dict, lang: str, os_types: dict[int, str]) -> list[str]:
    """Задачи объекта в приложении: к исправлению с номерами (как в паспорте и на вкладке «Задачи»), затем вне
    счета - «запланировать» и «низкий приоритет» под своими заголовками; внутри каждой - все ее группы с
    командами. Ни одна группа не теряется."""
    out = []
    tier = "fix"
    n = 0
    for task in a.fix:
        if task.tier != tier:
            tier = task.tier
            if tier != "fix":
                out.append(f'<h4>{e(t["tier"][tier])}</h4>')
        number = None
        if task.counted:
            n += 1
            number = n
        one = _single(task, lang)
        if one is not None:
            out.append(_group_block(one, t, lang, number))
            continue
        out.append(_task_head(task, number, t, lang, fix_tasks.task_os_type(task, os_types)))
        out.append('<div class="sub">' + "".join(_group_block(g, t, lang) for g in task.groups) + "</div>")
    return out


def _asset(a: AssetReport, t: dict, lang: str) -> str:
    """Полный список находок объекта с доказательствами, пакеты, порты и невыполненные проверки."""
    x = a.asset
    out = [f'<section class="evid" id="e{x.id}"><h3 class="ap-asset">{e(x.name)} '
           f'<span class="small muted mono">· {e(a.address)}</span></h3>']
    out.append(f"<h4>{e(t['findings'])} ({len(a.findings)})</h4>")
    if a.findings:
        rows = [[_sev(f.severity, t), e(_clip(f.title, 200)), f'<span class="mono">{e(_clip(f.location, 160))}</span>'
                 + (f'<div class="small muted mono">{e(_clip(f.evidence, 300))}</div>' if f.evidence else ""),
                 e(_clip(f.remediation, 300))] for f in a.findings]
        out.append(_table([t["severity"], t["finding"], t["where"], t["fix"]], rows))
    else:
        out.append(f'<p class="muted">{e(t["no_findings"])}</p>')

    if a.package_total:
        prio = ", ".join(f"{k}: {v}" for k, v in sorted(a.package_counts.items()))
        out.append(f"<h4>{e(t['packages'])} ({e(t['total'])} {a.package_total}; {e(prio)}"
                   + (f"; {e(t['overdue'])}: {a.package_overdue}" if a.package_overdue else "") + ")</h4>")
        rows = [[f'<span class="mono">{e(f.priority or "-")}</span>', f'<span class="mono">{e(f.rule_id)}</span>',
                 e(f.package or _clip(f.location, 80)), f'<span class="mono">{e(f.package_version)}</span>',
                 f'<span class="mono">{e(f.fix_version or "-")}</span>', e(_date(f.due_at)[:10] if f.due_at else "-")]
                for f in a.packages]
        out.append(_table([t["priority"], "CVE", t["package"], t["installed"], t["fixed_in"], t["due"]], rows))
        if a.package_total > len(a.packages):
            out.append(f'<p class="small muted">{e(t["more"].format(n=a.package_total - len(a.packages)))}</p>')

    out.append(f"<h4>{e(t['ports'])}" + (f' <span class="muted">· {e(t["scanned"])} {e(_date(a.port_scan_at))}'
                                          f"</span>" if a.port_scan_at else "") + "</h4>")
    if line := scan_line(a.port_scan, a.port_scan_at, t, lang):
        out.append(f'<p class="small">{e(line)}</p>')
    if a.ports:
        rows = []
        for p in a.ports:
            seen = []
            if p["banner"]:
                seen.append(f'<span class="mono">{e(_clip(p["banner"], 200))}</span>')
            if p["http_status"] is not None:
                seen.append(e(f'HTTP {p["http_status"]}') + (f' · {e(_clip(p["http_title"], 120))}' if p["http_title"]
                                                             else "")
                            + (f' · <span class="mono">{e(_clip(p["http_server"], 80))}</span>' if p["http_server"]
                               else ""))
            product = e(p.get("product") or "-")
            if p.get("product") and p.get("version_hidden"):
                product += f' <span class="small muted">({e(t["ver_hidden"])})</span>'
            if p.get("cdn"):
                product += f'<br><span class="small muted">{e(t["cdn"].format(name=p["cdn"]))}</span>'
            if p.get("product_how"):
                product += f'<br><span class="small muted mono">{e(_clip(p["product_how"], 160))}</span>'
            rows.append([f'<span class="mono">{e(p["ip"])}:{e(p["port"])}</span>', e(p["service"] or "-"), product,
                         "<br>".join(seen) or "-"])
        out.append(_table([t["port"], t["service"], t["product"], t["seen"]], rows))
    else:
        out.append(f'<p class="muted">{e(t["no_ports"])}</p>')

    if a.hardening_failed:
        out.append(f"<h4>{e(t['checks'])} ({len(a.hardening_failed)})</h4>")
        idx = 0 if lang == "ru" else 1
        rows = []
        for c in a.hardening_failed:
            d = CHECKS.get(c["id"])
            if d is None:
                continue
            rows.append([e(CATEGORIES[d.category][idx]), e(d.title[idx]),
                         f'<span class="mono">{e(_clip(c.get("evidence", ""), 160))}</span>', e(d.fix[idx])])
        out.append(_table([t["kind"], t["check"], t["evidence"], t["fix"]], rows))
    out.append("</section>")
    return "".join(out)


# ---------------------------------------------------------------- история и принятые риски
def _fixed(rep: Report, t: dict, brief: bool) -> str:
    out = ['<section class="tiles">' + "".join(
        f'<div class="tile"><span class="small muted">{e(k)}</span><b>{e(v)}</b></div>'
        for k, v in ((t["fixed_n"], rep.fixed_total), (t["new_n"], rep.new_total))) + "</section>"]
    shown = rep.fixed[:10] if brief else rep.fixed
    if not shown:
        out.append(f'<p class="muted">{e(t["no_fixed"])}</p>')
        return "".join(out)
    rows = [[e(_date(f.fixed_at)[:10]), e(rep.names.get(f.asset_id, "")),
             _sev(f.severity, t) + (f' <span class="mono">{e(f.priority)}</span>' if f.priority else ""),
             e(_clip(f.title, 160)), f'<span class="mono">{e(_clip(f.location, 120))}</span>'] for f in shown]
    out.append(_table([t["fixed_at"], t["asset"], t["severity"], t["finding"], t["where"]], rows))
    if rep.fixed_total > len(shown):
        out.append(f'<p class="small muted">{e(t["more"].format(n=rep.fixed_total - len(shown)))}</p>')
    return "".join(out)


def _safe_url(url: str) -> str:
    """Ссылка из решения оператора: только http(s), иначе текстом (app/vendor_fix.check_url)."""
    if not url or vendor_fix.check_url(url):
        return e(_clip(url, 200))
    return f'<a href="{e(url)}" rel="noopener noreferrer" class="mono">{e(_clip(url, 120))}</a>'


def _decision_reason(f: Finding, t: dict) -> str:
    """Причина решения; у «исправлено поставщиком» - еще ссылка, артефакт и сборка, к которой оно привязано."""
    d = f.decision if isinstance(f.decision, dict) else None
    text = e(_clip(f.status_note, 300) or "-")
    if not d or d.get("kind") != vendor_fix.KIND:
        return text
    extra = []
    if d.get("url"):
        extra.append(_safe_url(str(d["url"])))
    if d.get("artifact"):
        extra.append(f'{e(t["vf_artifact"])}: <span class="mono">{e(_clip(str(d["artifact"]), 120))}</span>')
    bound = ", ".join(f"{c.get('package', '')} {c.get('version', '')}".strip()
                      or f"{c.get('path', '')} sha256:{str(c.get('sha256', ''))[:12]}"
                      for c in (d.get("copies") or [])[:3] if isinstance(c, dict))
    if bound:
        extra.append(f'{e(t["vf_bound"])}: <span class="mono">{e(_clip(bound, 200))}</span>')
    return text + "".join(f"<br>{x}" for x in extra)


def _status_label(f: Finding, t: dict) -> str:
    if f.status == "not_affected" and isinstance(f.decision, dict) and f.decision.get("kind") == vendor_fix.KIND:
        return t["st"]["vendor_fix"]
    return t["st"].get(f.status, f.status)


def _accepted(rep: Report, t: dict, lang: str) -> str:
    out = [f"<h3>{e(t['accepted_f'])} ({rep.accepted_total})</h3>"]
    if rep.accepted:
        rows = [[e(rep.names.get(f.asset_id, "")), _sev(f.severity, t), e(_clip(f.title, 160)),
                 e(_status_label(f, t)), e(f.status_by or "-"),
                 e(_date(f.accepted_until)[:10] if f.accepted_until else "-"), _decision_reason(f, t)]
                for f in rep.accepted]
        out.append(_table([t["asset"], t["severity"], t["finding"], t["status"], t["by"], t["until"], t["reason"]],
                          rows))
        if rep.accepted_total > len(rep.accepted):
            out.append(f'<p class="small muted">{e(t["more"].format(n=rep.accepted_total - len(rep.accepted)))}</p>')
    else:
        out.append(f'<p class="muted">{e(t["no_accepted"])}</p>')
    if rep.muted:
        out.append(_muted_table(rep, t))
    out.append(f"<h3>{e(t['waivers'])} ({len(rep.waivers)})</h3>")
    if rep.waivers:
        idx = 0 if lang == "ru" else 1
        rows = []
        for w in rep.waivers:
            d = CHECKS.get(w.check_id)
            rows.append([e(rep.names.get(w.asset_id, "")), e(d.title[idx] if d else w.check_id),
                         e(_clip(w.note, 300) or "-"), e(w.created_by or "-"), e(_date(w.created_at)[:10])])
        out.append(_table([t["asset"], t["check"], t["reason"], t["by"], t["when"]], rows))
    else:
        out.append(f'<p class="muted">{e(t["no_waivers"])}</p>')
    return "".join(out)


def sections_for(audience: str, sections: list[str] | None = None) -> set[str]:
    return set(AUDIENCES[audience] if sections is None else sections)


def render(rep: Report, lang: str = "ru", audience: str = "ops", sections: list[str] | None = None,
           brand: ReportBrand | None = None) -> str:
    """audience задает разделы по умолчанию и вид паспортов: для руководства - короткие, без мелочей и команд.
    brand - логотип и название организации в шапке первой страницы (app/branding.py)."""
    t = TEXT.get(lang, TEXT["ru"])
    secs = sections_for(audience, sections)
    brief = audience == "exec"
    scope = {"all": t["scope_all"], "group": f"{t['scope_group']}: {rep.title}",
             "asset": f"{t['scope_asset']}: {rep.title}"}[rep.scope]
    parts = [
        "<!doctype html>",
        f'<html lang="{e(lang)}"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        # CSP - доверенная константа без двойных кавычек
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
        '<meta name="referrer" content="no-referrer">',
        f"<title>{e(brand.company_name + ' · ') if brand and brand.company_name else ''}"
        f"{e(t['title'])} · {e(scope)}</title>",
        f'<style>{STYLE}</style></head><body><main class="doc">',
        _first_page(rep, t, lang, audience, secs, brand),
    ]
    if "details" in secs:
        n = len(rep.assets)
        parts += [_passport(a, i, n, t, lang, brief, "tasks" in secs, rep.summary.os_types)
                  for i, a in enumerate(_by_risk(rep), 1)]
    if "tasks" in secs:
        parts.append(_appendix(rep, t, lang, audience))
    if "fixed" in secs:
        parts.append(f'<article class="paper page" id="fixed"><h2>{e(t["fixed_h"].format(n=HISTORY_DAYS))}</h2>'
                     f"{_fixed(rep, t, brief)}</article>")
    if "accepted" in secs:
        parts.append(f'<article class="paper page" id="accepted"><h2>{e(t["accepted_h"])}</h2>'
                     f"{_accepted(rep, t, lang)}</article>")
    parts.append("</main></body></html>")
    return "\n".join(parts)
