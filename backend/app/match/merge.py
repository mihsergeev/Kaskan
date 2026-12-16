"""Сведение движков, приоритет и находки «уязвимость пакета».

Приоритет (план, раздел 4):
  P1 - в KEV; или публичный эксплойт и сервис открыт наружу; или CVSS >= 9 и EPSS >= 0.3
  P2 - CVSS >= 7 и (эксплойт или открытый сервис); или EPSS >= 0.1
  P3 - остальные high/medium с исправлением
  P4 - low, без исправления от дистрибутива
Без исправления обновлять нечего, и срок на это - фальшивый: такая уязвимость поднимается в задачу
только если она опасна сейчас - в KEV или с эксплойтом при открытой наружу службе (P1, у объекта
низкой критичности эксплойт - P2), и задача тогда - ограничить доступ. Остальные - P4 без срока:
блок «Ждем исправления», не задача и не счетчики «Срочно/Важно».
Критичный актив поднимает приоритет на ступень, низкой критичности - опускает (кроме P4 без исправления).
Пакеты старых неработающих ядер (kernels.py) - всегда P4: опасны, только если загрузиться в них.
Пороги EPSS (0.1, 0.3) повторены в feeds.store.EPSS_MARKS: EPSS через них обновляется всегда.
"""

from dataclasses import dataclass, field

from app.match import kernels
from app.match import names as pkg_names
from app.match.osv_engine import Match

SOURCE = "pkg"
# msrc - исправления Microsoft для Windows (app/match/msrc.py): только у серверов Windows
ENGINES = ("osv", "grype", "trivy", "msrc")
# типы пакетов Windows: ОС (msrc) и программы из Uninstall (Grype по CPE, app/match/winapps.py)
WINDOWS_OS_TYPE = "windows"
WINDOWS_PROGRAM_TYPE = "windows-program"
# что видит MSRC: ОС Windows и продукты Microsoft поверх нее (app/match/msproducts.py)
MSRC_TYPES = (WINDOWS_OS_TYPE, "ms-product")
# что покрывает свое сопоставление: пакеты ОС известных дистрибутивов и три экосистемы
OSV_TYPES = {"deb", "apk", "python", "npm", "go-module"}
OS_TYPES = ("deb", "apk")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}


@dataclass
class Merged:
    vuln_id: str
    pkg_key: str
    name: str
    version: str
    type: str
    engines: list[str] = field(default_factory=list)
    fix: str = ""
    fix_state: str = ""
    severity: str = ""
    cvss: float | None = None
    needs_review: bool = False
    # сторонняя сборка пакета ОС (thirdparty.py): пояснение для улик и «апстрим не затронут»
    upstream_note: str = ""
    upstream_ok: bool = False


# Статус уязвимости без исправления у поставщика (Grype fix.state, Trivy Status) -> наш:
# wont_fix - не будет исправлять, deferred - отложено, eol - выпуск ОС больше не поддерживается,
# affected - затронуто, исправления ждем. Решение поставщика важнее «пока нет» (OSV дает только его).
# third_party ставит не движок, а thirdparty.py: сторонняя сборка, решение дистрибутива к ней не относится.
VENDOR_STATES = {
    "wont-fix": "wont_fix", "will-not-fix": "wont_fix", "ignored": "wont_fix", "negligible": "wont_fix",
    "fix-deferred": "deferred", "deferred": "deferred", "postponed": "deferred",
    "end-of-life": "eol", "eol": "eol",
    "not-fixed": "affected", "affected": "affected", "under-investigation": "affected", "needed": "affected",
}
STATE_RANK = {"fixed": 0, "wont_fix": 1, "deferred": 2, "eol": 3, "affected": 4, "": 5}
THIRD_PARTY = "third_party"
NOFIX_STATES = ("wont_fix", "deferred", "eol", THIRD_PARTY)


def vendor_state(raw: str) -> str:
    """Статус движка (wont-fix, will_not_fix, fix_deferred...) -> wont_fix | deferred | eol | affected | fixed | ""."""
    s = (raw or "").strip().lower().replace("_", "-").replace(" ", "-")
    if s == "fixed":
        return "fixed"
    return VENDOR_STATES.get(s, "")


def merge(results: dict[str, list[Match]], ok: set[str], osv_os: bool = True) -> list[Merged]:
    by_key: dict[tuple[str, str], Merged] = {}
    for engine in ENGINES:
        for m in results.get(engine) or []:
            # Go stdlib: движки пишут версию по-разному (go1.23.1, 1.23.1, v1.23.1) - одно место на всех,
            # иначе одна CVE становилась двумя-тремя находками. Здесь же и для кэша Grype/Trivy
            pkg_key = pkg_names.canonical_pkg_key(m.pkg_key)
            key = (pkg_key, m.vuln_id)
            cur = by_key.get(key)
            if cur is None:
                cur = by_key[key] = Merged(vuln_id=m.vuln_id, pkg_key=pkg_key, name=m.name, version=m.version,
                                           type=m.type)
            if engine not in cur.engines:
                cur.engines.append(engine)
            # версия исправления: от дистрибутива (OSV) важнее, потом Grype, потом Trivy
            if m.fix and not cur.fix:
                cur.fix = m.fix
            # статус: «исправлено» важнее решения поставщика, решение - важнее «пока нет»
            state = vendor_state(m.fix_state)
            if STATE_RANK.get(state, 5) < STATE_RANK.get(cur.fix_state, 5):
                cur.fix_state = state
            if m.severity and SEVERITY_ORDER.get(m.severity, 5) < SEVERITY_ORDER.get(cur.severity, 5):
                cur.severity = m.severity
            if m.cvss is not None:
                cur.cvss = max(cur.cvss or 0.0, m.cvss)
    for cur in by_key.values():
        # нашел один движок из нескольких - не прячем, а просим проверить
        cur.needs_review = len(cur.engines) == 1 and len(covering(cur, ok, osv_os)) >= 2
    return list(by_key.values())


def covering(m: "Merged", ok: set[str], osv_os: bool = True) -> list[str]:
    """Движки, которые должны были увидеть эту уязвимость. Не считаются:
    - OSV для типов, которых он не знает, и для пакетов ОС выпуска, который он больше не покрывает
      (osv_os=False: Ubuntu после конца стандартной поддержки - новые CVE Canonical публикует только
      для Ubuntu Pro, service.osv_covers_os);
    - Trivy для пакетов ядра: их он не сопоставляет вовсе;
    - у Windows ОС и продукты Microsoft видит только MSRC, программы - только Grype по CPE, и MSRC - только их.
    Иначе «на разборе» оказывались тысячи находок, которые второй движок просто не мог найти."""
    out = []
    for e in ok:
        if e == "osv" and (m.type not in OSV_TYPES or (m.type in OS_TYPES and not osv_os)):
            continue
        if e == "trivy" and is_kernel(m):
            continue
        if (e == "msrc") != (m.type in MSRC_TYPES):
            continue
        out.append(e)
    return out


# ---------------------------------------------------------------- открыт ли пакет наружу
# процессы и порты, по которым узнаем службу пакета
SERVICE_HINTS: dict[str, tuple[set[str], set[int]]] = {
    "openssh": ({"sshd", "sshd-session"}, {22}),
    "nginx": ({"nginx"}, set()),
    "apache2": ({"apache2", "httpd"}, set()),
    "redis": ({"redis-server"}, {6379}),
    "postgresql": ({"postgres"}, {5432}),
    "mysql": ({"mysqld"}, {3306}),
    "mariadb": ({"mariadbd", "mysqld"}, {3306}),
    "bind9": ({"named"}, {53}),
    "exim4": ({"exim4"}, {25}),
    "postfix": ({"master", "smtpd"}, {25}),
    "dovecot": ({"dovecot"}, {143, 993, 110, 995}),
    "haproxy": ({"haproxy"}, set()),
    "squid": ({"squid"}, {3128}),
    "memcached": ({"memcached"}, {11211}),
    "samba": ({"smbd"}, {445}),
    "vsftpd": ({"vsftpd"}, {21}),
    "proftpd": ({"proftpd"}, {21}),
    "docker.io": ({"dockerd", "docker-proxy"}, set()),
    "containerd": ({"containerd"}, set()),
}


SOCKET_HOLDERS = {"systemd", "init", "inetd", "xinetd"}


def exposed_names(report: dict) -> tuple[set[str], set[int]]:
    """Процессы и порты, которые слушают на всех интерфейсах."""
    procs: set[str] = set()
    ports: set[int] = set()
    for lst in report.get("listening") or []:
        if lst.get("address") in ("0.0.0.0", "::", "*"):  # noqa: S104 - сравнение, не bind
            # systemd и inetd держат сокеты чужих служб (сокет-активация ssh):
            # открыта служба, а не они сами - ее узнаем по порту
            if lst.get("process") and lst["process"] not in SOCKET_HOLDERS:
                procs.add(str(lst["process"]))
            if isinstance(lst.get("port"), int) and lst.get("proto") == "tcp":
                ports.add(lst["port"])
    return procs, ports


# типы пакетов, которые могут быть самой службой: пакеты ОС (имена SERVICE_HINTS - исходные пакеты
# дистрибутивов) и бинарники, узнанные Syft по файлу (redis-server -> binary redis). Библиотека языка с тем
# же именем (python redis, npm mysql, npm memcached) - клиент службы, а не служба: открытый наружу
# redis-server не делает ее уязвимость доступной снаружи
SERVICE_TYPES = ("deb", "apk", "rpm", "binary")


def is_exposed(name: str, procs: set[str], ports: set[int], ptype: str = "") -> bool:
    base = name.split(":", 1)[-1]
    if base in procs:
        return True
    if ptype and ptype not in SERVICE_TYPES:
        return False
    for pkg, (names, pkg_ports) in SERVICE_HINTS.items():
        if base == pkg or base.startswith(pkg + "-") or (pkg == "postgresql" and base.startswith("postgresql")):
            return bool(names & procs) or bool(pkg_ports & ports)
    return False


# ---------------------------------------------------------------- приоритет
def danger_without_fix(*, kev: bool, exploit: bool, exposed: bool) -> bool:
    """Без исправления, но опасно сейчас: KEV или эксплойт при службе, открытой наружу."""
    return kev or (exploit and exposed)


def priority(*, kev: bool, exploit: bool, exposed: bool, cvss: float | None, epss: float | None,
             severity: str, has_fix: bool, criticality: str) -> str:
    if not has_fix and not danger_without_fix(kev=kev, exploit=exploit, exposed=exposed):
        # обновлять нечего: без срока и вне счетчиков, при любой критичности объекта
        return "P4"
    c = cvss or 0.0
    e = epss or 0.0
    if kev or (exploit and exposed) or (c >= 9 and e >= 0.3):
        level = 1
    elif (c >= 7 and (exploit or exposed)) or e >= 0.1:
        level = 2
    elif severity in ("critical", "high", "medium") and has_fix:
        level = 3
    else:
        level = 4
    if criticality == "critical" and level > 1:
        level -= 1
    elif criticality == "low" and level < 4 and not kev:
        level += 1
    return f"P{level}"


def is_kernel(m: Merged) -> bool:
    return m.type == "deb" and (m.name == "linux" or m.name.startswith(("linux-signed", "linux-meta", "linux-hwe")))


OLD_KERNEL_FIX = {
    "deb": "apt-get autoremove --purge, or apt-get purge with the package names if they were installed manually",
    "rpm": "dnf remove --oldinstallonly",
}


def remediation(m: Merged, display: str) -> str:
    if kernels.is_old(m.pkg_key):
        how = OLD_KERNEL_FIX.get(m.type, "remove the packages of kernels that are not running")
        return ("This kernel is not running: its packages were left on disk after a kernel upgrade. "
                f"Remove them ({how}). The running kernel stays, no reboot is needed.")
    if is_kernel(m):
        return ("Install the updated kernel, reboot into it and remove old kernel packages "
                "(apt autoremove --purge). Kernel fixes work only after a reboot.")
    if m.fix:
        return f"Upgrade {display} to {m.fix} or later."
    if m.fix_state == THIRD_PARTY:
        return ("Third-party build, not from the distribution archive: the distribution's advisory does not cover "
                "it. Check the advisory of the repository it comes from and update from there; limit exposure "
                "meanwhile.")
    return "No fixed version from the vendor yet: track the advisory, limit exposure."


def finding(m: Merged, vuln: dict | None, *, exposed: bool, criticality: str, display: str,
            basis: dict | None = None) -> dict:
    """Находка для findings.ingest. vuln - строка нашей базы CVE (или None).

    basis - основание решения Ubuntu (app/match/ubuntu.py): resolved - находка не активна."""
    v = vuln or {}
    severity = v.get("severity") or m.severity or "low"
    if severity not in ("critical", "high", "medium", "low", "info"):
        severity = "low"
    cvss = v.get("cvss_score") if v.get("cvss_score") is not None else m.cvss
    has_fix = bool(m.fix)
    old_kernel = kernels.is_old(m.pkg_key)
    # старое ядро не работает: уязвимость опасна, только если загрузить сервер в него.
    # P4 - плановая уборка без срока, не «срочно» и не в счетчиках P1/P2
    prio = "P4" if old_kernel else priority(
        kev=bool(v.get("kev")), exploit=bool(v.get("exploits")), exposed=exposed, cvss=cvss, epss=v.get("epss"),
        severity=severity, has_fix=has_fix, criticality=criticality)
    evidence = [f"installed {m.version}" + (" (old kernel, not running)" if old_kernel else "")]
    # без исправления: решение поставщика или «ждем» (статус «fixed» без версии для нас - тоже «ждем»)
    vs = m.fix_state if m.fix_state in STATE_RANK or m.fix_state == THIRD_PARTY else vendor_state(m.fix_state)
    state = "" if has_fix else (vs if vs in NOFIX_STATES else "affected")
    if m.upstream_note:
        evidence.append(m.upstream_note)
    elif has_fix or state != THIRD_PARTY:
        evidence.append(f"fixed in {m.fix}" if has_fix else f"no fix ({state.replace('_', ' ')})")
    evidence.append("engines: " + ", ".join(m.engines))
    if exposed:
        evidence.append("the service listens on all interfaces")
    refs = []
    if m.vuln_id.startswith("CVE-"):
        refs.append(f"https://nvd.nist.gov/vuln/detail/{m.vuln_id}")
    refs.append(f"https://osv.dev/vulnerability/{m.vuln_id}")
    return {
        "source": SOURCE,
        "rule_id": m.vuln_id[:160],
        "title": f"{m.vuln_id} in {display}"[:300],
        "severity": severity,
        "location": m.pkg_key[:300],
        "evidence": "; ".join(evidence)[:2000],
        "description": (v.get("title") or v.get("description") or "")[:4000],
        "remediation": remediation(m, display),
        "cves": [m.vuln_id] if m.vuln_id.startswith("CVE-") else [],
        "cvss": cvss if cvss is None or 0 <= cvss <= 10 else None,
        "references": refs,
        "priority": prio,
        "package": m.name[:200],
        "package_version": m.version[:200],
        "fix_version": m.fix[:200],
        "engines": m.engines,
        # без исправления и не опасно сейчас (P4, «Ждем исправления») - делать нечего, проверять тоже:
        # расхождение движков тут не меняет ни задачи, ни счетчиков
        "needs_review": m.needs_review and (has_fix or prio != "P4"),
        "exposed": exposed,
        "fix_state": state,
        "basis": basis,
        # сторонняя сборка, апстрим не затронут (thirdparty.py): статус not_affected с этим пояснением
        "upstream": m.upstream_note if m.upstream_ok else "",
    }
