"""Находки по отчету коллектора: конфигурация хоста, которую видно изнутри.

Источник находок - "host". Их коды (rule_id) переводятся в интерфейсе. Здесь
только то, что однозначно читается из отчета; уязвимые версии пакетов -
этап 5 (сопоставление SBOM с базой), подробные проверки в духе CIS - этап 7.
"""

import re
from datetime import date, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.match import msproducts
from app.models import EolProduct

SOURCE = "host"
AUDIT_USER = "kaskan-audit"
AUDIT_RULE = re.compile(
    r"^kaskan-audit ALL=\(root\) NOPASSWD: /usr/local/libexec/kaskan/kaskan-agent collect --stdout --mode ssh$"
)

# ID ОС из os-release -> продукт endoflife.date
EOL_PRODUCTS = {
    "ubuntu": "ubuntu", "debian": "debian", "alpine": "alpine-linux", "rhel": "rhel", "centos": "centos",
    "rocky": "rocky-linux", "almalinux": "almalinux", "fedora": "fedora", "ol": "oracle-linux",
    "amzn": "amazon-linux", "opensuse-leap": "opensuse", "sles": "sles", "linuxmint": "linuxmint",
    # Windows Server: выпуск endoflife.date - по номеру сборки (eol_version); клиентские Windows - продукт
    # windows (eol_product), выпуск по сборке и редакции
    "windows": "windows-server",
}
# сборка клиентской Windows -> версия; Windows 11 - с 22000
WINDOWS_CLIENT_VERSIONS = {14393: "1607", 17763: "1809", 19044: "21h2", 19045: "22h2", 22621: "22h2", 22631: "23h2",
                           26100: "24h2", 26200: "25h2", 28000: "26h1", 26300: "26h2"}
# сборка Windows Server -> выпуск endoflife.date (продукт windows-server); 6.x - legacy-агент
WINDOWS_SERVER_RELEASES = {6002: "2008-sp2", 6003: "2008-sp2", 7601: "2008-r2-sp1", 9200: "2012", 9600: "2012-r2",
                           14393: "2016", 17763: "2019", 20348: "2022", 25398: "23h2-ac", 26100: "2025"}


def windows_server(report) -> bool:
    w = getattr(report, "windows", None)
    return w is not None and w.installation_type in ("Server", "Server Core")


def eol_version(report) -> str:
    """Версия для поиска выпуска в endoflife.date: version_id, у Windows Server - выпуск по сборке, у клиентской
    Windows - выпуск продукта windows (11-24h2-w, 11-24h2-e, 10-21h2-e-lts, 11-24h2-iot-lts)."""
    if report.host.os.id.lower() == "windows":
        if getattr(report, "windows", None) is None:
            return ""
        if windows_server(report):
            return WINDOWS_SERVER_RELEASES.get(report.windows.build, "")
        return windows_client_release(report.windows.build, report.windows.edition_id)
    return report.host.os.version_id


def windows_client_release(build: int, edition_id: str) -> str:
    """Выпуск endoflife.date: Home/Pro - (W), Enterprise/Education - (E), LTSC - (E) (LTS) и IoT (LTS).
    У части выпусков (10 22H2) суффикса нет: _eol_release отбрасывает его, если такого выпуска нет."""
    version = WINDOWS_CLIENT_VERSIONS.get(build)
    if version is None:
        return ""
    ed = (edition_id or "").lower()
    if ed.startswith("iotenterprises"):
        kind = "iot-lts"
    elif ed.startswith("enterprises"):
        kind = "e-lts"
    elif ed.startswith(("enterprise", "education", "iotenterprise")):
        kind = "e"
    else:
        kind = "w"
    return f"{10 if build < 22000 else 11}-{version}-{kind}"


def eol_product(os_id: str, report=None) -> str:
    """Продукт endoflife.date: у клиентской Windows - windows, у Windows Server - windows-server."""
    if os_id.lower() == "windows" and report is not None and getattr(report, "windows", None) is not None \
            and not windows_server(report):
        return "windows"
    return EOL_PRODUCTS.get(os_id.lower(), "")


def _f(rule_id: str, title: str, severity: str, location: str, *, evidence: str = "",
       description: str = "", remediation: str = "", references: list[str] | None = None) -> dict:
    return {
        "source": SOURCE, "rule_id": rule_id, "title": title, "severity": severity,
        "location": location[:300], "evidence": evidence[:2000], "description": description[:4000],
        "remediation": remediation[:4000], "references": references or [],
    }


def _fw_chain(c) -> str:
    """«iptables-legacy: INPUT policy DROP, 11 rules (ipset allow-lists)»."""
    ipt = c.source.startswith("iptables")
    source = c.source.replace("iptables", "ip6tables", 1) if ipt and c.family == "ip6" else c.source
    if ipt:
        name = c.chain if c.table == "filter" else f"{c.table} {c.chain}"
    else:
        name = f"{c.family} {c.table} {c.chain}"
    parts = [f"{source}: {name} policy {c.policy.upper() if ipt else c.policy}"]
    if "drop_rule" in (c.v4, c.v6):
        parts.append("ends with drop/reject")
    rules = f"{c.rules} rule{'' if c.rules == 1 else 's'}"
    if c.sets:
        rules += " (ipset allow-lists)" if ipt else " (address set allow-lists)"
    parts.append(rules)
    return ", ".join(parts)


def firewall_input(fw) -> tuple[bool | None, str]:
    """Фильтрует ли фаервол входящие соединения: True, False или None (не ясно) и доказательство.

    Новый агент присылает итог по всем базовым цепочкам hook input (nftables, iptables-nft,
    iptables-legacy) отдельно для IPv4 и IPv6; у старого - прежняя сводка (active, input_policy).
    Решает IPv4; если у сервера нет адресов IPv4 - IPv6. Открытый IPv6 при закрытом IPv4 -
    оговорка в доказательстве.
    """
    inp = fw.input
    if inp is None:
        return fw.active, f"{fw.backend or 'none'}, input policy {fw.input_policy or '-'}, rules {fw.rules}"
    fam = "v6" if inp.v4 == "none" else "v4"
    state = getattr(inp, fam)
    other = "v4" if fam == "v6" else "v6"
    mgr = [n for n, v in (("ufw", fw.ufw), ("firewalld", fw.firewalld)) if v == "active"]
    deciding = [c for c in inp.chains if getattr(c, fam).startswith("drop")]
    ev: list[str] = []
    if state == "filtered":
        ok: bool | None = True
        ev += [_fw_chain(c) for c in deciding[:3]]
        if getattr(inp, other) in ("open", "unknown"):
            label = "IPv6" if other == "v6" else "IPv4"
            ev.append(f"{label} not filtered" if getattr(inp, other) == "open" else f"{label} unclear")
    else:
        ok = None if state == "unknown" else False
        if ok is None and mgr:
            ok = True  # правила не прочитать, но ufw/firewalld включен
        ev += [_fw_chain(c) for c in [c for c in inp.chains if getattr(c, fam)][:3]] or ["no input chains"]
        label = "IPv6" if fam == "v6" else "IPv4"
        ev.append(f"{label} not filtered" if state == "open" else f"{label} unclear")
    if mgr:
        ev.append(" and ".join(mgr) + " active")
    if inp.errors and state != "filtered":
        # агент, поставленный до 29.11.2026, работает со старым юнитом без CAP_NET_RAW: самообновление меняет
        # бинарник, а не юнит, и iptables-legacy-save получает отказ. Метка - для подсказки в карточке
        if any(legacy_denied(e) for e in inp.errors):
            ev.insert(0, LEGACY_NO_NET_RAW)
        ev.append("not read: " + inp.errors[0])
    return ok, "; ".join(ev)[:300]


# доказательство sys.firewall: правила iptables-legacy не прочитать без CAP_NET_RAW (frontend HardeningCard)
LEGACY_NO_NET_RAW = "agent lacks CAP_NET_RAW (unit older than 29.11.2026)"


def legacy_denied(err: str) -> bool:
    e = err.lower()
    # отказ самой утилиты (raw-сокет), а не чтение /proc/net/ip_tables_names
    return "legacy-save" in e and ("permission denied" in e or "must be root" in e)


def _natural(v: str) -> list:
    """Ключ сравнения версий ядра: 7.0.0-43-generic > 7.0.0-28-generic."""
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", v)]


def _flavor(release: str) -> str:
    """Вариант ядра (generic, cloud-amd64...): сравниваем только одинаковые."""
    m = re.match(r"^[\d.]+-[\d.]+-?(.*)$", release)
    return m.group(1) if m else ""


async def load_eol(db: AsyncSession, os_id: str, report=None) -> EolProduct | None:
    name = eol_product(os_id, report)
    if not name:
        return None
    return await db.get(EolProduct, name)


def _eol_release(product: EolProduct | None, version_id: str) -> dict | None:
    if product is None or not version_id:
        return None
    best = None
    for r in product.releases or []:
        name = str(r.get("name") or "")
        if name and (version_id == name or version_id.startswith(name + ".")):
            if best is None or len(name) > len(str(best.get("name"))):
                best = r
    if best is None and product.name == "windows" and version_id.rsplit("-", 1)[-1] in ("w", "e"):
        # у выпуска нет варианта редакции (10-22h2): без суффикса
        return _eol_release(product, version_id.rsplit("-", 1)[0])
    return best


def release_eol(product: EolProduct | None, version_id: str) -> date | None:
    """Дата конца поддержки выпуска по endoflife.date (у Ubuntu - стандартной, без Ubuntu Pro)."""
    rel = _eol_release(product, version_id)
    try:
        return date.fromisoformat(rel["eolFrom"]) if rel and rel.get("eolFrom") else None
    except ValueError:
        return None


def ms_product_findings(report, today: date) -> list[dict]:
    """Находки о сроке поддержки продуктов Microsoft из windows.products (msproducts.eol_items): одна на продукт."""
    products = [p.model_dump() for p in report.windows.products or []]
    out = []
    for place, e, version, ended in msproducts.eol_items(products, today):
        ev = f"{e.label} {version}: end of support {e.end.isoformat()}" + (f"; {e.note}" if e.note else "")
        if ended:
            out.append(_f("host.ms_product_eol", "Microsoft product is end-of-life", "high", place, evidence=ev,
                          remediation="Move the product to a supported version: Exchange 2016/2019 to Exchange "
                                      "Server Subscription Edition, SQL Server to a supported release or an ESU "
                                      "subscription, .NET to a supported LTS release.",
                          references=["https://learn.microsoft.com/lifecycle/"]))
        else:
            out.append(_f("host.ms_product_eol_soon", "Microsoft product support ends soon", "low", place,
                          evidence=ev, remediation="Plan the move to a supported version before support ends.",
                          references=["https://learn.microsoft.com/lifecycle/"]))
    return out


def host_findings(report, eol: EolProduct | None, now: datetime) -> list[dict]:  # noqa: C901
    out: list[dict] = []
    host, ssh, users, fw = report.host, report.ssh, report.users, report.firewall
    windows = report.host.os.id.lower() == "windows" and getattr(report, "windows", None) is not None

    # --- перезагрузка: обновленное ядро или библиотеки еще не работают
    running = host.kernel.release
    newer = [k for k in host.kernel.installed
             if running and _flavor(k) == _flavor(running) and _natural(k) > _natural(running)]
    if windows:
        if host.reboot_required:
            out.append(_f("host.win_reboot_required", "Restart required to apply Windows updates", "medium",
                          "windows:reboot",
                          evidence=f"Windows reports a pending reboot; running build {running or '?'}",
                          remediation="Restart the server in a maintenance window: installed Windows updates "
                                      "take effect only after the reboot."))
    elif host.reboot_required or newer:
        ev = []
        if newer:
            ev.append(f"running kernel {running}, installed {max(newer, key=_natural)}")
        if host.reboot_packages:
            ev.append("packages: " + ", ".join(host.reboot_packages[:15]))
        out.append(_f("host.reboot_required", "Reboot required to apply updates", "medium", "kernel",
                      evidence="; ".join(ev) or "/var/run/reboot-required exists",
                      remediation="Reboot the server in a maintenance window so the updated kernel "
                                  "and libraries are actually used."))

    # --- продукты Microsoft поверх Windows вне поддержки (Exchange 2016/2019, SQL Server 2014/2016, .NET 6/8...)
    if windows:
        out += ms_product_findings(report, now.date())

    # --- срок поддержки ОС
    rel = _eol_release(eol, eol_version(report))
    if rel is not None:
        eol_from = rel.get("eolFrom")
        try:
            eol_day = date.fromisoformat(eol_from) if eol_from else None
        except ValueError:
            eol_day = None
        today = now.date()
        label = host.os.pretty_name or f"{host.os.id} {host.os.version_id}"
        if eol_day is not None and eol_day <= today:
            out.append(_f("host.os_eol", "Operating system is end-of-life", "high", "os",
                          evidence=f"{label}: end of support {eol_day.isoformat()}",
                          remediation="Upgrade to a supported release: an EOL system no longer gets "
                                      "security updates.",
                          references=[f"https://endoflife.date/{eol.name}"]))
        elif eol_day is not None and eol_day <= today + timedelta(days=90):
            out.append(_f("host.os_eol_soon", "Operating system support ends soon", "low", "os",
                          evidence=f"{label}: end of support {eol_day.isoformat()}",
                          remediation="Plan the upgrade to a supported release.",
                          references=[f"https://endoflife.date/{eol.name}"]))

    # --- SSH
    cfg = {k.lower(): v.lower() for k, v in ssh.config.items()}
    if cfg:
        pw = cfg.get("passwordauthentication") == "yes"
        kbd = cfg.get("kbdinteractiveauthentication") == "yes" and cfg.get("usepam") == "yes"
        root = cfg.get("permitrootlogin", "")
        if cfg.get("permitemptypasswords") == "yes":
            out.append(_f("host.ssh_empty_passwords", "SSH allows empty passwords", "critical", "sshd",
                          evidence="PermitEmptyPasswords yes",
                          remediation="Set PermitEmptyPasswords no in sshd_config."))
        if root == "yes" and (pw or kbd):
            out.append(_f("host.ssh_root_password", "SSH allows root login with a password", "high", "sshd",
                          evidence=f"PermitRootLogin yes, PasswordAuthentication {cfg.get('passwordauthentication')}",
                          remediation="Set PermitRootLogin prohibit-password (or no) and use keys."))
        elif root == "yes":
            out.append(_f("host.ssh_root_login", "SSH allows root login", "low", "sshd",
                          evidence="PermitRootLogin yes (password authentication is off)",
                          remediation="Set PermitRootLogin prohibit-password or no; log in as a user "
                                      "and use sudo."))
        if pw or kbd:
            out.append(_f("host.ssh_password_auth", "SSH accepts passwords", "medium", "sshd",
                          evidence=f"PasswordAuthentication {cfg.get('passwordauthentication')}, "
                                   f"KbdInteractiveAuthentication {cfg.get('kbdinteractiveauthentication')}",
                          remediation="Use key authentication only: PasswordAuthentication no and "
                                      "KbdInteractiveAuthentication no."))

    if windows:
        # у Windows uid0 - члены локальной группы Administrators, фаервол - профили Windows: свои правила
        return out + windows_findings(report)

    # --- учетки
    extra_root = [u for u in users.uid0 if u != "root"]
    if extra_root:
        out.append(_f("host.uid0_extra", "Extra accounts with UID 0", "critical", "accounts:uid0",
                      evidence=", ".join(extra_root[:20]),
                      remediation="Only root may have UID 0. Remove the extra accounts or give them "
                                  "their own UID."))
    login_by_name = {a.name: a for a in users.accounts}
    empty = [n for n in users.empty_password if login_by_name.get(n) is None or login_by_name[n].login]
    if empty:
        out.append(_f("host.empty_password", "Accounts with an empty password", "high", "accounts:empty",
                      evidence=", ".join(empty[:20]),
                      remediation="Set a password or lock the account (passwd -l)."))
    for rule in users.sudo_nopasswd:
        text = rule.rule.strip()
        who = text.split(" ", 1)[0]
        if who == "root" or AUDIT_RULE.match(text):
            continue
        out.append(_f("host.sudo_nopasswd", "sudo without password", "low", f"{rule.file}: {text}"[:300],
                      evidence=text,
                      remediation="Check that passwordless sudo is really needed; limit it to exact "
                                  "commands and arguments."))
    docker_members = [m for m in users.privileged_groups.get("docker", []) if m != AUDIT_USER]
    if docker_members:
        out.append(_f("host.docker_group", "Users in the docker group (root equivalent)", "medium",
                      "group:docker", evidence=", ".join(docker_members[:20]),
                      remediation="Membership in docker gives full root access. Keep only those who "
                                  "really need it, or use rootless Docker."))

    # --- фаервол
    exposed = sorted({f"{lst.proto}/{lst.port}" for lst in report.listening
                      if lst.address in ("0.0.0.0", "::", "*")})  # noqa: S104 - сравнение, не bind
    filters, fw_ev = firewall_input(fw)
    if filters is False and exposed:
        state = fw_ev if fw.input is not None else f"input policy: {fw.input_policy or 'none'}"
        out.append(_f("host.firewall_inactive", "No host firewall in front of exposed services", "medium",
                      "firewall", evidence=f"{state}; listening on all interfaces: " + ", ".join(exposed[:30]),
                      remediation="Enable ufw/firewalld or an nftables input chain with policy drop "
                                  "and allow only the ports that must be reachable."))

    # --- процессор
    vulnerable = sorted(k for k, v in host.cpu_vulnerabilities.items() if v.lower().startswith("vulnerable"))
    if vulnerable:
        out.append(_f("host.cpu_vulnerable", "CPU vulnerabilities without mitigation", "medium", "cpu",
                      evidence="; ".join(f"{k}: {host.cpu_vulnerabilities[k]}" for k in vulnerable[:10]),
                      remediation="Update the kernel and CPU microcode (intel-microcode/amd64-microcode, "
                                  "hypervisor firmware for VMs) and reboot."))

    # --- ядро и обновления
    if host.sysctl.get("kernel.randomize_va_space") in ("0", "1"):
        out.append(_f("host.aslr_weak", "ASLR is weakened", "medium", "sysctl:kernel.randomize_va_space",
                      evidence=f"kernel.randomize_va_space = {host.sysctl['kernel.randomize_va_space']}",
                      remediation="Set kernel.randomize_va_space = 2."))
    out += docker_findings(report)
    if host.auto_updates == "off":
        out.append(_f("host.auto_updates_off", "Automatic security updates are off", "low", "updates",
                      evidence="APT::Periodic::Unattended-Upgrade is not enabled",
                      remediation="Enable unattended-upgrades for security updates or make sure "
                                  "updates are installed on a schedule."))
    return out


WIN_FIREWALL_PROFILES = (("firewall_domain", "Domain"), ("firewall_private", "Private"), ("firewall_public", "Public"))


def windows_findings(report) -> list[dict]:
    """Находки Windows по windows.security: только однозначные и опасные. Остальное - проверки защищенности
    (app/hardening/host.py, win.*). "unknown" и отсутствие ключа - не находка."""
    out: list[dict] = []
    sec = report.windows.security
    if sec.get("smb1_enabled") == "true":
        out.append(_f("host.win_smb1", "SMBv1 is enabled", "high", "windows:smb1",
                      evidence="SMB 1.0 server protocol is enabled",
                      remediation="Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false, and "
                                  "remove the SMB 1.0/CIFS feature (Uninstall-WindowsFeature FS-SMB1 on "
                                  "Windows Server)."))
    if sec.get("rdp_enabled") == "true" and sec.get("rdp_nla") == "false":
        out.append(_f("host.win_rdp_no_nla", "RDP accepts connections without Network Level Authentication",
                      "medium", "windows:rdp", evidence="Remote Desktop is on, NLA is off",
                      remediation="Require Network Level Authentication for Remote Desktop (System Properties > "
                                  "Remote, or UserAuthentication = 1 for the RDP-Tcp listener) and allow RDP only "
                                  "from the admin network or VPN."))
    off = [name for key, name in WIN_FIREWALL_PROFILES if sec.get(key) == "false"]
    exposed = sorted({f"{lst.proto}/{lst.port}" for lst in report.listening
                      if lst.address in ("0.0.0.0", "::", "*")})  # noqa: S104 - сравнение, не bind
    if off and exposed:
        out.append(_f("host.win_firewall_off", "Windows Firewall is off for a network profile", "medium",
                      "windows:firewall",
                      evidence=f"profiles off: {', '.join(off)}; listening on all interfaces: "
                               + ", ".join(exposed[:30]),
                      remediation="Turn Windows Firewall on for every profile (Set-NetFirewallProfile -All "
                                  "-Enabled True) and allow only the ports that must be reachable."))
    return out


def image_os_findings(images: list[tuple[str, str, date | None]], today: date) -> list[dict]:
    """Образы работающих контейнеров на ОС вне поддержки."""
    out = []
    for image, os_label, eol_day in images:
        if eol_day is not None and eol_day <= today:
            out.append(_f("docker.image_os_eol", "Container image is based on an end-of-life OS", "medium",
                          f"image:{image}", evidence=f"{image}: {os_label}, end of support {eol_day.isoformat()}",
                          remediation="Rebuild the image on a supported base image: packages of an end-of-life "
                                      "release no longer get security fixes, and scanners may miss them."))
    return out


# ---------------------------------------------------------------- Docker
DOCKER_SOCKETS = {"/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
                  "/var/run/containerd/containerd.sock", "/run/podman/podman.sock"}
SENSITIVE_MOUNTS = {"/", "/etc", "/root", "/boot", "/proc", "/sys", "/var/lib/docker", "/var/lib/containerd",
                    "/var/run", "/run", "/home", "/usr", "/lib", "/bin", "/sbin"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "DAC_READ_SEARCH", "DAC_OVERRIDE", "SYS_RAWIO",
                  "BPF", "PERFMON", "SYS_BOOT", "SYS_TIME"}
NET_CAPS = {"NET_ADMIN", "NET_RAW"}

# Прокси сокета Docker: репозиторий образа без тега и дайджеста -> вид. Тот же список -
# socketProxyImages в collector/socket_proxy.go (агент читает фильтр только у них).
SOCKET_PROXY_IMAGES = {
    "wollomatic/socket-proxy": "wollomatic", "ghcr.io/wollomatic/socket-proxy": "wollomatic",
    "tecnativa/docker-socket-proxy": "tecnativa", "ghcr.io/tecnativa/docker-socket-proxy": "tecnativa",
    "linuxserver/socket-proxy": "linuxserver", "lscr.io/linuxserver/socket-proxy": "linuxserver",
    "ghcr.io/linuxserver/socket-proxy": "linuxserver",
}
READ_METHODS = {"GET", "HEAD"}
# tecnativa/linuxserver: переключатели, открывающие запись или управление контейнерами
# (POST=0 по умолчанию пропускает только GET и HEAD)
PROXY_WRITE_ENV = ("POST", "DELETE", "EXEC", "ALLOW_START", "ALLOW_STOP", "ALLOW_RESTARTS")
# Запись, которая только запускает и останавливает существующие контейнеры: отказ в
# обслуживании, но не root на хосте (нет create, exec, build, томов) - средняя важность
PROXY_LIFECYCLE_ENV = {"ALLOW_START", "ALLOW_STOP", "ALLOW_RESTARTS"}
LIFECYCLE_WORDS = {"start", "stop", "restart", "kill", "pause", "unpause", "wait"}
# Названия вариантов docker.socket_mount: идентификатор тот же (история и решения людей
# сохраняются), тексты интерфейса - по названию (guides.VARIANTS, VARIANT_TEXT в labels.ts)
SOCKET_TITLE = "Container has the Docker socket mounted"
PROXY_RO_TITLE = "Docker API via socket-proxy, read-only"
PROXY_RW_TITLE = "Docker socket-proxy allows writes or is exposed"
PROXY_UNKNOWN_TITLE = "Docker socket-proxy, filter not visible"
PROXY_LIFECYCLE_TITLE = "Docker socket-proxy can start and stop containers"


def _ct(name: str) -> str:
    return f"container:{name}"[:300]


def image_repo(image: str) -> str:
    """Репозиторий образа без тега, дайджеста и префикса Docker Hub (как imageRepo в агенте)."""
    s = image.strip().lower().split("@", 1)[0]
    if s.rfind(":") > s.rfind("/"):
        s = s[:s.rfind(":")]
    for p in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        s = s.removeprefix(p)
    return s


def _on(v: str) -> bool:
    """Переключатель прокси включен: все, кроме явного «выключено» (неизвестное - строже)."""
    return v.strip().lower() not in ("", "0", "false", "no", "off")


def _proxy_filter(kind: str, sp) -> tuple[list[str], list[str]]:
    """(что фильтр разрешает на запись, что разрешено на чтение и как прокси слушает)."""
    env = {name: val for name, _, val in (x.partition("=") for x in sp.env)}
    if kind == "wollomatic":
        # deny by default: разрешено только то, что задано флагами -allow<METHOD> (или SP_ALLOW_*);
        # флаги командной строки важнее переменных
        flags: dict[str, str] = {}
        for name, val in env.items():
            if name in ("SP_ALLOWFROM", "SP_LISTENIP"):
                flags[name.removeprefix("SP_").lower()] = val
            elif name.startswith("SP_ALLOW_"):
                flags["allow" + name.removeprefix("SP_ALLOW_").split("_", 1)[0].upper()] = val
        for a in sp.args:
            name, _, val = a.partition("=")
            flags[name] = val
        write, read = [], []
        for name, val in flags.items():
            if not val.strip():
                continue
            if name in ("allowfrom", "listenip"):
                read.append(f"{name}={val}")
            elif name.startswith("allow"):
                (read if name.removeprefix("allow") in READ_METHODS else write).append(
                    f"{name.removeprefix('allow')} {val}")
        if "allowfrom" not in flags:
            read.append("allowfrom=127.0.0.1/32 (default)")
        return write, read
    write = [f"{k}={env[k]}" for k in PROXY_WRITE_ENV if k in env and _on(env[k])]
    read = [f"{k}={v}" for k, v in env.items() if k not in PROXY_WRITE_ENV and _on(v)]
    return write, read or ["defaults (EVENTS, PING, VERSION)"]


def _lifecycle_only(kind: str, write: list[str]) -> bool:
    """Запись ограничена start/stop/restart существующих контейнеров. Регулярку wollomatic не
    выполняем (недоверенный ввод), а разбираем текст: только POST, без «.» вне классов символов,
    из слов - только containers и действия жизненного цикла, в конце якорь $."""
    if kind != "wollomatic":
        return all(w.partition("=")[0] in PROXY_LIFECYCLE_ENV for w in write)
    for w in write:
        method, _, rx = w.partition(" ")
        # классы символов -> X, экранированные символы убираем; «.» вне класса - любой символ
        bare = re.sub(r"\\.", "", re.sub(r"\[(?:\\.|[^\]\\])*\]", "X", rx.strip().lower()))
        words = set(re.findall(r"[a-z]{2,}", bare))
        if method != "POST" or "." in bare or not bare.endswith("$") or "containers" not in words \
                or not words - {"containers"} or not words <= LIFECYCLE_WORDS | {"containers"}:
            return False
    return True


def _socket_finding(c, sockets: list[str], loc: str) -> dict:
    """docker.socket_mount: прокси сокета с фильтром только на чтение - рекомендуемая защита, а
    не дыра. Важность по тому, что прокси пропускает к демону и кто до него дотянется."""
    base = f"{c.name} ({c.image}): " + ", ".join(sockets)
    kind = SOCKET_PROXY_IMAGES.get(image_repo(c.image))
    if kind is None:
        return _f("docker.socket_mount", SOCKET_TITLE, "critical", loc, evidence=base,
                  remediation="Do not mount docker.sock into containers: it gives full control of the "
                              "Docker daemon and root on the host. Use a socket proxy with a read-only "
                              "allowlist if the container really needs the API.")
    if c.socket_proxy is None:
        return _f("docker.socket_mount", PROXY_UNKNOWN_TITLE, "medium", loc,
                  evidence=f"{base}; image looks like socket-proxy ({kind}), the agent did not report its filter",
                  remediation="Update kaskan-agent: newer agents read the proxy filter (allowed methods and API "
                              "sections). Until then check by hand that the proxy allows only GET/HEAD, has no "
                              "published ports and runs with cap_drop: ALL.")
    write, read = _proxy_filter(kind, c.socket_proxy)
    exposed = [f"{p.host_ip or '0.0.0.0'}:{p.host_port}/{p.proto}" for p in c.ports  # noqa: S104 - текст
               if p.host_port and not (p.host_ip.startswith("127.") or p.host_ip == "::1")]
    caps = sorted(set(c.cap_add) & DANGEROUS_CAPS)
    nets = ", ".join(n.name + (" (internal)" if n.internal else "") for n in c.networks) or c.network_mode or "-"
    risky = ([f"allows {', '.join(write)}"] if write else []) \
        + ([f"published on {', '.join(exposed)}"] if exposed else []) \
        + (["host network"] if c.network_mode == "host" else []) \
        + (["privileged"] if c.privileged else []) \
        + ([f"cap_add {' '.join(caps)}"] if caps else [])
    if write and risky == [f"allows {', '.join(write)}"] and _lifecycle_only(kind, write):
        return _f("docker.socket_mount", PROXY_LIFECYCLE_TITLE, "medium", loc,
                  evidence=f"{base}; socket-proxy {kind}: can start/stop existing containers, allows "
                           + ", ".join(write) + f"; no published ports; networks: {nets}",
                  remediation="The proxy cannot create containers or run exec, but anyone who reaches it can stop "
                              "or restart containers. If the service only reads, allow only GET and HEAD; "
                              "otherwise keep the write rule limited to the containers it manages and restrict "
                              "who can reach the proxy (allowfrom, an internal network).")
    if risky:
        return _f("docker.socket_mount", PROXY_RW_TITLE, "high", loc,
                  evidence=f"{base}; socket-proxy {kind}: " + "; ".join(risky) + f"; networks: {nets}",
                  remediation="Allow only GET and HEAD with a narrow list of API paths, do not publish the proxy "
                              "port and run it without extra privileges: write access to the Docker API "
                              "(creating or starting containers, exec) equals root on the host.")
    drop = "cap_drop ALL" if "ALL" in c.cap_drop else "default capabilities"
    return _f("docker.socket_mount", PROXY_RO_TITLE, "low", loc,
              evidence=f"{base}; socket-proxy {kind}, read-only: " + ", ".join(read)
              + f"; no published ports; networks: {nets}; {drop}",
              remediation="The container reaches Docker only through the proxy filter and cannot create or start "
                          "containers. Check who can reach the proxy (allowfrom, an internal network), keep the "
                          "GET paths narrow (container inspect returns the environment of every container, "
                          "secrets included) and keep the proxy image updated.")


def docker_findings(report) -> list[dict]:  # noqa: C901
    out: list[dict] = []
    d = report.docker
    if not d.present:
        return out
    daemon = d.daemon
    if daemon is not None:
        plain = [h for h in daemon.tcp_hosts if h.startswith("tcp://")]
        if plain and not daemon.tls_verify:
            out.append(_f("docker.tcp_api", "Docker API listens on TCP without TLS", "critical", "docker:daemon",
                          evidence=", ".join(plain), remediation="Remove tcp:// from the daemon hosts or enable "
                          "--tlsverify with client certificates. Docker API access equals root on the host."))
        if daemon.insecure_registries:
            out.append(_f("docker.insecure_registry", "Docker trusts insecure registries", "medium",
                          "docker:daemon", evidence=", ".join(daemon.insecure_registries[:10]),
                          remediation="Use registries with TLS and remove them from insecure-registries."))
    fw = report.firewall
    for c in d.containers:
        running = c.state in ("running", "restarting")
        loc = _ct(c.name)
        if c.privileged:
            out.append(_f("docker.privileged", "Privileged container", "critical", loc,
                          evidence=f"{c.name} ({c.image}): --privileged",
                          remediation="Drop --privileged; grant only the capabilities and devices the "
                                      "container really needs. A privileged container can take over the host."))
        sockets = [m.source for m in c.mounts if m.source in DOCKER_SOCKETS]
        if sockets:
            out.append(_socket_finding(c, sockets, loc))
        sensitive = [f"{m.source} -> {m.destination} ({'rw' if m.rw else 'ro'})" for m in c.mounts
                     if m.type == "bind" and (m.source.rstrip("/") or "/") in SENSITIVE_MOUNTS
                     and m.source not in DOCKER_SOCKETS]
        if sensitive:
            any_rw = any(s.endswith("(rw)") for s in sensitive)
            out.append(_f("docker.sensitive_mount", "Container mounts a sensitive host directory",
                          "high" if any_rw else "medium", loc, evidence=f"{c.name}: " + "; ".join(sensitive[:10]),
                          remediation="Mount only the specific files or directories the container needs, read-only."))
        if c.pid_mode == "host":
            out.append(_f("docker.host_pid", "Container shares the host PID namespace", "high", loc,
                          evidence=f"{c.name}: --pid=host",
                          remediation="Remove --pid=host: the container sees and can signal all host processes."))
        if c.network_mode == "host":
            out.append(_f("docker.host_network", "Container uses the host network", "low", loc,
                          evidence=f"{c.name}: --network=host",
                          remediation="Use a bridge network and publish only the needed ports, unless host "
                                      "networking is required (VPN, routing)."))
        caps = sorted(set(c.cap_add) & DANGEROUS_CAPS)
        if caps:
            out.append(_f("docker.dangerous_caps", "Container has dangerous capabilities", "high", loc,
                          evidence=f"{c.name}: --cap-add " + " ".join(caps),
                          remediation="Remove the added capabilities; most applications need none of them."))
        net_caps = sorted(set(c.cap_add) & NET_CAPS)
        if net_caps and not caps:
            out.append(_f("docker.net_caps", "Container can reconfigure networking", "low", loc,
                          evidence=f"{c.name}: --cap-add " + " ".join(net_caps),
                          remediation="Keep NET_ADMIN/NET_RAW only for network containers (VPN, routers)."))
        unconfined = [o for o in c.security_opt if o.replace(":", "=") in
                      ("apparmor=unconfined", "seccomp=unconfined", "label=disable")]
        if unconfined and not c.privileged:
            out.append(_f("docker.unconfined", "Container runs without AppArmor or seccomp", "medium", loc,
                          evidence=f"{c.name}: " + ", ".join(unconfined),
                          remediation="Remove the unconfined security options; the default profiles block "
                                      "most container escapes."))
        if c.devices:
            out.append(_f("docker.devices", "Host devices are passed into a container", "medium", loc,
                          evidence=f"{c.name}: " + ", ".join(c.devices[:10]),
                          remediation="Pass through only the devices the container needs."))
        # Docker публикует порты своими правилами iptables (DNAT в PREROUTING), и
        # входящие правила ufw/firewalld к ним не применяются
        published = sorted({f"{p.proto}/{p.host_port}" for p in c.ports
                            if p.host_port and p.host_ip in ("0.0.0.0", "::", "")})  # noqa: S104
        if running and published and fw.active and c.network_mode != "host" and (daemon is None or daemon.iptables):
            out.append(_f("docker.port_bypass_firewall", "Published container port bypasses the host firewall",
                          "high", loc, evidence=f"{c.name}: " + ", ".join(published) + f" on all interfaces; "
                          f"firewall: {fw.backend or 'ufw'} {'(ufw active)' if fw.ufw == 'active' else ''}".strip(),
                          remediation="Bind the port to 127.0.0.1 or a specific address (-p 127.0.0.1:PORT:PORT), "
                                      "or filter it in the DOCKER-USER chain: ufw rules do not apply to published "
                                      "Docker ports."))
    return out
