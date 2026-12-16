"""Проверки защищенности сервера по отчету коллектора.

Каждая функция получает контекст и возвращает (статус, пояснение):
pass - выполнено, fail - не выполнено, na - неприменимо, unknown - нет данных
(старый коллектор, нет прав root, файл не прочитан).
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date

from app.collector.checks import (
    AUDIT_RULE,
    AUDIT_USER,
    DANGEROUS_CAPS,
    DOCKER_SOCKETS,
    SENSITIVE_MOUNTS,
    WIN_FIREWALL_PROFILES,
    _flavor,
    _natural,
    _socket_finding,
    firewall_input,
)

PASS, FAIL, NA, UNKNOWN = "pass", "fail", "na", "unknown"
Result = tuple[str, str]


@dataclass
class HostContext:
    report: object  # collector.report.ReportIn
    today: date
    os_eol: date | None = None  # None - срок неизвестен
    packages: set[str] = field(default_factory=set)
    # (образ, ОС, дата конца поддержки или None)
    images_os: list[tuple[str, str, date | None]] = field(default_factory=list)


EVALUATORS: dict[str, Callable[[HostContext], Result]] = {}


def check(cid: str):
    def deco(fn):
        EVALUATORS[cid] = fn
        return fn
    return deco


def _join(items, n: int = 8) -> str:
    items = list(items)
    more = f" (+{len(items) - n})" if len(items) > n else ""
    return ", ".join(str(i) for i in items[:n]) + more


def _sysctl(ctx: HostContext, *keys: str) -> dict[str, str] | None:
    vals = {k: ctx.report.host.sysctl.get(k) for k in keys}
    return None if any(v is None for v in vals.values()) else vals


def _sysctl_check(ctx: HostContext, good: dict[str, set[str]]) -> Result:
    vals = _sysctl(ctx, *good)
    if vals is None:
        return UNKNOWN, "sysctl not collected"
    bad = [f"{k} = {v}" for k, v in vals.items() if v not in good[k]]
    return (FAIL, "; ".join(bad)) if bad else (PASS, "; ".join(f"{k} = {v}" for k, v in vals.items()))


def _services(ctx: HostContext) -> set[str]:
    return {s.removesuffix(".service").lower() for s in ctx.report.services}


def _hard(ctx: HostContext):
    return ctx.report.hardening


def _mount(ctx: HostContext, path: str):
    return next((m for m in ctx.report.host.mounts if m.path == path), None)


def _file(ctx: HostContext, path: str):
    h = _hard(ctx)
    return next((f for f in h.files if f.path == path), None) if h else None


def _mode(f) -> int:
    try:
        return int(f.mode, 8)
    except (TypeError, ValueError):
        return 0o7777


# ---------------------------------------------------------------- система и ядро
@check("sys.os_supported")
def _(ctx):
    os_ = ctx.report.host.os
    label = os_.pretty_name or f"{os_.id} {os_.version_id}"
    if ctx.os_eol is None:
        return UNKNOWN, f"{label}: support period unknown"
    if ctx.os_eol <= ctx.today:
        return FAIL, f"{label}: end of support {ctx.os_eol.isoformat()}"
    return PASS, f"{label}: supported until {ctx.os_eol.isoformat()}"


@check("sys.auto_updates")
def _(ctx):
    v = ctx.report.host.auto_updates
    if v in ("", "unknown"):
        return UNKNOWN, "not detected"
    return (FAIL, "automatic updates are off") if v == "off" else (PASS, v)


@check("sys.reboot")
def _(ctx):
    k = ctx.report.host.kernel
    newer = [x for x in k.installed
             if k.release and _flavor(x) == _flavor(k.release) and _natural(x) > _natural(k.release)]
    if ctx.report.host.reboot_required or newer:
        ev = [f"running {k.release}, installed {max(newer, key=_natural)}"] if newer else []
        if ctx.report.host.reboot_packages:
            ev.append("packages: " + _join(ctx.report.host.reboot_packages))
        return FAIL, "; ".join(ev) or "reboot-required flag is set"
    return PASS, f"running {k.release}"


@check("sys.firewall")
def _(ctx):
    ok, ev = firewall_input(ctx.report.firewall)
    return (UNKNOWN if ok is None else PASS if ok else FAIL), ev


TIME_SERVICES = {"chrony", "chronyd", "systemd-timesyncd", "ntp", "ntpd", "ntpsec", "openntpd"}


@check("sys.time_sync")
def _(ctx):
    svc = _services(ctx)
    if not svc:
        return UNKNOWN, "services not collected"
    found = sorted(svc & TIME_SERVICES)
    return (PASS, _join(found)) if found else (FAIL, "no chrony, timesyncd or ntpd running")


@check("sys.auditd")
def _(ctx):
    svc = _services(ctx)
    h = _hard(ctx)
    if not svc:
        return UNKNOWN, "services not collected"
    if "auditd" not in svc:
        return FAIL, "auditd is not running"
    if h is None:
        return UNKNOWN, "rules not collected"
    return (PASS, f"{h.audit_rules} rules") if h.audit_rules > 0 else (FAIL, "auditd runs without rules")


@check("sys.mac")
def _(ctx):
    h = ctx.report.host
    if h.apparmor.upper() == "Y" or h.apparmor.lower() in ("enabled", "yes"):
        return PASS, "AppArmor enabled"
    if h.selinux.lower() == "enforcing":
        return PASS, "SELinux enforcing"
    if not h.apparmor and not h.selinux:
        return FAIL, "neither AppArmor nor SELinux is active"
    return FAIL, f"AppArmor {h.apparmor or '-'}, SELinux {h.selinux or '-'}"


INSECURE_SERVICES = {"telnet", "telnetd", "inetd", "openbsd-inetd", "xinetd", "rsh", "rlogin", "rexec", "tftp",
                     "tftpd-hpa", "atftpd", "vsftpd", "proftpd", "pure-ftpd", "avahi-daemon", "cups", "cups-browsed",
                     "nfs-server", "rpcbind", "snmpd", "ypserv", "ypbind", "nis", "talk", "rsync"}


@check("sys.insecure_services")
def _(ctx):
    svc = _services(ctx)
    if not svc:
        return UNKNOWN, "services not collected"
    bad = sorted(svc & INSECURE_SERVICES)
    return (FAIL, _join(bad)) if bad else (PASS, "none of the legacy services run")


INSECURE_CLIENTS = {"telnet", "inetutils-telnet", "rsh-client", "rsh-redone-client", "nis", "talk", "inetutils-talk",
                    "tftp", "tftp-hpa", "ftp", "inetutils-ftp"}


@check("sys.insecure_clients")
def _(ctx):
    if not ctx.packages:
        return UNKNOWN, "packages not collected"
    bad = sorted(ctx.packages & INSECURE_CLIENTS)
    return (FAIL, _join(bad)) if bad else (PASS, "not installed")


@check("sys.tmp_partition")
def _(ctx):
    if not ctx.report.host.mounts:
        return UNKNOWN, "mounts not collected"
    m = _mount(ctx, "/tmp")
    return (PASS, f"/tmp: {m.fstype}") if m else (FAIL, "/tmp is part of the root file system")


def _mount_opts(ctx, path: str, need: tuple[str, ...]) -> Result:
    if not ctx.report.host.mounts:
        return UNKNOWN, "mounts not collected"
    m = _mount(ctx, path)
    if m is None:
        return NA, f"{path} is not a separate mount"
    opts = set(m.options.split(","))
    missing = [o for o in need if o not in opts]
    return (FAIL, f"{path}: missing " + ", ".join(missing)) if missing else (PASS, f"{path}: {','.join(need)}")


@check("sys.tmp_options")
def _(ctx):
    return _mount_opts(ctx, "/tmp", ("nodev", "nosuid"))


@check("sys.shm_options")
def _(ctx):
    return _mount_opts(ctx, "/dev/shm", ("nodev", "nosuid", "noexec"))


@check("sys.aslr")
def _(ctx):
    return _sysctl_check(ctx, {"kernel.randomize_va_space": {"2"}})


@check("sys.kptr")
def _(ctx):
    return _sysctl_check(ctx, {"kernel.kptr_restrict": {"1", "2"}})


@check("sys.dmesg")
def _(ctx):
    return _sysctl_check(ctx, {"kernel.dmesg_restrict": {"1"}})


@check("sys.ptrace")
def _(ctx):
    if ctx.report.host.sysctl.get("kernel.yama.ptrace_scope") is None and ctx.report.host.sysctl:
        return FAIL, "Yama is not available in the kernel"
    return _sysctl_check(ctx, {"kernel.yama.ptrace_scope": {"1", "2", "3"}})


@check("sys.bpf")
def _(ctx):
    return _sysctl_check(ctx, {"kernel.unprivileged_bpf_disabled": {"1", "2"}})


@check("sys.links")
def _(ctx):
    return _sysctl_check(ctx, {"fs.protected_hardlinks": {"1"}, "fs.protected_symlinks": {"1"}})


@check("sys.suid_dump")
def _(ctx):
    return _sysctl_check(ctx, {"fs.suid_dumpable": {"0"}})


@check("sys.core_dumps")
def _(ctx):
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    if h.core_hard_zero or h.coredump_storage.lower() == "none":
        return PASS, "hard core 0" if h.core_hard_zero else "systemd-coredump Storage=none"
    return FAIL, "no hard core limit, systemd-coredump stores dumps"


@check("sys.syncookies")
def _(ctx):
    return _sysctl_check(ctx, {"net.ipv4.tcp_syncookies": {"1"}})


@check("sys.redirects")
def _(ctx):
    return _sysctl_check(ctx, {"net.ipv4.conf.all.accept_redirects": {"0"},
                               "net.ipv6.conf.all.accept_redirects": {"0"}})


def _forwarding(ctx) -> bool:
    return ctx.report.host.sysctl.get("net.ipv4.ip_forward") == "1"


@check("sys.send_redirects")
def _(ctx):
    if _forwarding(ctx):
        return NA, "the server forwards packets"
    return _sysctl_check(ctx, {"net.ipv4.conf.all.send_redirects": {"0"}})


@check("sys.source_route")
def _(ctx):
    return _sysctl_check(ctx, {"net.ipv4.conf.all.accept_source_route": {"0"}})


@check("sys.rp_filter")
def _(ctx):
    return _sysctl_check(ctx, {"net.ipv4.conf.all.rp_filter": {"1", "2"}})


@check("sys.martians")
def _(ctx):
    return _sysctl_check(ctx, {"net.ipv4.conf.all.log_martians": {"1"}})


@check("sys.ip_forward")
def _(ctx):
    v = ctx.report.host.sysctl.get("net.ipv4.ip_forward")
    if v is None:
        return UNKNOWN, "sysctl not collected"
    if v == "0":
        return PASS, "net.ipv4.ip_forward = 0"
    if ctx.report.docker.present:
        return NA, "forwarding is required by Docker"
    return FAIL, "net.ipv4.ip_forward = 1"


def _modules(ctx, names: list[str]) -> Result:
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    off = set(h.disabled_modules)
    missing = [m for m in names if m not in off]
    if not missing:
        return PASS, "disabled: " + ", ".join(names)
    loaded = [m for m in missing if m in h.loaded_modules]
    return FAIL, "not disabled: " + ", ".join(missing) + (f"; loaded: {', '.join(loaded)}" if loaded else "")


@check("sys.fs_modules")
def _(ctx):
    return _modules(ctx, ["cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf"])


@check("sys.usb_storage")
def _(ctx):
    return _modules(ctx, ["usb_storage"])


@check("sys.net_modules")
def _(ctx):
    return _modules(ctx, ["dccp", "sctp", "rds", "tipc"])


@check("sys.banner")
def _(ctx):
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    return (FAIL, "/etc/issue or /etc/issue.net shows the OS version") if h.issue_os_info else (PASS, "no OS details")


# ---------------------------------------------------------------- файлы
def _files(ctx, paths: list[str], ok: Callable) -> Result:
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    seen, bad = [], []
    for p in paths:
        f = _file(ctx, p)
        if f is None or not f.exists:
            continue
        seen.append(p)
        if not ok(f):
            bad.append(f"{p} {f.mode} {f.uid}:{f.group or f.gid}")
    if not seen:
        return NA, "files not found"
    return (FAIL, _join(bad)) if bad else (PASS, _join(f"{p} ok" for p in seen))


@check("files.passwd")
def _(ctx):
    return _files(ctx, ["/etc/passwd", "/etc/passwd-", "/etc/group", "/etc/group-"],
                  lambda f: f.uid == 0 and _mode(f) & 0o7133 == 0)


@check("files.shadow")
def _(ctx):
    return _files(ctx, ["/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-"],
                  lambda f: f.uid == 0 and _mode(f) & 0o7137 == 0 and (f.gid == 0 or f.group == "shadow"))


@check("files.sshd_config")
def _(ctx):
    return _files(ctx, ["/etc/ssh/sshd_config"], lambda f: f.uid == 0 and _mode(f) & 0o7177 == 0)


@check("files.cron")
def _(ctx):
    return _files(ctx, ["/etc/crontab", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
                        "/etc/cron.monthly", "/etc/cron.d"], lambda f: f.uid == 0 and _mode(f) & 0o077 == 0)


@check("files.cron_allow")
def _(ctx):
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    return (PASS, "/etc/cron.allow exists") if h.cron_allow else (FAIL, "/etc/cron.allow is missing")


@check("files.root_home")
def _(ctx):
    return _files(ctx, ["/root"], lambda f: f.uid == 0 and _mode(f) & 0o027 == 0)


@check("files.grub_perms")
def _(ctx):
    return _files(ctx, ["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"], lambda f: f.uid == 0 and _mode(f) & 0o077 == 0)


@check("files.grub_password")
def _(ctx):
    h = _hard(ctx)
    if h is None or not h.grub_password:
        return UNKNOWN, "grub.cfg not read"
    return (PASS, "superuser password set") if h.grub_password == "set" else (FAIL, "no GRUB password")


# ---------------------------------------------------------------- учетки
@check("accounts.uid0")
def _(ctx):
    extra = [u for u in ctx.report.users.uid0 if u != "root"]
    if not ctx.report.users.accounts:
        return UNKNOWN, "accounts not collected"
    return (FAIL, _join(extra)) if extra else (PASS, "only root")


@check("accounts.empty_password")
def _(ctx):
    users = ctx.report.users
    if not users.accounts:
        return UNKNOWN, "accounts not collected"
    login = {a.name: a.login for a in users.accounts}
    empty = [n for n in users.empty_password if login.get(n, True)]
    return (FAIL, _join(empty)) if empty else (PASS, "none")


@check("accounts.sudo_nopasswd")
def _(ctx):
    bad = []
    for r in ctx.report.users.sudo_nopasswd:
        text = r.rule.strip()
        if text.split(" ", 1)[0] == "root" or AUDIT_RULE.match(text):
            continue
        bad.append(text[:120])
    return (FAIL, _join(bad, 5)) if bad else (PASS, "no NOPASSWD rules besides the panel's own")


@check("accounts.docker_group")
def _(ctx):
    members = [m for m in ctx.report.users.privileged_groups.get("docker", []) if m != AUDIT_USER]
    return (FAIL, _join(members)) if members else (PASS, "no members")


SHELL_EXEMPT = {"root", "sync", "shutdown", "halt"}


@check("accounts.system_shells")
def _(ctx):
    accts = ctx.report.users.accounts
    if not accts:
        return UNKNOWN, "accounts not collected"
    bad = [a.name for a in accts if a.login and 0 < a.uid < 1000 and a.name not in SHELL_EXEMPT
           and a.password != "set"]
    return (FAIL, _join(bad)) if bad else (PASS, "system accounts have nologin")


def _login_def(ctx, key: str) -> tuple[str | None, bool]:
    h = _hard(ctx)
    if h is None:
        return None, False
    return h.login_defs.get(key), True


def _int(v) -> int | None:
    try:
        return int(str(v))
    except (TypeError, ValueError):
        return None


@check("accounts.pass_max_days")
def _(ctx):
    v, ok = _login_def(ctx, "PASS_MAX_DAYS")
    if not ok:
        return UNKNOWN, "not collected"
    n = _int(v)
    return (PASS, f"PASS_MAX_DAYS {n}") if n is not None and 0 < n <= 365 else (FAIL, f"PASS_MAX_DAYS {v or 'not set'}")


@check("accounts.pass_min_days")
def _(ctx):
    v, ok = _login_def(ctx, "PASS_MIN_DAYS")
    if not ok:
        return UNKNOWN, "not collected"
    n = _int(v)
    return (PASS, f"PASS_MIN_DAYS {n}") if n is not None and n >= 1 else (FAIL, f"PASS_MIN_DAYS {v or 'not set'}")


@check("accounts.pass_warn")
def _(ctx):
    v, ok = _login_def(ctx, "PASS_WARN_AGE")
    if not ok:
        return UNKNOWN, "not collected"
    n = _int(v)
    return (PASS, f"PASS_WARN_AGE {n}") if n is not None and n >= 7 else (FAIL, f"PASS_WARN_AGE {v or 'not set'}")


@check("accounts.inactive")
def _(ctx):
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    n = _int(h.useradd_inactive)
    if n is not None and 0 <= n <= 45:
        return PASS, f"INACTIVE={n}"
    return FAIL, f"INACTIVE={h.useradd_inactive or 'not set'}"


@check("accounts.pw_quality")
def _(ctx):
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    minlen = _int(h.pwquality.get("minlen"))
    if h.pam_pwquality and minlen is not None and minlen >= 14:
        return PASS, f"pam_pwquality, minlen {minlen}"
    return FAIL, ("pam_pwquality is not enabled" if not h.pam_pwquality else f"minlen {minlen or 'not set'}")


@check("accounts.faillock")
def _(ctx):
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    return (PASS, "pam_faillock") if h.pam_faillock else (FAIL, "no pam_faillock in PAM")


@check("accounts.umask")
def _(ctx):
    v, ok = _login_def(ctx, "UMASK")
    if not ok:
        return UNKNOWN, "not collected"
    try:
        m = int(str(v), 8)
    except (TypeError, ValueError):
        return FAIL, "UMASK not set"
    return (PASS, f"UMASK {v}") if m & 0o027 == 0o027 else (FAIL, f"UMASK {v}")


@check("accounts.tmout")
def _(ctx):
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    if 0 < h.tmout <= 900:
        return PASS, f"TMOUT={h.tmout}"
    return FAIL, f"TMOUT={h.tmout}" if h.tmout else "TMOUT is not set"


@check("accounts.sudo_pty")
def _(ctx):
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    return (PASS, "Defaults use_pty") if h.sudo_use_pty else (FAIL, "use_pty is not set")


@check("accounts.sudo_log")
def _(ctx):
    h = _hard(ctx)
    if h is None:
        return UNKNOWN, "not collected"
    return (PASS, "Defaults logfile") if h.sudo_logfile else (FAIL, "logfile is not set")


# ---------------------------------------------------------------- SSH
def _ssh(ctx) -> dict[str, str] | None:
    cfg = ctx.report.ssh.config
    return {k.lower(): v.lower() for k, v in cfg.items()} if cfg else None


def ssh_check(fn):
    def wrapper(ctx):
        if not ctx.report.ssh.present:
            return NA, "sshd is not installed"
        cfg = _ssh(ctx)
        if cfg is None:
            return UNKNOWN, "sshd -T not available"
        return fn(cfg)
    return wrapper


def _num(cfg, key) -> int | None:
    return _int(cfg.get(key))


EVALUATORS.update({
    "ssh.root_login": ssh_check(lambda c: (PASS if c.get("permitrootlogin") in
                                           ("no", "prohibit-password", "without-password", "forced-commands-only")
                                           else FAIL, f"PermitRootLogin {c.get('permitrootlogin')}")),
    "ssh.password_auth": ssh_check(lambda c: (
        FAIL if c.get("passwordauthentication") == "yes"
        or (c.get("kbdinteractiveauthentication") == "yes" and c.get("usepam") == "yes") else PASS,
        f"PasswordAuthentication {c.get('passwordauthentication')}, "
        f"KbdInteractiveAuthentication {c.get('kbdinteractiveauthentication')}")),
    "ssh.empty_passwords": ssh_check(lambda c: (FAIL if c.get("permitemptypasswords") == "yes" else PASS,
                                                f"PermitEmptyPasswords {c.get('permitemptypasswords')}")),
    "ssh.max_auth_tries": ssh_check(lambda c: (PASS if (_num(c, "maxauthtries") or 99) <= 4 else FAIL,
                                               f"MaxAuthTries {c.get('maxauthtries')}")),
    "ssh.x11": ssh_check(lambda c: (FAIL if c.get("x11forwarding") == "yes" else PASS,
                                    f"X11Forwarding {c.get('x11forwarding')}")),
    "ssh.tcp_forwarding": ssh_check(lambda c: (PASS if c.get("allowtcpforwarding") == "no" else FAIL,
                                               f"AllowTcpForwarding {c.get('allowtcpforwarding')}")),
    "ssh.idle_timeout": ssh_check(lambda c: (
        PASS if 0 < (_num(c, "clientaliveinterval") or 0) <= 900 and (_num(c, "clientalivecountmax") or 0) <= 3
        else FAIL, f"ClientAliveInterval {c.get('clientaliveinterval')}, "
                   f"ClientAliveCountMax {c.get('clientalivecountmax')}")),
    "ssh.grace_time": ssh_check(lambda c: (PASS if 0 < (_num(c, "logingracetime") or 999) <= 60 else FAIL,
                                           f"LoginGraceTime {c.get('logingracetime')}")),
    "ssh.log_level": ssh_check(lambda c: (PASS if c.get("loglevel") in ("info", "verbose") else FAIL,
                                          f"LogLevel {c.get('loglevel')}")),
    "ssh.access_list": ssh_check(lambda c: (PASS if c.get("allowusers") or c.get("allowgroups") else FAIL,
                                            "AllowUsers/AllowGroups " + ("set" if c.get("allowusers")
                                                                         or c.get("allowgroups") else "not set"))),
    "ssh.banner": ssh_check(lambda c: (PASS if c.get("banner") not in (None, "", "none") else FAIL,
                                       f"Banner {c.get('banner')}")),
    "ssh.max_sessions": ssh_check(lambda c: (PASS if (_num(c, "maxsessions") or 99) <= 10 else FAIL,
                                             f"MaxSessions {c.get('maxsessions')}")),
    "ssh.legacy_auth": ssh_check(lambda c: (
        PASS if c.get("hostbasedauthentication") == "no" and c.get("ignorerhosts") == "yes"
        and c.get("permituserenvironment") == "no" else FAIL,
        f"HostbasedAuthentication {c.get('hostbasedauthentication')}, IgnoreRhosts {c.get('ignorerhosts')}, "
        f"PermitUserEnvironment {c.get('permituserenvironment')}")),
})


def _max_startups(c) -> Result:
    v = c.get("maxstartups", "")
    parts = [_int(p) for p in v.split(":")]
    if len(parts) == 3 and None not in parts:
        ok = parts[0] <= 10 and parts[2] <= 60
    elif len(parts) == 1 and parts[0] is not None:
        ok = parts[0] <= 10
    else:
        ok = False
    return (PASS if ok else FAIL), f"MaxStartups {v}"


EVALUATORS["ssh.max_startups"] = ssh_check(_max_startups)

WEAK_CIPHERS = re.compile(r"cbc|3des|arcfour|rc4|blowfish|cast128|rijndael")
WEAK_MACS = {"hmac-md5", "hmac-md5-96", "hmac-ripemd160", "hmac-sha1-96", "umac-64@openssh.com",
             "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-ripemd160-etm@openssh.com",
             "hmac-sha1-96-etm@openssh.com", "umac-64-etm@openssh.com"}
WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}


def _algos(c, key: str) -> list[str]:
    return [a.strip() for a in c.get(key, "").split(",") if a.strip()]


EVALUATORS.update({
    "ssh.ciphers": ssh_check(lambda c: (lambda bad: (FAIL, _join(bad)) if bad else (PASS, "no weak ciphers"))(
        [a for a in _algos(c, "ciphers") if WEAK_CIPHERS.search(a)])),
    "ssh.macs": ssh_check(lambda c: (lambda bad: (FAIL, _join(bad)) if bad else (PASS, "no weak MACs"))(
        [a for a in _algos(c, "macs") if a in WEAK_MACS])),
    "ssh.kex": ssh_check(lambda c: (lambda bad: (FAIL, _join(bad)) if bad else (PASS, "no weak key exchange"))(
        [a for a in _algos(c, "kexalgorithms") if a in WEAK_KEX])),
})


# ---------------------------------------------------------------- Docker
def docker_check(fn, *, running_only: bool = True, needs_new: bool = False):
    """Проверка по контейнерам. needs_new - поля коллектора 0.8.0 (лимиты, healthcheck)."""
    def wrapper(ctx):
        d = ctx.report.docker
        if not d.present:
            return NA, "Docker is not installed"
        if needs_new and ctx.report.hardening is None:
            return UNKNOWN, "needs kaskan-agent 0.8.0 or newer"
        cs = [c for c in d.containers if not running_only or c.state in ("running", "restarting")]
        if not cs:
            return NA, "no running containers"
        bad = [c.name for c in cs if not fn(c)]
        return (FAIL, _join(bad)) if bad else (PASS, f"{len(cs)} containers ok")
    return wrapper


def daemon_check(fn):
    def wrapper(ctx):
        d = ctx.report.docker
        if not d.present:
            return NA, "Docker is not installed"
        if d.daemon is None:
            return UNKNOWN, "daemon settings not collected"
        return fn(d.daemon, ctx)
    return wrapper


def _tcp(dm, ctx):
    plain = [h for h in dm.tcp_hosts if h.startswith("tcp://")]
    return (FAIL, _join(plain)) if plain and not dm.tls_verify else (PASS, "no plain TCP API")


EVALUATORS.update({
    "docker.tcp_api": daemon_check(_tcp),
    "docker.insecure_registry": daemon_check(lambda dm, ctx: (FAIL, _join(dm.insecure_registries))
                                             if dm.insecure_registries else (PASS, "none")),
    "docker.icc": daemon_check(lambda dm, ctx: (FAIL, "icc enabled") if dm.icc else (PASS, "icc disabled")),
    "docker.userns": daemon_check(lambda dm, ctx: (PASS, "rootless" if dm.rootless else "userns-remap")
                                  if dm.rootless or dm.userns_remap else (FAIL, "containers run as host root")),
    "docker.live_restore": daemon_check(lambda dm, ctx: (PASS, "live-restore") if dm.live_restore
                                        else (FAIL, "live-restore disabled")),
})


@check("docker.no_new_privileges")
def _(ctx):
    d = ctx.report.docker
    if not d.present:
        return NA, "Docker is not installed"
    if d.daemon is not None and d.daemon.no_new_privileges:
        return PASS, "daemon default"
    return docker_check(lambda c: any(o.replace(":", "=").startswith("no-new-privileges") and not o.endswith("false")
                                      for o in c.security_opt))(ctx)


def _sock(c) -> bool:
    socks = [m.source for m in c.mounts if m.source in DOCKER_SOCKETS]
    # прокси сокета только на чтение (находка docker.socket_mount с важностью low) - рекомендуемая
    # защита, а не нарушение: балл «Настройки» не должен противоречить находке
    return not socks or _socket_finding(c, socks, "")["severity"] == "low"


def _sensitive(c) -> bool:
    return not any(m.type == "bind" and (m.source.rstrip("/") or "/") in SENSITIVE_MOUNTS
                   and m.source not in DOCKER_SOCKETS
                   for m in c.mounts)


def _user_ok(c) -> bool:
    u = (c.user or "").split(":", 1)[0]
    return u not in ("", "root", "0")


EVALUATORS.update({
    "docker.privileged": docker_check(lambda c: not c.privileged),
    "docker.socket_mount": docker_check(_sock),
    "docker.sensitive_mounts": docker_check(_sensitive),
    "docker.host_namespaces": docker_check(lambda c: c.pid_mode != "host" and c.ipc_mode != "host"),
    "docker.host_network": docker_check(lambda c: c.network_mode != "host"),
    "docker.capabilities": docker_check(lambda c: not (set(c.cap_add) & DANGEROUS_CAPS)),
    "docker.unconfined": docker_check(lambda c: c.privileged or not any(
        o.replace(":", "=") in ("apparmor=unconfined", "seccomp=unconfined") for o in c.security_opt)),
    "docker.memory": docker_check(lambda c: c.memory_limit > 0, needs_new=True),
    "docker.pids": docker_check(lambda c: c.pids_limit > 0, needs_new=True),
    "docker.cpu": docker_check(lambda c: c.cpu_limited, needs_new=True),
    "docker.non_root": docker_check(_user_ok),
    "docker.readonly_rootfs": docker_check(lambda c: c.readonly_rootfs),
    "docker.healthcheck": docker_check(lambda c: c.healthcheck, needs_new=True),
})


@check("docker.ports_firewall")
def _(ctx):
    d, fw = ctx.report.docker, ctx.report.firewall
    if not d.present:
        return NA, "Docker is not installed"
    if not fw.active:
        return NA, "no host firewall (see the firewall check)"
    if d.daemon is not None and not d.daemon.iptables:
        return NA, "Docker does not manage iptables"
    bad = []
    for c in d.containers:
        if c.state not in ("running", "restarting") or c.network_mode == "host":
            continue
        ports = sorted({f"{p.proto}/{p.host_port}" for p in c.ports
                        if p.host_port and p.host_ip in ("0.0.0.0", "::", "")})  # noqa: S104
        if ports:
            bad.append(f"{c.name} ({', '.join(ports)})")
    return (FAIL, _join(bad, 5)) if bad else (PASS, "no ports published on all interfaces")


@check("docker.image_os")
def _(ctx):
    # образы бывают и без Docker: контейнеры Kubernetes на containerd (runtime=containerd)
    if not ctx.report.docker.present and not ctx.report.docker.images:
        return NA, "Docker is not installed"
    if not ctx.images_os:
        return UNKNOWN, "image operating systems not known"
    known = [(i, o, e) for i, o, e in ctx.images_os if e is not None]
    if not known:
        return UNKNOWN, "support periods unknown"
    bad = [f"{i} ({o}, EOL {e.isoformat()})" for i, o, e in known if e <= ctx.today]
    return (FAIL, _join(bad, 5)) if bad else (PASS, _join(f"{i} ({o})" for i, o, _ in known))


# проверки, общие для Linux и Windows
COMMON_CHECKS = ("sys.os_supported",)


def evaluate(ctx: HostContext) -> list[dict]:
    """Результаты проверок. У Windows - только win.* и общие (COMMON_CHECKS), у Linux - без win.*: проверки
    другой ОС неприменимы и в списке не нужны (список Linux - как до поддержки Windows)."""
    out = []
    windows = is_windows(ctx.report)
    for cid, fn in EVALUATORS.items():
        if cid.startswith("k8s."):
            continue
        if cid.startswith("win.") != windows and cid not in COMMON_CHECKS:
            continue
        try:
            status, evidence = fn(ctx)
        except Exception as exc:  # noqa: BLE001 - одна сломанная проверка не должна ронять остальные
            status, evidence = UNKNOWN, f"error: {type(exc).__name__}"
        out.append({"id": cid, "status": status, "evidence": str(evidence)[:300]})
    return out


# ---------------------------------------------------------------- Windows
# Значения windows.security от агента: "true" | "false" | "unknown" или число строкой (report.WindowsIn).
# "unknown" и отсутствие ключа - не находка, а «нет данных».
WIN_UPDATE_DAYS = 60
WIN_SIGNATURE_DAYS = 7


def is_windows(report) -> bool:
    return report.host.os.id.lower() == "windows" and getattr(report, "windows", None) is not None


def _sec(ctx: HostContext, key: str) -> str:
    return ctx.report.windows.security.get(key, "unknown")


def _win_build(ctx: HostContext) -> int:
    """Сборка Windows; 0 - неизвестна. Ниже 10240 - Windows 6.x (Server 2008 R2 - 2012 R2, legacy-агент)."""
    return ctx.report.windows.build


def _no_defender(ctx: HostContext) -> bool:
    """Windows Server до 2016: встроенного антивируса нет, агент шлет unknown."""
    return (0 < _win_build(ctx) < 10240 and _sec(ctx, "defender_realtime") == "unknown"
            and ctx.report.windows.installation_type in ("Server", "Server Core"))


def _flag(ctx: HostContext, key: str, good: str, ok: str, bad: str) -> Result:
    v = _sec(ctx, key)
    if v not in ("true", "false"):
        return UNKNOWN, f"{key}: not collected"
    return (PASS, ok) if v == good else (FAIL, bad)


@check("win.smb1")
def _(ctx):
    return _flag(ctx, "smb1_enabled", "false", "SMB 1.0 server protocol is off", "SMB 1.0 server protocol is on")


@check("win.rdp_nla")
def _(ctx):
    if _sec(ctx, "rdp_enabled") == "false":
        return NA, "Remote Desktop is off"
    return _flag(ctx, "rdp_nla", "true", "NLA is required", "Remote Desktop accepts connections without NLA")


@check("win.defender_realtime")
def _(ctx):
    if _no_defender(ctx):
        return NA, "no built-in Microsoft Defender before Windows Server 2016: check the installed antivirus"
    return _flag(ctx, "defender_realtime", "true", "real-time protection is on", "real-time protection is off")


@check("win.defender_signatures")
def _(ctx):
    if _sec(ctx, "defender_realtime") == "false":
        return NA, "real-time protection is off (see the Defender check)"
    if _no_defender(ctx):
        return NA, "no built-in Microsoft Defender before Windows Server 2016"
    v = _sec(ctx, "defender_signature_age_days")
    if not v.isdigit():
        return UNKNOWN, "signature age not collected"
    days = int(v)
    if days > WIN_SIGNATURE_DAYS:
        return FAIL, f"signatures are {days} days old"
    return PASS, f"signatures are {days} days old"


@check("win.firewall")
def _(ctx):
    state = {name: _sec(ctx, key) for key, name in WIN_FIREWALL_PROFILES}
    off = [n for n, v in state.items() if v == "false"]
    if off:
        return FAIL, "off for: " + ", ".join(off)
    if any(v != "true" for v in state.values()):
        return UNKNOWN, "profiles not collected: " + ", ".join(n for n, v in state.items() if v != "true")
    return PASS, "on for Domain, Private, Public"


@check("win.tls_legacy")
def _(ctx):
    vals = {"TLS 1.0": _sec(ctx, "tls10_server"), "TLS 1.1": _sec(ctx, "tls11_server")}
    on = [k for k, v in vals.items() if v == "true"]
    if on:
        return FAIL, " and ".join(on) + " enabled for the server side"
    if any(v != "false" for v in vals.values()):
        return UNKNOWN, "SCHANNEL settings not collected"
    return PASS, "TLS 1.0 and TLS 1.1 are disabled"


@check("win.llmnr")
def _(ctx):
    return _flag(ctx, "llmnr_disabled", "true", "LLMNR is off", "LLMNR is on")


WINRM_PORTS = {5985, 5986}


@check("win.winrm")
def _(ctx):
    v = _sec(ctx, "winrm_listener")
    if v not in ("true", "false"):
        return UNKNOWN, "WinRM listener not collected"
    if v == "false":
        return PASS, "no WinRM listener"
    open_ports = sorted({lst.port for lst in ctx.report.listening
                         if lst.port in WINRM_PORTS and lst.address in ("0.0.0.0", "::", "*")})  # noqa: S104
    if open_ports:
        return FAIL, "WinRM listens on all interfaces: " + ", ".join(f"tcp/{p}" for p in open_ports)
    return PASS, "WinRM listener is on, but not on all interfaces"


@check("win.uac")
def _(ctx):
    return _flag(ctx, "uac_enabled", "true", "UAC is on", "UAC is off")


@check("win.lsa_ppl")
def _(ctx):
    if 0 < _win_build(ctx) < 9600:
        return NA, "LSA protection (RunAsPPL) is available from Windows Server 2012 R2"
    return _flag(ctx, "lsa_ppl", "true", "LSA runs as a protected process", "LSA protection (RunAsPPL) is off")


@check("win.credential_guard")
def _(ctx):
    if 0 < _win_build(ctx) < 10240:
        return NA, "Credential Guard is available from Windows Server 2016"
    return _flag(ctx, "credential_guard", "true", "Credential Guard is running", "Credential Guard is not running")


@check("win.auto_update")
def _(ctx):
    return _flag(ctx, "auto_update", "true", "automatic updates are on", "automatic updates are off")


def _win_day(value: str) -> date | None:
    try:
        return date.fromisoformat((value or "").strip()[:10])
    except ValueError:
        return None


@check("win.last_update")
def _(ctx):
    w = ctx.report.windows
    day = _win_day(w.last_update_at)
    if day is None:
        # нет даты последней установки - по самому свежему KB из списка
        days = [d for d in (_win_day(h.installed_on) for h in w.hotfixes) if d is not None]
        day = max(days) if days else None
    if day is None:
        return UNKNOWN, "date of the last update not collected"
    age = (ctx.today - day).days
    ev = f"last update {day.isoformat()} ({max(age, 0)} days ago), build {ctx.report.host.kernel.release or '?'}"
    return (FAIL, ev) if age > WIN_UPDATE_DAYS else (PASS, ev)


@check("win.reboot")
def _(ctx):
    # reboot_pending: агент не смог прочитать разделы RebootRequired/RebootPending - «не собрано»,
    # а не «перезагрузка не нужна». Старые агенты ключ не шлют - решает только host.reboot_required
    flag = ctx.report.windows.security.get("reboot_pending")
    if ctx.report.host.reboot_required or flag == "true":
        return FAIL, "Windows reports a pending reboot"
    if flag == "unknown":
        return UNKNOWN, "pending reboot flag not collected (registry keys unreadable)"
    return PASS, f"running build {ctx.report.host.kernel.release or '?'}"
