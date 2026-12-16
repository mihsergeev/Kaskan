"""Демо-база для скриншотов README. Запускается внутри контейнера backend демо-панели
(docs/compose.shots.yml), вызывает его docs/make-shots.py:

    python /demo/demo-seed.py serve         # вместо uvicorn app.main:app
    python /demo/demo-seed.py seed en|ru    # наполнить базу (язык подписей, которые вводит человек)

Все данные вымышлены: адреса из диапазонов документации (RFC 5737, RFC 3849), домены example.com,
example.org и *.example.invalid, ни одного настоящего сервера. CVE, продукты и версии пакетов -
публичные сведения, номера сборок с исправлением - для иллюстрации.

Данные идут через те же входы, что у настоящих сервисов: отчеты агента - через /api/collector/*,
результаты сканов - через /internal/jobs/* с токеном сканера, сопоставление пакетов - проход matcher
(app.match.service.tick) с базой OSV из нескольких бюллетеней; внешние движки (Grype, Trivy) отвечают
по той же таблице. История за полтора месяца - несколько «раундов» сбора и сканов со сдвигом времени.

Подмены относятся только к демо и включаются в обоих режимах (patch_backend):
- адреса документации Python считает не глобальными, панель - внутренними; здесь они публичные,
  иначе «Что видно из интернета» показывал бы серверы как внутренние;
- имена example.* резолвятся по таблице DNS ниже, наружу бэкенд демо-панели не ходит;
- подписанной сборки агента в демо-образе нет: панель считает ее доступной (v1.0.0), иначе карточки
  серверов показывали бы «коллектор недоступен». Скачать агента с демо-панели нельзя.
"""

import asyncio
import base64
import gzip
import hashlib
import ipaddress
import json
import os
import sys
from datetime import UTC, datetime, timedelta

# Публичные демо-адреса. 192.0.2.0/24 остается внутренней сетью (офис и стенд), как и в настоящей панели
# адреса документации: для активных проверок ей нужен флаг «моя внутренняя сеть».
DOC_NETS = [ipaddress.ip_network(n) for n in ("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
PANEL = "https://kaskan.example.com"
DNS = {
    "shop.example.com": ["203.0.113.10", "2001:db8:10::10"],
    "www.shop.example.com": ["203.0.113.10"],
    "api.shop.example.com": ["203.0.113.11"],
    "www.example.org": ["203.0.113.30"],
    "example.org": ["203.0.113.30"],
    "status.example.org": ["203.0.113.31"],
    "mail.example.com": ["203.0.113.25"],
    "hooks.example.com": ["203.0.113.80"],
    "smtp.example.com": ["203.0.113.25"],
    "kaskan.example.com": ["203.0.113.5"],
}


def _is_doc(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == n.version and ip in n for n in DOC_NETS)


def patch_backend() -> None:
    """Подмены демо-панели (см. docstring модуля). Вызывать после импорта app.main."""
    import app.main  # noqa: F401  - все модули панели загружены, их ссылки ниже подменяются
    from app import scope, verify
    from app.collector import dist

    orig_load = dist.load

    def load(*args, **kw):
        d = orig_load(*args, **kw)
        return d if d.ok else dist.Dist(ok=True, version="1.0.0", released="2026-11-20", min_version="1.0.0")

    dist.load = load

    orig_class = scope.ip_class

    def ip_class(ip):
        return "public" if _is_doc(ip) else orig_class(ip)

    async def resolve(host):
        try:
            return [ipaddress.ip_address(host)]
        except ValueError:
            return [ipaddress.ip_address(x) for x in DNS.get(host.lower().rstrip("."), [])]

    async def lookup(host):
        return verify.Lookup(addresses=await resolve(host))

    orig_resolve, orig_lookup = verify.resolve, verify.lookup
    for mod in list(sys.modules.values()):
        if not getattr(mod, "__name__", "").startswith("app"):
            continue
        for name, old, new in (("ip_class", orig_class, ip_class), ("resolve", orig_resolve, resolve),
                               ("lookup", orig_lookup, lookup), ("load", orig_load, load)):
            if getattr(mod, name, None) is old:
                setattr(mod, name, new)


def serve() -> None:
    patch_backend()
    import uvicorn

    from app.main import app

    uvicorn.run(app, host="0.0.0.0", port=8000, access_log=False, proxy_headers=False)  # noqa: S104


# ====================================================================== данные
LANG = "en"


def T(en: str, ru: str) -> str:  # noqa: N802
    return ru if LANG == "ru" else en


NOW = datetime.now(UTC)


def iso(days_ago: float = 0) -> str:
    return (NOW - timedelta(days=days_ago)).isoformat()


# Пакеты Ubuntu 24.04 (noble) и Debian 12: имя, версия, исходный пакет (если другой). Версии - как на
# сервере, не обновлявшемся пару месяцев; уязвимые - в VULNS ниже.
NOBLE = [
    ("adduser", "3.137ubuntu1"), ("apparmor", "4.0.1really4.0.1-0ubuntu0.24.04.3"), ("apt", "2.8.3"),
    ("base-files", "13ubuntu10.1"), ("bash", "5.2.21-2ubuntu4"), ("bsdutils", "1:2.39.3-9ubuntu6.1", "util-linux"),
    ("ca-certificates", "20240203"), ("coreutils", "9.4-3ubuntu6"), ("cron", "3.0pl1-184ubuntu2"),
    ("curl", "8.5.0-2ubuntu10.4"), ("dbus", "1.14.10-4ubuntu4.1"), ("dpkg", "1.22.6ubuntu6.1"),
    ("e2fsprogs", "1.47.0-2.4~exp1ubuntu4.1"), ("gnupg", "2.4.4-2ubuntu17"), ("grep", "3.11-4build1"),
    ("gzip", "1.12-1ubuntu3"), ("iproute2", "6.1.0-1ubuntu6"), ("iptables", "1.8.10-3ubuntu2"),
    ("less", "590-2ubuntu2.1"), ("libc6", "2.39-0ubuntu8.3", "glibc"), ("libc-bin", "2.39-0ubuntu8.3", "glibc"),
    ("libcurl4t64", "8.5.0-2ubuntu10.4", "curl"), ("libexpat1", "2.6.1-2ubuntu0.1", "expat"),
    ("libgnutls30t64", "3.8.3-1.1ubuntu3.2", "gnutls28"), ("libpam0g", "1.5.3-5ubuntu5.1", "pam"),
    ("libpam-modules", "1.5.3-5ubuntu5.1", "pam"), ("libssl3t64", "3.0.13-0ubuntu3.4", "openssl"),
    ("libsystemd0", "255.4-1ubuntu8.4", "systemd"), ("libxml2", "2.9.14+dfsg-1.3ubuntu3"),
    ("libzstd1", "1.5.5+dfsg2-2build1.1", "libzstd"), ("login", "1:4.13+dfsg1-4ubuntu3.2", "shadow"),
    ("logrotate", "3.21.0-2build1"), ("lsb-release", "12.0-2"), ("mount", "2.39.3-9ubuntu6.1", "util-linux"),
    ("netplan.io", "1.0.1-1ubuntu2~24.04.1"), ("openssh-client", "1:9.6p1-3ubuntu13", "openssh"),
    ("openssh-server", "1:9.6p1-3ubuntu13", "openssh"), ("openssh-sftp-server", "1:9.6p1-3ubuntu13", "openssh"),
    ("openssl", "3.0.13-0ubuntu3.4"), ("passwd", "1:4.13+dfsg1-4ubuntu3.2", "shadow"), ("perl", "5.38.2-3.2build2"),
    ("procps", "2:4.0.4-4ubuntu3.2"), ("python3", "3.12.3-0ubuntu2"), ("python3.12", "3.12.3-1ubuntu0.1"),
    ("python3-requests", "2.31.0+dfsg-1ubuntu1", "requests"), ("rsyslog", "8.2312.0-3ubuntu9"),
    ("sed", "4.9-2build1"), ("sudo", "1.9.15p5-3ubuntu5"), ("systemd", "255.4-1ubuntu8.4"),
    ("systemd-timesyncd", "255.4-1ubuntu8.4", "systemd"), ("tar", "1.35+dfsg-3build1"), ("tzdata", "2024a-3ubuntu1.1"),
    ("ufw", "0.36.2-6"), ("unattended-upgrades", "2.9.1+nmu4ubuntu1"), ("util-linux", "2.39.3-9ubuntu6.1"),
    ("vim", "2:9.1.0016-1ubuntu7.2"), ("wget", "1.21.4-1ubuntu4.1"), ("xz-utils", "5.6.1+really5.4.5-1"),
    ("zlib1g", "1:1.3.dfsg-3.1ubuntu2", "zlib"),
]
NOBLE_WEB = [
    ("nginx", "1.24.0-2ubuntu7.1"), ("nginx-common", "1.24.0-2ubuntu7.1", "nginx"),
    ("php8.3-fpm", "8.3.6-0ubuntu0.24.04.2", "php8.3"), ("php8.3-cli", "8.3.6-0ubuntu0.24.04.2", "php8.3"),
    ("php8.3-mysql", "8.3.6-0ubuntu0.24.04.2", "php8.3"), ("certbot", "2.9.0-1"),
]
NOBLE_DOCKER = [("docker-ce", "5:27.3.1-1~ubuntu.24.04~noble"), ("containerd.io", "1.7.22-1"),
                ("docker-compose-plugin", "2.29.7-1~ubuntu.24.04~noble")]
NOBLE_VPN = [("wireguard-tools", "1.0.20210914-1ubuntu4"), ("fail2ban", "1.0.2-3ubuntu0.1")]
BOOKWORM = [
    ("adduser", "3.134"), ("apt", "2.6.1"), ("base-files", "12.4+deb12u7"), ("bash", "5.2.15-2+b7"),
    ("ca-certificates", "20230311"), ("coreutils", "9.1-1"), ("cron", "3.0pl1-162"), ("curl", "7.88.1-10+deb12u7"),
    ("dpkg", "1.21.22"), ("gnupg", "2.2.40-1.1"), ("libc6", "2.36-9+deb12u8", "glibc"),
    ("libpq5", "15.8-0+deb12u1", "postgresql-15"), ("libssl3", "3.0.11-1~deb12u2", "openssl"),
    ("libsystemd0", "252.30-1~deb12u2", "systemd"), ("login", "1:4.13+dfsg1-1+b1", "shadow"),
    ("openssh-client", "1:9.2p1-2+deb12u3", "openssh"), ("openssh-server", "1:9.2p1-2+deb12u3", "openssh"),
    ("openssl", "3.0.11-1~deb12u2"), ("postgresql-15", "15.8-0+deb12u1"),
    ("postgresql-client-15", "15.8-0+deb12u1", "postgresql-15"), ("postgresql-common", "248"),
    ("procps", "2:4.0.2-3"), ("redis-server", "5:7.0.15-1~deb12u1", "redis"), ("rsyslog", "8.2302.0-1"),
    ("sudo", "1.9.13p3-1+deb12u1"), ("systemd", "252.30-1~deb12u2"), ("tar", "1.34+dfsg-1.2+deb12u1"),
    ("tzdata", "2024a-0+deb12u1"), ("vim", "2:9.0.1378-2"), ("zlib1g", "1:1.2.13.dfsg-1", "zlib"),
]
JAMMY = [
    ("apt", "2.4.12"), ("bash", "5.1-6ubuntu1.1"), ("curl", "7.81.0-1ubuntu1.16"),
    ("libc6", "2.35-0ubuntu3.6", "glibc"), ("libssl3", "3.0.2-0ubuntu1.15", "openssl"),
    ("openssh-server", "1:8.9p1-3ubuntu0.7", "openssh"), ("openssh-client", "1:8.9p1-3ubuntu0.7", "openssh"),
    ("openssl", "3.0.2-0ubuntu1.15"), ("sudo", "1.9.9-1ubuntu2.4"), ("systemd", "249.11-0ubuntu3.12"),
    ("nginx", "1.18.0-6ubuntu14.4"), ("python3", "3.10.6-1~22.04"), ("tzdata", "2024a-0ubuntu0.22.04"),
]

# Уязвимости: CVE (публичные сведения) и где они на демо-серверах. eco - экосистема OSV, pkg - имя в
# бюллетене (у пакетов ОС - исходный пакет), fixed - версия с исправлением.
VULNS = [
    dict(id="CVE-2024-6387", eco="Ubuntu:24.04:LTS", pkg="openssh", fixed="1:9.6p1-3ubuntu13.3", cvss=8.1,
         sev="high", epss=0.51, published="2024-07-01", cwes=["CWE-364"],
         title="regreSSHion: signal handler race condition in OpenSSH sshd",
         desc="A signal handler race condition in sshd allows an unauthenticated remote attacker to execute "
              "arbitrary code as root on glibc-based Linux systems."),
    dict(id="CVE-2025-32463", eco="Ubuntu:24.04:LTS", pkg="sudo", fixed="1.9.15p5-3ubuntu5.24.04.1", cvss=9.3,
         sev="critical", epss=0.27, kev=True, kev_added="2025-09-29", published="2025-06-30", cwes=["CWE-829"],
         title="sudo --chroot allows local privilege escalation",
         desc="Sudo before 1.9.17p1 lets local users obtain root access because /etc/nsswitch.conf from a "
              "user-controlled directory is used with the --chroot option."),
    dict(id="CVE-2025-32462", eco="Ubuntu:24.04:LTS", pkg="sudo", fixed="1.9.15p5-3ubuntu5.24.04.1", cvss=8.8,
         sev="high", epss=0.02, published="2025-06-30", cwes=["CWE-863"],
         title="sudo host option is honored when listing privileges",
         desc="Sudo before 1.9.17p1, when used with a sudoers file that specifies a host that is neither the "
              "current host nor ALL, allows listed users to execute commands on unintended machines."),
    dict(id="CVE-2024-6119", eco="Ubuntu:24.04:LTS", pkg="openssl", fixed="3.0.13-0ubuntu3.5", cvss=7.5,
         sev="high", epss=0.01, published="2024-09-03", cwes=["CWE-843"],
         title="OpenSSL: possible denial of service in X.509 name checks",
         desc="Applications performing certificate name checks may attempt to read an invalid memory "
              "address, resulting in abnormal termination."),
    dict(id="CVE-2024-8096", eco="Ubuntu:24.04:LTS", pkg="curl", fixed="8.5.0-2ubuntu10.5", cvss=6.5,
         sev="medium", epss=0.004, published="2024-09-11", cwes=["CWE-295"],
         title="curl: OCSP stapling bypass with GnuTLS",
         desc="When curl is told to use the Certificate Status Request TLS extension with GnuTLS, it can fail to "
              "detect some OCSP problems and wrongly consider the response as fine."),
    dict(id="CVE-2024-45490", eco="Ubuntu:24.04:LTS", pkg="expat", fixed="2.6.1-2ubuntu0.2", cvss=9.8,
         sev="critical", epss=0.03, published="2024-08-30", cwes=["CWE-611"],
         title="libexpat: negative length for XML_ParseBuffer",
         desc="An issue was discovered in libexpat before 2.6.3. xmlparse.c does not reject a negative length "
              "for XML_ParseBuffer."),
    dict(id="CVE-2024-8932", eco="Ubuntu:24.04:LTS", pkg="php8.3", fixed="8.3.6-0ubuntu0.24.04.3", cvss=9.8,
         sev="critical", epss=0.03, published="2024-11-22", cwes=["CWE-190"],
         title="PHP: out-of-bounds access in ldap_escape on 32-bit systems",
         desc="An uncontrolled long string passed to ldap_escape() can cause an integer overflow and an "
              "out-of-bounds write."),
    dict(id="CVE-2024-24790", eco="Go", pkg="stdlib", fixed="1.22.4", cvss=9.8, sev="critical", epss=0.01,
         published="2024-06-05", cwes=["CWE-180"], title="Go net/netip: unexpected behavior from Is methods for "
         "IPv4-mapped IPv6 addresses",
         desc="The various Is methods (IsPrivate, IsLoopback, etc) did not work as expected for IPv4-mapped "
              "IPv6 addresses."),
    dict(id="CVE-2024-45337", eco="Go", pkg="golang.org/x/crypto", fixed="0.31.0", cvss=9.1, sev="critical",
         epss=0.6, published="2024-12-12", cwes=["CWE-863"],
         title="golang.org/x/crypto/ssh: misuse of PublicKeyCallback may cause authorization bypass",
         desc="Applications and libraries which misuse ServerConfig.PublicKeyCallback may be susceptible to an "
              "authorization bypass."),
    dict(id="CVE-2023-45288", eco="Go", pkg="golang.org/x/net", fixed="0.23.0", cvss=7.5, sev="high", epss=0.07,
         published="2024-04-04", cwes=["CWE-400"], title="HTTP/2 CONTINUATION flood in net/http",
         desc="An attacker may cause an HTTP/2 endpoint to read arbitrary amounts of header data by sending an "
              "excessive number of CONTINUATION frames."),
    dict(id="CVE-2021-44228", eco="Maven", pkg="org.apache.logging.log4j:log4j-core", fixed="2.15.0", cvss=10.0,
         sev="critical", epss=0.94, kev=True, kev_added="2021-12-10", published="2021-12-10",
         cwes=["CWE-502", "CWE-917"], title="Log4Shell: remote code execution via JNDI lookups in Log4j 2",
         desc="Apache Log4j2 JNDI features used in configuration, log messages, and parameters do not protect "
              "against attacker controlled LDAP and other JNDI related endpoints.",
         exploits=[{"source": "exploitdb", "id": "50592"}, {"source": "metasploit",
                                                            "id": "exploit/multi/http/log4shell_header_injection"}]),
    dict(id="CVE-2021-45046", eco="Maven", pkg="org.apache.logging.log4j:log4j-core", fixed="2.16.0", cvss=9.0,
         sev="critical", epss=0.94, kev=True, kev_added="2023-05-01", published="2021-12-14", cwes=["CWE-917"],
         title="Log4j 2: incomplete fix for CVE-2021-44228 in certain non-default configurations",
         desc="The fix to address CVE-2021-44228 in Apache Log4j 2.15.0 was incomplete in certain non-default "
              "configurations."),
    dict(id="CVE-2024-35195", eco="PyPI", pkg="requests", fixed="2.32.0", cvss=5.6, sev="medium", epss=0.002,
         published="2024-05-20", cwes=["CWE-670"],
         title="Requests: verify=False persists for the rest of the session",
         desc="When making requests through a Requests Session, if the first request is made with verify=False "
              "then all subsequent requests to the same host will continue to ignore cert verification."),
    dict(id="CVE-2024-6345", eco="PyPI", pkg="setuptools", fixed="70.0.0", cvss=8.8, sev="high", epss=0.003,
         published="2024-07-15", cwes=["CWE-94"], title="setuptools: remote code execution via package_index",
         desc="A vulnerability in the package_index module of setuptools allows remote code execution via its "
              "download functions."),
    dict(id="CVE-2025-1094", eco="Debian:12", pkg="postgresql-15", fixed="15.11-0+deb12u1", cvss=8.1,
         sev="high", epss=0.83, kev=True, kev_added="2025-04-07", published="2025-02-13", cwes=["CWE-149"],
         title="PostgreSQL libpq: SQL injection via improper quoting",
         desc="Improper neutralization of quoting syntax in PostgreSQL libpq functions allows a database input "
              "provider to achieve SQL injection in certain usage patterns."),
    dict(id="CVE-2024-10979", eco="Debian:12", pkg="postgresql-15", fixed="15.10-0+deb12u1", cvss=8.8,
         sev="high", epss=0.01, published="2024-11-14", cwes=["CWE-15"],
         title="PostgreSQL PL/Perl environment variable changes execute arbitrary code",
         desc="Incorrect control of environment variables in PostgreSQL PL/Perl allows an unprivileged "
              "database user to change sensitive process environment variables."),
    dict(id="CVE-2024-5535", eco="Debian:12", pkg="openssl", fixed="3.0.15-1~deb12u1", cvss=9.1, sev="critical",
         epss=0.02, published="2024-06-27", cwes=["CWE-200"],
         title="OpenSSL: SSL_select_next_proto buffer overread",
         desc="Calling SSL_select_next_proto with an empty supported client protocols buffer may cause a crash "
              "or memory contents to be sent to the peer."),
    dict(id="CVE-2025-21490", eco="Debian:12", pkg="redis", fixed="5:7.0.15-1~deb12u3", cvss=7.0,
         sev="high", epss=0.01, published="2025-01-06", cwes=["CWE-20"],
         title="Redis: Lua library commands may lead to denial of service",
         desc="An authenticated user may use a specially crafted Lua script to manipulate the garbage "
              "collector and potentially lead to remote code execution."),
    dict(id="CVE-2024-2961", eco="Ubuntu:22.04:LTS", pkg="glibc", fixed="2.35-0ubuntu3.7", cvss=8.8,
         sev="high", epss=0.92, published="2024-04-17", cwes=["CWE-787"],
         title="glibc: out-of-bounds write in iconv ISO-2022-CN-EXT",
         desc="The iconv() function in the GNU C Library may overflow the output buffer passed to it by up to 4 "
              "bytes when converting strings to the ISO-2022-CN-EXT character set."),
    dict(id="CVE-2024-6387", eco="Ubuntu:22.04:LTS", pkg="openssh", fixed="1:8.9p1-3ubuntu0.10", cvss=8.1,
         sev="high", epss=0.51, published="2024-07-01", cwes=["CWE-364"], title="", desc=""),
]
# Windows Server 2022: исправления Microsoft (MSRC) по номеру сборки
MSRC = [
    dict(cve="CVE-2024-38063", kb="KB5041160", build="10.0.20348.2655", cvss=9.8, sev="critical",
         impact="Remote Code Execution", title="Windows TCP/IP Remote Code Execution Vulnerability",
         doc="2024-Aug", published="2024-08-13"),
    dict(cve="CVE-2024-38077", kb="KB5041160", build="10.0.20348.2655", cvss=9.8, sev="critical",
         impact="Remote Code Execution", title="Windows Remote Desktop Licensing Service Remote Code Execution "
         "Vulnerability", doc="2024-Aug", published="2024-07-09"),
    dict(cve="CVE-2024-43491", kb="KB5043050", build="10.0.20348.2700", cvss=9.8, sev="critical",
         impact="Remote Code Execution", title="Microsoft Windows Update Remote Code Execution Vulnerability",
         doc="2024-Sep", published="2024-09-10"),
    dict(cve="CVE-2024-38193", kb="KB5041160", build="10.0.20348.2655", cvss=7.8, sev="high",
         impact="Elevation of Privilege", title="Windows Ancillary Function Driver for WinSock Elevation of "
         "Privilege Vulnerability", doc="2024-Aug", published="2024-08-13", kev=True, kev_added="2024-08-13"),
]


def pkgs(rows, bump: dict | None = None) -> list[dict]:
    out = []
    for row in rows:
        name, version = row[0], row[1]
        source = row[2] if len(row) > 2 else name
        version = (bump or {}).get(name, version)
        out.append({"name": name, "version": version, "arch": "amd64", "type": "deb", "source": source,
                    "source_version": version})
    return out


def comp(kind: str, name: str, version: str, path: str, purl: str) -> dict:
    return {"type": "library", "name": name, "version": version, "purl": purl,
            "properties": [{"name": "syft:package:type", "value": kind},
                           {"name": "syft:location:0:path", "value": path}]}


def sbom(components: list[dict]) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}


def users(extra_sudo: bool = False, keys: int = 2) -> dict:
    sudo = [{"file": "/etc/sudoers.d/90-deploy", "rule": "deploy ALL=(ALL) NOPASSWD: ALL"}] if extra_sudo else []
    return {
        "accounts": [{"name": "root", "uid": 0, "shell": "/bin/bash", "login": True, "password": "locked"},
                     {"name": "ops", "uid": 1000, "shell": "/bin/bash", "login": True, "password": "locked"},
                     {"name": "deploy", "uid": 1001, "shell": "/bin/bash", "login": True, "password": "locked"}],
        "uid0": ["root"], "empty_password": [], "sudo_nopasswd": sudo,
        "privileged_groups": {"sudo": ["ops"], "docker": ["deploy"]} if extra_sudo else {"sudo": ["ops"]},
        "authorized_keys": [{"user": "ops", "file": "/home/ops/.ssh/authorized_keys", "type": "ssh-ed25519",
                             "fingerprint": "SHA256:" + base64.b64encode(hashlib.sha256(f"k{i}".encode()).digest())
                             .decode().rstrip("="), "comment": f"ops{i}@example.com", "options": []}
                            for i in range(keys)],
    }


def ssh_cfg(root: str = "prohibit-password", password_auth: str = "no") -> dict:  # noqa: S107 - sshd_config
    return {"present": True, "version": "OpenSSH_9.6p1",
            "config": {"permitrootlogin": root, "passwordauthentication": password_auth, "port": "22",
                       "x11forwarding": "no", "maxauthtries": "4", "pubkeyauthentication": "yes"}}


def fw_ufw(ports: list[tuple[int, str, list[str]]]) -> dict:
    return {"active": True, "backend": "nftables", "input_policy": "drop", "rules": 12, "ufw": "active",
            "ports": [{"proto": "tcp", "port": p, "address": "0.0.0.0", "access": a, "allow": allow, "via": "ufw"}  # noqa: S104
                      for p, a, allow in ports]}


def hardening_ok(good: bool) -> dict:
    files = [{"path": "/etc/shadow", "exists": True, "mode": "640" if good else "644", "uid": 0, "gid": 42,
              "group": "shadow"},
             {"path": "/etc/ssh/sshd_config", "exists": True, "mode": "600" if good else "644", "uid": 0, "gid": 0}]
    return {"files": files, "login_defs": {"PASS_MAX_DAYS": "365" if good else "99999", "UMASK": "027"},
            "pam_pwquality": good, "pam_faillock": good, "disabled_modules": ["cramfs", "udf"] if good else [],
            "audit_rules": 42 if good else 0, "core_hard_zero": good, "sudo_use_pty": True, "sudo_logfile": good,
            "tmout": 900 if good else 0}


def linux_report(r: int, *, hostname: str, os_: dict, kernel: str, packages: list[dict], listening: list,
                 services: list[str], firewall: dict, addresses: list[str], good: bool = True,
                 reboot: bool = False, docker: dict | None = None, components: list[dict] | None = None,
                 ssh: dict | None = None, extra_sudo: bool = False, auto_updates: str = "on",
                 days_ago: float = 0) -> dict:
    # SBOM агента (syft): пакеты ОС с исходным пакетом и выпуском в purl, затем библиотеки приложений
    distro = f"{os_['id']}-{os_['version_id']}"
    debs = [comp("deb", p["name"], p["version"], "/var/lib/dpkg/status",
                 f"pkg:deb/{os_['id']}/{p['name']}@{p['version']}?arch=amd64&upstream={p['source']}&distro={distro}")
            for p in packages]
    components = debs + (components or [])
    return {
        "schema": 1, "agent": {"version": "1.0.0", "mode": "agent", "euid": 0},
        "collected_at": iso(days_ago), "duration_ms": 2400 + 37 * r,
        "host": {
            "hostname": hostname, "machine_id": hashlib.md5(hostname.encode()).hexdigest(),  # noqa: S324
            "os": os_, "kernel": {"release": kernel, "installed": [kernel]}, "arch": "amd64",
            "uptime_s": 86400 * (12 + r), "virtualization": "kvm",
            "cpu": {"model": "AMD EPYC 9454P 48-Core Processor", "cores": 4},
            "cpu_vulnerabilities": {"meltdown": "Not affected", "spectre_v2": "Mitigation: Retpolines"},
            "reboot_required": reboot, "reboot_packages": ["linux-image-6.8.0-49-generic"] if reboot else [],
            "apparmor": "enabled", "sysctl": {"kernel.randomize_va_space": "2", "net.ipv4.ip_forward": "0",
                                              "net.ipv4.tcp_syncookies": "1",
                                              "kernel.kptr_restrict": "1" if good else "0"},
            "memory_total_mb": 8192, "timezone": "UTC", "auto_updates": auto_updates,
            "package_managers": ["dpkg"], "addresses": addresses,
        },
        "packages": packages, "listening": listening, "services": services,
        "ssh": ssh or ssh_cfg(), "users": users(extra_sudo), "firewall": firewall,
        "docker": docker or {"present": False}, "hardening": hardening_ok(good),
        "sbom_stats": {"format": "CycloneDX", "components": len(components), "duration_ms": 4100},
        "errors": [], "sbom": sbom(components),
    }


def lst(port: int, process: str, address: str = "0.0.0.0", proto: str = "tcp", user: str = "root") -> dict:  # noqa: S104
    return {"proto": proto, "address": address, "port": port, "pid": 1000 + port % 900, "process": process,
            "user": user}


UBUNTU_24 = {"id": "ubuntu", "id_like": "debian", "version_id": "24.04", "version_codename": "noble",
             "name": "Ubuntu", "pretty_name": "Ubuntu 24.04.1 LTS"}
UBUNTU_22 = {"id": "ubuntu", "id_like": "debian", "version_id": "22.04", "version_codename": "jammy",
             "name": "Ubuntu", "pretty_name": "Ubuntu 22.04.5 LTS"}
DEBIAN_12 = {"id": "debian", "version_id": "12", "version_codename": "bookworm", "name": "Debian GNU/Linux",
             "pretty_name": "Debian GNU/Linux 12 (bookworm)"}


# ---------------------------------------------------------------- отчеты агентов по раундам
# Раунд 0 - полтора месяца назад, 3 - сейчас. Между раундами часть пакетов обновляют, порты закрывают.
def web01(r: int) -> dict:
    bump = {}
    if r >= 1:
        bump.update({n: "1:9.6p1-3ubuntu13.3" for n in ("openssh-client", "openssh-server", "openssh-sftp-server")})
    if r >= 2:
        bump.update({"libexpat1": "2.6.1-2ubuntu0.2"})
    comps = [comp("go-module", "golang.org/x/net", "v0.21.0", "/usr/local/bin/node_exporter",
                  "pkg:golang/golang.org/x/net@v0.21.0"),
             comp("go-module", "stdlib", "go1.22.1", "/usr/local/bin/node_exporter", "pkg:golang/stdlib@go1.22.1"),
             comp("python", "requests", "2.31.0", "/usr/lib/python3/dist-packages/requests",
                  "pkg:pypi/requests@2.31.0")]
    return linux_report(
        r, hostname="web-01", os_=UBUNTU_24, kernel="6.8.0-45-generic", packages=pkgs(NOBLE + NOBLE_WEB, bump),
        listening=[lst(22, "sshd"), lst(80, "nginx"), lst(443, "nginx"), lst(9000, "php-fpm8.3", "127.0.0.1"),
                   lst(9100, "node_exporter", user="prometheus")],
        services=["ssh.service", "nginx.service", "php8.3-fpm.service", "node_exporter.service", "cron.service"],
        firewall=fw_ufw([(22, "allowlist", ["198.51.100.0/24"]), (80, "open", []), (443, "open", []),
                         (9100, "allowlist", ["198.51.100.7"])]),
        addresses=["203.0.113.10", "2001:db8:10::10"], components=comps, reboot=r == 3)


def api01(r: int) -> dict:
    log4j = "2.14.1" if r < 2 else "2.17.1"
    comps = [comp("go-module", "golang.org/x/crypto", "v0.28.0", "/usr/local/bin/api-gateway",
                  "pkg:golang/golang.org/x/crypto@v0.28.0"),
             comp("go-module", "stdlib", "go1.22.1", "/usr/local/bin/api-gateway", "pkg:golang/stdlib@go1.22.1")]
    img_sbom = sbom([
        comp("java-archive", "log4j-core", log4j, "/app/lib/log4j-core.jar",
             f"pkg:maven/org.apache.logging.log4j/log4j-core@{log4j}"),
        comp("java-archive", "spring-core", "5.3.39", "/app/lib/spring-core.jar",
             "pkg:maven/org.springframework/spring-core@5.3.39"),
        comp("python", "setuptools", "68.1.2", "/usr/lib/python3/dist-packages/setuptools",
             "pkg:pypi/setuptools@68.1.2"),
    ])
    containers = [
        {"id": "a1b2c3d4e5f6", "name": "orders-api", "image": "registry.example.com/shop/orders-api:4.12",
         "image_id": "sha256:" + "1" * 64, "state": "running", "user": "app", "restart": "unless-stopped",
         "compose_project": "shop", "memory_limit": 1073741824, "healthcheck": True, "readonly_rootfs": True,
         "ports": [{"host_ip": "127.0.0.1", "host_port": 8080, "container_port": 8080, "proto": "tcp"}],
         "networks": [{"name": "shop_default"}], "cap_drop": ["ALL"]},
        {"id": "b2c3d4e5f6a1", "name": "redis", "image": "redis:7.2", "image_id": "sha256:" + "2" * 64,
         "state": "running", "restart": "unless-stopped", "compose_project": "shop",
         "ports": [{"host_ip": "0.0.0.0", "host_port": 6379, "container_port": 6379, "proto": "tcp"}] if r < 3  # noqa: S104
         else [], "networks": [{"name": "shop_default"}]},
        {"id": "c3d4e5f6a1b2", "name": "metrics-agent", "image": "registry.example.com/ops/metrics-agent:1.4",
         "image_id": "sha256:" + "3" * 64, "state": "running", "privileged": True, "restart": "always",
         "mounts": [{"type": "bind", "source": "/var/run/docker.sock", "destination": "/var/run/docker.sock",
                     "rw": True}], "networks": [{"name": "host"}], "network_mode": "host"},
    ]
    images = [
        {"image_id": "sha256:" + "1" * 64, "image": "registry.example.com/shop/orders-api:4.12",
         "containers": ["orders-api"], "sbom": img_sbom,
         "stats": {"format": "CycloneDX", "components": 3}},
        {"image_id": "sha256:" + "2" * 64, "image": "redis:7.2", "containers": ["redis"],
         "sbom": sbom([]), "stats": {"format": "CycloneDX", "components": 0}},
    ]
    listening = [lst(22, "sshd"), lst(443, "api-gateway"), lst(8080, "docker-proxy", "127.0.0.1")]
    if r < 3:
        listening.append(lst(6379, "docker-proxy"))
    return linux_report(
        r, hostname="api-01", os_=UBUNTU_24, kernel="6.8.0-45-generic", packages=pkgs(NOBLE + NOBLE_DOCKER),
        listening=listening, services=["ssh.service", "docker.service", "containerd.service", "api-gateway.service"],
        firewall=fw_ufw([(22, "allowlist", ["198.51.100.0/24"]), (443, "open", [])]),
        addresses=["203.0.113.11"], components=comps, extra_sudo=True, good=False,
        docker={"present": True, "version": "27.3.1",
                "daemon": {"storage_driver": "overlay2", "cgroup_version": "2", "live_restore": False,
                           "iptables": True, "log_driver": "json-file", "icc": True,
                           "security_options": ["name=apparmor", "name=seccomp,profile=builtin",
                                                "name=cgroupns"]},
                "containers": containers, "images": images})


def db01(r: int) -> dict:
    bump = {"postgresql-15": "15.10-0+deb12u1", "postgresql-client-15": "15.10-0+deb12u1",
            "libpq5": "15.10-0+deb12u1"} if r >= 2 else {}
    return linux_report(
        r, hostname="db-01", os_=DEBIAN_12, kernel="6.1.0-26-amd64", packages=pkgs(BOOKWORM, bump),
        listening=[lst(22, "sshd"), lst(5432, "postgres", user="postgres"),
                   lst(6379, "redis-server", "127.0.0.1", user="redis")],
        services=["ssh.service", "postgresql@15-main.service", "redis-server.service"],
        firewall={"active": False, "backend": "nftables", "input_policy": "accept", "rules": 0},
        addresses=["198.51.100.20"], good=False, auto_updates="off",
        ssh={**ssh_cfg("yes" if r < 1 else "prohibit-password", "yes")} | {"version": "OpenSSH_9.2p1"})


def vpn01(r: int) -> dict:
    return linux_report(
        r, hostname="vpn-01", os_=UBUNTU_24, kernel="6.8.0-49-generic",
        packages=pkgs(NOBLE + NOBLE_VPN, {n: "1:9.6p1-3ubuntu13.5" for n in
                                          ("openssh-client", "openssh-server", "openssh-sftp-server")}
                      | {"sudo": "1.9.15p5-3ubuntu5.24.04.1", "libssl3t64": "3.0.13-0ubuntu3.5",
                         "openssl": "3.0.13-0ubuntu3.5", "libexpat1": "2.6.1-2ubuntu0.2",
                         "curl": "8.5.0-2ubuntu10.5", "libcurl4t64": "8.5.0-2ubuntu10.5"}),
        listening=[lst(22, "sshd"), lst(51820, "wireguard", proto="udp")],
        services=["ssh.service", "wg-quick@wg0.service", "fail2ban.service"],
        firewall=fw_ufw([(22, "allowlist", ["198.51.100.0/24"])]), addresses=["203.0.113.20"])


def stage01(r: int) -> dict:
    return linux_report(
        r, hostname="stage-01", os_=UBUNTU_22, kernel="5.15.0-119-generic", packages=pkgs(JAMMY),
        listening=[lst(22, "sshd"), lst(80, "nginx"), lst(8080, "java", user="app")],
        services=["ssh.service", "nginx.service", "shop-staging.service"],
        firewall={"active": False, "backend": "nftables", "input_policy": "accept", "rules": 0},
        addresses=["192.0.2.40"], good=False, reboot=True, extra_sudo=True,
        ssh={**ssh_cfg("prohibit-password", "yes")} | {"version": "OpenSSH_8.9p1"})


def win01(r: int) -> dict:
    ubr = 2582  # обновления августа 2024 не стоят: задача «Установить обновления Windows» на кадре
    return {
        "schema": 1, "agent": {"version": "1.0.0", "mode": "agent", "euid": 0}, "collected_at": iso(0),
        "duration_ms": 5200,
        "host": {"hostname": "win-app-01", "machine_id": "4c9b1e0d2a7f4e3c8b6a5d4e3f2a1b0c",
                 "os": {"id": "windows", "name": "Windows Server 2022 Standard",
                        "pretty_name": "Microsoft Windows Server 2022 Standard", "version_id": "10.0.20348",
                        "version_codename": "21H2"},
                 "kernel": {"release": f"10.0.20348.{ubr}"}, "arch": "amd64", "reboot_required": False,
                 "addresses": ["198.51.100.30"]},
        "packages": [
            {"name": "Microsoft SQL Server 2019 (64-bit)", "version": "15.0.4385.2", "type": "windows-program",
             "source": "Microsoft Corporation"},
            {"name": "7-Zip 24.08 (x64)", "version": "24.08", "type": "windows-program", "source": "Igor Pavlov"},
            {"name": "Notepad++ (64-bit x64)", "version": "8.6.9", "type": "windows-program",
             "source": "Notepad++ Team"},
            {"name": "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810", "version": "14.40.33810.0",
             "type": "windows-program", "source": "Microsoft Corporation"},
            {"name": "Microsoft Edge", "version": "130.0.2849.80", "type": "windows-program",
             "source": "Microsoft Corporation"},
        ],
        "listening": [lst(3389, "svchost.exe"), lst(5985, "System"), lst(1433, "sqlservr.exe", "127.0.0.1"),
                      lst(445, "System")],
        "services": ["TermService", "WinRM", "MSSQLSERVER", "W32Time", "WinDefend"],
        "ssh": {"present": False},
        "users": {"accounts": [{"name": "Administrator", "uid": 500, "login": True, "password": "set"},
                               {"name": "svc-backup", "uid": 1001, "login": True, "password": "set"},
                               {"name": "Guest", "uid": 501, "login": False, "password": "empty"}],
                  "uid0": ["Administrator", "svc-backup"]},
        "firewall": {"active": True}, "docker": {"present": False}, "errors": [],
        "windows": {
            "edition_id": "ServerStandard", "installation_type": "Server", "display_version": "21H2",
            "build": 20348, "ubr": ubr,
            "hotfixes": [{"id": "KB5040437", "installed_on": "2024-07-10"},
                         {"id": "KB5039227", "installed_on": "2024-06-12"}],
            "last_update_at": "2024-07-10T03:00:00Z",
            "features": ["Web-Server", "NET-Framework-45-Core"],
            "security": {"smb1_enabled": "false", "rdp_enabled": "true", "rdp_nla": "false" if r < 3 else "true",
                         "defender_realtime": "true", "defender_signature_age_days": "1",
                         "firewall_domain": "true", "firewall_private": "true", "firewall_public": "true",
                         "tls10_server": "true", "tls11_server": "false", "llmnr_disabled": "false",
                         "winrm_listener": "true", "uac_enabled": "true", "lsa_ppl": "false",
                         "credential_guard": "false", "auto_update": "true", "reboot_pending": "false"},
        },
    }


HOSTS = {"web-01": web01, "api-01": api01, "db-01": db01, "vpn-01": vpn01, "stage-01": stage01,
         "win-app-01": win01}


# ---------------------------------------------------------------- результаты сканов
def f(source: str, rule: str, title: str, sev: str, loc: str, **kw) -> dict:
    return {"source": source, "rule_id": rule, "title": title, "severity": sev, "location": loc, **kw}


def http_port(port: int, scheme: str, server: str, title: str, *, tls: dict | None = None, status: int = 200) -> dict:
    http = {"title": title, "status": status, "headers": {"server": server, "content-type": "text/html"}}
    if tls:
        http["tls"] = tls
    svc_name, _, ver = server.partition("/")
    return {"port": port, "scheme": scheme, "service": scheme, "http": http,
            "svc": {"how": "header:server", "name": svc_name, "product": svc_name.lower(), "version": ver,
                    "evidence": f"server: {server}", "confidence": "high" if ver else "low", "distro": ""},
            **({"alpn": "h2"} if scheme == "https" else {})}


def le_cert(names: list[str], days_left: int = 61) -> dict:
    return {"san": names, "valid": True, "issuer": "R11", "subject": names[0], "version": "TLSv1.3",
            "not_before": iso(90 - days_left), "not_after": (NOW + timedelta(days=days_left)).isoformat(),
            "self_signed": False}


def ssh_port(version: str, distro: str = "ubuntu") -> dict:
    banner = f"SSH-2.0-OpenSSH_{version}"
    return {"port": 22, "service": "ssh", "banner": banner,
            "svc": {"how": "banner", "name": "OpenSSH", "product": "openssh", "version": version.split(" ")[0],
                    "distro": distro, "evidence": banner, "confidence": "high"}}


PORTS = [[1, 1024], 1433, 2375, 3000, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9000, 9090, 9100, 9200,
         10250, 11211, 27017]
TOOLS = {"nuclei": "3.3.7", "testssl": "3.2.0", "templates": "10.1.0"}
COVER_HOST = ["ports", "service", "http", "tls_cert", "ssh", "testssl", "nuclei", "nuclei_tech", "nuclei_panels",
              "nuclei_expose", "nuclei_network", "webcrawl", "storage", "apidocs"]


def host_result(ip: str, open_ports: list[dict], findings: list[dict], tls: dict | None = None) -> dict:
    return {"profile": "standard", "hosts": [{"ip": ip, "open_ports": open_ports}], "dns": {}, "ptr": {ip: []},
            "summary": {"hosts_up": 1, "open_ports": len(open_ports)}, "scanned_ports": PORTS, "tools": TOOLS,
            "tls": tls or {}, "coverage": COVER_HOST, "errors": [],
            "timings": {"ports": 2, "services": 7, "testssl": 61, "nuclei http": 212, "nuclei tech": 30,
                        "ssh-audit": 2},
            "findings": findings}


def scan_web01(r: int) -> dict:
    ip = "203.0.113.10"
    cert = le_cert(["shop.example.com", "www.shop.example.com"])
    ports = [ssh_port("9.6p1 Ubuntu-3ubuntu13.3" if r >= 1 else "9.6p1 Ubuntu-3ubuntu13"),
             http_port(80, "http", "nginx", "301 Moved Permanently", status=301),
             http_port(443, "https", "nginx", "Shop", tls=cert)]
    fs = [f("ssh", "ssh.algorithm_recommendations", "SSH algorithms not recommended by ssh-audit", "low", f"{ip}:22",
            evidence="kex: ecdh-sha2-nistp256, ecdh-sha2-nistp384; mac: hmac-sha1",
            remediation="Remove the listed key exchange, host key and MAC algorithms from sshd_config."),
          f("http", "http.csp_missing", "Content-Security-Policy header is missing", "low", f"https://{ip}"),
          f("testssl", "testssl.TLS1_1", "TLS: TLS1_1 - offered (deprecated)", "low", f"{ip}:443")]
    if r < 2:
        fs.append(f("nuclei", "nuclei.git-config", "Git Configuration - Detect", "medium", f"https://{ip}/.git/config",
                    evidence="[core] repositoryformatversion = 0"))
    return host_result(ip, ports, fs, {f"{ip}:443": {"grade": "B" if r < 3 else "A"}})


def scan_api01(r: int) -> dict:
    ip = "203.0.113.11"
    ports = [ssh_port("9.6p1 Ubuntu-3ubuntu13"),
             http_port(443, "https", "", "", tls=le_cert(["api.shop.example.com"], 34), status=404)]
    fs = [f("http", "http.hsts_missing", "HSTS header is missing", "low", f"https://{ip}"),
          f("tls_cert", "tls.no_tls13", "TLS 1.3 is not supported", "low", f"https://{ip}")]
    if r < 3:
        ports.append({"port": 6379, "service": "redis", "banner": "INFO server -> redis_version:7.2.6",
                      "svc": {"how": "api", "name": "Redis", "product": "redis", "version": "7.2.6",
                              "evidence": "INFO server -> redis_version:7.2.6", "confidence": "high", "distro": ""}})
        fs += [f("service", "service.redis_noauth", "Redis without authentication", "critical", f"{ip}:6379",
                 evidence="INFO server -> redis_version:7.2.6",
                 remediation="Set requirepass or ACL users, bind Redis to localhost or a private network."),
               f("ports", "exposure.public_port.6379", "Redis reachable from the internet", "medium", f"{ip}:6379",
                 remediation="Close the port with a firewall or allow it only from trusted addresses.")]
    return host_result(ip, ports, fs, {f"{ip}:443": {"grade": "B"}})


def scan_db01(r: int) -> dict:
    ip = "198.51.100.20"
    ports = [ssh_port("9.2p1 Debian-2+deb12u3", "debian"),
             {"port": 5432, "service": "postgresql", "banner": "PostgreSQL 15",
              "svc": {"how": "banner", "name": "PostgreSQL", "product": "postgresql", "version": "15",
                      "evidence": "SSL supported, auth: scram-sha-256", "confidence": "medium", "distro": ""}}]
    fs = [f("ports", "exposure.public_port.5432", "PostgreSQL reachable from the internet", "medium", f"{ip}:5432",
            remediation="Close the port with a firewall or allow it only from trusted addresses."),
          f("ssh", "ssh.algorithm_recommendations", "SSH algorithms not recommended by ssh-audit", "low", f"{ip}:22",
            evidence="key: ssh-rsa (2048 bit); mac: umac-64-etm@openssh.com")]
    return host_result(ip, ports, fs)


def scan_vpn01(r: int) -> dict:
    ip = "203.0.113.20"
    return host_result(ip, [ssh_port("9.6p1 Ubuntu-3ubuntu13.5")], [])


def scan_win01(r: int) -> dict:
    ip = "198.51.100.30"
    rdp = {"port": 3389, "service": "rdp", "banner": "",
           "rdp": {"protocol": "CredSSP" if r >= 3 else "RDP", "nla": r >= 3, "os": "Windows Server 2022",
                   "build": "10.0.20348"},
           "svc": {"how": "rdp", "name": "Microsoft Terminal Services", "product": "rdp", "version": "10.0.20348",
                   "evidence": "NTLM: product version 10.0.20348", "confidence": "high", "distro": ""}}
    fs = [f("ports", "exposure.public_port.3389", "RDP reachable from the internet", "medium", f"{ip}:3389",
            remediation="Close the port with a firewall or allow it only from trusted addresses.")]
    if r < 3:
        fs.append(f("service", "service.rdp_no_nla", "RDP without Network Level Authentication", "high",
                    f"{ip}:3389", evidence="security protocol: RDP (no CredSSP)",
                    remediation="Require Network Level Authentication for Remote Desktop connections."))
    return host_result(ip, [rdp], fs)


def scan_shop(r: int) -> dict:
    ip = "203.0.113.10"
    cert = le_cert(["shop.example.com", "www.shop.example.com"])
    fs = [f("dns", "dns.caa_missing", "CAA record is missing", "low", "shop.example.com"),
          f("http", "http.csp_missing", "Content-Security-Policy header is missing", "low", "https://shop.example.com"),
          f("http", "http.referrer_policy_missing", "Referrer-Policy header is missing", "low",
            "https://shop.example.com"),
          f("webcrawl", "web.sourcemap", "Source maps are publicly available", "medium", "https://shop.example.com",
            evidence="/assets/app.4f2a91.js.map")]
    if r < 2:
        fs += [f("nuclei", "nuclei.git-config", "Git Configuration - Detect", "medium",
                 "https://shop.example.com/.git/config", evidence="[core] repositoryformatversion = 0"),
               f("webcrawl", "web.secret.stripe-secret-key", "Stripe secret key in page code", "high",
                 "https://shop.example.com", evidence="/assets/checkout.js: sk_live_****************")]
    if r >= 3:
        fs.append(f("nuclei_expose", "web.api.swagger-api", "Public Swagger API - Detect", "low",
                    "https://shop.example.com/api/swagger.json"))
    return {"profile": "standard", "dns": {"A": [ip], "AAAA": ["2001:db8:10::10"],
                                           "MX": ["10 mail.example.com."],
                                           "NS": ["ns1.example.com.", "ns2.example.com."],
                                           "TXT": ["\"v=spf1 mx -all\""]},
            "hosts": [{"ip": ip, "open_ports": [http_port(80, "http", "nginx", "301 Moved Permanently", status=301),
                                                 http_port(443, "https", "nginx", "Shop", tls=cert)]}],
            "ptr": {ip: []}, "tls": {f"{ip}:443": {"grade": "B" if r < 3 else "A"}},
            "mail": {"mx": ["mail.example.com"], "spf": 1, "dkim": [{"selector": "default", "revoked": False}],
                     "dmarc": {"from": "_dmarc.example.com", "policy": "quarantine"}, "null_mx": False},
            "subdomains": ["api.shop.example.com", "shop.example.com", "www.shop.example.com"],
            "ct": {"certs": 14, "newest": iso(29)[:10], "issuers": {"Let's Encrypt": 14}},
            "summary": {"hosts_up": 1, "open_ports": 2}, "scanned_ports": [80, 443], "tools": TOOLS,
            "coverage": ["dns", "mail", "ct", "ports", "http", "tls_cert", "testssl", "nuclei", "nuclei_expose",
                         "webcrawl"], "errors": [],
            "timings": {"dns": 1, "ports": 1, "testssl": 58, "nuclei http": 240, "web crawl": 41},
            "findings": fs}


def scan_org(r: int) -> dict:
    ip = "203.0.113.30"
    cert = le_cert(["www.example.org", "example.org"], 77)
    return {"profile": "standard", "dns": {"A": [ip], "MX": ["0 ."], "NS": ["ns1.example.org.", "ns2.example.org."],
                                           "TXT": ["\"v=spf1 -all\""]},
            "hosts": [{"ip": ip, "open_ports": [http_port(443, "https", "", "Example", tls=cert)]}],
            "ptr": {ip: []}, "tls": {f"{ip}:443": {"grade": "A+"}},
            "mail": {"mx": [], "spf": 1, "dkim": [], "dmarc": {"from": "_dmarc.example.org", "policy": "reject"},
                     "null_mx": True},
            "subdomains": ["example.org", "status.example.org", "www.example.org"],
            "summary": {"hosts_up": 1, "open_ports": 1}, "scanned_ports": [80, 443], "tools": TOOLS,
            "coverage": ["dns", "mail", "ct", "ports", "http", "tls_cert", "testssl", "nuclei"], "errors": [],
            "timings": {"dns": 1, "ports": 1, "testssl": 49, "nuclei http": 180},
            "findings": [f("http", "http.version_disclosure.x-powered-by", "Server software version is disclosed",
                           "low", "https://www.example.org", evidence="x-powered-by: Express")] if r < 3 else []}


def scan_office(r: int) -> dict:
    hosts = [{"ip": "192.0.2.1", "open_ports": [{"port": 443, "service": "https", "banner": ""}]},
             {"ip": "192.0.2.10", "open_ports": [{"port": 22, "service": "ssh",
                                                  "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"}]},
             {"ip": "192.0.2.12", "open_ports": [{"port": 445, "service": "smb", "banner": ""},
                                                 {"port": 3389, "service": "rdp", "banner": ""}]},
             {"ip": "192.0.2.15", "open_ports": [{"port": 9100, "service": "jetdirect", "banner": ""},
                                                 {"port": 80, "service": "http", "banner": "HP-ChaiSOE/1.0"}]}]
    return {"profile": "standard", "hosts": hosts, "dns": {}, "ptr": {},
            "summary": {"hosts_up": len(hosts), "open_ports": sum(len(h["open_ports"]) for h in hosts)},
            "scanned_ports": [21, 22, 23, 80, 443, 445, 3389, 5900, 8080, 9100], "coverage": ["ports"],
            "findings": [f("ports", "exposure.public_port.3389", "RDP reachable from the internet", "medium",
                           "192.0.2.12:3389")]}


CLUSTER_DOC = {
    "version": {"git_version": "v1.31.2", "platform": "linux/amd64"},
    "nodes": [{"name": f"k8s-node-{i}", "kubelet_version": "v1.31.2", "os_image": "Ubuntu 24.04.1 LTS",
               "kernel": "6.8.0-49-generic", "runtime": "containerd://1.7.22",
               "roles": ["control-plane"] if i == 1 else []} for i in (1, 2, 3)],
    "namespaces": [{"name": n, "psa": {"enforce": "restricted"} if n == "shop" else {}}
                   for n in ("default", "kube-system", "ingress-nginx", "monitoring", "shop")],
    "pods": [
        {"namespace": "shop", "name": "storefront-7c9d8-2kq", "owner": "ReplicaSet/storefront-7c9d8",
         "service_account": "storefront", "node": "k8s-node-2", "phase": "Running",
         "containers": [{"name": "web", "image": "registry.example.com/shop/storefront:2.8.1", "privileged": False,
                         "caps_add": [], "run_as_non_root": True, "allow_privilege_escalation": False,
                         "read_only_root": True, "limits": ["cpu", "memory"], "seccomp": "RuntimeDefault",
                         "secret_env": []}], "volumes": []},
        {"namespace": "shop", "name": "checkout-5f7b-x9m", "owner": "ReplicaSet/checkout-5f7b",
         "service_account": "checkout", "node": "k8s-node-3", "phase": "Running",
         "containers": [{"name": "app", "image": "registry.example.com/shop/checkout:1.19", "privileged": False,
                         "caps_add": [], "limits": ["memory"], "seccomp": "RuntimeDefault",
                         "secret_env": ["PAYMENT_API_KEY"]}], "volumes": []},
        {"namespace": "monitoring", "name": "node-exporter-4xk2p", "owner": "DaemonSet/node-exporter",
         "service_account": "node-exporter", "node": "k8s-node-1", "phase": "Running", "host_network": True,
         "host_pid": True,
         "containers": [{"name": "node-exporter", "image": "quay.io/prometheus/node-exporter:v1.8.2",
                         "privileged": False, "caps_add": [], "limits": ["cpu", "memory"], "secret_env": []}],
         "volumes": [{"name": "root", "host_path": "/", "read_only": True}]},
        {"namespace": "default", "name": "debug-shell", "owner": "", "service_account": "default",
         "node": "k8s-node-2", "phase": "Running",
         "containers": [{"name": "shell", "image": "busybox:latest", "privileged": True, "caps_add": ["SYS_ADMIN"],
                         "limits": [], "secret_env": []}],
         "volumes": [{"name": "host", "host_path": "/var/lib", "read_only": False}]},
        {"namespace": "ingress-nginx", "name": "ingress-nginx-controller-6b8", "owner": "ReplicaSet/ingress-6b8",
         "service_account": "ingress-nginx", "node": "k8s-node-1", "phase": "Running",
         "containers": [{"name": "controller", "image": "registry.k8s.io/ingress-nginx/controller:v1.11.3",
                         "privileged": False, "caps_add": ["NET_BIND_SERVICE"], "allow_privilege_escalation": True,
                         "limits": ["memory"], "seccomp": "RuntimeDefault", "secret_env": []}], "volumes": []},
    ],
    "network_policies": [{"namespace": "shop", "name": "default-deny"}],
    "cluster_role_bindings": [
        {"name": "cluster-admin", "role": "cluster-admin", "role_kind": "ClusterRole",
         "subjects": [{"kind": "Group", "name": "system:masters"}]},
        {"name": "ci-deployer-admin", "role": "cluster-admin", "role_kind": "ClusterRole",
         "subjects": [{"kind": "ServiceAccount", "name": "ci-deployer", "namespace": "default"}]},
    ],
    "role_bindings": [],
    "cluster_roles": [{"name": "cluster-admin", "rules": [{"verbs": ["*"], "resources": ["*"],
                                                           "api_groups": ["*"]}]}],
    "service_accounts": [{"namespace": "default", "name": "default", "automount": True},
                         {"namespace": "default", "name": "ci-deployer", "automount": True}],
    "ingresses": [{"namespace": "shop", "name": "storefront", "hosts": ["shop.example.com", "www.shop.example.com"]}],
    "http_routes": [],
}


# ====================================================================== наполнение
class Seeder:
    def __init__(self, application):
        import httpx

        self.app = application
        self.factory = application.state.session_factory
        self.password = os.environ["KASKAN_ADMIN_PASSWORD"]
        transport = httpx.ASGITransport(app=application)
        self.c = httpx.AsyncClient(transport=transport, base_url="http://demo", headers={"x-kaskan-request": "1"},
                                   timeout=120)
        self.s = httpx.AsyncClient(transport=transport, base_url="http://demo", timeout=120,
                                   headers={"authorization": f"Bearer {os.environ['KASKAN_SCANNER_TOKEN']}"})
        self.anon = httpx.AsyncClient(transport=transport, base_url="http://demo", timeout=120,
                                      headers={"x-kaskan-request": "1"})
        self.assets: dict[str, int] = {}
        self.agents: dict[str, str] = {}

    async def req(self, method: str, path: str, ok=(200, 201, 204), client=None, **kw):
        r = await (client or self.c).request(method, path, **kw)
        if r.status_code not in ok:
            raise SystemExit(f"{method} {path}: {r.status_code} {r.text[:400]}")
        return r.json() if r.content and r.headers.get("content-type", "").startswith("application/json") else r

    async def login(self):
        await self.req("POST", "/api/auth/login", json={"username": os.environ.get("KASKAN_ADMIN_USER", "admin"),
                                                        "password": self.password, "otp": None})
        await self.elevate()

    async def elevate(self):
        await self.req("POST", "/api/auth/elevate", json={"password": self.password, "otp": None})

    async def sql(self, statement: str, **params):
        from sqlalchemy import text

        async with self.factory() as db:
            res = await db.execute(text(statement), params)
            await db.commit()
            return res

    # ------------------------------------------------------------ объекты
    async def setup_assets(self):
        groups = {}
        for key, en, ru, desc_en, desc_ru in (
                ("prod", "Production", "Прод", "Customer-facing services", "Сервисы для клиентов"),
                ("stage", "Staging", "Стенд", "Pre-release testing", "Проверка перед выпуском"),
                ("office", "Office", "Офис", "Office network and VPN", "Офисная сеть и VPN")):
            g = await self.req("POST", "/api/groups", json={"name": T(en, ru), "description": T(desc_en, desc_ru)})
            groups[key] = g["id"]
        team_web, team_ops = T("Web team", "Веб-команда"), T("Infrastructure", "Инфраструктура")
        items = [
            ("shop", T("Online store", "Интернет-магазин"), "site", "https://shop.example.com", "critical", "prod",
             ["web", "pci"], team_web),
            ("org", T("Corporate site", "Корпоративный сайт"), "site", "https://www.example.org", "medium", "prod",
             ["web"], team_web),
            ("web-01", "web-01", "host", "203.0.113.10", "critical", "prod", ["nginx", "php"], team_web),
            ("api-01", "api-01", "host", "203.0.113.11", "high", "prod", ["docker", "java"], team_web),
            ("db-01", "db-01", "host", "198.51.100.20", "high", "prod", ["postgresql"], team_ops),
            ("win-app-01", "win-app-01", "host", "198.51.100.30", "high", "prod", ["windows", "mssql"], team_ops),
            ("k8s", "k8s-prod", "cluster", "https://203.0.113.50:6443", "high", "prod", ["kubernetes"], team_ops),
            ("vpn-01", "vpn-01", "host", "203.0.113.20", "medium", "office", ["vpn"], team_ops),
            ("office", T("Office network", "Офисная сеть"), "network", "192.0.2.0/28", "low", "office", [], team_ops),
            ("stage-01", "stage-01", "host", "192.0.2.40", "low", "stage", ["staging"], team_web),
        ]
        for key, name, kind, target, crit, group, tags, owner in items:
            a = await self.req("POST", "/api/assets", json={
                "name": name, "kind": kind, "target": target, "criticality": crit, "group_id": groups[group],
                "tags": tags, "owner": owner, "allow_internal": target.startswith("192.0.2.")})
            self.assets[key] = a["id"]

    # ------------------------------------------------------------ агенты
    async def enroll(self, key: str):
        await self.elevate()
        created = await self.req("POST", f"/api/assets/{self.assets[key]}/connections",
                                 json={"mode": "agent", "panel_url": PANEL})
        r = await self.anon.post("/api/collector/enroll", headers={"authorization": f"Bearer {created['token']}"},
                                 json={"mode": "agent", "hostname": key, "host_keys": []})
        if r.status_code != 200:
            raise SystemExit(f"enroll {key}: {r.status_code} {r.text[:300]}")
        kv = dict(line.split("=", 1) for line in r.text.strip().splitlines())
        self.agents[key] = kv["agent_token"]

    async def report(self, key: str, doc: dict):
        hdr = {"authorization": f"Bearer {self.agents[key]}"}
        await self.sql("UPDATE host_connections SET collect_requested_at = now() WHERE asset_id = :a",
                       a=self.assets[key])
        arch = "windows-amd64" if key.startswith("win") else "amd64"
        await self.req("POST", "/api/collector/agent/poll", client=self.anon, headers=hdr,
                       json={"version": "1.0.0", "hostname": key, "arch": arch, "auto_update": True})
        await self.req("POST", "/api/collector/report", client=self.anon, headers=hdr,
                       content=gzip.compress(json.dumps(doc).encode()))

    # ------------------------------------------------------------ сканы
    async def scan(self, key: str, kind: str, result: dict):
        job = await self.req("POST", f"/api/assets/{self.assets[key]}/jobs", json={"kind": kind, "profile": "standard"})
        spec = await self.req("POST", "/internal/jobs/claim", client=self.s, json={"runner": "scanner"})
        if not isinstance(spec, dict) or spec.get("id") != job["id"]:
            raise SystemExit(f"claim {key}: {spec}")
        await self.req("POST", f"/internal/jobs/{job['id']}/progress", client=self.s,
                       json={"runner": "scanner", "progress": 60, "message": "nuclei"})
        await self.req("POST", f"/internal/jobs/{job['id']}/finish", client=self.s,
                       json={"runner": "scanner", "status": "succeeded", "result": result, "error": ""})

    async def cluster(self, doc: dict):
        import datetime as dt

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        aid = self.assets["k8s"]
        row = (await self.sql("SELECT 1 FROM cluster_access WHERE asset_id = :a", a=aid)).first()
        if row is None:
            def b(d):
                return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
            token = f"{b({'alg': 'RS256'})}.{b({'sub': 'system:serviceaccount:kaskan:kaskan-reader'})}.ZGVtbw"
            key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kubernetes")])
            now = dt.datetime.now(dt.UTC)
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                    .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
                    .sign(key, hashes.SHA256()))
            await self.elevate()
            await self.req("PUT", f"/api/assets/{aid}/cluster-access", json={
                "token": token, "ca_pem": cert.public_bytes(serialization.Encoding.PEM).decode()})
        await self.req("POST", f"/api/assets/{aid}/cluster-collect")
        spec = await self.req("POST", "/internal/jobs/claim", client=self.s, json={"runner": "scanner"})
        await self.req("POST", f"/internal/jobs/{spec['id']}/k8s", client=self.s,
                       content=gzip.compress(json.dumps(doc).encode()), headers={"x-kaskan-runner": "scanner"})
        await self.req("POST", f"/internal/jobs/{spec['id']}/finish", client=self.s,
                       json={"runner": "scanner", "status": "succeeded", "result": {"ip": "203.0.113.50"},
                             "error": ""})

    # ------------------------------------------------------------ база уязвимостей
    async def vulndb(self):
        from app.feeds import parse, store
        from app.match import service
        from app.models import MsrcFix, Vuln

        async with self.factory() as db:
            seen = set()
            for v in VULNS:
                if v["id"] in seen or not v.get("title"):
                    continue
                seen.add(v["id"])
                db.add(Vuln(id=v["id"], published=datetime.fromisoformat(v["published"]).replace(tzinfo=UTC),
                            modified=NOW - timedelta(days=20), title=v["title"], description=v["desc"],
                            cvss_score=v["cvss"], cvss_version="3.1", severity=v["sev"], cwes=v.get("cwes", []),
                            references=[f"https://nvd.nist.gov/vuln/detail/{v['id']}"], cvss_source="nvd",
                            kev=bool(v.get("kev")), epss=v["epss"], epss_percentile=min(0.999, 0.6 + v["epss"] / 2),
                            kev_added=datetime.fromisoformat(v["kev_added"]).replace(tzinfo=UTC)
                            if v.get("kev_added") else None, exploits=v.get("exploits", []),
                            sources=["cvelist", "nvd"] + (["kev"] if v.get("kev") else []), assigner="mitre"))
            for m in MSRC:
                db.add(Vuln(id=m["cve"], published=datetime.fromisoformat(m["published"]).replace(tzinfo=UTC),
                            title=m["title"], description=m["title"] + ".", cvss_score=m["cvss"], cvss_version="3.1",
                            severity=m["sev"], kev=bool(m.get("kev")), epss=0.05,
                            kev_added=datetime.fromisoformat(m["kev_added"]).replace(tzinfo=UTC)
                            if m.get("kev_added") else None,
                            references=[f"https://msrc.microsoft.com/update-guide/vulnerability/{m['cve']}"],
                            sources=["cvelist", "nvd"], assigner="microsoft"))
                db.add(MsrcFix(cve=m["cve"], product="windows server 2022", kb=m["kb"], fixed_build=m["build"],
                               kind="rollup", cvss=m["cvss"], severity=m["sev"], impact=m["impact"],
                               title=m["title"], doc=m["doc"],
                               month=datetime.strptime(m["doc"], "%Y-%b").date()))
            await db.commit()
            docs = []
            for v in VULNS:
                aid = ("UBUNTU-" if v["eco"].startswith("Ubuntu") else "DEBIAN-" if v["eco"].startswith("Debian")
                       else "GHSA-") + v["id"] + "-" + hashlib.md5(v["eco"].encode()).hexdigest()[:4]  # noqa: S324
                docs.append({"id": aid, "aliases": [v["id"]], "modified": iso(20),
                             "published": v["published"] + "T00:00:00Z", "summary": v.get("title", ""),
                             "affected": [{"package": {"name": v["pkg"], "ecosystem": v["eco"]},
                                           "ranges": [{"type": "ECOSYSTEM",
                                                       "events": [{"introduced": "0"}, {"fixed": v["fixed"]}]}]}]})
            await store.upsert_osv(db, [parse.parse_osv(d, d["affected"][0]["package"]["ecosystem"].split(":")[0])
                                        for d in docs])
            for key in (service.OSV_GENERATION, service.VULNS_GENERATION, service.MSRC_GENERATION):
                await store.bump_generation(db, key)
            await db.commit()

    async def match(self):
        """Проход matcher. Grype и Trivy демо-панели отвечают по той же таблице VULNS, что и OSV: подменен
        только запуск их бинарников (базы на 2 ГБ для скриншотов не нужны), разбор ответа - настоящий."""
        from app.match import engines, service, services, vendor, versions

        def answer(path: str, binary_to_source: dict | None) -> tuple[dict, dict]:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
            b2s = binary_to_source or {}
            grype, os_vulns, lang, os_type = [], [], {}, "ubuntu"
            for c in doc.get("components") or []:
                props = {p.get("name"): p.get("value") for p in c.get("properties") or []}
                kind = props.get("syft:package:type", "")
                name, ver = c.get("name", ""), c.get("version", "")
                qs = dict(q.split("=", 1) for q in (c.get("purl") or "").partition("?")[2].split("&") if "=" in q)
                src = b2s.get(name) or qs.get("upstream") or name if kind == "deb" else name
                # пакет ОС - только бюллетени своего выпуска (ubuntu-24.04 -> Ubuntu:24.04:LTS)
                eco = qs.get("distro", "").replace("-", ":", 1).title() if kind == "deb" else ""
                if eco:
                    os_type = eco.split(":")[0].lower()
                for v in VULNS:
                    pkg = v["pkg"].split(":")[-1] if v["eco"] == "Maven" else v["pkg"]
                    if pkg != src or not ver or (kind == "deb") != (":" in v["eco"]) or not v["eco"].startswith(eco):
                        continue
                    try:
                        if versions.comparator_for(v["eco"])(ver.lstrip("v").removeprefix("go"), v["fixed"]) >= 0:
                            continue
                    except Exception:  # noqa: BLE001, S112 - версия не разбирается: совпадения нет
                        continue
                    grype.append({"vulnerability": {"id": v["id"], "severity": v["sev"].title(),
                                                    "fix": {"versions": [v["fixed"]], "state": "fixed"},
                                                    "cvss": [{"metrics": {"baseScore": v["cvss"]}}]},
                                  "artifact": {"name": name, "version": ver, "type": kind,
                                               "upstreams": [{"name": src}] if src != name else []}})
                    row = {"VulnerabilityID": v["id"], "PkgName": name, "InstalledVersion": ver,
                           "FixedVersion": v["fixed"], "Severity": v["sev"].upper(), "Status": "fixed"}
                    if kind == "deb":
                        os_vulns.append(row)
                    else:
                        rtype = {"go-module": "gobinary", "java-archive": "jar", "python": "python-pkg"}.get(kind, kind)
                        lang.setdefault(rtype, []).append(row)
            results = [{"Class": "lang-pkgs", "Type": t, "Vulnerabilities": rows} for t, rows in lang.items()]
            if os_vulns:
                results.append({"Class": "os-pkgs", "Type": os_type, "Vulnerabilities": os_vulns})
            return {"matches": grype}, {"Results": results}

        async def run_grype(path):
            return engines.parse_grype(answer(path, None)[0])

        async def run_trivy(path, binary_to_source=None):
            return engines.parse_trivy(answer(path, binary_to_source)[1], binary_to_source)

        async def no_batch(*args, **kw):
            raise engines.EngineError("demo: batch runs are off")

        async def no_vendor(path):
            return []

        async def no_vendor_many(paths):
            return {k: [] for k in paths}

        engines.run_grype, engines.run_trivy = run_grype, run_trivy
        engines.run_grype_batch = engines.run_grype_batch_json = no_batch
        vendor.match, vendor.match_many = no_vendor, no_vendor_many

        async def no_svc(doc):
            return []

        async def no_svc_many(docs):
            return {k: [] for k in docs}

        # службы и программы Windows: своих совпадений Grype в демо нет
        services.run_grype, services.run_grype_many = no_svc, no_svc_many
        engines.db_version = lambda engine: f"{engine}-demo-1"
        for _ in range(3):
            if not await service.tick(self.factory):
                break

    # ------------------------------------------------------------ история
    TS = {
        "findings": ["first_seen_at", "last_seen_at", "fixed_at", "due_at", "fix_seen_at"],
        "finding_events": ["ts"], "jobs": ["created_at", "started_at", "heartbeat_at", "finished_at", "svc_at"],
        "host_snapshots": ["collected_at", "received_at"], "hardening_results": ["computed_at", "collected_at"],
        "alerts": ["created_at"], "host_match": ["matched_at", "checked_at"],
        "assets": ["created_at", "updated_at", "last_job_at", "scan_approved_at"],
        "asset_groups": ["created_at"],
        "host_connections": ["created_at", "installed_at", "last_seen_at", "last_report_at", "collect_requested_at",
                             "collect_started_at", "enroll_expires_at"],
        "image_sboms": ["sbom_at"], "audit_log": ["ts"], "cluster_access": ["created_at", "last_ok_at"],
        "surface_names": ["first_seen_at", "last_seen_at", "resolved_at"],
    }

    async def shift(self, days: float):
        """Все, что уже есть в базе, уходит на days дней в прошлое."""
        for table, cols in self.TS.items():
            sets = ", ".join(f"{c} = {c} - make_interval(secs => :s)" for c in cols)
            await self.sql(f"UPDATE {table} SET {sets}", s=days * 86400)  # noqa: S608

    # ------------------------------------------------------------ раунды
    async def round(self, r: int):
        for key, build in HOSTS.items():
            if key == "win-app-01" and r == 0:
                continue  # Windows-сервер подключили позже
            await self.report(key, build(r))
        await self.match()
        scans = {"web-01": scan_web01, "api-01": scan_api01, "db-01": scan_db01, "vpn-01": scan_vpn01,
                 "shop": scan_shop, "org": scan_org}
        if r >= 1:
            scans["win-app-01"] = scan_win01
        if r in (0, 2, 3):
            scans["office"] = scan_office
        for key, build in scans.items():
            await self.scan(key, "discovery" if key == "office" else "external", build(r))
        await self.cluster(CLUSTER_DOC)

    async def run(self):
        await self.login()
        await self.setup_assets()
        await self.vulndb()
        for key in HOSTS:
            await self.enroll(key)
        # раунды: 45, 24, 9 и 0 дней назад
        for r, gap in ((0, 21), (1, 15), (2, 9), (3, 0)):
            await self.round(r)
            if gap:
                await self.shift(gap)
        await self.finish()

    async def finish(self):
        # решения людей: принятый риск, ложное срабатывание, исключение из проверок защищенности
        rows = (await self.sql("SELECT id, rule_id, asset_id FROM findings WHERE status = 'open'")).all()
        by = {(r.rule_id, r.asset_id): r.id for r in rows}
        acc = by.get(("exposure.public_port.5432", self.assets["db-01"]))
        if acc:
            await self.req("POST", f"/api/findings/{acc}/status", json={
                "status": "accepted", "accepted_until": (NOW + timedelta(days=30)).isoformat(),
                "note": T("Replica in another DC connects over the internet; allowed by pg_hba until the VPN "
                          "link is ready", "Реплика из другого ДЦ ходит через интернет, доступ ограничен "
                          "pg_hba до запуска VPN-канала")})
        fp = by.get(("http.csp_missing", self.assets["org"])) or by.get(("tls.no_tls13", self.assets["api-01"]))
        if fp:
            await self.req("POST", f"/api/findings/{fp}/status", json={
                "status": "false_positive", "note": T("TLS is terminated by the CDN, TLS 1.3 is enabled there",
                                                      "TLS завершается на CDN, там TLS 1.3 включен")})
        await self.req("PUT", f"/api/assets/{self.assets['vpn-01']}/hardening/waivers/sys.auditd",
                       ok=(200, 404),
                       json={"note": T("Logs are shipped to the central SIEM", "Журналы уходят в общий SIEM")})
        # расписания
        for key, kind, minutes in (("shop", "external", 1440), ("org", "external", 10080),
                                   ("web-01", "external", 1440), ("api-01", "external", 1440),
                                   ("db-01", "external", 4320), ("win-app-01", "external", 4320),
                                   ("vpn-01", "external", 10080), ("office", "discovery", 720)):
            await self.req("POST", "/api/schedules", json={"asset_id": self.assets[key], "kind": kind,
                                                           "profile": "standard", "interval_minutes": minutes})
        # пользователи, токен CI, каналы оповещений, список наблюдения
        await self.elevate()
        for name, role in (("secops", "operator"), ("devops", "operator"), ("auditor", "viewer")):
            await self.req("POST", "/api/users", json={"username": name, "role": role,
                                                       "password": base64.b64encode(os.urandom(18)).decode()})
        await self.req("POST", "/api/tokens", json={"name": "ci-pipeline", "scopes": ["ci"], "expires_days": 90},
                       ok=(200, 201, 422))
        await self.req("POST", "/api/notify/channels", json={
            "name": T("Security team mail", "Почта безопасности"), "type": "email", "min_severity": "high",
            "mode": "smart", "language": LANG, "digest_hour": 7,
            "config": {"host": "smtp.example.com", "port": 587, "security": "starttls", "from": "kaskan@example.com",
                       "to": ["security@example.com"]}})
        await self.req("POST", "/api/notify/channels", json={
            "name": T("Ops webhook", "Вебхук эксплуатации"), "type": "webhook", "min_severity": "medium",
            "mode": "instant", "language": LANG, "config": {"url": "https://hooks.example.com/kaskan"}})
        for term in ("openssh", "postgresql", "nginx"):
            await self.req("POST", "/api/notify/watch", json={"term": term}, ok=(200, 201, 409, 422))
        await self.tidy()

    async def tidy(self):
        """Служебное состояние, которое в рабочей панели держат сервисы, которых здесь нет."""
        from app.feeds.sources import FEEDS

        totals = {"cvelist": 312406, "nvd": 309877, "kev": 1488, "epss": 301129, "exploits": 52733, "osv": 486210,
                  "ubuntu_vex": 1922318, "eol": 418, "msrc": 61842, "nuclei_templates": 11604,
                  "trivy_db": 812_000_000, "grype_db": 1_140_000_000, "go_tags": 37}
        for i, feed in enumerate(FEEDS):
            ago = (i * 7) % 50 + 3
            await self.sql(
                "INSERT INTO feed_state (name, enabled, status, cursor, last_run_at, last_success_at, last_error, "
                "last_items, duration_ms, next_run_at, total) VALUES (:n, true, 'ok', '', now() - make_interval("
                "mins => :a), now() - make_interval(mins => :a), '', :items, :ms, now() + make_interval(mins => :i), "
                ":t) ON CONFLICT (name) DO UPDATE SET status = 'ok', last_run_at = EXCLUDED.last_run_at, "
                "last_success_at = EXCLUDED.last_success_at, last_error = '', total = EXCLUDED.total",
                n=feed.name, a=ago, items=(i * 37) % 400 + 12, ms=4000 + i * 900, i=feed.interval_minutes - ago,
                t=totals.get(feed.name, 1000))
        await self.sql("INSERT INTO app_settings (key, value) VALUES ('scanner_seen_at', :v) ON CONFLICT (key) DO "
                       "UPDATE SET value = EXCLUDED.value", v=iso(0))
        await self.sql("UPDATE jobs SET svc_match = 'done' WHERE svc_match IN ('queued', 'running')")
        await self.sql("UPDATE host_connections SET last_seen_at = now() - interval '3 minutes', "
                       "agent_version = '1.0.0' WHERE status = 'active'")
        # прочитанными считаются события старше суток: в меню «События» видно несколько новых
        await self.sql("UPDATE users SET alerts_seen_at = now() - interval '1 day'")
        # бэкапы: в рабочей панели их делает ops/backup.sh на хосте, здесь - статус ночного запуска
        from app.config import get_settings

        write_backups(get_settings().backup_dir)


def write_backups(root: str) -> None:
    """Статус ночного бэкапа и пустые файлы ротации в tmpfs /backups (compose.shots.yml)."""
    if not (os.path.isdir(root) and os.access(root, os.W_OK)):
        return
    night = datetime.now(UTC).replace(hour=2, minute=30, second=0, microsecond=0)
    if night > datetime.now(UTC):
        night -= timedelta(days=1)
    names = []
    for day in range(7):
        t = night - timedelta(days=day)
        name = f"kaskan-{t:%Y%m%d-%H%M%S}.dump.sealed"
        path = os.path.join(root, name)
        open(path, "wb").close()
        os.utime(path, (t.timestamp(), t.timestamp()))
        names.append(name)
    with open(os.path.join(root, "status.json"), "w", encoding="utf-8") as f:
        json.dump({"at": night.isoformat(), "ok": True, "file": names[0], "size": 48_234_112, "keep": 7,
                   "offsite": "ok", "detail": ""}, f)


async def seed() -> None:
    import logging

    logging.getLogger("httpx").setLevel(logging.WARNING)
    patch_backend()
    from app import panel_errors
    from app.main import create_app

    application = create_app()
    async with application.router.lifespan_context(application):
        panel_errors.uninstall()
        await Seeder(application).run()
    print("demo data ready")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "serve":
        serve()
    elif mode == "seed":
        LANG = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] in ("en", "ru") else "en"
        asyncio.run(seed())
    else:
        sys.exit("usage: demo-seed.py serve | seed en|ru")
