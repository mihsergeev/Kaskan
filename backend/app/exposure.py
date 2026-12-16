"""Что видно из интернета: службы сервера и открытые порты скана с пометкой.

Список собирается из двух источников. Снимок сервера говорит, что слушает на всех интерфейсах
и кто это: процесс, контейнер Docker по опубликованному порту, сокет systemd. Последний скан
портов снаружи говорит, что реально доступно: по каждому порту сервера - доступен снаружи (open),
закрыт (closed: скан проверял порт и не достучался) или скан этот порт не проверял (unscanned).

Пометка порта (verdict):
- extra - находка говорит, что порт не должен быть открыт наружу
  (exposure.public_port.*, служба без аутентификации service.*);
- accepted - такая находка есть, но риск принят (срок в accepted_until);
- issues - на порту есть другие открытые находки (TLS, заголовки и т. п.);
- danger - находок нет, но по справочнику это база, Docker API, панель управления и т. п.:
  снаружи такой службе быть не стоит;
- expected - обычная публичная служба (веб, SSH, почта, DNS, VPN) или порт, который владелец
  отметил нужным снаружи (Asset.expected_ports, тогда wanted);
- unusual - нестандартный порт: стоит проверить, нужен ли он снаружи;
- closed - сервер слушает на всех интерфейсах, но скан снаружи до порта не достучался
  или фаервол сервера его закрывает;
- limited - по правилам фаервола порт открыт только адресам из белого списка;
- listening - служба слушает на всех интерфейсах, но то, что она видна снаружи, не подтверждено
  (см. ниже): не «наружу» и не «опасно», оценка - совет по настройке;
- nat - то же, но сервер за NAT, а на адресе выхода (NAT) этот порт открыт: похоже на проброс,
  стоит проверить.

Что видно снаружи, подтверждается (Placement, build(place=...)): портом, открытым в скане или с узла
проверки на собственном адресе сервера; публичным адресом на интерфейсе сервера (тогда служба на всех
интерфейсах видна из интернета, если ее не закрывает фаервол); правилами фаервола, которые пускают
всех, когда про адреса сервера ничего не известно (старый агент). Сервер, у которого на интерфейсах
только частные адреса (RFC1918, CGNAT), а агент приходит с публичного, стоит за NAT: адрес выхода -
не его адрес. Скан и узлы проверки по такому адресу видят шлюз, поэтому их порты не приписываются
серверу (только пометка nat_open у порта, который сервер слушает). Без place (старые вызовы) - как раньше.

Итог «Снаружи» (reach) берется из правил фаервола, которые разобрал агент
(firewall.ports в отчете): open - открыт всем, allowlist - только с адресов, filtered -
закрыт фаерволом, docker_bypass - опубликован Docker в обход ufw, unknown - правила не
разобрать. Скан снаружи идет с адреса панели, а он часто в белом списке сервера: тогда
скан видит открытым то, что для интернета закрыто. Если адрес выхода сканера (egress)
попадает в разрешенные для порта, результат скана помечается как неточный
(scan_note=allowlisted), а «Снаружи» показывает итог фаервола. Если правила сервера
пускают всех, а скан не достучался, порт закрыт где-то снаружи (фаервол провайдера):
reach=filtered, scan_note=upstream. Старые агенты без firewall.ports - как раньше, по скану.

Узлы проверки (app/probe.py) проверяют TCP-порты с чужого адреса. Результат узла - основной
ответ «Снаружи»: open - порт доступен из интернета (reach=open; если правила говорят иное -
probe_note=mismatch), closed/filtered - не доступен (правила пускают всех - probe_note=upstream,
reach=filtered). Если адрес узла сам в белом списке порта (probe_allowed), его «открыт» не
доказательство, как у скана панели; «закрыт» доказательство и тогда: из списка не пускают,
значит, не пускают никого. Без результатов узлов все как раньше.
Функции чистые: принимают результат задачи, находки и отчет сервера, ничего не читают сами.
"""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from app import scope

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

TYPICAL_PORTS = {22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995}
ALL_IFACES = ("0.0.0.0", "::", "*")  # noqa: S104 - сравнение, не bind
_HOSTPORT = re.compile(r"^(?:([a-z][a-z0-9+.-]*)://)?(\[[^\]]+\]|[^/:\s|]+)(?::(\d{1,5}))?")

# ---------------------------------------------------------------- справочник служб
# Запись: название службы, тип (значок и подсказки в интерфейсе) и риск снаружи:
# public - обычная публичная служба, check - стоит проверить, danger - снаружи быть не должно.
PUBLIC, CHECK, DANGER = "public", "check", "danger"
Entry = tuple[str, str, str]
WEB_PORTS = {80, 443, 8080, 8443}
MAIL_PORTS = {25, 110, 143, 465, 587, 993, 995}
SSH: Entry = ("SSH", "ssh", PUBLIC)

PORTS: dict[int, Entry] = {
    21: ("FTP", "files", CHECK), 22: SSH, 23: ("Telnet", "remote", DANGER), 25: ("SMTP", "mail", PUBLIC),
    53: ("DNS", "dns", PUBLIC), 68: ("DHCP", "other", PUBLIC), 80: ("HTTP", "web", PUBLIC),
    110: ("POP3", "mail", PUBLIC), 111: ("rpcbind", "files", DANGER), 123: ("NTP", "other", CHECK),
    135: ("MS RPC", "files", DANGER), 139: ("NetBIOS", "files", DANGER), 143: ("IMAP", "mail", PUBLIC),
    161: ("SNMP", "monitoring", DANGER), 389: ("LDAP", "db", DANGER), 443: ("HTTPS", "web", PUBLIC),
    445: ("SMB", "files", DANGER), 465: ("SMTPS", "mail", PUBLIC), 500: ("IPsec", "vpn", PUBLIC),
    587: ("SMTP submission", "mail", PUBLIC), 873: ("rsync", "files", DANGER), 993: ("IMAPS", "mail", PUBLIC),
    995: ("POP3S", "mail", PUBLIC), 1080: ("SOCKS", "proxy", CHECK), 1194: ("OpenVPN", "vpn", PUBLIC),
    1433: ("MS SQL", "db", DANGER), 1521: ("Oracle", "db", DANGER), 1723: ("PPTP", "vpn", CHECK),
    1883: ("MQTT", "queue", DANGER), 2049: ("NFS", "files", DANGER), 2375: ("Docker API", "docker", DANGER),
    2376: ("Docker API", "docker", DANGER), 2379: ("etcd", "k8s", DANGER), 2380: ("etcd", "k8s", DANGER),
    3128: ("Squid", "proxy", CHECK), 3306: ("MySQL", "db", DANGER), 3389: ("RDP", "remote", DANGER),
    4500: ("IPsec NAT-T", "vpn", PUBLIC), 5432: ("PostgreSQL", "db", DANGER), 5601: ("Kibana", "admin", DANGER),
    5672: ("RabbitMQ", "queue", DANGER), 5900: ("VNC", "remote", DANGER), 5984: ("CouchDB", "db", DANGER),
    6379: ("Redis", "db", DANGER), 6443: ("Kubernetes API", "k8s", CHECK), 8080: ("HTTP", "web", PUBLIC),
    8086: ("InfluxDB", "db", DANGER), 8118: ("Privoxy", "proxy", CHECK), 8443: ("HTTPS", "web", PUBLIC),
    8500: ("Consul", "admin", DANGER), 9042: ("Cassandra", "db", DANGER), 9090: ("Prometheus", "admin", DANGER),
    9092: ("Kafka", "queue", DANGER), 9100: ("node_exporter", "monitoring", CHECK),
    9200: ("Elasticsearch", "db", DANGER), 9300: ("Elasticsearch", "db", DANGER),
    10050: ("Zabbix agent", "monitoring", CHECK), 10051: ("Zabbix server", "monitoring", CHECK),
    10250: ("kubelet", "k8s", DANGER), 10255: ("kubelet", "k8s", DANGER), 11211: ("Memcached", "db", DANGER),
    15672: ("RabbitMQ management", "admin", DANGER), 19999: ("Netdata", "admin", DANGER),
    27017: ("MongoDB", "db", DANGER), 51820: ("WireGuard", "vpn", PUBLIC),
}

# имя процесса (comm, до 15 символов)
PROCESSES: dict[str, Entry] = {
    "sshd": SSH,
    **{p: (n, "web", PUBLIC) for p, n in (("nginx", "nginx"), ("angie", "Angie"), ("apache2", "Apache"),
                                          ("httpd", "Apache"), ("caddy", "Caddy"), ("traefik", "Traefik"),
                                          ("haproxy", "HAProxy"), ("envoy", "Envoy"), ("lighttpd", "lighttpd"))},
    **{p: (n, "proxy", CHECK) for p, n in (("squid", "Squid"), ("3proxy", "3proxy"), ("tinyproxy", "Tinyproxy"),
                                           ("privoxy", "Privoxy"), ("danted", "Dante"), ("sockd", "Dante"))},
    "zabbix_agentd": ("Zabbix agent", "monitoring", CHECK), "zabbix_agent2": ("Zabbix agent", "monitoring", CHECK),
    "zabbix_server": ("Zabbix server", "monitoring", CHECK), "zabbix_proxy": ("Zabbix proxy", "monitoring", CHECK),
    "node_exporter": ("node_exporter", "monitoring", CHECK), "snmpd": ("SNMP", "monitoring", DANGER),
    "prometheus": ("Prometheus", "admin", DANGER), "grafana": ("Grafana", "admin", DANGER),
    "grafana-server": ("Grafana", "admin", DANGER), "netdata": ("Netdata", "admin", DANGER),
    "cupsd": ("CUPS", "admin", DANGER),
    **{p: (n, "db", DANGER) for p, n in (("postgres", "PostgreSQL"), ("mysqld", "MySQL"), ("mariadbd", "MariaDB"),
                                         ("mongod", "MongoDB"), ("redis-server", "Redis"), ("valkey-server", "Valkey"),
                                         ("memcached", "Memcached"), ("clickhouse-serv", "ClickHouse"),
                                         ("influxd", "InfluxDB"))},
    "etcd": ("etcd", "k8s", DANGER), "kubelet": ("kubelet", "k8s", DANGER),
    "kube-apiserver": ("Kubernetes API", "k8s", CHECK), "k3s-server": ("Kubernetes API", "k8s", CHECK),
    "dockerd": ("Docker API", "docker", DANGER),
    **{p: (n, "mail", PUBLIC) for p, n in (("master", "Postfix"), ("exim4", "Exim"), ("exim", "Exim"),
                                           ("dovecot", "Dovecot"), ("sendmail", "Sendmail"))},
    **{p: (n, "dns", PUBLIC) for p, n in (("named", "BIND"), ("unbound", "Unbound"), ("dnsmasq", "dnsmasq"),
                                          ("pdns_server", "PowerDNS"), ("coredns", "CoreDNS"), ("knotd", "Knot DNS"))},
    **{p: (n, "vpn", PUBLIC) for p, n in (("openvpn", "OpenVPN"), ("xray", "Xray"), ("v2ray", "V2Ray"),
                                          ("sing-box", "sing-box"), ("hysteria", "Hysteria"), ("ocserv", "OpenConnect"),
                                          ("charon", "strongSwan"), ("wireguard-go", "WireGuard"),
                                          ("amneziawg-go", "AmneziaWG"))},
    **{p: (n, "files", CHECK) for p, n in (("vsftpd", "vsftpd"), ("proftpd", "ProFTPD"), ("pure-ftpd", "Pure-FTPd"))},
    "smbd": ("Samba", "files", DANGER), "rpcbind": ("rpcbind", "files", DANGER), "rsync": ("rsync", "files", DANGER),
    "xrdp": ("RDP", "remote", DANGER), "Xvnc": ("VNC", "remote", DANGER), "x11vnc": ("VNC", "remote", DANGER),
    "chronyd": ("chrony", "other", CHECK), "ntpd": ("NTP", "other", CHECK),
    "dhclient": ("DHCP", "other", PUBLIC), "systemd-network": ("DHCP", "other", PUBLIC),
}

# слово в имени образа Docker (путь без тега), первое совпадение. "" в названии - имя образа.
IMAGES: tuple[tuple[str, Entry], ...] = (
    ("exporter", ("", "monitoring", CHECK)),
    ("zabbix-agent", ("Zabbix agent", "monitoring", CHECK)),
    ("zabbix-server", ("Zabbix server", "monitoring", CHECK)),
    ("zabbix-web", ("Zabbix", "admin", DANGER)),
    *((w, (n, "admin", DANGER)) for w, n in (
        ("phpmyadmin", "phpMyAdmin"), ("pgadmin", "pgAdmin"), ("adminer", "Adminer"),
        ("mongo-express", "mongo-express"), ("redisinsight", "RedisInsight"), ("portainer", "Portainer"),
        ("cadvisor", "cAdvisor"), ("grafana", "Grafana"),
        ("prometheus", "Prometheus"), ("kibana", "Kibana"), ("opensearch-dashboards", "OpenSearch Dashboards"),
        ("netdata", "Netdata"))),
    *((w, (n, "db", DANGER)) for w, n in (
        ("postgis", "PostgreSQL"), ("timescale", "PostgreSQL"), ("postgres", "PostgreSQL"), ("mariadb", "MariaDB"),
        ("mysql", "MySQL"), ("mongo", "MongoDB"), ("redis", "Redis"), ("valkey", "Valkey"), ("memcached", "Memcached"),
        ("elasticsearch", "Elasticsearch"), ("opensearch", "OpenSearch"), ("clickhouse", "ClickHouse"),
        ("influxdb", "InfluxDB"), ("couchdb", "CouchDB"))),
    *((w, (n, "queue", DANGER)) for w, n in (("rabbitmq", "RabbitMQ"), ("kafka", "Kafka"), ("mosquitto", "MQTT"))),
    ("minio", ("MinIO", "files", CHECK)),
    *((w, (n, "proxy", CHECK)) for w, n in (("squid", "Squid"), ("3proxy", "3proxy"), ("tinyproxy", "Tinyproxy"))),
    *((w, (n, "vpn", CHECK)) for w, n in (("3x-ui", "3x-ui"), ("x-ui", "x-ui"), ("marzban", "Marzban"))),
    *((w, (n, "vpn", PUBLIC)) for w, n in (
        ("amnezia", "Amnezia VPN"), ("wg-easy", "WireGuard"), ("wireguard", "WireGuard"), ("openvpn", "OpenVPN"),
        ("xray", "Xray"), ("v2ray", "V2Ray"), ("shadowbox", "Outline"), ("ipsec", "IPsec"))),
    *((w, (n, "web", PUBLIC)) for w, n in (
        ("caddy", "Caddy"), ("nginx", "nginx"), ("traefik", "Traefik"), ("haproxy", "HAProxy"), ("httpd", "Apache"),
        ("apache", "Apache"), ("envoy", "Envoy"))),
)

# служба по ответу скана, когда порта нет в справочнике
SCAN_SERVICES: dict[str, Entry] = {"ssh": SSH, "http": ("HTTP", "web", PUBLIC), "https": ("HTTPS", "web", PUBLIC)}


class FindingLike(Protocol):
    rule_id: str
    status: str
    location: str
    accepted_until: datetime | None


@dataclass
class Port:
    ip: str
    port: int
    proto: str = "tcp"
    service: str = ""  # по скану
    product: str = ""  # служба по скану: продукт и версия (fingerprint), иначе заголовок Server или баннер
    product_how: str = ""  # как определено: доказательство из ответа службы
    version_hidden: bool = False  # веб-сервер узнан, а версию он не показывает
    cdn: str = ""  # перед службой CDN (Cloudflare и т.п.): по скану видно его, а не сервер владельца
    verdict: str = "unusual"
    findings: int = 0
    accepted_until: datetime | None = None
    rules: list[str] = field(default_factory=list)
    # кто слушает: docker | systemd | process | "" (неизвестно, только скан)
    origin: str = ""
    process: str = ""
    container: str = ""
    image: str = ""
    container_port: int = 0
    compose: str = ""
    unit: str = ""
    # по справочнику: название, тип и риск снаружи
    name: str = ""
    kind: str = ""
    risk: str = ""
    # по скану снаружи: open | closed | unscanned | "" (скана не было)
    outside: str = ""
    # владелец отметил порт нужным снаружи
    wanted: bool = False
    # по правилам фаервола глазами агента: open | allowlist | filtered | docker_bypass | unknown | ""
    firewall: str = ""
    allow: list[str] = field(default_factory=list)  # для allowlist: адреса и подсети
    allow_more: int = 0  # сколько адресов не вошло в allow
    ifaces: list[str] = field(default_factory=list)  # mesh/VPN, через которые порт открыт дополнительно
    via: str = ""  # docker | nat: соединение уходит DNAT-ом
    fw_reason: str = ""  # почему unknown
    # итог «Снаружи»: значение firewall, уточненное сканом; "" - данных фаервола нет (как раньше)
    reach: str = ""
    # что со сканом: allowlisted - панель в белом списке, скан неточен; likely - вероятно, в белом
    # списке; mismatch - скан расходится с правилами; upstream - правила пускают, скан не достучался
    scan_note: str = ""
    # адрес выхода сканера панели среди разрешенных для порта
    panel_allowed: bool = False
    # узлы проверки: основной результат (open | closed | filtered | ""), чей, когда, за сколько мс,
    # адрес узла в белом списке порта (тогда «открыт» не доказательство) и пометка расхождения
    # с правилами (mismatch - правила закрывают, узел достучался; upstream - правила пускают,
    # узел не достучался); probes - результаты всех узлов по порту
    probe: str = ""
    probe_node: str = ""
    probe_at: datetime | None = None
    probe_ms: int | None = None
    probe_allowed: bool = False
    probe_note: str = ""
    probes: list[dict] = field(default_factory=list)
    # сервер за NAT, а на адресе выхода (NAT) этот порт открыт: скан или узел проверки
    nat_open: bool = False


@dataclass
class ProbeResult:
    """Результат узла проверки по одному порту (app/probe.py)."""

    node: str
    node_ip: str
    ip: str
    port: int
    state: str  # open | closed | filtered | error
    at: datetime
    ms: int | None = None


@dataclass
class HostInfo:
    """Что из отчета сервера нужно, чтобы назвать службу на порту."""

    procs: dict[tuple[str, int], str] = field(default_factory=dict)
    published: dict[tuple[str, int], dict] = field(default_factory=dict)
    ssh_ports: set[int] = field(default_factory=set)
    ssh_unit: str = "ssh.socket"


def location_port(location: str) -> tuple[str, int] | None:
    """(хост, порт) из места находки: 192.0.2.1:443, https://example.invalid/, [2001:db8::1]:22."""
    loc = location.split("|")[-1].strip()
    m = _HOSTPORT.match(loc)
    if not m:
        return None
    scheme, host, port = m.group(1), m.group(2).strip("[]"), m.group(3)
    if port:
        return host, int(port)
    if scheme in ("https", "http"):
        return host, 443 if scheme == "https" else 80
    return None


def scan_product(item: dict) -> str:
    """Служба порта по скану: «nginx 1.18.0», без версии - только продукт; "" - не определена."""
    svc = item.get("svc") if isinstance(item.get("svc"), dict) else {}
    name = svc.get("name") if isinstance(svc.get("name"), str) else ""
    version = svc.get("version") if isinstance(svc.get("version"), str) else ""
    return f"{name.strip()} {version.strip()}".strip()[:80]


def scan_product_how(item: dict) -> str:
    return _product_how(item)


def _product(item: dict) -> str:
    if shown := scan_product(item):
        return shown
    http = item.get("http") if isinstance(item.get("http"), dict) else {}
    headers = http.get("headers") if isinstance(http.get("headers"), dict) else {}
    for value in (headers.get("server"), http.get("server"), item.get("banner")):
        if isinstance(value, str) and value.strip():
            return value.strip()[:80]
    return ""


def _product_how(item: dict) -> str:
    svc = item.get("svc") if isinstance(item.get("svc"), dict) else {}
    how = str(svc.get("evidence") or "")[:200]
    distro = str(svc.get("distro") or "")[:16]
    return f"{how} ({distro} build)" if how and distro else how


def version_hidden(item: dict) -> bool:
    """Веб-сервер узнан (заголовок, страница ошибки), а номера версии в ответе нет."""
    svc = item.get("svc") if isinstance(item.get("svc"), dict) else {}
    return bool(svc.get("product")) and not svc.get("version") and isinstance(item.get("http"), dict)


CDN_NAMES = {"cloudflare": "Cloudflare", "cloudfront": "Amazon CloudFront", "akamai": "Akamai",
             "fastly": "Fastly", "ddos-guard": "DDoS-Guard"}


def cdn_name(item: dict) -> str:
    cdn = item.get("cdn")
    return CDN_NAMES.get(cdn, "") if isinstance(cdn, str) else ""


MAX_SUMMARY_SERVICES = 30


def scan_summary(kind: str, profile: str, result: dict | None) -> dict:
    """Итог последнего скана портов для карточки и отчета: сколько портов проверено (scanned_ports,
    диапазонами), прошел ли скан их все (покрытие ports у внешнего скана; без него сработал
    предел времени), сколько открыто и какие службы опознаны."""
    r = result or {}
    checked = scanned_ports(r)
    coverage = r.get("coverage") if isinstance(r.get("coverage"), list) else []
    services: list[dict] = []
    total = 0
    for h in r.get("hosts") or []:
        if not isinstance(h, dict):
            continue
        for item in (h.get("open_ports") or [])[:1000]:
            if not isinstance(item, dict) or not isinstance(item.get("port"), int):
                continue
            total += 1
            if len(services) < MAX_SUMMARY_SERVICES:
                svc = item.get("svc") if isinstance(item.get("svc"), dict) else {}
                services.append({"ip": str(h.get("ip") or "")[:64], "port": item["port"],
                                 "service": str(item.get("service") or "")[:32],
                                 "product": str(svc.get("name") or "")[:60] if svc.get("product") else "",
                                 "version": str(svc.get("version") or "")[:40],
                                 "version_hidden": version_hidden(item), "cdn": cdn_name(item)})
    return {"kind": kind, "profile": profile, "checked": len(checked) if checked is not None else None,
            "complete": kind != "external" or "ports" in coverage, "open": total, "services": services,
            "more": max(0, total - len(services))}


def _is_ip(host: str) -> bool:
    return bool(re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", host)) and any(c.isdigit() for c in host)


def _loopback(addr: str) -> bool:
    return addr.startswith("127.") or addr in ("::1", "localhost")


def image_base(image: str) -> str:
    """Имя образа без реестра, тега и дайджеста: ghcr.io/org/app:1.2 -> app."""
    repo = image.split("@", 1)[0].lower()
    last = repo.rsplit("/", 1)[-1]
    return last.split(":", 1)[0]


def _image_entry(image: str) -> Entry | None:
    repo = image.split("@", 1)[0].lower()
    path, _, last = repo.rpartition("/")
    repo = f"{path}/{last.split(':', 1)[0]}" if path else last.split(":", 1)[0]
    for word, entry in IMAGES:
        if word in repo:
            return entry
    return None


def _risk(kind: str, risk: str, port: int) -> str:
    """Публичная служба на чужом порту - уже не «ожидаемо»: веб на 48080 стоит проверить."""
    if risk == PUBLIC and ((kind == "web" and port not in WEB_PORTS) or (kind == "mail" and port not in MAIL_PORTS)
                           or (kind == "dns" and port != 53)):
        return CHECK
    return risk


def host_info(report: dict | None) -> HostInfo:
    info = HostInfo()
    rep = report if isinstance(report, dict) else {}
    for x in rep.get("listening") or []:
        if not isinstance(x, dict) or not isinstance(x.get("port"), int) or _loopback(str(x.get("address") or "")):
            continue
        proc = str(x.get("process") or "")[:64]
        if proc:
            info.procs.setdefault((str(x.get("proto") or "tcp")[:8], x["port"]), proc)
    docker = rep.get("docker") if isinstance(rep.get("docker"), dict) else {}
    for c in docker.get("containers") or []:
        if not isinstance(c, dict):
            continue
        for b in c.get("ports") or []:
            if not isinstance(b, dict) or not isinstance(b.get("host_port"), int) or b["host_port"] <= 0:
                continue
            if _loopback(str(b.get("host_ip") or "")):
                continue
            cport = b.get("container_port")
            info.published.setdefault((str(b.get("proto") or "tcp")[:8], b["host_port"]), {
                "name": str(c.get("name") or "")[:128], "image": str(c.get("image") or "")[:255],
                "container_port": cport if isinstance(cport, int) else 0,
                "compose": str(c.get("compose_project") or "")[:64]})
    ssh = rep.get("ssh") if isinstance(rep.get("ssh"), dict) else {}
    config = ssh.get("config") if isinstance(ssh.get("config"), dict) else {}
    info.ssh_ports = {int(v) for v in str(config.get("port") or "").split() if v.isdigit() and 0 < int(v) < 65536}
    services = rep.get("services") if isinstance(rep.get("services"), list) else []
    info.ssh_unit = "sshd.socket" if "sshd.service" in services else "ssh.socket"
    return info


def describe(p: Port, info: HostInfo) -> None:
    """Кто слушает порт и что это за служба: контейнер, сокет systemd, процесс, справочник портов."""
    proc = p.process or info.procs.get((p.proto, p.port), "")
    p.process = proc
    entry: Entry | None = None
    pub = info.published.get((p.proto, p.port))
    if pub is not None or proc == "docker-proxy":
        # docker-proxy - посредник Docker: служба внутри контейнера, опубликовавшего этот порт
        p.origin = "docker"
        if pub is not None:
            p.container, p.image, p.compose = pub["name"], pub["image"], pub["compose"]
            p.container_port = pub["container_port"]
            entry = _image_entry(p.image) or PORTS.get(p.container_port)
    elif proc in ("systemd", "init"):
        # сокет держит PID 1: служба запускается по подключению (сокет-активация)
        p.origin = "systemd"
        if p.proto == "tcp" and (p.port in info.ssh_ports or p.port == 22):
            entry, p.unit = SSH, info.ssh_unit
    elif proc:
        p.origin = "process"
        entry = PROCESSES.get(proc)
    if entry is None and p.origin != "docker" and p.proto == "tcp" and p.port in info.ssh_ports:
        entry = SSH
    # SSH по ответу скана - на любом порту; HTTP(S) - только если порт не из справочника (9090 - Prometheus)
    entry = entry or (SSH if p.service == "ssh" else None) or PORTS.get(p.port) or SCAN_SERVICES.get(p.service)
    if entry is not None:
        name, kind, risk = entry
        p.name = name or image_base(p.image)
        p.kind = kind
        p.risk = _risk(kind, risk, p.port)


def _verdict(p: Port) -> str:
    """Пометка без находок: по итогу фаервола, скану снаружи и справочнику."""
    if p.reach == "filtered":
        return "closed"
    if p.reach == "allowlist":
        return "limited"
    if p.outside == "closed" and p.reach in ("", "unknown"):
        return "closed"
    if p.risk == DANGER:
        return "danger"
    if p.risk == PUBLIC or (not p.kind and p.port in TYPICAL_PORTS):
        return "expected"
    return "unusual"


def classify(ports: list[Port], findings: Iterable[FindingLike]) -> list[Port]:
    """Пометка каждого порта по находкам (open и accepted) на нем, без находок - по справочнику."""
    findings = list(findings)
    for p in ports:
        hits = []
        for f in findings:
            where = location_port(f.location)
            if where is None or where[1] != p.port or (_is_ip(where[0]) and where[0] != p.ip):
                continue
            hits.append(f)
        exposure = [f for f in hits if f.rule_id.startswith(("exposure.public_port.", "exposure.mgmt_service.",
                                                             "service."))]
        open_hits = [f for f in hits if f.status == "open"]
        p.findings = len(open_hits)
        p.rules = sorted({f.rule_id for f in open_hits})[:10]
        if any(f.status == "open" for f in exposure):
            p.verdict = "extra"
        elif exposure:
            p.verdict = "accepted"
            untils = [f.accepted_until for f in exposure if f.accepted_until is not None]
            p.accepted_until = min(untils) if untils else None
        elif open_hits:
            p.verdict = "issues"
        else:
            p.verdict = _verdict(p)
    return ports


def from_scan(result: dict | None) -> list[Port]:
    """Открытые порты из результата discovery/external."""
    out: list[Port] = []
    for h in (result or {}).get("hosts") or []:
        if not isinstance(h, dict):
            continue
        for item in h.get("open_ports") or []:
            if isinstance(item, dict) and isinstance(item.get("port"), int):
                out.append(Port(ip=str(h.get("ip", ""))[:64], port=item["port"],
                                service=str(item.get("service") or "")[:32], product=_product(item),
                                product_how=_product_how(item), version_hidden=version_hidden(item),
                                cdn=cdn_name(item)))
    return sorted(out, key=lambda p: (p.port, p.ip))


def from_report(report: dict | None) -> list[Port]:
    """Что слушает на всех интерфейсах по данным сервера."""
    seen: dict[tuple[str, int], Port] = {}
    for x in (report or {}).get("listening") or []:
        if isinstance(x, dict) and x.get("address") in ALL_IFACES and isinstance(x.get("port"), int):
            proto = str(x.get("proto") or "tcp")[:8]
            seen.setdefault((proto, x["port"]), Port(ip="", port=x["port"], proto=proto,
                                                     process=str(x.get("process") or "")[:64]))
    return sorted(seen.values(), key=lambda p: (p.port, p.proto))


def scanned_ports(result: dict | None) -> set[int] | None:
    """Порты, которые скан проверял. None - старый результат без списка."""
    return port_set((result or {}).get("scanned_ports"))


def port_set(ports) -> set[int] | None:
    """Список портов из результата сканера: числа и диапазоны [от, до] (глубокий скан всех
    65535 портов приходит как [[1, 65535]], external.compact_ports). None - списка нет."""
    if not isinstance(ports, list):
        return None
    out: set[int] = set()
    for p in ports[:70000]:
        if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536:
            out.add(p)
        elif (isinstance(p, list) and len(p) == 2 and all(isinstance(x, int) and not isinstance(x, bool) for x in p)
              and 0 < p[0] <= p[1] < 65536):
            out.update(range(p[0], p[1] + 1))
    return out


def listen_ports(report: dict | None, limit: int = 256) -> list[int]:
    """TCP-порты сервера, которые стоит проверить снаружи: слушают на всех интерфейсах
    или опубликованы контейнерами. Сканер добавляет их к своему списку портов."""
    ports = {p.port for p in from_report(report) if p.proto == "tcp" and 0 < p.port < 65536}
    ports |= {port for proto, port in host_info(report).published if proto == "tcp" and 0 < port < 65536}
    return sorted(ports)[:limit]


# ---------------------------------------------------------------- фаервол сервера
FW_ACCESS = ("open", "allowlist", "filtered", "docker_bypass", "unknown")
_FW_RANK = {"open": 4, "docker_bypass": 4, "unknown": 3, "allowlist": 2, "filtered": 1}
MAX_ALLOW = 32


def firewall_ports(report: dict | None) -> dict[tuple[str, int, str], dict] | None:
    """Итог агента по портам: (proto, port, address) -> запись. None - агент старый, поля нет."""
    rep = report if isinstance(report, dict) else {}
    fw = rep.get("firewall") if isinstance(rep.get("firewall"), dict) else {}
    items = fw.get("ports")
    if not isinstance(items, list):
        return None
    out: dict[tuple[str, int, str], dict] = {}
    for x in items[:1024]:
        if not isinstance(x, dict) or x.get("access") not in FW_ACCESS:
            continue
        port, proto = x.get("port"), x.get("proto")
        if not isinstance(port, int) or not 0 < port < 65536 or proto not in ("tcp", "udp"):
            continue
        allow = [str(a)[:64] for a in (x.get("allow") or []) if isinstance(a, str)][:MAX_ALLOW]
        more = x.get("allow_more") if isinstance(x.get("allow_more"), int) else 0
        out[(proto, port, str(x.get("address") or "")[:64])] = {
            "access": x["access"], "allow": allow, "allow_more": max(0, min(more, 1 << 20)),
            "ifaces": [str(i)[:32] for i in (x.get("ifaces") or []) if isinstance(i, str)][:8],
            "via": x.get("via") if x.get("via") in ("docker", "nat") else "",
            "reason": str(x.get("reason") or "")[:120]}
    return out


def _fw_for(p: Port, fw: dict[tuple[str, int, str], dict]) -> dict | None:
    """Запись агента для порта: по всем интерфейсам или по адресу из скана. Если сокетов
    несколько (0.0.0.0 и ::), берется самый открытый итог."""
    hits = [v for (proto, port, addr), v in fw.items()
            if proto == p.proto and port == p.port and (addr in ALL_IFACES or (p.ip and addr == p.ip))]
    if not hits:
        return None
    best = max(hits, key=lambda v: _FW_RANK[v["access"]])
    if best["access"] == "allowlist":
        allow = sorted({a for v in hits if v["access"] == "allowlist" for a in v["allow"]})
        best = {**best, "allow": allow[:MAX_ALLOW],
                "allow_more": sum(v["allow_more"] for v in hits if v["access"] == "allowlist")
                + max(0, len(allow) - MAX_ALLOW)}
    return best


def parse_egress(text: str, limit: int = 64) -> list[IPNet]:
    """Адреса и подсети через запятую или пробел; ошибочные пропускаются."""
    out: list[IPNet] = []
    for part in re.split(r"[,\s]+", text or ""):
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
        if len(out) >= limit:
            break
    return out


def _allow_nets(allow: list[str]) -> tuple[list[IPNet], bool]:
    """Подсети белого списка и признак, что список разобран целиком (без ipset и т. п.)."""
    nets: list[IPNet] = []
    whole = True
    for a in allow:
        try:
            nets.append(ipaddress.ip_network(a, strict=False))
        except ValueError:
            whole = False
    return nets, whole


def egress_allowed(egress: list[IPNet], allow: list[str]) -> bool:
    nets, _ = _allow_nets(allow)
    return any(e.version == n.version and e.overlaps(n) for e in egress for n in nets)


def apply_firewall(p: Port, fw: dict, egress: list[IPNet]) -> None:
    """Итог «Снаружи» по правилам фаервола с поправкой на скан снаружи."""
    access = fw["access"]
    p.firewall, p.allow, p.allow_more = access, fw["allow"], fw["allow_more"]
    p.ifaces, p.via, p.fw_reason = fw["ifaces"], fw["via"], fw["reason"]
    p.reach, p.scan_note = access, ""
    p.panel_allowed = access == "allowlist" and egress_allowed(egress, p.allow)
    if p.outside == "open":
        if access == "allowlist":
            _, whole = _allow_nets(p.allow)
            if p.panel_allowed:
                p.scan_note = "allowlisted"
            elif egress and whole and not p.allow_more:
                # адрес панели известен и не в списке, а скан достучался: правила разобраны не так
                p.scan_note, p.reach = "mismatch", "unknown"
            else:
                p.scan_note = "likely"
        elif access == "filtered":
            p.scan_note, p.reach = "mismatch", "unknown"
    elif p.outside == "closed" and access in ("open", "docker_bypass"):
        # правила сервера пускают всех, значит панель видит то же, что любой адрес в интернете
        p.scan_note, p.reach = "upstream", "filtered"


PROBE_STATES = ("open", "closed", "filtered")


def _node_allowed(p: Port, node_ip: str) -> bool:
    if p.firewall != "allowlist" or not node_ip:
        return False
    try:
        net = ipaddress.ip_network(node_ip, strict=False)
    except ValueError:
        return False
    return egress_allowed([net], p.allow)


def apply_probe(p: Port, results: list[ProbeResult]) -> None:
    """Итог «Снаружи» по узлам проверки: их результат важнее правил фаервола и скана с адреса панели."""
    hits = [r for r in results if p.proto == "tcp" and r.port == p.port and (not p.ip or r.ip == p.ip)]
    if not hits:
        return
    rows = []
    for r in sorted(hits, key=lambda r: (r.at, r.node), reverse=True):
        allowed = _node_allowed(p, r.node_ip)
        rows.append((r, allowed))
    p.probes = [{"node": r.node, "ip": r.ip, "state": r.state, "at": r.at, "ms": r.ms, "allowed": allowed}
                for r, allowed in rows][:8]
    valid = [(r, a) for r, a in rows if r.state in PROBE_STATES]
    if not valid:
        return
    # доказательство - всё, кроме «открыт» с узла из белого списка. Из доказательств главный -
    # «открыт» (хоть откуда-то из интернета порт доступен), затем самый свежий
    proof = [(r, a) for r, a in valid if not (a and r.state == "open")]
    main, allowed = (max(proof, key=lambda x: (x[0].state == "open", x[0].at)) if proof else valid[0])
    p.probe, p.probe_node, p.probe_at, p.probe_ms, p.probe_allowed = (
        main.state, main.node, main.at, main.ms, allowed)
    if not proof:
        return
    if main.state == "open":
        if p.firewall in ("allowlist", "filtered"):
            # правила закрывают порт для адреса узла, а узел достучался: правила разобраны не так
            p.probe_note = "mismatch"
        if p.reach != "docker_bypass":
            p.reach = "open"
        if p.scan_note == "mismatch":
            p.scan_note = ""
        return
    # узел не достучался
    if p.reach in ("open", "docker_bypass"):
        p.probe_note, p.reach = "upstream", "filtered"
    elif p.reach in ("", "unknown"):
        p.reach = "filtered"
    if p.outside == "open" and p.scan_note in ("", "mismatch"):
        # скан с адреса панели достучался, а узел - нет: похоже, панель в списке
        p.scan_note = "likely"


def is_reachable(p: Port) -> bool:
    """Доступен ли порт из интернета: по итогу фаервола, без него - по скану. Не подтвержденное
    снаружи (listening, nat) - нет: правила пускают всех, но интернет до сервера может не доходить."""
    if p.verdict in UNCONFIRMED:
        return False
    if p.reach:
        return p.reach in ("open", "docker_bypass")
    return p.outside == "open"


# ---------------------------------------------------------------- адреса сервера и NAT
UNCONFIRMED = ("listening", "nat")
MAX_ADDRESSES = 32
# адреса для документации (RFC 5737, RFC 3849): в примерах и тестах ими обозначают публичные адреса,
# в настоящем интернете их нет
DOC_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                                    "2001:db8::/32"))


def _addr(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def norm_ip(value: object) -> str:
    """Адрес в каноническом виде; "" - не адрес."""
    ip = _addr(value)
    return str(ip) if ip is not None else ""


def is_public_ip(value: object) -> bool:
    """Публичный адрес: не частный, не CGNAT, не служебный (адреса для документации - публичные)."""
    ip = _addr(value)
    if ip is None:
        return False
    if any(ip.version == n.version and ip in n for n in DOC_NETS):
        return True
    return scope.ip_class(ip) == "public"


def _own(ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
    return ip is not None and not (ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast)


def server_addresses(report: dict | None) -> tuple[list[str], bool]:
    """Адреса сервера по снимку и признак, что это адреса интерфейсов от агента (полный список).
    Старый агент адресов интерфейсов не присылает: тогда известны только конкретные адреса,
    на которых слушают службы, и по ним нельзя сказать, что публичного адреса у сервера нет."""
    rep = report if isinstance(report, dict) else {}
    host = rep.get("host") if isinstance(rep.get("host"), dict) else {}
    out: list[str] = []
    raw = host.get("addresses")
    for a in raw[:64] if isinstance(raw, list) else []:
        ip = _addr(a)
        if _own(ip) and str(ip) not in out:
            out.append(str(ip))
    complete = bool(out)
    for x in (rep.get("listening") or [])[:2000]:
        ip = _addr(x.get("address")) if isinstance(x, dict) else None
        if _own(ip) and str(ip) not in out:
            out.append(str(ip))
    return out[:MAX_ADDRESSES], complete


@dataclass
class Placement:
    """Где сервер: public - у него свой публичный адрес; nat - за NAT (на интерфейсах только частные
    адреса, а агент приходит с публичного nat_ip); private - во внутренней сети без выхода с публичного
    адреса; "" - не известно (старый агент без адресов интерфейсов)."""

    state: str = ""
    addresses: list[str] = field(default_factory=list)
    complete: bool = False
    nat_ip: str = ""

    def foreign(self, ip: str) -> bool:
        """Адрес скана или узла проверки - не адрес сервера (шлюз NAT, другой хост). Решается только
        по полному списку адресов: по адресам сокетов старого агента нельзя."""
        if not ip or not (self.state == "nat" or self.complete):
            return False
        return norm_ip(ip) not in self.addresses


def placement(report: dict | None, outside_ips: Iterable[str] = ()) -> Placement:
    """outside_ips - адреса снаружи в порядке доверия: с какого адреса приходит агент (remote_ip),
    адрес из цели объекта."""
    addrs, complete = server_addresses(report)
    if any(is_public_ip(a) for a in addrs):
        return Placement("public", addrs, complete)
    if not complete:
        return Placement("", addrs, False)
    exits = [n for n in map(norm_ip, outside_ips) if n and is_public_ip(n) and n not in addrs]
    if exits:
        return Placement("nat", addrs, True, exits[0])
    return Placement("private", addrs, True)


def _confirmed(p: Port, place: Placement) -> bool:
    """Видна ли служба снаружи: открыта в скане или с узла проверки на адресе сервера; у сервера
    публичный адрес; адреса не известны, а правила фаервола пускают всех (как раньше)."""
    if p.outside == "open" or (p.probe == "open" and not p.probe_allowed):
        return True
    if place.state == "public":
        return True
    return place.state == "" and p.reach in ("open", "docker_bypass")


def scan_foreign(scan: dict | None, place: Placement | None) -> bool:
    """Скан проверял не адрес сервера (шлюз NAT): его порты серверу не приписываются."""
    if scan is None or place is None:
        return False
    ips = [str(h.get("ip") or "") for h in (scan.get("hosts") or []) if isinstance(h, dict) and h.get("ip")]
    if not ips:
        return place.state == "nat"
    return all(place.foreign(ip) for ip in ips)


def port_key(proto: str, port: int) -> str:
    """Ключ порта в Asset.expected_ports: tcp/8443."""
    return f"{proto}/{port}"


def build(scan: dict | None, findings: Iterable[FindingLike], report: dict | None,
          expected: Iterable[str] = (), egress: list[IPNet] | None = None,
          probes: list[ProbeResult] | None = None, place: Placement | None = None) -> list[Port]:
    """Порты объекта: службы сервера (report) вместе с последним сканом снаружи (scan).

    Порт сервера, открытый в скане, получает адрес, службу и находки скана; порты скана, которых
    нет среди служб сервера (слушают на конкретном адресе, проброшены снаружи), идут отдельно.
    Если агент прислал итог фаервола по портам, «Снаружи» и оценка идут по нему (egress -
    адреса выхода сканера панели для пометки белого списка). probes - результаты узлов проверки:
    они важнее правил и скана.

    place - где сервер (placement): скан и узлы по чужому адресу (шлюз NAT) серверу не приписываются,
    а не подтвержденные снаружи службы получают оценку listening или nat. None - как раньше."""
    info = host_info(report)
    ports = from_report(report) if report is not None else []
    foreign = place.foreign if place is not None else (lambda ip: False)
    nat_open: set[int] = set()
    if scan is not None:
        scanned = scanned_ports(scan)
        by_port: dict[int, list[Port]] = {}
        for s in from_scan(scan):
            if foreign(s.ip):
                nat_open.add(s.port)
            else:
                by_port.setdefault(s.port, []).append(s)
        own_scan = not scan_foreign(scan, place)
        for p in ports:
            hits = by_port.pop(p.port, None) if p.proto == "tcp" else None
            if hits:
                p.ip, p.service, p.product, p.outside = hits[0].ip, hits[0].service, hits[0].product, "open"
                p.product_how = hits[0].product_how
                p.version_hidden, p.cdn = hits[0].version_hidden, hits[0].cdn
            elif not own_scan:
                p.outside = ""  # скан проверял шлюз NAT, а не сервер
            elif p.proto == "tcp" and scanned is not None and p.port in scanned:
                p.outside = "closed"
            else:
                p.outside = "unscanned"
        for rest in by_port.values():
            for s in rest:
                s.outside = "open"
                ports.append(s)
    for p in ports:
        describe(p, info)
    fw = firewall_ports(report)
    if fw is not None:
        for p in ports:
            hit = _fw_for(p, fw)
            if hit is not None:
                apply_firewall(p, hit, egress or [])
    if probes and place is not None:
        nat_open |= {r.port for r in probes if foreign(r.ip) and r.state == "open"}
        probes = [r for r in probes if not foreign(r.ip)]
    if probes:
        for p in ports:
            apply_probe(p, probes)
    classify([p for p in ports if p.outside == "open"], findings)
    for p in ports:
        if p.outside != "open" or p.reach in ("filtered", "allowlist"):
            # закрыт или только для белого списка: находки скана с адреса панели этого не меняют
            p.verdict = _verdict(p)
    if place is not None:
        for p in ports:
            p.nat_open = p.proto == "tcp" and p.port in nat_open and p.outside != "open"
            if p.verdict in ("danger", "expected", "unusual") and not _confirmed(p, place):
                p.verdict = "nat" if p.nat_open and place.state == "nat" else "listening"
    wanted = set(expected)
    for p in ports:
        if port_key(p.proto, p.port) in wanted:
            p.wanted = True
            if p.verdict in ("danger", "unusual"):
                p.verdict = "expected"
    return sorted(ports, key=lambda p: (p.port, p.proto, p.ip))
