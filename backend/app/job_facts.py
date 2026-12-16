"""Короткие факты результата задачи (jobs.facts): то, что список объектов показывает из последних
сканов и сборов (app/asset_facts.py).

Результат внешнего скана или сбора - сотни КБ JSONB в TOAST, а список объектов брал из него пять
маленьких частей, и каждое обращение к result заново распаковывало его целиком: на сотне объектов
это сотни миллисекунд. Факты считаются слушателем ORM (app/models.py) при записи result, миграция 0047
заполняет их у последних задач каждого вида, которые были до нее.

Миграция 0048 дописывает к ним то, что нужно вкладкам по типу и связи сайт - сервер (app/site_links.py):
адреса скана и DNS (ips), открытые порты (ports, open_ports), узлы кластера (nodes) и заголовки
безопасности главной страницы (headers).

Результат пишет сканер и коллектор - это недоверенный ввод: берутся только ожидаемые типы,
строки обрезаются, списки ограничены.
"""

import ipaddress

KINDS = ("discovery", "external", "k8s", "collect")
MAX_DATES = 200
MAX_IPS = 16
MAX_PORTS = 32
# заголовки безопасности, которые видит скан главной страницы (scanner discovery._KEEP_HEADERS)
SEC_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options")


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _text(value: object) -> str | None:
    """Строка JSON как есть (обрезанная), иначе None - как ->> для не-строк, которые потом отбрасываются."""
    return value[:64] if isinstance(value, str) else None


def _ip(value: object) -> str:
    if not isinstance(value, str) or len(value) > 64:
        return ""
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        return ""


def _count(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _ips(hosts: list, dns: dict) -> list[str]:
    """Адреса, которые нашел скан: хосты скана и записи A/AAAA (у пассивного скана есть только DNS)."""
    out: list[str] = []
    records = [r for t in ("A", "AAAA") for r in (dns.get(t) if isinstance(dns.get(t), list) else [])]
    for raw in [_dict(h).get("ip") for h in hosts] + records:
        ip = _ip(raw)
        if ip and ip not in out:
            out.append(ip)
        if len(out) >= MAX_IPS:
            break
    return out


def _headers(hosts: list) -> list[str] | None:
    """Какие заголовки безопасности отдала главная страница: HTTPS (сначала 443), иначе HTTP.
    None - веб-ответа в скане нет."""
    answers: list[tuple[int, int, dict]] = []
    for h in hosts:
        ports = _dict(h).get("open_ports")
        for p in ports if isinstance(ports, list) else []:
            http = _dict(_dict(p).get("http"))
            headers = http.get("headers")
            if not http or http.get("error") or not isinstance(headers, dict):
                continue
            port = _count(_dict(p).get("port")) or 0
            answers.append((0 if http.get("tls") else 1, 0 if port == 443 else 1, headers))
    if not answers:
        return None
    headers = min(answers, key=lambda a: (a[0], a[1]))[2]
    return [h for h in SEC_HEADERS if h in headers]


def summarize(kind: str, result: object) -> dict | None:
    if kind not in KINDS or not isinstance(result, dict):
        return None
    hosts = result.get("hosts")
    hosts = hosts if isinstance(hosts, list) else []
    dates: list[str] = []
    for h in hosts:
        ports = _dict(h).get("open_ports")
        for p in ports if isinstance(ports, list) else []:
            when = _dict(_dict(_dict(p).get("http")).get("tls")).get("not_after")
            if isinstance(when, str) and len(dates) < MAX_DATES:
                dates.append(when[:40])
    hosts_up = _dict(result.get("summary")).get("hosts_up")
    pods = _dict(result.get("counts")).get("pods")
    ports: set[int] = set()
    open_ports = 0
    for h in hosts:
        items = _dict(h).get("open_ports")
        for p in items if isinstance(items, list) else []:
            port = _count(_dict(p).get("port"))
            if port is not None and 0 < port < 65536:
                open_ports += 1
                ports.add(port)
    return {
        "hosts": len(hosts),
        "not_after": dates,
        "hosts_up": hosts_up if isinstance(hosts_up, int) and not isinstance(hosts_up, bool) else None,
        "pods": pods if isinstance(pods, int) and not isinstance(pods, bool) else None,
        "ip": _text(result.get("ip")),
        "first_ip": _text(_dict(hosts[0]).get("ip")) if hosts else None,
        "ips": _ips(hosts, _dict(result.get("dns"))),
        "ports": sorted(ports)[:MAX_PORTS],
        "open_ports": open_ports,
        "nodes": _count(_dict(result.get("counts")).get("nodes")),
        "headers": _headers(hosts),
    }
