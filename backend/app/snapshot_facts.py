"""Короткие факты снимка (host_snapshots.summary): то, что показывают список объектов, обзор и отчеты.

Полный отчет коллектора (host_snapshots.report) - десятки и сотни КБ JSONB в TOAST. Чтобы список
объектов и первая страница отчета не распаковывали его по каждому объекту, при сохранении снимка
отсюда считается маленький JSONB summary (строки обрезаны, адресов не больше MAX_ADDRESSES).
Считается в слушателе ORM (app/models.py) при вставке снимка и при смене report, поэтому годится
для любого места, где создается снимок (сбор сервера, кластер, самопроверка панели).
Миграция 0045 заполняет summary у последних снимков, которые были до нее.

web - кто держит веб-порты сервера (80, 443, 8080, 8443): контейнер Docker по опубликованному порту
(имя образа без реестра и тега: caddy, nginx) или процесс. Нужно связи сайт - сервер (app/site_links.py):
«работает через caddy на 443». Миграция 0048 дописывает web последним снимкам.

kubernetes - сервер оказался узлом Kubernetes (агент видит k0s, k3s, rke2, microk8s, kubeadm или
kubelet): карточка сервера предлагает подключить кластер помощником. В кластер агент не ходит.

Данные отчета - недоверенный ввод: берутся только ожидаемые типы, строки обрезаются.
"""

import ipaddress

from app import exposure

MAX_ADDRESSES = 6
MAX_WEB = 8


def _str(value: object, limit: int) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _addresses(report: dict) -> list[str]:
    """Конкретные адреса, на которых слушают службы сервера (без loopback, link-local и «все интерфейсы»).
    Цель объекта отбрасывается при чтении (reports.host_info): здесь объекта не знаем. Только для показа:
    это самоотчет агента, связь сайт - сервер по нему не строится (app/site_links.py)."""
    out: list[str] = []
    listening = report.get("listening")
    for lst in listening if isinstance(listening, list) else []:
        addr = _str(_dict(lst).get("address"), 64).strip("[]")
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_unspecified or ip.is_link_local or addr in out:
            continue
        out.append(addr)
        if len(out) >= MAX_ADDRESSES:
            break
    return out


def _web(report: dict) -> list[dict]:
    """Веб-порты сервера и кто на них: [{"port": 443, "name": "caddy", "origin": "docker"}]."""
    info = exposure.host_info(report)
    ports: set[int] = set()
    listening = report.get("listening")
    for lst in listening if isinstance(listening, list) else []:
        item = _dict(lst)
        port, addr = item.get("port"), _str(item.get("address"), 64)
        if (isinstance(port, int) and port in exposure.WEB_PORTS and str(item.get("proto") or "tcp") == "tcp"
                and not addr.startswith("127.") and addr not in ("::1", "[::1]")):
            ports.add(port)
    ports |= {port for proto, port in info.published if proto == "tcp" and port in exposure.WEB_PORTS}
    out: list[dict] = []
    for port in sorted(ports)[:MAX_WEB]:
        pub = info.published.get(("tcp", port))
        proc = info.procs.get(("tcp", port), "")
        if pub is not None:
            name, origin = exposure.image_base(pub["image"]) or pub["name"], "docker"
        elif proc and proc != "docker-proxy":
            name, origin = proc, "process"
        else:
            name, origin = ("docker" if proc else ""), ("docker" if proc else "")
        out.append({"port": port, "name": name[:64], "origin": origin})
    return out


def summarize(mode: str, report: object) -> dict:
    """Факты для списка и сводок из отчета снимка."""
    rep = _dict(report)
    if mode == "k8s":
        nodes = rep.get("nodes")
        return {"k8s": _str(_dict(rep.get("version")).get("git_version"), 64),
                "nodes": len(nodes) if isinstance(nodes, list) else None}
    host = _dict(rep.get("host"))
    docker = _dict(rep.get("docker"))
    containers = docker.get("containers")
    return {
        "os_name": _str(_dict(host.get("os")).get("pretty_name"), 200),
        "kernel": _str(_dict(host.get("kernel")).get("release"), 128),
        "virtualization": _str(host.get("virtualization"), 32),
        "docker": docker.get("present") is True,
        "docker_version": _str(docker.get("version"), 64),
        # длина docker.containers как есть (бейдж списка); в сведениях сервера - только при docker.present
        "containers": len(containers) if isinstance(containers, list) else None,
        "addresses": _addresses(rep),
        "web": _web(rep),
        # сервер - узел Kubernetes: дистрибутив (k0s, k3s, ...), подсказка подключить кластер
        "kubernetes": _str(host.get("kubernetes"), 16),
    }
