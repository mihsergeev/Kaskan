"""Связь сайт - сервер: на каком сервере работает сайт.

Сайт «работает на» сервере, если публичный IP сайта совпадает с публичным адресом сервера.
- Адреса сайта: адреса последнего скана сайта, у которого они есть (хосты скана и записи A/AAAA,
  jobs.facts.ips; у старых задач до миграции 0048 - первый хост first_ip) и IP прямо в цели.
- Адреса сервера - только подтвержденные панелью: IP в цели, адрес, с которого приходит агент или
  разовый запуск (remote_ip действующих подключений; сайт за NAT, сервер которого выходит с адреса
  сайта), адрес сбора по SSH (jobs.facts.ip) и адреса последнего скана сервера (jobs.facts.ips).
  Адреса из отчета агента (на которых слушают службы, summary.addresses, и адреса интерфейсов) - его
  самоотчет: агент мог бы записать туда публичный IP чужого сайта, стать его «сервером», и находки
  сайта закрывались бы по версиям этого агента (app/match/services.py). Такой адрес учитывается,
  только если он уже подтвержден одним из способов выше.
- Только публичные адреса: одинаковый частный IP у разных объектов (10.0.0.5 в двух сетях,
  адрес за NAT) ничего не говорит. Объект самой панели (system) не связывается.
- Несколько серверов с одним IP (NAT, балансировщик) - сайт связан со всеми.
- Через что: веб-служба сервера на порту сайта (summary.web, app/snapshot_facts.py):
  «через caddy на 443». Сначала порт из цели сайта, затем 443, 8443, 80, 8080.

Почему на лету, а не таблицей: связь меняется от многих событий (новый скан сайта с другим DNS,
другой адрес агента, новый снимок, смена цели, удаление объекта). Хранимую таблицу пришлось бы
пересчитывать в каждом из этих мест, а ошибка в любом оставила бы устаревшую связь. Здесь же
четыре коротких запроса по индексам (последний снимок по первичному ключу в пределах объекта,
последние задачи по (asset_id, kind), подключения по asset_id) и только маленькие столбцы:
jobs.facts и host_snapshots.summary, без report и result. DNS при этом не запрашивается.
"""

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from app import scope, targets
from app.models import Asset, HostConnection, HostSnapshot, Job

SCAN_KINDS = ("discovery", "external")
PORT_ORDER = (443, 8443, 80, 8080)


@dataclass
class Link:
    site_id: int
    host_id: int
    via: str = ""
    port: int | None = None


@dataclass
class Links:
    # сайт -> серверы и сервер -> сайты, в порядке имен
    by_site: dict[int, list[Link]] = field(default_factory=dict)
    by_host: dict[int, list[Link]] = field(default_factory=dict)
    names: dict[int, tuple[str, str]] = field(default_factory=dict)  # id -> (имя, цель)
    tls: dict[int, datetime | None] = field(default_factory=dict)  # сайт -> ближайший срок TLS


def _ip(value: object) -> str:
    if not isinstance(value, str) or len(value) > 64:
        return ""
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        return ""


def _public(ip: str) -> bool:
    """Публичный адрес: частные, CGNAT, служебные и документационные - нет (scope.ip_class)."""
    try:
        return scope.ip_class(ipaddress.ip_address(ip)) == "public"
    except ValueError:
        return False


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


def _dt(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def pick_web(web: Iterable[dict], port: int | None) -> tuple[str, int | None]:
    """Веб-служба сервера для сайта: (имя, порт). Сначала порт из цели сайта, затем обычные веб-порты."""
    by_port = {w["port"]: w for w in web if isinstance(w, dict) and isinstance(w.get("port"), int)}
    for p in ([port] if port else []) + list(PORT_ORDER):
        w = by_port.get(p)
        if w is not None and isinstance(w.get("name"), str) and w["name"]:
            return w["name"][:64], p
    return "", None


def match(sites: dict[int, set[str]], hosts: dict[int, set[str]]) -> dict[int, list[int]]:
    """Сайт -> серверы с общим публичным адресом. Чистая функция."""
    owners: dict[str, list[int]] = {}
    for host_id, ips in hosts.items():
        for ip in ips:
            if _public(ip):
                owners.setdefault(ip, []).append(host_id)
    out: dict[int, list[int]] = {}
    for site_id, ips in sites.items():
        found = sorted({h for ip in ips if _public(ip) for h in owners.get(ip, [])})
        if found:
            out[site_id] = found
    return out


async def load(db: AsyncSession) -> Links:
    """Связи всех сайтов и серверов (без объекта панели)."""
    rows = (await db.execute(select(Asset.id, Asset.kind, Asset.name, Asset.target)
                             .where(Asset.kind.in_(("host", "site")), Asset.system == ""))).all()
    links = Links()
    kinds: dict[int, str] = {}
    site_port: dict[int, int | None] = {}
    site_ips: dict[int, set[str]] = {}
    host_ips: dict[int, set[str]] = {}
    for asset_id, kind, name, target in rows:
        kinds[asset_id] = kind
        links.names[asset_id] = (name, target)
        try:
            parsed = targets.parse(kind, target)
        except targets.TargetError:
            parsed = None
        own = {str(parsed.ip)} if parsed is not None and parsed.ip is not None else set()
        if kind == "site":
            site_ips[asset_id] = own
            site_port[asset_id] = parsed.port if parsed is not None else None
        else:
            host_ips[asset_id] = own
    if not site_ips or not host_ips:
        return links
    hosts, ids = list(host_ips), list(kinds)

    for asset_id, remote in await db.execute(
        select(HostConnection.asset_id, HostConnection.remote_ip)
        .where(HostConnection.asset_id.in_(hosts), HostConnection.status == "active")
    ):
        if ip := _ip(remote):
            host_ips[asset_id].add(ip)

    # последний принятый снимок (id): collected_at присылает агент
    latest = (
        select(HostSnapshot.id).where(HostSnapshot.asset_id.in_(hosts))
        .ext(distinct_on(HostSnapshot.asset_id)).order_by(HostSnapshot.asset_id, HostSnapshot.id.desc())
        .subquery()
    )
    web: dict[int, list[dict]] = {}
    for asset_id, summary in await db.execute(
        select(HostSnapshot.asset_id, HostSnapshot.summary).join(latest, latest.c.id == HostSnapshot.id)
    ):
        # summary.addresses - самоотчет агента: в адреса сервера не идет (см. начало модуля)
        web[asset_id] = [w for w in _list(_dict(summary).get("web")) if isinstance(w, dict)]

    # последняя успешная задача каждого вида: только короткие факты (jobs.facts), без result
    latest_jobs = (
        select(Job.id).where(Job.asset_id.in_(ids), Job.status == "succeeded",
                             Job.kind.in_((*SCAN_KINDS, "collect")))
        .ext(distinct_on(Job.asset_id, Job.kind)).order_by(Job.asset_id, Job.kind, Job.id.desc())
        .subquery()
    )
    decided: set[int] = set()
    for asset_id, kind, raw in await db.execute(
        select(Job.asset_id, Job.kind, Job.facts).join(latest_jobs, latest_jobs.c.id == Job.id).order_by(Job.id.desc())
    ):
        jf = _dict(raw)
        if kind == "collect":
            if asset_id in host_ips and (ip := _ip(jf.get("ip"))):
                host_ips[asset_id].add(ip)
            continue
        # самый свежий скан с адресами решает (DNS сайта мог смениться)
        found = [ip for ip in map(_ip, _list(jf.get("ips")) or [jf.get("first_ip")]) if ip]
        if asset_id in site_ips and found and asset_id not in decided:
            decided.add(asset_id)
            site_ips[asset_id] |= set(found)
        elif asset_id in host_ips:
            host_ips[asset_id] |= set(found)
        if asset_id in site_ips and asset_id not in links.tls and jf.get("hosts"):
            dates = [d for d in map(_dt, _list(jf.get("not_after"))) if d is not None]
            links.tls[asset_id] = min(dates) if dates else None

    order = lambda i: (links.names[i][0].lower(), i)  # noqa: E731
    for site_id, host_list in match(site_ips, host_ips).items():
        for host_id in host_list:
            via, port = pick_web(web.get(host_id, []), site_port.get(site_id))
            link = Link(site_id=site_id, host_id=host_id, via=via, port=port)
            links.by_site.setdefault(site_id, []).append(link)
            links.by_host.setdefault(host_id, []).append(link)
    for items in links.by_site.values():
        items.sort(key=lambda link: order(link.host_id))
    for items in links.by_host.values():
        items.sort(key=lambda link: order(link.site_id))
    return links
