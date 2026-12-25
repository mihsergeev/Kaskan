"""Что на объекте - для бейджей в списке объектов.

Все берется из уже собранных данных, по одному запросу на источник для всего списка (без N+1):
- способ сбора: активные подключения сервера (SSH, агент) и доступ к API кластера;
- состояние сбора: на связи ли агент, нет ли ошибки (app/collector/status.py, по тем же строкам);
- агент сервера: подключен, ждет установки (токен выдан и не истек) или его нет - призыв «Подключить агент»;
- сборка агента: последняя ли, обновится ли сам (app/collector/agent_build.py, манифест панели читается
  один раз на список);
- контейнеры: длина docker.containers в последнем снимке сервера (короткие факты снимка summary,
  app/snapshot_facts.py: сам отчет report в списке не читается);
- срок сертификата TLS: самый ранний not_after в последнем успешном скане портов;
- хосты подсети: summary.hosts_up того же скана;
- поды кластера: counts.pods последнего сбора из Kubernetes (маленький result задачи, не сам снимок);
- имена в журналах сертификатов сайта: число строк surface_names;
- ОС: os_id и полное имя из последнего снимка сервера (summary);
- страна: офлайн по таблице (app/geoip.py) по первому публичному адресу из уже известных
  панели - IP в цели, адрес, с которого приходит агент, адрес последнего сбора по SSH или
  API кластера, адрес из последнего скана. DNS ради флага не запрашивается.

Для колонок вкладок по типу (тоже из коротких фактов, без report и result):
- сервер: ядро и веб-порты (summary), открытые снаружи порты последнего скана (jobs.facts.ports);
- сайт: заголовки безопасности главной страницы (jobs.facts.headers), срок домена (domain_status
  по регистрируемому домену), новые имена в журналах сертификатов за NEW_NAMES_DAYS;
- кластер: узлы (jobs.facts.nodes последнего сбора из Kubernetes);
- связь сайт - сервер (app/site_links.py): у сайта - runs_on, у сервера - sites;
- неполное сопоставление сервера: ошибки движков из host_match (app/match/health.py), только
  строки с ошибкой и только нужные поля stats.
"""

import asyncio
import ipaddress
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from app import geoip, job_facts, site_links, targets
from app.collector import agent_build
from app.collector import dist as dist_mod
from app.collector import status as conn_status
from app.config import get_settings
from app.match import health as match_health
from app.models import Asset, ClusterAccess, DomainStatus, HostConnection, HostSnapshot, Job, SurfaceName
from app.notify.watch import registrable_domain, site_host
from app.schemas import AssetFacts, CollectorStateOut, MatchErrorOut, MatchIssueOut, SiteLinkOut, WebServiceOut
from app.sessions import utcnow

# порядок показа способов сбора
COLLECTOR_ORDER = ("agent", "ssh", "once", "cluster", "api")
# «новые» имена в журналах сертификатов: появились за столько дней (и не при первой проверке)
NEW_NAMES_DAYS = 30


def _dt(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _target_ip(asset: Asset) -> str:
    """IP прямо в цели объекта (у подсети - нет: она может лежать в разных странах)."""
    if asset.kind == "network":
        return ""
    try:
        ip = targets.parse_asset(asset).ip
    except targets.TargetError:
        return ""
    return str(ip) if ip is not None else ""


def _ip(value: object) -> str:
    if not isinstance(value, str) or len(value) > 64:
        return ""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


async def load(db: AsyncSession, assets: list[Asset]) -> dict[int, AssetFacts]:
    facts = {a.id: AssetFacts() for a in assets}
    if not assets:
        return facts
    ids = [a.id for a in assets]
    hosts = [a.id for a in assets if a.kind == "host"]
    sites = [a.id for a in assets if a.kind == "site"]
    clusters = [a.id for a in assets if a.kind == "cluster"]
    collectors: dict[int, set[str]] = {}
    # адреса-кандидаты для страны, в порядке доверия
    addrs: dict[int, list[str]] = {a.id: [_target_ip(a)] for a in assets}
    collect_ip: dict[int, str] = {}
    scan_ip: dict[int, str] = {}

    if hosts:
        rows_conn = (await db.scalars(
            select(HostConnection).where(HostConnection.asset_id.in_(hosts),
                                         HostConnection.status.in_(("active", "pending")))
        )).all()
        now, poll = utcnow(), conn_status.poll_interval()
        conns = [c for c in rows_conn if c.status == "active"]
        for a in assets:
            # объект самой панели собирает данные без агента (app/selfcheck)
            if a.kind == "host" and not a.system:
                facts[a.id].agent = "none"
        for c in rows_conn:
            if c.mode != "agent" or facts[c.asset_id].agent == "":
                continue
            if c.status == "active":
                facts[c.asset_id].agent = "active"
            elif facts[c.asset_id].agent == "none" and c.enroll_expires_at is not None and c.enroll_expires_at > now:
                facts[c.asset_id].agent = "pending"
        s = get_settings()
        dists: dict[str, dist_mod.Dist] = {}
        for c in sorted(conns, key=lambda c: c.id):  # у сервера с двумя агентами - последний
            if c.mode == "agent" and facts[c.asset_id].agent:
                platform = dist_mod.agent_platform(c.agent_arch)[0]
                if platform not in dists:
                    dists[platform] = dist_mod.load(s.collector_dist, s.collector_pubkey, platform)
                ab = agent_build.for_connection(c, dists[platform])
                facts[c.asset_id].agent_update, facts[c.asset_id].agent_outdated = ab.state, ab.outdated
        states: dict[int, list[tuple[str, HostConnection, conn_status.ConnState]]] = {}
        for c in conns:
            collectors.setdefault(c.asset_id, set()).add(c.mode)
            states.setdefault(c.asset_id, []).append((c.mode, c, conn_status.state(c, now, poll)))
        # адрес, с которого приходит агент (или разовый запуск): сначала агент
        for c in sorted(conns, key=lambda c: (c.mode != "agent", -c.id)):
            addrs[c.asset_id].append(c.remote_ip)
        for asset_id, items in states.items():
            mode, c, st = max(items, key=lambda x: (conn_status.RANK[x[2].tone], x[0] == "agent"))
            facts[asset_id].collector_state = CollectorStateOut(connection_id=c.id, mode=mode, code=st.code,
                                                                tone=st.tone, since=st.since)
        # последний принятый снимок (id, а не collected_at от агента: его часы могут врать), из него - только короткие
        # факты (summary, app/snapshot_facts.py): большой report в списке не читается
        latest = (
            select(HostSnapshot.id).where(HostSnapshot.asset_id.in_(hosts))
            .ext(distinct_on(HostSnapshot.asset_id)).order_by(HostSnapshot.asset_id, HostSnapshot.id.desc())
            .subquery()
        )
        rows = await db.execute(
            select(HostSnapshot.asset_id, HostSnapshot.summary, HostSnapshot.os_id, HostSnapshot.os_version)
            .join(latest, latest.c.id == HostSnapshot.id)
        )
        for asset_id, summary, os_id, os_version in rows:
            item = facts[asset_id]
            summary = summary if isinstance(summary, dict) else {}
            item.containers = _int(summary.get("containers"))
            item.os_id = (os_id or "")[:64]
            pretty = summary.get("os_name") if isinstance(summary.get("os_name"), str) else ""
            item.os_name = (pretty.strip() or f"{os_id or ''} {os_version or ''}".strip())[:200]
            kernel = summary.get("kernel")
            item.kernel = kernel.strip()[:128] if isinstance(kernel, str) else ""
            web = summary.get("web") if isinstance(summary.get("web"), list) else []
            item.web = [WebServiceOut(port=w["port"], name=str(w.get("name") or "")[:64],
                                      origin=str(w.get("origin") or "")[:16])
                        for w in web if isinstance(w, dict) and _int(w.get("port"))][:8]
        for asset_id, mi in (await match_health.load(db, hosts)).items():
            facts[asset_id].match_issue = MatchIssueOut(
                engines=[MatchErrorOut(key=e.key, error=e.error, short=e.short) for e in mi.engines],
                images=[MatchErrorOut(key=e.key, error=e.error, short=e.short) for e in mi.images[:20]],
                since=mi.since, images_since=mi.images_since, matched_at=mi.matched_at, retries=mi.retries)

    if clusters:
        rows = await db.execute(select(ClusterAccess.asset_id).where(ClusterAccess.asset_id.in_(clusters)))
        for (asset_id,) in rows:
            collectors.setdefault(asset_id, set()).add("api")
        # помощник в кластере: способ сбора и его состояние, как у агента сервера
        pushed = (await db.scalars(
            select(HostConnection).where(HostConnection.asset_id.in_(clusters), HostConnection.mode == "cluster",
                                         HostConnection.status == "active").order_by(HostConnection.id)
        )).all()
        now, poll = utcnow(), conn_status.poll_interval()
        for c in pushed:
            collectors.setdefault(c.asset_id, set()).add("cluster")
            st = conn_status.state(c, now, poll)
            facts[c.asset_id].collector_state = CollectorStateOut(connection_id=c.id, mode="cluster", code=st.code,
                                                                  tone=st.tone, since=st.since)

    # последняя успешная задача каждого вида; из нее - только короткие факты (jobs.facts,
    # app/job_facts.py): большой result в списке не читается
    latest_jobs = (
        select(Job.id).where(Job.asset_id.in_(ids), Job.status == "succeeded", Job.kind.in_(job_facts.KINDS))
        .ext(distinct_on(Job.asset_id, Job.kind)).order_by(Job.asset_id, Job.kind, Job.id.desc())
        .subquery()
    )
    rows = await db.execute(select(Job.asset_id, Job.kind, Job.facts).join(latest_jobs, latest_jobs.c.id == Job.id)
                            .order_by(Job.id.desc()))
    decided: set[int] = set()
    for asset_id, kind, raw in rows:
        jf = _dict(raw)
        host_rows, not_after, hosts_up, pods = jf.get("hosts"), jf.get("not_after"), jf.get("hosts_up"), jf.get("pods")
        job_ip, first_host = jf.get("ip"), jf.get("first_ip")
        item = facts[asset_id]
        if kind in ("k8s", "collect"):
            # адрес, к которому подключился сканер (SSH или API кластера)
            collect_ip.setdefault(asset_id, _ip(job_ip))
            if kind == "k8s":
                item.pods = _int(pods)
                item.nodes = _int(jf.get("nodes"))
            continue
        # строки идут от новой задачи к старой: решает самый свежий скан с адресами
        # (пассивный скан адресов не трогает и прошлые данные не перекрывает)
        if asset_id in decided or not host_rows:
            continue
        decided.add(asset_id)
        scan_ip[asset_id] = _ip(first_host)
        dates = [d for d in map(_dt, not_after if isinstance(not_after, list) else []) if d is not None]
        item.tls_not_after = min(dates) if dates else None
        item.hosts_up = _int(hosts_up)
        ports = jf.get("ports")
        # у задач до миграции 0048 списка портов нет: тогда «нет данных», а не «ничего не открыто»
        item.open_ports = sorted({p for p in ports if _int(p)})[:32] if isinstance(ports, list) else None
        headers = jf.get("headers")
        if isinstance(headers, list):
            item.sec_headers = [h for h in job_facts.SEC_HEADERS if h in headers]

    if sites:
        # новые имена - появились недавно и не при первой проверке (тогда «новым» было бы все)
        first = (select(SurfaceName.asset_id, func.min(SurfaceName.first_seen_at).label("first"))
                 .where(SurfaceName.asset_id.in_(sites)).group_by(SurfaceName.asset_id).subquery())
        since = utcnow() - timedelta(days=NEW_NAMES_DAYS)
        fresh = (SurfaceName.first_seen_at >= since) & (SurfaceName.first_seen_at > first.c.first)
        rows = await db.execute(
            select(SurfaceName.asset_id, func.count(), func.count().filter(fresh))
            .join(first, first.c.asset_id == SurfaceName.asset_id)
            .group_by(SurfaceName.asset_id)
        )
        for asset_id, n, new in rows:
            facts[asset_id].cert_names = n
            facts[asset_id].cert_names_new = new
        domains = {a.id: registrable_domain(site_host(a)) for a in assets if a.kind == "site"}
        wanted = {d for d in domains.values() if d}
        if wanted:
            expires = dict((await db.execute(
                select(DomainStatus.domain, DomainStatus.expires_at).where(DomainStatus.domain.in_(wanted))
            )).all())
            for asset_id, domain in domains.items():
                facts[asset_id].domain_expires_at = expires.get(domain) if domain else None

    if hosts or sites:
        links = await site_links.load(db)

        def out(other: int, link: site_links.Link) -> SiteLinkOut:
            name, target = links.names[other]
            return SiteLinkOut(id=other, name=name, target=target, via=link.via, port=link.port,
                               tls_not_after=links.tls.get(link.site_id) if other == link.site_id else None)

        for a in assets:
            facts[a.id].runs_on = [out(x.host_id, x) for x in links.by_site.get(a.id, [])]
            facts[a.id].sites = [out(x.site_id, x) for x in links.by_host.get(a.id, [])]

    for asset_id, modes in collectors.items():
        facts[asset_id].collector = [m for m in COLLECTOR_ORDER if m in modes]

    for a in assets:
        if a.kind != "network":
            addrs[a.id] += [collect_ip.get(a.id, ""), scan_ip.get(a.id, "")]
        else:
            addrs[a.id] = []
    if any(ip for ips in addrs.values() for ip in ips):
        if not geoip.loaded():
            # разбор таблицы занимает около секунды и нужен один раз на процесс
            await asyncio.to_thread(geoip.load)
        for asset_id, ips in addrs.items():
            facts[asset_id].country = geoip.first_country(*ips)
    return facts
