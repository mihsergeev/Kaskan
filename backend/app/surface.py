"""Имена поверхности атаки сайта и кластера: откуда они и куда резолвятся.

Имена из журналов сертификатов (app/notify/watch.py, source=ct) и из маршрутов кластера (Ingress и
HTTPRoute снимка, sync_cluster, source=k8s) сами не сканируются. Панель только спрашивает у
резолвера A и AAAA (CNAME видно из того же ответа) - к самим именам соединений нет. Ответ DNS -
недоверенный ввод: адреса разбираются ipaddress, CNAME проверяется по набору символов и длине.
Адреса хранятся и отдаются только публичные: у частных и служебных - лишь класс, как в форме
добавления объекта (POST /api/assets/target-check).

Имена кластера, которые снаружи не проверить (wildcard, IP, .test, .local, .cluster.local, имя без
точки), хранятся с причиной в not_public: их не резолвят и не предлагают добавить.

Админ отмечает нужные имена и добавляет их обычными объектами-сайтами (POST /api/assets/{id}/surface/add,
app/api/notify.py), дальше они сканируются как любые сайты.

О новом публичном имени кластера приходит событие cluster_app_new (как subdomain_new у журналов
сертификатов): одно на снимок, со ссылкой на вкладку «Поверхность атаки». Первая полная синхронизация
кластера молчит, имя, вернувшееся в пределах CLUSTER_KEEP, и уже добавленное сайтом - не новые.
"""

import asyncio
import ipaddress
import logging
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import alerts, scope, verify
from app.alerts import fmt
from app.models import AppSetting, Asset, SurfaceName

log = logging.getLogger("kaskan.surface")

STATES = ("public", "private", "forbidden", "none", "error")
MAX_RESOLVE = 500  # имен за раз (кнопка и фоновый проход по одному сайту)
CONCURRENCY = 32
NAME_TIMEOUT = 5.0  # сек на имя (A и AAAA параллельно)
TOTAL_TIMEOUT = 60.0  # сек на все имена: до чего не дошла очередь - остается как было
REFRESH = timedelta(days=1)  # фоновый проход перерезолвит имя, если ответу больше суток
MAX_ADDRESSES = 4
_NAME = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*")

# маршруты кластера (снимок app/api/k8s.py): вид в снимке -> вид Kubernetes для подписи
ROUTE_KINDS = (("ingresses", "Ingress"), ("http_routes", "HTTPRoute"))
MAX_CLUSTER_NAMES = 2000  # имен из одного снимка
MAX_ROUTES = 5  # маршрутов на имя в строке
CLUSTER_KEEP = timedelta(days=30)  # имя, которого нет в маршрутах столько дней, удаляется
# внутренние зоны сверх зарезервированных (watch.RESERVED_TLDS): svc и cluster - DNS кластера
INTERNAL_TLDS = {"arpa", "svc", "cluster", "localdomain", "intranet", "private"}
_K8S_NAME = re.compile(r"(\*\.)?[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*")
# + id кластера: когда маршруты кластера впервые прочитаны полностью. До этого новые имена не оповещаются:
# первая синхронизация (и первая после обновления панели или роли) только запоминает имена
CLUSTER_SEEN_KEY = "cluster_names_seen:"
ALERT_NAMES = 5  # имен в тексте события, остальные - "и еще N"
ALERT_DETAILS = 100  # имен в details события


@dataclass(frozen=True)
class Dns:
    state: str
    addresses: tuple[str, ...] = ()
    cname: str = ""


def clean_name(raw: object) -> str:
    """Имя из DNS: строчными, без точки на конце, не длиннее 253 и только символы имени; иначе ""."""
    s = str(raw or "").strip().lower().rstrip(".")
    return s if 0 < len(s) <= 253 and _NAME.fullmatch(s) else ""


def k8s_name(raw: object) -> str:
    """Имя хоста из маршрута: строчными, без точки на конце, допускается wildcard "*." в начале; иначе ""."""
    s = str(raw or "").strip().lower().rstrip(".")
    return s if 0 < len(s) <= 253 and _K8S_NAME.fullmatch(s) else ""


def not_public(name: str) -> str:
    """Почему имя кластера не предлагается объектом-сайтом: "" - публичное имя, иначе wildcard, ip, internal."""
    from app.notify.watch import registrable_domain  # watch сам импортирует этот модуль

    if name.startswith("*."):
        return "wildcard"
    try:
        ipaddress.ip_address(name)
        return "ip"
    except ValueError:
        pass
    last = name.rsplit(".", 1)[-1]
    if registrable_domain(name) is None or last in INTERNAL_TLDS or last.isdigit():
        return "internal"
    return ""


def route_names(doc: dict) -> dict[str, tuple[str, list[str]]]:
    """Имена хостов маршрутов снимка: имя -> (первое пространство имен, до MAX_ROUTES маршрутов).
    Снимок уже нормализован (app/api/k8s.py), но строки все равно проверяются по набору символов."""
    seen: dict[str, tuple[set[str], set[str]]] = {}
    for key, kind in ROUTE_KINDS:
        for r in doc.get(key) or []:
            ns, rname = str(r.get("namespace") or "")[:128], str(r.get("name") or "")[:200]
            for h in r.get("hosts") or []:
                n = k8s_name(h)
                if not n or (n not in seen and len(seen) >= MAX_CLUSTER_NAMES):
                    continue
                nss, routes = seen.setdefault(n, (set(), set()))
                nss.add(ns)
                routes.add(f"{kind} {ns}/{rname}" if ns else f"{kind} {rname}")
    return {n: (min(nss), sorted(routes)[:MAX_ROUTES]) for n, (nss, routes) in seen.items()}


async def sync_cluster(db: AsyncSession, asset_id: int, doc: dict, now: datetime) -> dict:
    """Без commit. Имена из маршрутов снимка кластера -> surface_names (source=k8s): новые добавляются,
    у известных обновляются last_seen_at и маршруты. Пропавшие из кластера не удаляются сразу: только
    когда их нет в маршрутах CLUSTER_KEEP дней и маршруты в этом снимке действительно прочитаны.
    О новых публичных именах - одно событие cluster_app_new (notify_new_names)."""
    names = route_names(doc)
    # известные до этого снимка: пропавшее имя хранится CLUSTER_KEEP (удаляется ниже, только когда маршруты
    # прочитаны), вернувшись в этот срок, оно не новое. Кластер, который долго не присылал снимков, тоже
    # не дает «новых» имен: строки без прочитанных маршрутов не удаляются
    known = set((await db.scalars(select(SurfaceName.name).where(SurfaceName.asset_id == asset_id))).all())
    if names:
        rows = [{"asset_id": asset_id, "name": n, "first_seen_at": now, "last_seen_at": now, "source": "k8s",
                 "namespace": ns, "routes": routes, "not_public": not_public(n)}
                for n, (ns, routes) in sorted(names.items())]
        stmt = insert(SurfaceName).values(rows)
        await db.execute(stmt.on_conflict_do_update(
            index_elements=[SurfaceName.asset_id, SurfaceName.name],
            set_={"last_seen_at": stmt.excluded.last_seen_at, "source": stmt.excluded.source,
                  "namespace": stmt.excluded.namespace, "routes": stmt.excluded.routes,
                  "not_public": stmt.excluded.not_public}))
    errors = set(doc.get("errors") or [])
    read = not any(f"{key}: forbidden" in errors for key, _ in ROUTE_KINDS)
    gone = 0
    if read:
        gone = (await db.execute(delete(SurfaceName).where(
            SurfaceName.asset_id == asset_id, SurfaceName.source == "k8s",
            SurfaceName.last_seen_at < now - CLUSTER_KEEP))).rowcount or 0
    new = {n: v for n, v in names.items() if n not in known and not not_public(n)}
    key = f"{CLUSTER_SEEN_KEY}{asset_id}"
    seen = await db.get(AppSetting, key) is not None
    if read and not seen:
        await db.execute(insert(AppSetting).values(key=key, value=now.isoformat()).on_conflict_do_nothing())
    alerted = await notify_new_names(db, asset_id, new) if seen else 0
    return {"names": len(names), "removed": gone, "new": alerted}


async def notify_new_names(db: AsyncSession, asset_id: int, new: dict[str, tuple[str, list[str]]]) -> int:
    """Без commit. Новые публичные имена кластера, которых еще нет объектами-сайтами, - одно событие
    cluster_app_new со ссылкой на вкладку «Поверхность атаки». Сами имена не сканируются. Возвращает,
    сколько имен в событии."""
    if not new:
        return 0
    sites = await sites_by_host(db, new)
    fresh = sorted(n for n in new if n not in sites)
    asset = await db.get(Asset, asset_id) if fresh else None
    if asset is None:
        return 0
    hint_ru = "сканирование не запущено: добавьте имя сайтом на вкладке Поверхность атаки"
    hint_en = "not scanned: add it as a site on the Attack surface tab"
    if len(fresh) == 1:
        name = fresh[0]
        ns, routes = new[name]
        where = ", ".join(x for x in (ns, routes[0] if routes else "") if x)
        what_ru, what_en = f"Новое приложение в кластере: {name}", f"New application in the cluster: {name}"
        facts_ru = [f"пространство имен {where}" if ns else where, hint_ru]
        facts_en = [f"namespace {where}" if ns else where, hint_en]
    else:
        listed = [f"{n} ({new[n][0]})" if new[n][0] else n for n in fresh]
        what_ru = f"Новые приложения в кластере: {len(fresh)}"
        what_en = f"New applications in the cluster: {len(fresh)}"
        facts_ru = [fmt.names(listed, "ru", ALERT_NAMES), hint_ru]
        facts_en = [fmt.names(listed, "en", ALERT_NAMES), hint_en]
    await alerts.emit(db, "cluster_app_new", "medium", what_ru, what_en, facts_ru=facts_ru, facts_en=facts_en,
                      asset=asset, link=f"#/assets/{asset.id}/surface",
                      details={"names": [{"name": n, "namespace": new[n][0], "routes": new[n][1]}
                                         for n in fresh[:ALERT_DETAILS]], "count": len(fresh)})
    return len(fresh)


def classify(lk: verify.Lookup) -> Dns:
    """Худший класс среди адресов: служебный адрес - forbidden всегда, частный - private."""
    classes = [scope.ip_class(ip) for ip in lk.addresses]
    cname = clean_name(lk.cname)
    if "forbidden" in classes:
        return Dns("forbidden", (), cname)
    if "private" in classes:
        return Dns("private", (), cname)
    if classes:
        return Dns("public", tuple(str(ip) for ip in lk.addresses[:MAX_ADDRESSES]), cname)
    return Dns("error" if lk.error else "none", (), cname)


async def resolve_all(names: Sequence[str]) -> dict[str, Dns]:
    """До MAX_RESOLVE имен, CONCURRENCY одновременно, NAME_TIMEOUT на имя и TOTAL_TIMEOUT на все.
    Имени, до которого очередь не дошла в общий срок, в ответе нет."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + TOTAL_TIMEOUT
    sem = asyncio.Semaphore(CONCURRENCY)
    out: dict[str, Dns] = {}

    async def one(name: str) -> None:
        async with sem:
            left = deadline - loop.time()
            if left <= 0:
                return
            try:
                lk = await asyncio.wait_for(verify.lookup(name), min(NAME_TIMEOUT, left))
            except TimeoutError:
                if left < NAME_TIMEOUT:
                    return  # кончился общий срок, а не время имени: ответа про имя нет
                lk = verify.Lookup(error=True)
            except Exception:  # noqa: BLE001 - одно странное имя не должно останавливать остальные
                log.debug("lookup %r failed", name, exc_info=True)
                lk = verify.Lookup(error=True)
            out[name] = classify(lk)

    await asyncio.gather(*(one(n) for n in list(dict.fromkeys(names))[:MAX_RESOLVE]))
    return out


def apply(row: SurfaceName, d: Dns, now: datetime) -> None:
    row.dns_state = d.state
    row.addresses = list(d.addresses) if d.state == "public" else []
    row.cname = d.cname[:255]
    row.resolved_at = now


async def refresh_stale(db: AsyncSession, asset_id: int, now: datetime) -> dict:
    """Без commit. Фоновый проход: новые (еще не резолвились) имена объекта, затем те, чьему ответу
    больше суток (непубличные имена кластера не резолвятся), - не больше MAX_RESOLVE за раз, остальные
    дойдут в следующие проверки."""
    rows = list((await db.scalars(
        select(SurfaceName).where(SurfaceName.asset_id == asset_id, SurfaceName.not_public == "",
                                  or_(SurfaceName.resolved_at.is_(None), SurfaceName.resolved_at < now - REFRESH))
        .order_by(SurfaceName.resolved_at.asc().nulls_first(), SurfaceName.name).limit(MAX_RESOLVE))).all())
    if not rows:
        return {"resolved": 0}
    got = await resolve_all([r.name for r in rows])
    for r in rows:
        if r.name in got:
            apply(r, got[r.name], now)
    return {"resolved": len(got), "pending": len(rows) - len(got)}


# ---------------------------------------------------------------- ответ API
def _host_expr():
    """Хост сайта из нормализованной цели "scheme://host[:port]" (app/targets.py)."""
    return func.split_part(func.split_part(Asset.target, "://", 2), ":", 1)


async def sites_by_host(db: AsyncSession, names: Iterable[str]) -> dict[str, tuple[int, str]]:
    """Уже имеющиеся объекты-сайты с этими именами (любая схема и порт): имя -> (id, название)."""
    wanted = sorted(set(names))
    if not wanted:
        return {}
    host = _host_expr()
    rows = await db.execute(select(host, Asset.id, Asset.name)
                            .where(Asset.kind == "site", host.in_(wanted)).order_by(Asset.id))
    out: dict[str, tuple[int, str]] = {}
    for h, i, n in rows.all():
        out.setdefault(h, (i, n))
    return out


def dns_out(row: SurfaceName) -> dict | None:
    if row.dns_state not in STATES:
        return None
    # адреса - только у публичных: частные и служебные не отдаются и тогда, когда записаны раньше
    addrs = [str(a) for a in (row.addresses or [])][:MAX_ADDRESSES] if row.dns_state == "public" else []
    return {"state": row.dns_state, "addresses": addrs, "cname": row.cname or ""}
