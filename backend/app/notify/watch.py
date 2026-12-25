"""Радар CVE и пассивный мониторинг поверхности атаки.

Радар: CVE, недавно добавленные в KEV, и свежие CVE по списку наблюдения.
Поверхность: имена из журналов сертификатов (crt.sh) для доменов сайтов и
срок регистрации доменов (RDAP), куда резолвятся найденные имена (app/surface.py). К самим целям
здесь запросов нет - только к публичным источникам и резолверу DNS.
"""

import asyncio
import ipaddress
import json
import logging
import os
import socket
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin, urlsplit

import httpx
from sqlalchemy import Text, any_, cast, exists, func, or_, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import alerts, threshold
from app import surface as surface_dns
from app.alerts import fmt
from app.alerts import hot as hot_mod
from app.models import Alert, AppSetting, Asset, DomainStatus, Finding, SurfaceName, Vuln, WatchTerm
from app.netpin import pinned_request
from app.scope import ip_class
from app.sessions import utcnow

log = logging.getLogger("kaskan.notify")
RADAR_KEY = "radar_cursor"
HOT_KEY = "hot_alerted"
SURFACE_KEY = "surface_checked:"  # + id сайта: когда сайт последний раз проверялся
HOT_KEEP = 500
# Окно радара перекрывает прошлый проход: first_seen_at и kev_seen_at ставит feeds временем начала своей транзакции
# (now()), а видно строку после commit - запись из долгой загрузки появлялась с временем раньше курсора и терялась.
# Повторы в перекрытии отсекают dedup_key (radar:<id>, kev:<id>) за RADAR_DEDUP_HOURS.
RADAR_OVERLAP = timedelta(hours=12)
RADAR_DEDUP_HOURS = 24 * 30
HOT_DEDUP_HOURS = 24 * 180
FRESH_DAYS = 14
CRTSH_URL = os.environ.get("KASKAN_CRTSH_URL", "https://crt.sh/")
RDAP_URL = os.environ.get("KASKAN_RDAP_URL", "https://rdap.org/domain/")
REDIRECTS = (301, 302, 303, 307, 308)


async def _public_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Адрес, на который можно идти (все адреса имени публичные), или None."""
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return None
        addrs = [ipaddress.ip_address(i[4][0]) for i in infos]
    return addrs[0] if addrs and all(ip_class(a) == "public" for a in addrs) else None


async def rdap_get(http: httpx.AsyncClient, url: str) -> httpx.Response:
    """rdap.org отправляет к RDAP-серверу реестра редиректом. Идем только
    по https и только на публичные адреса, не дальше трех переходов."""
    target, headers, extensions = url, {}, {}
    for _ in range(4):
        r = await http.get(target, headers=headers, extensions=extensions, timeout=30, follow_redirects=False)
        if r.status_code not in REDIRECTS or not r.headers.get("location"):
            return r
        url = urljoin(url, r.headers["location"])
        parts = urlsplit(url)
        ip = await _public_host(parts.hostname) if parts.scheme == "https" and parts.hostname else None
        if ip is None:
            raise ValueError("rdap redirect to a disallowed address")
        # соединение на проверенный адрес: второй резолв при запросе мог бы вернуть уже внутренний (DNS rebinding)
        target, headers, extensions = pinned_request(url, ip)
    raise ValueError("rdap: too many redirects")
SURFACE_EVERY = timedelta(hours=24)
SURFACE_LOCK = 7402  # рядом: 7401 - проход доставки (app/notify/__main__.py)
EXPIRY_WARN_DAYS = 30
MAX_NAMES = 2000
# суффиксы второго уровня, где регистрируемый домен - из трех меток
SECOND_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "com.br", "com.tr",
                "com.cn", "com.ru", "net.ru", "org.ru", "pp.ru", "msk.ru", "spb.ru", "com.kz", "org.kz", "gov.kz",
                "edu.kz", "co.za", "co.nz", "com.ua", "co.il", "com.mx", "co.in", "com.sg"}
RESERVED_TLDS = {"invalid", "test", "example", "local", "localhost", "internal", "lan", "home", "corp"}


async def _get_setting(db: AsyncSession, key: str) -> str | None:
    row = await db.get(AppSetting, key)
    return row.value if row else None


async def _set_setting(db: AsyncSession, key: str, value: str) -> None:
    await db.execute(insert(AppSetting).values(key=key, value=value)
                     .on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": value}))


# ---------------------------------------------------------------- радар
def like_escape(term: str) -> str:
    """Слово радара для LIKE ... ESCAPE '\\': «%», «_» и «\\» - обычные символы. Без экранирования слово «ab\\»
    роняло запрос (22025, шаблон кончается символом экранирования) и вместе с ним весь проход радара."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _sent(prefix: str):
    """Событие радара про эту CVE уже было (dedup_key prefix:<id>): в перекрытии окна строку не берем повторно,
    и она не занимает место в пределе выборки."""
    return ~exists().where(Alert.dedup_key == func.concat(prefix, Vuln.id),
                           Alert.created_at > func.now() - timedelta(hours=RADAR_DEDUP_HOURS))


async def radar(db: AsyncSession, now: datetime | None = None) -> int:
    """Без commit. Первый запуск ставит курсор на «сейчас»: старые CVE не рассылаются."""
    now = now or utcnow()
    cur = await _get_setting(db, RADAR_KEY)
    await _set_setting(db, RADAR_KEY, now.isoformat())
    if cur is None:
        return 0
    try:
        since = datetime.fromisoformat(cur) - RADAR_OVERLAP
    except ValueError:
        return 0
    fresh = now - timedelta(days=FRESH_DAYS)
    made = 0

    # KEV - по времени, когда панель увидела запись в каталоге (kev_seen_at), а не по дате каталога (kev_added):
    # после долгой недоступности cisa.gov записи за это время иначе терялись
    kev = (await db.scalars(select(Vuln).where(Vuln.kev.is_(True), Vuln.kev_seen_at > since, _sent("kev:"))
                            .order_by(Vuln.kev_seen_at.desc()).limit(100))).all()
    for v in kev:
        # объекты, где находка скрыта порогом показа или паузой, не считаются
        on_assets = await db.scalar(select(func.count(func.distinct(Finding.asset_id))).where(
            any_(Finding.cves) == v.id, Finding.status == "open", threshold.visible())) or 0
        if on_assets and await alerts.recent(db, f"hot:{v.id}", HOT_DEDUP_HOURS):
            continue  # уже пришло «горячее» про эту CVE на наших объектах - второй раз не шлем
        sev = "critical" if on_assets or v.kev_ransomware else "high"
        name = fmt.field(v.kev_name or v.title, 200)
        a = await alerts.emit(db, "kev_added", sev, f"{v.id} добавлена в KEV", f"{v.id} added to KEV",
                              facts_ru=[name, f"есть на объектах: {on_assets}" if on_assets else ""],
                              facts_en=[name, f"present on assets: {on_assets}" if on_assets else ""],
                              details={"cve": v.id, "assets": on_assets}, link=f"#/vulns/{v.id}",
                              dedup_key=f"kev:{v.id}", dedup_hours=RADAR_DEDUP_HOURS)
        made += a is not None

    terms = [t for t in (await db.scalars(select(WatchTerm.term))).all() if t.strip()]
    for term in terms:
        pat = like_escape(term.strip())
        like = f"%{pat}%"
        rows = (await db.scalars(select(Vuln).where(
            Vuln.first_seen_at > since, Vuln.published >= fresh, Vuln.state != "REJECTED", _sent("radar:"),
            or_(Vuln.id.ilike(pat, escape="\\"), Vuln.title.ilike(like, escape="\\"),
                Vuln.description.ilike(like, escape="\\"), cast(Vuln.affected, Text).ilike(like, escape="\\")),
        ).order_by(Vuln.cvss_score.desc().nulls_last()).limit(30))).all()
        for v in rows:
            score = f"CVSS {v.cvss_score}" if v.cvss_score is not None else "CVSS -"
            text = fmt.field(v.title or v.description or "", 200)
            word = fmt.field(term, 100)
            a = await alerts.emit(db, "cve_radar", v.severity.lower() if v.severity else "medium",
                                  f"Радар CVE: {v.id}, {score}", f"CVE radar: {v.id}, {score}",
                                  facts_ru=[text, f'по слову "{word}"'], facts_en=[text, f'term "{word}"'],
                                  details={"cve": v.id, "term": term}, link=f"#/vulns/{v.id}",
                                  dedup_key=f"radar:{v.id}", dedup_hours=RADAR_DEDUP_HOURS)
            made += a is not None
    return made


# ---------------------------------------------------------------- горячее
def hot_reasons(h: "hot_mod.HotItem", lang: str) -> str:
    ru = lang == "ru"
    out = []
    if h.kev:
        out.append("в KEV" if ru else "in KEV")
    if h.kev_ransomware:
        out.append("используют вымогатели" if ru else "used by ransomware")
    if h.exploit_count:
        out.append("есть эксплойт" if ru else "public exploit")
    if h.epss is not None and h.epss >= hot_mod.EPSS_MIN:
        out.append(f"EPSS {round(h.epss * 100)}%")
    if h.cvss_score is not None:
        out.append(f"CVSS {h.cvss_score}")
    return ", ".join(out)


async def _hot_assets(db: AsyncSession, cve: str) -> list[tuple[int, str]]:
    """Объекты, где CVE в открытых находках (кроме объектов на паузе: горячее видно и ниже порога,
    если общий порог так велит, app/threshold.py)."""
    rows = await db.execute(select(Asset.id, Asset.name).join(Finding, Finding.asset_id == Asset.id).where(
        any_(Finding.cves) == cve, Finding.status == "open", threshold.visible(hot=True)).distinct()
        .order_by(Asset.name))
    return [(i, n) for i, n in rows.all()]


async def hot_pass(db: AsyncSession, now: datetime | None = None) -> int:
    """Без commit. CVE из «Горячего» (alerts/hot.py), которая впервые появилась в открытых находках
    наших объектов, - событие critical, один раз на CVE (список уже оповещенных - в app_settings).
    Первый запуск только запоминает текущее горячее: старое не рассылается, как у радара."""
    items, _ = await hot_mod.hot(db, now=now, limit=100)
    mine = [h for h in items if h.assets > 0]
    raw = await _get_setting(db, HOT_KEY)
    try:
        known = [str(x) for x in json.loads(raw)] if raw else None
    except (ValueError, TypeError):
        known = None
    if known is None:
        await _set_setting(db, HOT_KEY, json.dumps(sorted(h.id for h in mine)[-HOT_KEEP:]))
        return 0
    seen = set(known)
    made = 0
    changed = False
    for h in mine:
        if h.id in seen:
            continue
        assets = await _hot_assets(db, h.id)
        if not assets:
            continue
        soft = fmt.field(h.software or h.product or h.id, 80)
        names = [n for _, n in assets]
        a = await alerts.emit(
            db, "hot_cve", "critical", f"Горячая уязвимость {soft}", f"Hot vulnerability in {soft}",
            facts_ru=[f"{h.id} на {fmt.names(names, 'ru', 2)}", hot_reasons(h, "ru")],
            facts_en=[f"{h.id} on {fmt.names(names, 'en', 2)}", hot_reasons(h, "en")],
            details={"cve": h.id, "assets": [i for i, _ in assets][:50], "asset_names": names[:20],
                     "software": soft, "reasons": h.reasons},
            link=f"#/vulns/{h.id}", dedup_key=f"hot:{h.id}", dedup_hours=HOT_DEDUP_HOURS, muted=False,
            group=f"hot:{h.id}")
        known.append(h.id)
        seen.add(h.id)
        changed = True
        made += a is not None
    if changed:
        await _set_setting(db, HOT_KEY, json.dumps(known[-HOT_KEEP:]))
    return made


# ---------------------------------------------------------------- поверхность атаки
def registrable_domain(host: str) -> str | None:
    host = host.strip().lower().rstrip(".")
    if not host or "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    labels = host.split(".")
    if labels[-1] in RESERVED_TLDS:
        return None
    n = 3 if ".".join(labels[-2:]) in SECOND_LEVEL and len(labels) >= 3 else 2
    return ".".join(labels[-n:])


def site_host(asset: Asset) -> str:
    t = asset.target
    return urlsplit(t if "://" in t else "//" + t).hostname or ""


def parse_crtsh(data, domain: str) -> set[str]:
    out: set[str] = set()
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict):
            continue
        for name in str(row.get("name_value", "")).split("\n"):
            n = name.strip().lower().removeprefix("*.").rstrip(".")
            if n and (n == domain or n.endswith("." + domain)) and len(n) <= 255 and " " not in n:
                out.add(n)
            if len(out) >= MAX_NAMES:
                return out
    return out


def _dicts(value) -> list[dict]:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def parse_rdap(data) -> tuple[datetime | None, str]:
    """Ответ RDAP - недоверенный JSON: не тот тип поля или дата без пояса не должны ронять проход
    по всем сайтам. Дата без пояса считается UTC (иначе вычитание с aware-временем падает)."""
    if not isinstance(data, dict):
        return None, ""
    exp = None
    for ev in _dicts(data.get("events")):
        if ev.get("eventAction") == "expiration":
            try:
                exp = datetime.fromisoformat(str(ev.get("eventDate")).replace("Z", "+00:00"))
            except ValueError:
                exp = None
            if exp is not None and exp.tzinfo is None:
                exp = exp.replace(tzinfo=UTC)
    registrar = ""
    for ent in _dicts(data.get("entities")):
        roles, vcard = ent.get("roles"), ent.get("vcardArray")
        if not (isinstance(roles, list) and "registrar" in roles and isinstance(vcard, list) and len(vcard) > 1
                and isinstance(vcard[1], list)):
            continue
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                registrar = str(item[3])[:200]
    return exp, registrar


async def surface_asset(db: AsyncSession, http: httpx.AsyncClient, asset: Asset, now: datetime) -> dict:
    """Без commit. Проверка одного сайта: поддомены и срок домена."""
    domain = registrable_domain(site_host(asset))
    if domain is None:
        return {"skipped": "no public domain"}
    out: dict = {"domain": domain}
    # журналы сертификатов
    try:
        r = await http.get(CRTSH_URL, params={"q": f"%.{domain}", "output": "json"}, timeout=90)
        names = parse_crtsh(r.json(), domain) if r.status_code == 200 else None
        if names is None:
            out["crtsh_error"] = f"HTTP {r.status_code}"
    except (httpx.HTTPError, ValueError) as exc:
        names, out["crtsh_error"] = None, f"{type(exc).__name__}"
    if names is not None:
        known = set((await db.scalars(select(SurfaceName.name).where(SurfaceName.asset_id == asset.id))).all())
        new = sorted(names - known)
        for n in new:
            db.add(SurfaceName(asset_id=asset.id, name=n, first_seen_at=now, last_seen_at=now))
        if known and new:
            sample = ", ".join(new[:10]) + (f" (+{len(new) - 10})" if len(new) > 10 else "")
            await alerts.emit(db, "subdomain_new", "low", f"Новые имена в журналах сертификатов: {len(new)}",
                              f"New names in certificate transparency logs: {len(new)}", facts_ru=[sample],
                              facts_en=[sample], asset=asset, details={"names": new[:100]})
        out["names"], out["new"] = len(names), len(new) if known else 0
    # куда резолвятся имена: новые - сразу, остальные - раз в сутки. Только запросы к резолверу, к самим
    # именам соединений нет; сбой DNS по одному имени - его состояние error, а не ошибка прохода
    out["dns"] = await surface_dns.refresh_stale(db, asset.id, now)
    # срок домена
    st = await db.get(DomainStatus, domain)
    if st is None or st.checked_at is None or st.checked_at < now - SURFACE_EVERY:
        st = st or DomainStatus(domain=domain)
        try:
            r = await rdap_get(http, RDAP_URL + domain)
            if r.status_code == 200:
                st.expires_at, st.registrar = parse_rdap(r.json())
                st.error = ""
            else:
                st.error = f"rdap: HTTP {r.status_code}"
        except (httpx.HTTPError, ValueError) as exc:
            st.error = f"rdap: {type(exc).__name__}"
        st.checked_at = now
        await db.merge(st)
    if st.expires_at is not None:
        days = (st.expires_at - now).days
        out["expires_in_days"] = days
        if days <= EXPIRY_WARN_DAYS:
            until = str(st.expires_at.date())
            await alerts.emit(db, "domain_expiring", "high" if days <= 7 else "medium",
                              f"Домен {domain} истекает через {days} дн.", f"Domain {domain} expires in {days} days",
                              facts_ru=[f"срок регистрации: {until}"], facts_en=[f"registered until {until}"],
                              asset=asset, details={"domain": domain, "days": days},
                              dedup_key=f"domain:{domain}:{st.expires_at.date()}", dedup_hours=24 * 7)
    return out


async def surface(factory, http: httpx.AsyncClient, now: datetime | None = None) -> int:
    """Сайты, которые не проверялись сутки. Каждый сайт - своя транзакция: сбой одного (недоверенный
    ответ crt.sh или RDAP, ошибка базы) не откатывает и не останавливает проверку остальных, а
    прерванный проход продолжается с того же места. Сайт со сбоем повторяется через сутки, как и
    остальные. Второй экземпляр notifier в это время проход не начинает (advisory lock)."""
    now = now or utcnow()
    async with factory() as db:
        ids = list((await db.scalars(select(Asset.id).where(Asset.kind == "site").order_by(Asset.id))).all())
    done = 0
    for asset_id in ids:
        async with factory() as db:
            if not await db.scalar(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": SURFACE_LOCK}):
                return done
            asset = await db.get(Asset, asset_id)
            if asset is None or asset.kind != "site":
                continue
            key = f"{SURFACE_KEY}{asset_id}"
            last = await _get_setting(db, key)
            if last:
                try:
                    if datetime.fromisoformat(last) > now - SURFACE_EVERY:
                        continue
                except ValueError:
                    pass
            target = asset.target
            try:
                res = await surface_asset(db, http, asset, now)
            except Exception as exc:  # noqa: BLE001 - один сайт не должен останавливать остальные
                log.exception("surface %s", target)
                await db.rollback()
                res = {"error": type(exc).__name__}
            await _set_setting(db, key, now.isoformat())
            await db.commit()
        log.info("surface %s: %s", target, res)
        done += 1
    return done + await cluster_dns(factory, now)


async def cluster_dns(factory, now: datetime | None = None) -> int:
    """Имена из маршрутов кластеров (app/surface.py, sync_cluster): новые резолвятся в ближайший проход,
    остальные - раз в сутки. Только запросы к резолверу, непубличные имена не резолвятся. Каждый
    кластер - своя транзакция; второй экземпляр notifier проход не начинает (тот же advisory lock)."""
    now = now or utcnow()
    async with factory() as db:
        ids = list((await db.scalars(
            select(SurfaceName.asset_id).join(Asset, Asset.id == SurfaceName.asset_id)
            .where(Asset.kind == "cluster", SurfaceName.not_public == "",
                   or_(SurfaceName.resolved_at.is_(None), SurfaceName.resolved_at < now - surface_dns.REFRESH))
            .distinct().order_by(SurfaceName.asset_id))).all())
    done = 0
    for asset_id in ids:
        async with factory() as db:
            if not await db.scalar(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": SURFACE_LOCK}):
                return done
            try:
                res = await surface_dns.refresh_stale(db, asset_id, now)
            except Exception as exc:  # noqa: BLE001 - один кластер не должен останавливать остальные
                log.exception("surface dns cluster %s", asset_id)
                await db.rollback()
                res = {"error": type(exc).__name__}
            await db.commit()
        log.info("surface dns cluster %s: %s", asset_id, res)
        done += 1
    return done
