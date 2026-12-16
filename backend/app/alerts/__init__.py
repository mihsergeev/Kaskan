"""События для оповещений.

События пишутся в таблицу alerts в той же транзакции, что и изменение
(outbox). Доставкой занимается отдельный сервис notifier: у бэкенда нет
выхода в интернет. Тексты на двух языках формируются здесь, чтобы канал и
интерфейс показывали одно и то же.

Текст события короткий (формат A, app/alerts/fmt.py): что случилось одной фразой
и одна-две строки конкретики. Они же лежат в details["short"] по языкам, из них
notifier собирает сообщение в чат, а text_ru/text_en - строка для ленты панели.
details["group"] - ключ сведения: одинаковое событие на нескольких объектах в
коротком окне уходит одним сообщением (notify/deliver.py).

Событие, скрытое порогом показа или паузой объекта (app/threshold.py), пишется
с muted=True: в ленте оно есть с пометкой, но в каналы не уходит (notify/deliver.py).
"""

import hashlib
import re
from collections.abc import Sequence
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import exposure, guides, threshold
from app.alerts import fmt
from app.match import kernels
from app.models import Alert, Asset, Finding, Vuln
from app.sessions import utcnow

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
PACKAGE_SOURCES = ("pkg", "image")
MAX_FINDING_ALERTS = 10
# службы, открытие которых наружу опаснее обычного
RISKY_SERVICES = {"redis", "docker", "mysql", "postgresql", "mongodb", "elasticsearch", "memcached", "rdp", "vnc",
                  "mssql", "etcd", "kubelet"}
# процессы тех же служб: сборщик видит имя процесса, а не службы
RISKY_PROCESSES = ("redis", "dockerd", "mysqld", "mariadbd", "postgres", "mongod", "elasticsearch", "memcached",
                   "etcd", "kubelet", "vnc", "xrdp")
PKG_NAMES = 3
KERNEL_PREFIXES = ("linux-image", "linux-signed", "linux-meta", "linux-hwe", "linux-modules", "linux-headers",
                   "linux-libc-dev", "linux-tools", "linux-azure", "linux-aws", "linux-gcp", "linux-oem",
                   "linux-generic", "linux-lowlatency", "linux-kvm", "kernel-")


async def recent(db: AsyncSession, dedup_key: str, hours: int) -> bool:
    """Событие с таким dedup_key уже было за последние hours часов."""
    since = utcnow() - timedelta(hours=hours)
    return bool(await db.scalar(select(Alert.id).where(Alert.dedup_key == dedup_key, Alert.created_at > since)
                                .limit(1)))


def _short(what: str, facts: Sequence[str]) -> dict:
    return {"what": fmt.field(what, fmt.FACT_LEN), "facts": [fmt.field(f, fmt.FACT_LEN) for f in facts if f]}


async def emit(db: AsyncSession, kind: str, severity: str, what_ru: str, what_en: str, *,
               facts_ru: Sequence[str] = (), facts_en: Sequence[str] = (), asset: Asset | None = None,
               details: dict | None = None, link: str = "", dedup_key: str = "", dedup_hours: int = 24,
               muted: bool | None = None, group: str = "") -> Alert | None:
    """Без commit. what - что случилось одной фразой, facts - одна-две строки конкретики.

    dedup_key - не повторять одно и то же событие чаще, чем раз в dedup_hours.
    group - ключ сведения по объектам; пусто - вид, важность и английский текст без имени объекта.
    muted=None - решить по порогу показа объекта и важности события, True/False - решено вызывающим."""
    if muted is None:
        muted = threshold.hides_severity(asset, severity)
    if dedup_key and await recent(db, dedup_key, dedup_hours):
        return None
    short = {"ru": _short(what_ru, facts_ru), "en": _short(what_en, facts_en)}
    if not group:
        group = "|".join([kind, severity, short["en"]["what"], *short["en"]["facts"]])
    name = asset.name if asset else ""
    a = Alert(kind=kind, severity=severity if severity in SEVERITY_RANK else "info",
              asset_id=asset.id if asset else None,
              text_ru=fmt.clip(fmt.plain(name, what_ru, list(facts_ru)), 1000),
              text_en=fmt.clip(fmt.plain(name, what_en, list(facts_en)), 1000),
              details={**(details or {}), "short": short, "group": group[:300]},
              link=link or (f"#/assets/{asset.id}" if asset else ""), dedup_key=dedup_key[:200], muted=muted)
    db.add(a)
    return a


# ---------------------------------------------------------------- находки
async def from_findings(db: AsyncSession, asset_id: int, opened: list[Finding], reopened: list[Finding]) -> None:
    """Новые и снова открытые находки. Уязвимости пакетов - одним сводным событием."""
    rows = [(f, False) for f in opened] + [(f, True) for f in reopened]
    if not rows:
        return
    asset = await db.get(Asset, asset_id)
    if asset is None:
        return
    # находки ниже порога показа (или все на паузе) - отдельными событиями с пометкой: в ленте есть,
    # в каналы не уходят. Находки с CVE из KEV при флаге kev - обычными событиями и ниже порога.
    now = utcnow()
    kev = await threshold.kev_ids(db, [c for f, _ in rows for c in (f.cves or [])]) if asset.show_kev else set()
    quiet = [threshold.hides_finding(asset, f, now, kev=bool(kev.intersection(f.cves or []))) for f, _ in rows]
    await _finding_alerts(db, asset, [r for r, q in zip(rows, quiet, strict=True) if not q], muted=False)
    await _finding_alerts(db, asset, [r for r, q in zip(rows, quiet, strict=True) if q], muted=True)


def package_label(f: Finding, lang: str) -> str:
    """Имя пакета для сообщения. Ядро (десятки пакетов linux-*, kernel-*) - одной строкой «ядро linux»."""
    name = fmt.field(f.package or f.location.split("|")[0].split(":")[-1], 80)
    low = name.lower()
    if kernels.is_old(f.location):
        # пакеты неработающих ядер: удалить, а не срочно обновлять
        return "старые ядра linux" if lang == "ru" else "old linux kernels"
    if low in ("linux", "kernel") or low.startswith(KERNEL_PREFIXES):
        return "ядро linux" if lang == "ru" else "linux kernel"
    return name or "?"


def cve_count(n: int, lang: str) -> str:
    return f"{n} CVE" if lang == "ru" or n == 1 else f"{n} CVEs"


def package_summary(pkgs: list[Finding], lang: str) -> str:
    """По пакетам: "ядро linux: 455 CVE" или "ядро linux: 450, openssl: 3 и еще 2"."""
    by_pkg: dict[str, set[str]] = {}
    for f in pkgs:
        by_pkg.setdefault(package_label(f, lang), set()).add(f.rule_id)
    order = sorted(by_pkg.items(), key=lambda x: (-len(x[1]), x[0]))
    if len(order) == 1:
        return f"{order[0][0]}: {cve_count(len(order[0][1]), lang)}"
    head = ", ".join(f"{name}: {len(ids)}" for name, ids in order[:PKG_NAMES])
    if len(order) > PKG_NAMES:
        head += (" и еще " if lang == "ru" else " and ") + str(len(order) - PKG_NAMES)
    return head


async def _kev_of(db: AsyncSession, ids: list[str]) -> list[str]:
    cves = sorted({c for c in ids if c.startswith("CVE-")})[:200]
    if not cves:
        return []
    return list((await db.scalars(select(Vuln.id).where(Vuln.id.in_(cves), Vuln.kev.is_(True))
                                  .order_by(Vuln.id))).all())


async def _package_alert(db: AsyncSession, asset: Asset, pkgs: list[Finding], *, muted: bool) -> None:
    by_prio: dict[str, int] = {}
    for f in pkgs:
        by_prio[f.priority or "-"] = by_prio.get(f.priority or "-", 0) + 1
    urgent = [f for f in pkgs if f.priority in ("P1", "P2")]
    sev = "high" if urgent else "medium" if by_prio.get("P3") else "low"
    total = len({f.rule_id for f in pkgs})
    top = sorted(pkgs, key=lambda f: (f.priority or "P9", -SEVERITY_RANK.get(f.severity, 0)))[:5]
    kev: list[str] = []
    if urgent:
        n = len({f.rule_id for f in urgent})
        kev = await _kev_of(db, [c for f in urgent for c in (f.cves or [f.rule_id])])
        pk_ru = fmt.names([package_label(f, "ru") for f in urgent], "ru")
        pk_en = fmt.names([package_label(f, "en") for f in urgent], "en")
        if kev:
            pk_ru += f"; в KEV: {fmt.names(kev, 'ru', 2)}"
            pk_en += f"; in KEV: {fmt.names(kev, 'en', 2)}"
        what_ru, what_en = f"Срочно обновить пакеты: {cve_count(n, 'ru')}", f"Update packages now: {cve_count(n, 'en')}"
        facts_ru, facts_en = [pk_ru], [pk_en]
        if total > n:
            facts_ru.append(f"еще {cve_count(total - n, 'ru')} ниже приоритетом")
            facts_en.append(f"{cve_count(total - n, 'en')} more of lower priority")
    else:
        what_ru = f"Новые уязвимости пакетов: {cve_count(total, 'ru')}"
        what_en = f"New package vulnerabilities: {cve_count(total, 'en')}"
        facts_ru, facts_en = [package_summary(pkgs, "ru")], [package_summary(pkgs, "en")]
    # тот же набор находок (мигают fixed -> open) за сутки повторно не пишется
    digest = hashlib.sha256("|".join(sorted(f.fingerprint for f in pkgs)).encode()).hexdigest()[:16]
    await emit(db, "vulns_new", sev, what_ru, what_en, facts_ru=facts_ru, facts_en=facts_en, asset=asset,
               details={"count": len(pkgs), "priorities": by_prio, "sample": [f.rule_id for f in top],
                        "kev": kev[:20]},
               dedup_key=f"vulns:{asset.id}:{int(muted)}:{digest}", muted=muted)


FIX_DEDUP_HOURS = 24 * 30
MAX_FIX_ALERTS = 10


async def fix_available(db: AsyncSession, asset_id: int, rows: list[Finding]) -> None:
    """«Вышло исправление»: у пакета сервера, который ждал исправления, появилась версия с ним.

    Одно событие на пакет и объект: повтор с той же версией исправления (движки мигают) за
    FIX_DEDUP_HOURS не пишется. Порог показа и пауза - как у находок: событие скрыто (muted),
    если скрыты все его находки. Пакет после этого - обычная задача обновления (app/tasks.py)."""
    rows = [f for f in rows if f.source == "pkg" and f.fix_version and not kernels.is_old(f.location)]
    if not rows:
        return
    asset = await db.get(Asset, asset_id)
    if asset is None:
        return
    now = utcnow()
    kev = await threshold.kev_ids(db, [c for f in rows for c in (f.cves or [])]) if asset.show_kev else set()
    by_pkg: dict[str, list[Finding]] = {}
    for f in rows:
        by_pkg.setdefault(f.location.split("@", 1)[0], []).append(f)
    # сначала пакеты с самым срочным приоритетом и большим числом CVE
    order = sorted(by_pkg.items(), key=lambda kv: (min(f.priority or "P9" for f in kv[1]), -len(kv[1]), kv[0]))
    for key, fs in order[:MAX_FIX_ALERTS]:
        label = {lang: package_label(fs[0], lang) for lang in ("ru", "en")}
        n = len({f.rule_id for f in fs})
        target = max((f.fix_version for f in fs), key=_version_key)
        urgent = any(f.priority in ("P1", "P2") for f in fs)
        quiet = all(threshold.hides_finding(asset, f, now, kev=bool(kev.intersection(f.cves or []))) for f in fs)
        ver = fmt.field(target, 80)
        await emit(db, "fix_available", "high" if urgent else "medium",
                   f"Вышло исправление: {label['ru']}", f"Fix available: {label['en']}",
                   facts_ru=[f"{cve_count(n, 'ru')}, обновите до {ver}"],
                   facts_en=[f"{cve_count(n, 'en')}, update to {ver}"], asset=asset,
                   details={"package": fs[0].package or key, "fix": target, "count": n,
                            "sample": sorted(f.rule_id for f in fs)[:5]},
                   link=f"#/assets/{asset.id}/tasks",
                   dedup_key=f"fix_available:{asset.id}:{key}:{target}"[:200], dedup_hours=FIX_DEDUP_HOURS,
                   muted=quiet, group=f"fix_available:{label['en']}")


def _version_key(v: str) -> tuple:
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"(\d+)", v or "") if p)


def finding_title(f: Finding, lang: str) -> str:
    """Название своего правила на языке канала (guides.RULES), иначе - из самой находки."""
    t = guides.text(guides.rule_key(f.rule_id), lang, f.title)
    return t[0] if t else fmt.field(f.title, 150)


async def _finding_alerts(db: AsyncSession, asset: Asset, rows: list[tuple[Finding, bool]], *, muted: bool) -> None:
    if not rows:
        return
    pkgs = [f for f, _ in rows if f.source in PACKAGE_SOURCES]
    other = [(f, again) for f, again in rows if f.source not in PACKAGE_SOURCES]
    if pkgs:
        await _package_alert(db, asset, pkgs, muted=muted)
    other.sort(key=lambda x: -SEVERITY_RANK.get(x[0].severity, 0))
    for f, again in other[:MAX_FINDING_ALERTS]:
        ru, en = finding_title(f, "ru"), finding_title(f, "en")
        if again:
            ru, en = f"Снова: {fmt.low(ru)}", f"Again: {en}"
        loc = [fmt.field(f.location, 150)] if f.location else []
        await emit(db, "finding_new", f.severity, ru, en, facts_ru=loc, facts_en=loc, asset=asset,
                   details={"finding_id": f.id, "rule_id": f.rule_id, "reopened": again},
                   dedup_key=f"finding:{f.id}:{int(again)}" if f.id else "", muted=muted,
                   group=f"finding:{f.rule_id}:{f.severity}:{int(again)}")
    rest = other[MAX_FINDING_ALERTS:]
    if rest:
        worst = max((f.severity for f, _ in rest), key=lambda s: SEVERITY_RANK.get(s, 0))
        await emit(db, "finding_new", worst, f"Еще {len(rest)} новых находок", f"{len(rest)} more new findings",
                   facts_ru=[fmt.names([finding_title(f, "ru") for f, _ in rest], "ru")],
                   facts_en=[fmt.names([finding_title(f, "en") for f, _ in rest], "en")],
                   asset=asset, details={"count": len(rest)}, muted=muted)


# ---------------------------------------------------------------- порты
def open_ports(result: dict | None) -> dict[tuple[str, int], str]:
    """{(ip, порт): служба} из результата discovery/external."""
    out: dict[tuple[str, int], str] = {}
    for h in (result or {}).get("hosts") or []:
        if not isinstance(h, dict):
            continue
        for p in h.get("open_ports") or []:
            if isinstance(p, dict) and isinstance(p.get("port"), int):
                out[(str(h.get("ip", "")), p["port"])] = str(p.get("service") or "")[:32]
    return out


def has_port_scan(result: dict | None) -> bool:
    summary = (result or {}).get("summary") or {}
    return isinstance(summary, dict) and summary.get("open_ports") is not None


def scanned(result: dict | None) -> set[int] | None:
    """Порты, которые скан проверял. None - старый результат без списка."""
    return exposure.port_set((result or {}).get("scanned_ports"))


async def port_diff(db: AsyncSession, job, result: dict, previous_result: dict | None,
                    previous_kind: str | None = None) -> dict:
    """События об открытых и закрытых портах по сравнению с прошлым сканом портов.

    Сравниваются только порты, которые проверяли оба скана: у быстрой и внешней
    проверки разные списки, а список может расшириться с обновлением сканера.
    Без списка (старые результаты) - только скан того же вида."""
    now_ports = open_ports(result)
    old_ports = open_ports(previous_result)
    now_scanned, old_scanned = scanned(result), scanned(previous_result)
    if now_scanned is not None and old_scanned is not None:
        common = now_scanned & old_scanned
    elif previous_kind == job.kind and now_scanned is None and old_scanned is None:
        common = None
    else:
        return {"opened": [], "closed": [], "skipped": "previous scan has a different port list"}
    opened = sorted(k for k in set(now_ports) - set(old_ports) if common is None or k[1] in common)
    closed = sorted(k for k in set(old_ports) - set(now_ports) if common is None or k[1] in common)
    asset = await db.get(Asset, job.asset_id)
    for ip, port in opened:
        svc = fmt.field(now_ports[(ip, port)], 32)
        sev = "high" if svc in RISKY_SERVICES else "medium"
        label = f"tcp/{port}" + (f" ({svc})" if svc else "")
        await emit(db, "port_opened", sev, f"Открыт порт {label}", f"Port {label} opened",
                   facts_ru=[ip], facts_en=[ip], asset=asset,
                   details={"ip": ip, "port": port, "service": svc, "job_id": job.id},
                   link=f"#/scans/{job.id}", dedup_key=f"port_opened:{job.asset_id}:{ip}:{port}", dedup_hours=6,
                   group=f"port_opened:{port}:{svc}")
    if closed:
        label = ", ".join(f"{ip}:{p}" for ip, p in closed[:10])
        if len(closed) > 10:
            label += f" (+{len(closed) - 10})"
        await emit(db, "port_closed", "info", f"Закрыты порты: {len(closed)}", f"Ports closed: {len(closed)}",
                   facts_ru=[label], facts_en=[label], asset=asset,
                   details={"ports": [[ip, p] for ip, p in closed[:50]], "job_id": job.id}, link=f"#/scans/{job.id}")
    return {"opened": [[ip, p] for ip, p in opened], "closed": [[ip, p] for ip, p in closed]}


# ---------------------------------------------------------------- коллектор
ALL_IFACES = ("0.0.0.0", "::", "*")  # noqa: S104 - сравнение, не bind


def listeners(report: dict | None) -> dict[tuple[str, int], str]:
    out = {}
    for x in (report or {}).get("listening") or []:
        if isinstance(x, dict) and x.get("address") in ALL_IFACES and isinstance(x.get("port"), int):
            out[(str(x.get("proto", "tcp")), x["port"])] = str(x.get("process") or "")[:64]
    return out


# новые службы одного отчета, у которых проверяется недавнее событие по порту (каждая - запрос);
# больше - отчет и так необычный, событие одно сводное без этой проверки
LISTENER_DEDUP_CHECK = 20
LISTENER_LABELS = 10


async def listener_diff(db: AsyncSession, asset: Asset, old_report: dict | None, new_report: dict) -> None:
    """Новые службы на всех интерфейсах - одним событием на отчет: отчет - недоверенный ввод, и 2000 новых
    портов не должны давать 2000 событий и уведомлений. Одна служба - как раньше, с повтором не чаще раза в
    6 часов по порту; несколько - сводка с первыми LISTENER_LABELS."""
    if old_report is None:
        return
    old, new = listeners(old_report), listeners(new_report)
    added = sorted(set(new) - set(old))
    if len(added) <= LISTENER_DEDUP_CHECK:
        since = utcnow() - timedelta(hours=6)
        keys = {f"listener_new:{asset.id}:{proto}:{port}": (proto, port) for proto, port in added}
        seen = set((await db.scalars(select(Alert.dedup_key).where(
            Alert.dedup_key.in_(list(keys)), Alert.created_at > since))).all()) if keys else set()
        added = [keys[k] for k in keys if k not in seen]
    if not added:
        return
    items = []
    for proto, port in added:
        proc = fmt.field(new[(proto, port)], 64)
        items.append((fmt.field(proto, 8), port, proc))
    labels = [f"{proto}/{port}" + (f" ({proc})" if proc else "") for proto, port, proc in items]
    risky = any(any(r in proc.lower() for r in RISKY_PROCESSES) for _, _, proc in items)
    severity = "high" if risky else "medium"
    if len(items) == 1:
        proto, port, proc = items[0]
        await emit(db, "listener_new", severity,
                   f"Новая служба на всех интерфейсах: {labels[0]}", f"New service on all interfaces: {labels[0]}",
                   asset=asset, details={"proto": proto, "port": port, "process": proc},
                   dedup_key=f"listener_new:{asset.id}:{proto}:{port}", dedup_hours=6)
        return
    shown = ", ".join(labels[:LISTENER_LABELS]) + (f" (+{len(labels) - LISTENER_LABELS})"
                                                    if len(labels) > LISTENER_LABELS else "")
    digest = hashlib.sha256(",".join(f"{p}/{n}" for p, n, _ in items).encode()).hexdigest()[:16]
    await emit(db, "listener_new", severity,
               f"Новые службы на всех интерфейсах: {len(items)}", f"New services on all interfaces: {len(items)}",
               facts_ru=[shown], facts_en=[shown], asset=asset,
               details={"count": len(items), "ports": [[p, n, c] for p, n, c in items[:50]]},
               dedup_key=f"listener_new:{asset.id}:set:{digest}", dedup_hours=6)


async def hardening_drop(db: AsyncSession, asset: Asset, old_score: int | None, new_score: int | None,
                         failed: list[str]) -> None:
    if old_score is None or new_score is None or old_score - new_score < 5:
        return
    facts_ru = [f"не пройдено: {fmt.names(failed, 'ru', 4)}"] if failed else []
    facts_en = [f"failed: {fmt.names(failed, 'en', 4)}"] if failed else []
    await emit(db, "hardening_drop", "medium" if old_score - new_score < 15 else "high",
               f"Защищенность снизилась: {old_score} -> {new_score}",
               f"Hardening score dropped: {old_score} -> {new_score}", facts_ru=facts_ru, facts_en=facts_en,
               asset=asset, details={"old": old_score, "new": new_score, "failed": failed[:20]},
               dedup_key=f"hardening:{asset.id}:{old_score}:{new_score}")
