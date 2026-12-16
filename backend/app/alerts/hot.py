"""«Горячее»: свежие и по-настоящему опасные CVE в широко используемом ПО.

Не записи в alerts, а список, который считается при каждом запросе. Отбор:
1. свежая: опубликована или добавлена в KEV за WINDOW_DAYS;
2. серьезная: CVSS >= 9 (critical) или в KEV;
3. угроза на деле: в KEV, есть публичный эксплойт или EPSS >= EPSS_MIN;
4. и либо ПО из списка POPULAR (по вендору и продукту из записи CNA или по
   названию), либо CVE есть в открытых находках объектов панели (кроме объектов на паузе;
   ниже порога показа - только если общий порог не велит показывать горячие всегда,
   app/threshold.py).
Пункты 1-3 отбираются в SQL (дата по индексам published и kev), пункт 4 - здесь.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import String, and_, func, literal, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession

from app import threshold
from app.models import Finding, Vuln
from app.sessions import utcnow

WINDOW_DAYS = 14
CVSS_MIN = 9.0
EPSS_MIN = 0.3  # порог EPSS: должен быть в feeds.store.EPSS_MARKS
LIMIT = 6
CANDIDATES = 500
HIDDEN_MAX = 200

# (название, шаблон по «вендор|продукт» из affected, шаблон по названию CVE и KEV или None).
# Названия CVE часто упоминают язык или пакет мимоходом («PHP Object Injection в плагине
# WordPress»), поэтому для таких имен - только поле продукта.
POPULAR: tuple[tuple[str, str, str | None], ...] = (
    ("nginx", r"\bnginx\b", r"\bnginx\b"),
    ("Apache HTTP Server", r"^apache.*\|.*http server|\|httpd$", r"\bapache http server\b|\bapache httpd\b"),
    ("Apache Tomcat", r"\btomcat\b", r"\bapache tomcat\b"),
    ("OpenSSH", r"\bopenssh\b", r"\bopenssh\b"),
    ("OpenSSL", r"\bopenssl\b", r"\bopenssl\b"),
    ("PHP", r"^php\b.*\|php$|\|php(\s|$)", None),
    ("Linux kernel", r"^linux\|linux$|\blinux kernel\b", r"\blinux kernel\b"),
    ("Ubuntu", r"\bubuntu\b", r"\bubuntu\b"),
    ("Debian", r"\bdebian\b", r"\bdebian\b"),
    ("glibc", r"\bglibc\b|gnu c library", r"\bglibc\b|\bgnu c library\b"),
    ("sudo", r"\|sudo$", r"\bsudo\b"),
    ("systemd", r"\bsystemd\b", r"\bsystemd\b"),
    ("curl", r"\|(curl|libcurl)$", r"\blibcurl\b|^curl\b"),
    ("OpenVPN", r"\bopenvpn\b", r"\bopenvpn\b"),
    ("PostgreSQL", r"\bpostgresql\b", r"\bpostgresql\b"),
    ("MySQL", r"\|mysql\b", r"\bmysql server\b"),
    ("MariaDB", r"\bmariadb\b", r"\bmariadb\b"),
    ("Redis", r"\bredis\b", r"\bredis\b"),
    ("Docker", r"\b(docker|moby|containerd|runc)\b", r"\bdocker\b|\bcontainerd\b|\brunc\b"),
    ("Kubernetes", r"\b(kubernetes|kubelet|ingress-nginx)\b", r"\bkubernetes\b"),
    ("Exim", r"\bexim\b", r"\bexim\b"),
    ("Postfix", r"\bpostfix\b", r"\bpostfix\b"),
    ("Samba", r"\|samba$", r"\bsamba\b"),
    ("BIND", r"^isc\|bind", r"\bisc bind\b|\bbind 9\b"),
    ("Microsoft Exchange", r"^microsoft\|.*exchange server", r"\bexchange server\b"),
    ("Microsoft SharePoint", r"^microsoft\|.*sharepoint", r"\bsharepoint\b"),
    ("Windows", r"^microsoft\|windows", r"^(microsoft )?windows\b|\bmicrosoft windows\b"),
    ("Fortinet", r"^fortinet\|", r"\bfortinet\b|\bforti(os|gate|proxy|web|manager|analyzer|client|switch)\b"),
    ("Citrix", r"^citrix\||netscaler", r"\bcitrix\b|\bnetscaler\b"),
    ("Ivanti", r"^ivanti\|", r"\bivanti\b"),
    ("VMware", r"vmware", r"\bvmware\b"),
    ("Palo Alto PAN-OS", r"^palo alto.*\|.*pan-os", r"\bpan-os\b"),
    ("Cisco", r"^cisco\|", r"\bcisco\b"),
    ("SonicWall", r"sonicwall", r"\bsonicwall\b"),
    ("Juniper", r"^juniper", r"\bjunos\b"),
    ("Atlassian", r"^atlassian\|", r"\bconfluence\b|\bjira\b"),
    ("GitLab", r"^gitlab\|", r"\bgitlab\b"),
    ("Jenkins", r"^jenkins\|jenkins$", r"\bjenkins\b"),
    ("Zimbra", r"zimbra", r"\bzimbra\b"),
    ("Roundcube", r"roundcube", r"\broundcube\b"),
    ("Veeam", r"^veeam\|", r"\bveeam\b"),
    ("1C-Bitrix", r"bitrix", r"\bbitrix\b"),
    ("Log4j", r"\blog4j\b", r"\blog4j\b"),
)
_POPULAR = [(name, re.compile(p_aff), re.compile(p_title) if p_title else None) for name, p_aff, p_title in POPULAR]


@dataclass
class HotItem:
    id: str
    title: str
    product: str
    software: str
    cvss_score: float | None
    severity: str
    kev: bool
    kev_added: datetime | None
    kev_ransomware: bool
    epss: float | None
    exploit_count: int
    published: datetime | None
    assets: int = 0
    reasons: list[str] = field(default_factory=list)


def _pairs(affected) -> list[tuple[str, str]]:
    out = []
    for a in affected if isinstance(affected, list) else []:
        if isinstance(a, dict):
            out.append((" ".join(str(a.get("vendor") or "").split()), " ".join(str(a.get("product") or "").split())))
    return out


def _label(vendor: str, product: str) -> str:
    if not vendor or vendor.lower() in ("n/a", "unspecified") or product.lower().startswith(vendor.lower()):
        return product or vendor
    return f"{vendor} {product}".strip()


def popular_match(affected, title: str) -> tuple[str, str]:
    """(название ПО из списка, продукт из записи) или ("", "")."""
    pairs = _pairs(affected)
    for name, rx_aff, rx_title in _POPULAR:
        for vendor, product in pairs:
            if rx_aff.search(f"{vendor}|{product}".lower()):
                return name, _label(vendor, product)
        if rx_title and title and rx_title.search(title.lower()):
            return name, name
    return "", ""


def first_product(affected) -> str:
    for vendor, product in _pairs(affected):
        label = _label(vendor, product)
        if label:
            return label
    return ""


def candidates(since: datetime):
    """Пункты 1-3 отбора. Дата - через индексы ix_vulns_published и ix_vulns_kev (частичный,
    KEV - пара тысяч строк), остальное - фильтр по уже немногим строкам за окно."""
    has_exploit = func.jsonb_array_length(Vuln.exploits) > 0
    return (
        select(Vuln.id, Vuln.title, Vuln.kev_name, func.left(Vuln.description, 300), Vuln.affected,
               Vuln.cvss_score, Vuln.severity, Vuln.kev, Vuln.kev_added, Vuln.kev_ransomware, Vuln.epss,
               func.jsonb_array_length(Vuln.exploits), Vuln.published)
        .where(Vuln.state == "PUBLISHED",
               or_(Vuln.published >= since, and_(Vuln.kev, Vuln.kev_added >= since)),
               or_(Vuln.cvss_score >= CVSS_MIN, Vuln.severity == "critical", Vuln.kev),
               or_(Vuln.kev, Vuln.epss >= EPSS_MIN, has_exploit))
        .order_by(Vuln.cvss_score.desc().nulls_last(), Vuln.id.desc())
        .limit(CANDIDATES)
    )


async def hot(db: AsyncSession, hidden: list[str] | tuple[str, ...] = (), now: datetime | None = None,
              limit: int = LIMIT) -> tuple[list[HotItem], int]:
    """(горячее без скрытого, сколько горячего скрыто)."""
    since = (now or utcnow()) - timedelta(days=WINDOW_DAYS)
    rows = (await db.execute(candidates(since))).all()
    if not rows:
        return [], 0
    ids = [r[0] for r in rows]
    # находки объектов на паузе (и ниже порога, если горячие не велено показывать всегда)
    # не делают CVE «вашей» и не входят в «у вас: N»
    per_cve = select(func.unnest(Finding.cves).label("cve"), Finding.asset_id).where(
        Finding.status == "open", Finding.cves.overlap(literal(ids, ARRAY(String(32)))),
        threshold.visible(hot=True)).subquery()
    on_assets = dict((await db.execute(
        select(per_cve.c.cve, func.count(func.distinct(per_cve.c.asset_id)))
        .where(per_cve.c.cve.in_(ids)).group_by(per_cve.c.cve))).all())

    items: list[HotItem] = []
    for (cve, title, kev_name, descr, affected, score, severity, kev, kev_added, ransomware, epss, exploits,
         published) in rows:
        name = title or kev_name or ""
        software, product = popular_match(affected, f"{name} {kev_name or ''}".strip())
        assets = int(on_assets.get(cve, 0))
        if not software and not assets:
            continue
        reasons = [r for r, ok in (("in_panel", assets > 0), ("kev", kev), ("exploit", exploits > 0),
                                   ("epss", epss is not None and epss >= EPSS_MIN)) if ok]
        items.append(HotItem(id=cve, title=(name or descr or "")[:300], product=product or first_product(affected),
                             software=software, cvss_score=score, severity=severity or "", kev=bool(kev),
                             kev_added=kev_added, kev_ransomware=bool(ransomware), epss=epss,
                             exploit_count=int(exploits or 0), published=published, assets=assets, reasons=reasons))
    items.sort(key=lambda h: (h.assets > 0, h.kev or h.exploit_count > 0, h.cvss_score or 0, h.epss or 0,
                              h.kev_added or h.published or since, h.id), reverse=True)
    skip = set(hidden)
    shown = [h for h in items if h.id not in skip]
    return shown[:limit], len(items) - len(shown)
