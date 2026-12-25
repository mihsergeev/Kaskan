"""Службы, видимые снаружи, против базы CVE: продукт и версия из внешнего скана -> уязвимости.

Сканер на каждом открытом порту определяет службу (scanner/kaskan_scanner/fingerprint.py):
продукт (slug), версия, доказательство, уверенность, сборка дистрибутива. Бэкенд при приеме
результата ставит задачу в очередь (jobs.svc_match = queued, миграция 0060), matcher берет ее
отдельной короткой транзакцией и сопоставляет без соединения с БД, как проверки CI (app/match/ci.py).

Два источника, оба уже есть в панели:
- Grype по синтетическому SBOM CycloneDX: компонент на продукт с CPE (CATALOG), Grype ищет
  по CPE в данных NVD своей базы (namespace nvd:cpe). Вся история CVE с разобранными NVD
  диапазонами версий.
- Записи CNA из CVE List (vulns.affected, cvelistV5) за последние RECENT_DAYS: свежие CVE, которые
  NVD еще не разобрал (у них нет CPE, и Grype их не видит). Диапазоны «1.30.0 .. <1.30.7» и
  «1.9.5 .. <*» разбираются здесь (cna_hit); версия выше последнего исправления не затронута.

Версия скрыта (Server: nginx без номера, страница ошибки, сертификат Puppet CA), а продукт
узнан уверенно (high/medium): находка «вероятно затронут, проверьте версию» только по свежим
(LIKELY_DAYS) CVE из KEV или с CVSS >= 9 - на разбор (needs_review), важность medium (high для KEV).
Сервер без заголовка Server сканер узнает по стоковым страницам ошибок (fingerprint.error_probes):
два признака и больше - medium, этого хватает. Если CVE про HTTP/2 (слово в названии или описании),
в доказательстве сказано, предлагал ли сервер HTTP/2 в ALPN (http2_note).
По версии сборки дистрибутива (Ubuntu, Debian, RHEL...) исправления переносятся без смены номера:
такие совпадения тоже на разбор. Совпадения только по CNA - на разбор: диапазоны там текстом.

Приоритет - как у уязвимостей пакетов (merge.priority) с открытой наружу службой: KEV -> P1,
и важность находки KEV поднимается до critical (находки сканов в «Срочно» попадают по важности).
Находки - источник svc, место - адрес:порт службы, правило svc.<CVE> или svc.likely.<CVE>.
Покрытие svc ставится, только если Grype отработал (или сопоставлять по версии было нечего):
упавший движок не закрывает прошлые находки.

Версия пропала из баннера (server_tokens off: «nginx/1.31.9» -> «nginx»). Скрытая версия - «не знаем»,
а не «исправлено»: раньше подтвержденные svc.<CVE> закрывались как «не найдены сканом», а вместо них
открывались svc.likely по свежим опасным CVE, исправленным задолго до известной версии (рабочая панель, 13.12:
154 настоящих CVE nginx 1.31.9 ушли в fixed, 176 ложных likely). Теперь у службы без версии берется
последняя известная версия той же службы из прошлых сканов объекта (infer_hidden: тот же адрес и продукт,
а если адрес новый, как у сайта за CDN, - продукт, когда версия у него была одна), находки строятся по ней
и остаются открытыми с пометкой, что версия больше не видна снаружи и когда ее видели. Закрываются, когда
версия снова видна и уже не уязвима или служба пропала. Вывод переносится от скана к скану
(result.svc_match.known), пока версия снова не покажется.
Последней версии нет - «вероятно затронут» сверяется с данными агента: у сайта, который работает на
сервере с агентом (app/site_links.py), - версии продукта в пакетах ОС и образах контейнеров последнего
снимка (agent_versions). CVE, диапазон которой ни одну из этих копий не задевает, не выдается.

Версия от агента сервера (agent_resolve). Скан не видит версию, а агент сервера (объект-сервер или сервер, на
котором работает сайт) знает процесс на порту службы и пакет продукта: версия берется у агента, прежние находки
закрываются с пояснением, откуда версия (снимок агента). Неоднозначно (на порту чужой процесс, несколько версий
продукта, снимок старше последней видимой версии) - версия не берется, причина - в находке. Пакет дистрибутива с
переносом исправлений (Ubuntu, Debian, RHEL) - номер апстрима ничего не говорит: CVE службы ведут находки пакета ОС
с решением дистрибутива, svc по версии не выдается (и для видимой снаружи той же версии). Скрытая версия без
подтверждения агентом и сборка дистрибутива по баннеру - не выше P2 и не critical: «срочно» только после разбора.
Новый снимок агента ставит последний скан в очередь (requeue_for_snapshot), если там есть скрытые службы.

Сайт за CDN (порт с cdn в результате): место находки svc - имя сайта и порт (app/cdn_place.py).

Ретро-сопоставление (миграция 0061). Задача помнит метку базы, с которой сопоставлена (jobs.svc_inputs):
версия базы Grype, vulns_generation (CVE вошла в KEV или вышла, EPSS пересек порог), cve_generation
(feeds записал новую или измененную свежую CVE из CVE List или NVD) и версия правил (RULES и версия
панели). Сменилась метка - matcher пересопоставляет последний сопоставленный скан каждого объекта по
инвентарю, который уже лежит в jobs.result: новая KEV для версии из прошлого скана дает P1 без нового
скана. Объект пропускается, если у него внешний скан в очереди или в работе (он принесет свежий
инвентарь). Задачи берутся по одной в том же проходе, что и новые сканы, после них, не больше BATCH
за проход; когда кандидатов нет, поиск при той же метке повторяется не чаще RETRO_RECHECK. Результат
Grype лежит в jobs.svc_cache с версией базы и хэшем SBOM служб: при смене KEV или записей CNA Grype
не перезапускается. Результат старого скана не пишется, если у объекта уже есть скан новее.

Фронтенд-библиотеки (миграция не нужна). Сканер на веб-портах находит JS-библиотеки главной страницы
(hosts[].open_ports[].libs: npm-имя, версия, адрес файла, how - scanner/kaskan_scanner/weblibs.py). Они идут в тот
же SBOM компонентами npm (purl pkg:npm/<имя>@<версия>), Grype сопоставляет их с GHSA и CVE своей базы. Находки -
тот же источник svc (общее покрытие: упавший Grype не закрывает и их), правило weblib.<CVE или GHSA>, место -
адрес:порт, файл - в доказательстве. Версия из параметра адреса (?ver=, how query) - на разбор.

Технологии веб-портов (миграция не нужна). Сканер прогоняет шаблоны nuclei http/technologies (и берет то же из
прохода по панелям): у шаблона есть CPE продукта из словаря NVD, версию извлекает сам шаблон; плагины WordPress -
по readme.txt плагина (slug, Stable tag). Это hosts[].open_ports[].tech; result["tech"].complete - прошел ли проход
целиком. В SBOM - компонент с CPE (плагин: производитель *, продукт - slug с «_» и как есть, target_sw wordpress),
Grype ищет по CPE в данных NVD. Совпадение по плагину подтверждается ссылками CVE (wordpress.org/plugins/<slug>,
Wordfence, Patchstack и т.п. с slug в пути): без такой ссылки одноименный плагин другого автора не отличить - на
разбор. Продукт, который уже сопоставлен как служба (CATALOG) на том же адресе, повторно не берется. Находки -
источник svc, правило tech.<CVE>, место - адрес:порт. Неполный проход (complete false) не закрывает прошлые находки
источника svc: без технологии их не отличить от исправленных.

Зависшие задачи. matcher отмечает, когда и в который раз взял задачу (svc_at, svc_attempts). Задача
в running дольше STUCK_AFTER (matcher упал посреди) возвращается в очередь, после MAX_ATTEMPTS попыток -
failed с причиной; запоздавший ответ старой попытки не пишется.
"""

import gzip
import hashlib
import json
import logging
import os
import re
import sqlite3
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import Text, and_, exists, func, or_, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app import cdn_place, findings, site_links
from app.config import VERSION
from app.feeds.store import CVE_GENERATION, RECENT_CVE_DAYS, VULNS_GENERATION
from app.match import engines, merge, osv_engine, versions
from app.models import AppSetting, Asset, HostPackage, HostSnapshot, ImageSbom, Job, Vuln
from app.sessions import utcnow

log = logging.getLogger("kaskan.match.services")

SOURCE = "svc"
RECENT_DAYS = RECENT_CVE_DAYS  # CNA: свежие CVE, которых еще нет в CPE NVD (их изменения - cve_generation)
LIKELY_DAYS = 90  # версия скрыта: только свежие опасные CVE
MAX_PER_SERVICE = 150
MAX_FINDINGS = 1500
SLUG = re.compile(r"^[a-z0-9_]{1,32}$")
SLUG_CDN = re.compile(r"^[a-z0-9-]{1,32}$")
VERSION_RE = re.compile(r"^[0-9][0-9a-z.+~-]{0,39}$")
# Версия правил сопоставления служб: поменялось, как из инвентаря получаются находки (CATALOG, cna_hit,
# текст находок), - подними: последние внешние сканы всех объектов пересопоставятся один раз. Новая
# версия панели делает то же самое (Grype - из кэша, если SBOM служб не изменился).
RULES = "7"  # 2: X-Puppet-Version - версия Puppet (продукт puppet), а не Puppet Server; 3: фронтенд-библиотеки;
# 4: технологии веб-портов (tech.*); 5: скрытая версия - последняя известная, likely по данным агента, место за CDN;
# 6: версия скрытой службы от агента сервера, пакет дистрибутива - по находкам пакета ОС, скрытая без агента - не P1
# 7: cna_verdict (открытая ветка выше исправлений затронута, «(unknown)», defaultStatus, changes, обрезка), предел
#    находок без закрытия отброшенных, снимок агента не старше AGENT_FRESH и не k8s, одна классификация ревизий
# задач за проход: снимки серверов и проверки CI не ждут, пока пройдет весь пересчет. Grype по задачам прохода -
# один запуск на всех (run_grype_many): проход из 20 задач короче, чем был из 5 (по запуску Grype на задачу)
BATCH = 20
STUCK_AFTER = timedelta(minutes=30)  # Grype ограничен 10 минутами (engines.TIMEOUT): дольше - matcher упал
MAX_ATTEMPTS = 3
RETRO_RECHECK = timedelta(hours=1)  # пустой поиск ретро-кандидатов при той же метке - не чаще
# CVE List присылает дельту каждые полчаса: из-за одной только cve_generation ретро всех объектов - не чаще.
# KEV/EPSS (vulns_generation) и новая база Grype срабатывают сразу; новые сканы и так сверяются с текущими CNA
CVE_RETRO_MIN = timedelta(hours=6)

# slug сканера -> CPE (vendor, product) в NVD и названия продукта в записях CNA (в нижнем регистре).
# Проверено по базе Grype стенда: у каждой пары есть совпадения. Продукта нет в каталоге - он
# виден в инвентаре, но с CVE не сопоставляется (лучше пропустить, чем выдумать).
# upgrade - что обновлять, если это не сама служба (в рекомендации находки).
#
# Puppet. X-Puppet-Version ставит Puppet Server из Puppet.version (puppetserver: master.rb
# puppetVersion -> ringutils/wrap-with-puppet-version-header), то есть это версия Puppet - Ruby-кода
# из пакета puppet-agent, от которого зависит пакет puppetserver; с Puppet 5 номер puppet-agent и
# Puppet совпадает. У самого Puppet Server своя нумерация (Puppet 6.28.0 - Puppet Server 6.20.0),
# снаружи ее не видно. Поэтому версия из заголовка (продукт puppet) сверяется с CVE Puppet и
# puppet-agent (CPE puppet:puppet, puppet:puppet_agent; CNA «Puppet», «Puppet Core», «Puppet Agent»),
# но не с CVE Puppet Server (puppet:puppet_server) и не Puppet Enterprise (своя нумерация 2023.8.x).
# Puppet Server без версии (сертификат Puppet CA) - «вероятно затронут» по свежим опасным CVE
# Puppet Server, как другие службы со скрытой версией; по версии Puppet такую находку не строим:
# версия Puppet не говорит, какой puppetserver стоит (одна ветка Puppet работает с разными).
CATALOG: dict[str, dict] = {
    "nginx": {"cpe": [("f5", "nginx"), ("nginx", "nginx")], "cna": {"nginx", "nginx open source"}},
    "openresty": {"cpe": [("openresty", "openresty")], "cna": {"openresty"}},
    "apache_httpd": {"cpe": [("apache", "http_server")], "cna": {"apache http server", "http server"}},
    "tomcat": {"cpe": [("apache", "tomcat")], "cna": {"apache tomcat"}},
    "jetty": {"cpe": [("eclipse", "jetty")], "cna": {"eclipse jetty", "jetty"}},
    "lighttpd": {"cpe": [("lighttpd", "lighttpd")], "cna": {"lighttpd"}},
    "haproxy": {"cpe": [("haproxy", "haproxy")], "cna": {"haproxy"}},
    "squid": {"cpe": [("squid-cache", "squid")], "cna": {"squid"}},
    "php": {"cpe": [("php", "php")], "cna": {"php"}},
    "openssl": {"cpe": [("openssl", "openssl")], "cna": {"openssl"}},
    "openssh": {"cpe": [("openbsd", "openssh")], "cna": {"openssh"}},
    "proftpd": {"cpe": [("proftpd", "proftpd")], "cna": {"proftpd"}},
    "vsftpd": {"cpe": [("beasts", "vsftpd")], "cna": {"vsftpd"}},
    "exim": {"cpe": [("exim", "exim")], "cna": {"exim"}},
    "dovecot": {"cpe": [("dovecot", "dovecot")], "cna": {"dovecot"}},
    "mysql": {"cpe": [("oracle", "mysql")], "cna": {"mysql server"}},
    "mariadb": {"cpe": [("mariadb", "mariadb")], "cna": {"mariadb", "mariadb server"}},
    "redis": {"cpe": [("redis", "redis")], "cna": {"redis"}},
    "memcached": {"cpe": [("memcached", "memcached")], "cna": {"memcached"}},
    "elasticsearch": {"cpe": [("elastic", "elasticsearch")], "cna": {"elasticsearch"}},
    "puppetserver": {"cpe": [("puppet", "puppet_server")], "cna": {"puppet server", "puppetserver"}},
    "puppet": {"cpe": [("puppet", "puppet"), ("puppet", "puppet_agent")],
               "cna": {"puppet", "puppet core", "puppet agent", "puppet-agent"},
               "upgrade": "Puppet (the puppet-agent package Puppet Server runs on)"},
    "jenkins": {"cpe": [("jenkins", "jenkins")], "cna": {"jenkins"}},
    "grafana": {"cpe": [("grafana", "grafana")], "cna": {"grafana", "grafana oss"}},
    "vault": {"cpe": [("hashicorp", "vault")], "cna": {"vault", "vault community edition"}},
    "consul": {"cpe": [("hashicorp", "consul")], "cna": {"consul", "consul community edition"}},
    "etcd": {"cpe": [("etcd", "etcd")], "cna": {"etcd"}},
    "kubernetes": {"cpe": [("kubernetes", "kubernetes")], "cna": {"kubernetes", "kube-apiserver"}},
    "docker": {"cpe": [("mobyproject", "moby"), ("docker", "engine")], "cna": {"moby", "docker engine"}},
    "prometheus": {"cpe": [("prometheus", "prometheus")], "cna": {"prometheus"}},
    "zabbix": {"cpe": [("zabbix", "zabbix")], "cna": {"zabbix"}},
}
# слово для грубого отбора записей CNA в SQL (дальше - точное сравнение названия продукта)
KEYWORDS = {"apache_httpd": "http server", "tomcat": "tomcat", "jetty": "jetty", "puppetserver": "puppet",
            "docker": "moby", "mysql": "mysql", "mariadb": "mariadb", "elasticsearch": "elasticsearch"}
# Сканер до версии правил 2 называл версию из X-Puppet-Version версией puppetserver. Старый инвентарь
# (ретро-сопоставление прошлых сканов) читается по-новому: puppetserver с версией - это puppet
LEGACY = {"puppetserver": ("puppet", "Puppet Server, Puppet")}
# для «вероятно затронут» мало названия продукта: нужно знать, что это именно он
LIKELY_CONFIDENCE = ("high", "medium")
_RANK = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Service:
    ip: str
    product: str
    version: str
    name: str
    distro: str = ""
    confidence: str = ""
    evidence: str = ""
    ports: list[int] = field(default_factory=list)
    # TLS на одном из портов и HTTP/2 в ALPN: для CVE, которым нужен HTTP/2
    tls: bool = False
    h2: bool = False
    # перед портом CDN: HTTP/2 в ALPN - его, а не сервера владельца
    cdn: str = ""
    # версия скрыта, а version - последняя известная из прошлого скана (infer_hidden): дата, когда ее видели
    known_at: str = ""
    # то же время целиком (ISO): свежее ли снимок агента, чем последняя видимая версия
    known_ts: str = ""
    # место находки вместо адреса:порта (сайт за CDN: имя сайта и порт, build)
    place: str = ""
    # что сказал о службе агент сервера (agent_resolve); None - агента нет или порт ему не виден
    agent: "AgentView | None" = None
    # служба - пакет дистрибутива по данным агента: CVE ведут находки пакета ОС (решение дистрибутива)
    deferred: bool = False
    # скан не видел версию (server_tokens off): version - выведенная из прошлых сканов или от агента
    hidden: bool = False

    @property
    def location(self) -> str:
        if self.place:
            return self.place
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        return f"{host}:{min(self.ports)}"


def inventory(result: dict | None) -> list[Service]:
    """Службы из результата внешнего скана, одна запись на (адрес, продукт, версия).
    Результат пришел от сканера: проверяется формат каждого поля."""
    groups: dict[tuple[str, str, str], Service] = {}
    for h in (result or {}).get("hosts") or []:
        if not isinstance(h, dict):
            continue
        ip = str(h.get("ip") or "")[:64]
        for item in (h.get("open_ports") or [])[:1000]:
            if not isinstance(item, dict) or not isinstance(item.get("port"), int):
                continue
            s = item.get("svc")
            if not isinstance(s, dict):
                continue
            product = str(s.get("product") or "")
            if not SLUG.match(product):
                continue
            version = str(s.get("version") or "").lower()
            if version and not VERSION_RE.match(version):
                version = ""
            name = str(s.get("name") or product)[:60]
            if version and product in LEGACY:
                product, name = LEGACY[product]
            key = (ip, product, version)
            svc = groups.get(key)
            if svc is None:
                svc = groups[key] = Service(ip=ip, product=product, version=version, name=name,
                                            distro=str(s.get("distro") or "")[:16],
                                            confidence=str(s.get("confidence") or "")[:8],
                                            evidence=str(s.get("evidence") or "")[:200])
            elif _RANK.get(str(s.get("confidence") or ""), 9) < _RANK.get(svc.confidence, 9):
                # та же служба на другом порту узнана увереннее: «вероятно затронут» решается по лучшей
                svc.confidence = str(s.get("confidence") or "")[:8]
                svc.evidence = str(s.get("evidence") or "")[:200]
            svc.ports.append(item["port"])
            svc.tls = svc.tls or item.get("scheme") == "https"
            svc.h2 = svc.h2 or item.get("alpn") == "h2"
            if isinstance(item.get("cdn"), str) and SLUG_CDN.match(item["cdn"]):
                svc.cdn = svc.cdn or item["cdn"]
    return sorted(groups.values(), key=lambda s: (s.ip, min(s.ports)))


# ---------------------------------------------------------------- фронтенд-библиотеки
LIB_RULE = "weblib."
LIB_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")  # npm без scope: purl собирается из имени как есть
LIB_VERSION = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,5}(?:-[0-9a-z.]{1,20})?$")
LIB_HOW = ("filename", "banner", "query")
MAX_LIBS_PER_PORT = 20


@dataclass
class Lib:
    """JS-библиотека на веб-портах адреса: одна запись на (адрес, имя npm, версия)."""

    ip: str
    name: str
    version: str
    how: str
    urls: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)

    @property
    def location(self) -> str:
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        return f"{host}:{min(self.ports)}"


def lib_inventory(result: dict | None) -> list[Lib]:
    """Библиотеки из результата внешнего скана (недоверенные данные сканера: проверяется каждое поле)."""
    groups: dict[tuple[str, str, str], Lib] = {}
    for h in (result or {}).get("hosts") or []:
        if not isinstance(h, dict):
            continue
        ip = str(h.get("ip") or "")[:64]
        for item in (h.get("open_ports") or [])[:1000]:
            if not isinstance(item, dict) or not isinstance(item.get("port"), int):
                continue
            libs = item.get("libs")
            for x in (libs if isinstance(libs, list) else [])[:MAX_LIBS_PER_PORT]:
                if not isinstance(x, dict):
                    continue
                name, version = str(x.get("name") or ""), str(x.get("version") or "").lower()
                if not LIB_NAME.match(name) or not LIB_VERSION.match(version):
                    continue
                how = str(x.get("how") or "")
                lib = groups.get((ip, name, version))
                if lib is None:
                    lib = groups[(ip, name, version)] = Lib(ip=ip, name=name, version=version,
                                                            how=how if how in LIB_HOW else "")
                elif lib.how == "query" and how in ("filename", "banner"):
                    lib.how = how  # на другом порту версия видна надежнее
                url = str(x.get("url") or "")[:300]
                if url.startswith(("https://", "http://")) and url not in lib.urls and len(lib.urls) < 5:
                    lib.urls.append(url)
                if item["port"] not in lib.ports:
                    lib.ports.append(item["port"])
    return sorted(groups.values(), key=lambda x: (x.ip, min(x.ports), x.name, x.version))


# ---------------------------------------------------------------- технологии веб-портов
TECH_RULE = "tech."
TECH_CPE = re.compile(r"^((?:[a-z0-9_.~-]|\\[!&+]){1,80}):((?:[a-z0-9_.~-]|\\[!&+]){1,80})$")
WP_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,79}$")
MAX_TECH_PER_PORT = 40
# «WordPress Detect», «Jira - Detect», «Tomcat Version Detection» -> название продукта
_TECH_SUFFIX = re.compile(r"[\s:-]*\b(?:(?:version|panel|login|server)\s+)?(?:detect(?:ion|ed)?|version|panel)\s*$",
                          re.I)


@dataclass
class Tech:
    """Технология на веб-портах адреса: одна запись на (адрес, продукт, версия)."""

    ip: str
    key: str  # vendor:product из CPE или wp:<slug>
    name: str
    version: str
    template: str = ""
    part: str = "a"
    ports: list[int] = field(default_factory=list)
    title: str = ""  # название из шаблона как есть: у плагина по нему - продукт в NVD

    @property
    def location(self) -> str:
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        return f"{host}:{min(self.ports)}"

    @property
    def slug(self) -> str:
        return self.key.removeprefix("wp:") if self.key.startswith("wp:") else ""

    @property
    def shown(self) -> str:
        return f"{self.name} {self.version}".strip()


def tech_name(raw: str, key: str) -> str:
    """Название для находки: плагин - «WordPress plugin <slug>» (по нему видно, что обновлять), прочее -
    название шаблона без «Detect», иначе продукт из CPE."""
    if key.startswith("wp:"):
        return f"WordPress plugin {key[3:]}"
    name = _TECH_SUFFIX.sub("", raw).strip(" -:")
    if not name:
        name = key.split(":", 1)[1].replace("\\", "").replace("_", " ")
    return name[:60]


def tech_inventory(result: dict | None, services: list[Service] | tuple = ()) -> list[Tech]:
    """Технологии с версией из результата внешнего скана (недоверенные данные сканера: проверяется каждое поле).
    Продукт, который уже сопоставляется как служба этого адреса (CATALOG), не повторяется."""
    as_service = {(s.ip, f"{v}:{p}") for s in services if s.version and s.product in CATALOG
                  for v, p in CATALOG[s.product]["cpe"]}
    groups: dict[tuple[str, str, str], Tech] = {}
    for h in (result or {}).get("hosts") or []:
        if not isinstance(h, dict):
            continue
        ip = str(h.get("ip") or "")[:64]
        for item in (h.get("open_ports") or [])[:1000]:
            if not isinstance(item, dict) or not isinstance(item.get("port"), int):
                continue
            rows = item.get("tech")
            for x in (rows if isinstance(rows, list) else [])[:MAX_TECH_PER_PORT]:
                if not isinstance(x, dict):
                    continue
                version = str(x.get("version") or "").lower()
                if not VERSION_RE.match(version):
                    continue
                part = "a"
                if x.get("wp") == "plugin" and WP_SLUG.match(str(x.get("slug") or "")):
                    key = f"wp:{x['slug']}"
                elif TECH_CPE.match(str(x.get("cpe") or "")):
                    key = str(x["cpe"])
                    part = "o" if x.get("part") == "o" else "a"
                else:
                    continue
                if (ip, key) in as_service:
                    continue
                t = groups.get((ip, key, version))
                if t is None:
                    title = str(x.get("name") or "")[:120]
                    t = groups[(ip, key, version)] = Tech(
                        ip=ip, key=key, name=tech_name(title, key), version=version,
                        template=str(x.get("template") or "")[:120], part=part, title=title)
                if item["port"] not in t.ports:
                    t.ports.append(item["port"])
    return sorted(groups.values(), key=lambda t: (t.ip, min(t.ports), t.key, t.version))


def wp_product(title: str) -> str:
    """Продукт в NVD по названию плагина из шаблона: «Elementor Website Builder – More Than Just a Page Builder
    Detection» -> elementor_website_builder. Первая часть до тире или двоеточия, без скобок и знаков."""
    name = _TECH_SUFFIX.sub("", title)
    name = re.split(r"\s[–—-]\s|:\s|'\s", name, maxsplit=1)[0]
    name = re.sub(r"\([^)]*\)|\[[^\]]*\]", " ", name)
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:80]


_WP_PRODUCT = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,79}$")
_wp_vendor_cache: dict[tuple[str, str], list[tuple[str, str]]] = {}


def wp_vendor_products(slug: str) -> list[tuple[str, str]]:
    """(производитель, продукт) WordPress из словаря CPE базы Grype, у которых производитель - slug плагина:
    Elementor в NVD - elementor:website_builder и elementor:elementor_page_builder, по slug и названию их не
    угадать. Производитель в CPE остается: продукт page_builder есть и у WPBakery. База открывается только на
    чтение; нет базы или другая схема - пусто (остаются кандидаты по slug и названию). Кэш - на версию базы."""
    key = (engines.db_version("grype"), slug)
    if key in _wp_vendor_cache:
        return _wp_vendor_cache[key]
    names: list[tuple[str, str]] = []
    path = engines.db_dir("grype") / "6" / "vulnerability.db"
    if path.is_file():
        try:
            con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)  # база Grype не меняется
            try:
                rows = con.execute(
                    "SELECT DISTINCT vendor, product FROM cpes WHERE target_software = 'wordpress' "
                    "AND vendor IN (?, ?) ORDER BY product, vendor LIMIT 12", (slug.replace("-", "_"), slug)).fetchall()
            finally:
                con.close()
            names = [(v, p) for v, p in rows if isinstance(v, str) and isinstance(p, str)
                     and _WP_PRODUCT.match(v) and _WP_PRODUCT.match(p)]
        except sqlite3.Error as exc:
            log.warning("grype db cpes for %s: %s", slug, exc)
    if len(_wp_vendor_cache) > 5000:
        _wp_vendor_cache.clear()
    _wp_vendor_cache[key] = names
    return names


def tech_cpes(t: Tech) -> list[str]:
    """CPE компонента. Плагин WordPress: производитель неизвестен (*), продукт в NVD - slug с «_» вместо «-»
    (contact-form-7 -> contact_form_7), как есть, по названию плагина или один из продуктов производителя с
    именем slug в базе Grype (wp_vendor_products). Лишний кандидат безопасен: совпадение без ссылки CVE на этот
    плагин идет на разбор, со ссылками только на другой плагин (Elementor Pro у Elementor) - отбрасывается
    (wp_link)."""
    if t.slug:
        names = [("*", n) for n in dict.fromkeys((t.slug.replace("-", "_"), t.slug, wp_product(t.title))) if n]
        names += [vp for vp in wp_vendor_products(t.slug) if vp not in names]
        return [cpe(v, n, t.version, target_sw="wordpress") for v, n in names]
    vendor, product = t.key.split(":", 1)
    return [cpe(vendor, product, t.version, part=t.part)]


def tech_component(t: Tech) -> str:
    """Имя компонента SBOM: tech:<ключ> - не совпадет ни со slug службы, ни с именем npm."""
    return f"tech:{t.key}"


# страница плагина в ссылке CVE (slug сразу после префикса): каталог WordPress, trac, Wordfence, Patchstack, WPScan
_WP_LINK = (r"(?:wordpress\.org/plugins/|plugins\.trac\.wordpress\.org/(?:browser/|changeset/(?:\d+/)?|log/)"
            r"|/wordpress-plugins/|patchstack\.com/database/(?:vulnerability|wordpress/plugin)/|wpscan\.com/plugin/)")
_WP_ANY = re.compile(_WP_LINK + r"([a-z0-9][a-z0-9_-]*)(?:[/?#]|$)", re.I)


def wp_link(raw: dict, slug: str) -> str:
    """Чей плагин в ссылках CVE: «slug» - есть ссылка на страницу этого плагина (или его репозиторий на GitHub),
    «other» - ссылки только на страницы других плагинов (одноименный плагин другого автора: contact-form-7 и
    contact-form-7-datepicker, accordion и accordions), "" - по ссылкам не понять."""
    urls = [str(u) for u in (raw.get("vulnerability") or {}).get("urls") or []]
    for r in raw.get("relatedVulnerabilities") or []:
        urls += [str(u) for u in (r or {}).get("urls") or []]
    urls = urls[:200]
    own = re.compile(rf"(?:{_WP_LINK}|github\.com/[^/\s]+/){re.escape(slug)}(?:[/?#.]|$)", re.I)
    if any(own.search(u) for u in urls):
        return "slug"
    if any(m.group(1).lower() != slug for u in urls for m in _WP_ANY.finditer(u)):
        return "other"
    return ""


# ---------------------------------------------------------------- Grype по CPE
def cpe(vendor: str, product: str, version: str, *, part: str = "a", target_sw: str = "*",
        sw_edition: str = "*") -> str:
    """CPE 2.3 с версией. OpenSSH 8.2p1 и ProFTPD 1.3.5e - буква выпуска в поле update, как в NVD.
    sw_edition - у программ Windows с редакцией в NVD (Acrobat continuous, app/match/winapps.py)."""
    update = "*"
    if m := re.match(r"^(\d+(?:\.\d+)*)(p\d+|[a-z])$", version):
        version, update = m.group(1), m.group(2)
    esc = re.sub(r"([^A-Za-z0-9._-])", r"\\\1", version)
    return f"cpe:2.3:{part}:{vendor}:{product}:{esc}:{update}:*:*:{sw_edition}:{target_sw}:*:*"


def sbom(services: list[Service], libs: list[Lib] | tuple = (), techs: list[Tech] | tuple = ()) -> bytes | None:
    """CycloneDX с компонентом на (продукт, версия, CPE); имя компонента - slug продукта.
    Библиотеки - компоненты npm по purl (без CPE: Grype ищет их по GHSA). Технологии - по CPE, имя tech:<ключ>."""
    comps = []
    seen: set[tuple[str, str]] = set()
    for s in services:
        if not s.version or s.product not in CATALOG or s.deferred or (s.product, s.version) in seen:
            continue
        seen.add((s.product, s.version))
        for vendor, prod in CATALOG[s.product]["cpe"]:
            comps.append({"bom-ref": f"svc-{len(comps)}", "type": "application", "name": s.product,
                          "version": s.version, "cpe": cpe(vendor, prod, s.version)})
    for name, version in sorted({(x.name, x.version) for x in libs}):
        comps.append({"bom-ref": f"lib-{len(comps)}", "type": "library", "name": name, "version": version,
                      "purl": f"pkg:npm/{name}@{version}"})
    for key, version, cpes in sorted({(tech_component(t), t.version, tuple(tech_cpes(t))) for t in techs}):
        for c in cpes:
            comps.append({"bom-ref": f"tech-{len(comps)}", "type": "application", "name": key, "version": version,
                          "cpe": c})
    if not comps:
        return None
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": {"type": "application", "name": "kaskan-external-services"}},
           "components": comps}
    return json.dumps(doc).encode()


async def run_grype(doc: bytes) -> list:
    """Grype по SBOM служб. Полный JSON: SBOM - десяток компонентов, а условие версии
    (matchDetails.found.versionConstraint) нужно для отбора (bounded)."""
    if not engines.db_version("grype"):
        raise engines.EngineError("no grype db")
    fd, path = tempfile.mkstemp(prefix="kaskan-svc-", suffix=".cdx.json")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(doc)
        out = await engines._run(["grype", f"sbom:{path}", "-o", "json", "--quiet"], {
            "GRYPE_DB_CACHE_DIR": str(engines.db_dir("grype")),
            "GRYPE_DB_AUTO_UPDATE": "false",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "GRYPE_DB_MAX_ALLOWED_BUILT_AGE": "240h",
        })
    finally:
        os.unlink(path)
    return parse_grype(json.loads(out))


async def run_grype_many(docs: dict[int, bytes]) -> dict[int, list | Exception]:
    """Grype по нескольким SBOM служб одним запуском (engines.GrypeBatch): каждый запуск Grype дважды
    хэширует всю базу (3.8 ГБ, engines.py), и ретро-сопоставление после новой базы делало это на каждую
    задачу. Пачка ограничена числом компонентов, один SBOM - прежний run_grype. Сбой пачки - run_grype по
    одному: ошибка одного SBOM остается его. Результат по ключу - совпадения или исключение."""
    out: dict[int, list | Exception] = {}
    if len(docs) == 1:
        (key, doc), = docs.items()
        try:
            out[key] = await run_grype(doc)
        except Exception as exc:  # noqa: BLE001 - ошибка этого SBOM, разбирает вызывающий
            out[key] = exc
        return out
    parsed: list[tuple[int, dict, int]] = []
    for key, doc in docs.items():
        try:
            d = json.loads(doc)
        except ValueError:
            d = None
        if isinstance(d, dict):
            parsed.append((key, d, engines._count_components(d.get("components"))))
        else:
            try:
                out[key] = await run_grype(doc)
            except Exception as exc:  # noqa: BLE001
                out[key] = exc
    groups: list[list[tuple[int, dict, int]]] = []
    size = 0
    for item in parsed:
        if not groups or (size + item[2] > engines.BATCH_COMPONENTS and groups[-1]):
            groups.append([])
            size = 0
        groups[-1].append(item)
        size += item[2]
    with tempfile.TemporaryDirectory(prefix="kaskan-svc-") as tmp:
        for group in groups:
            keys = [key for key, _d, _n in group]
            found = None
            if len(group) > 1:
                batch = engines.GrypeBatch(tmp)
                try:
                    for key, d, _n in group:
                        batch.add(key, d)
                    found = await engines.run_grype_batch_json(batch)
                except (engines.EngineError, ValueError, OSError) as exc:
                    log.warning("grype batch of %s service SBOMs failed, running them one by one: %s",
                                len(group), str(exc)[:300])
                finally:
                    batch.remove()
            for key in keys:
                if found is not None:
                    out[key] = parse_grype({"matches": found[key]})
                    continue
                try:
                    out[key] = await run_grype(docs[key])
                except Exception as exc:  # noqa: BLE001
                    out[key] = exc
    return out


def bounded(raw: dict) -> bool:
    """Совпадение по CPE с ограниченным диапазоном версий. Записи NVD «все версии» (условие none,
    только «>= x») - почти всегда ложные для службы снаружи: CVE-2022-0543 (Lua в пакете Debian
    Redis), CVE-2007-2768 (OPIE в OpenSSH) и т.п. Их не берем."""
    details = raw.get("matchDetails") or []
    cons = str(((details[0] if details else {}).get("found") or {}).get("versionConstraint") or "")
    cons = cons.split("(", 1)[0].strip()
    if not cons or cons == "none":
        return False
    return all("<" in part or part.strip().startswith("=") for part in cons.split("||"))


def parse_grype(doc: dict) -> list:
    """Совпадения с ограниченным диапазоном версий. У плагина WordPress в advisory - чей плагин в ссылках CVE
    (wp_link: «slug», «other» или "")."""
    out = []
    for raw in doc.get("matches") or []:
        if not bounded(raw) or (m := engines._grype_match(raw)) is None:
            continue
        if m.name.startswith("tech:wp:"):
            m.advisory = wp_link(raw, m.name.removeprefix("tech:wp:"))
        out.append(m)
    return out


# ---------------------------------------------------------------- записи CNA
_RANGE = re.compile(r"^\s*(?P<lo>[^ ]*?)\s*(?:\.\.\s*<(?P<eq>=?)\s*(?P<hi>[^ (]+))?\s*(?:\((?P<st>[a-z ]+)\))?\s*$")


def _ver(v: str) -> str:
    return v.strip().lower().removeprefix("v")


def _branch(v: str) -> str:
    return ".".join(re.findall(r"\d+", v)[:2])


def _numeric(v: str) -> bool:
    return bool(re.match(r"^\d+(\.\d+)*([a-z]|p\d+)?$", _ver(v)))


_ANY_LO = ("", "0", "*", "n/a", "unspecified")
_WILD_LO = re.compile(r"^(\d+(?:\.\d+)*)(?:\.[x*])+$")  # PHP: «8.1.* .. <8.1.29» - ветка 8.1
AFFECTED, NOT_AFFECTED, UNKNOWN = "affected", "not_affected", "unknown"


def _lo(text: str) -> str | None:
    """Нижняя граница: «» / «0» / «*» -> «0», «8.1.*» -> «8.1», число -> как есть; непонятно - None."""
    if text in _ANY_LO:
        return "0"
    if m := _WILD_LO.match(text):
        return m.group(1)
    return text if _numeric(text) else None


@dataclass
class CnaList:
    """Строки versions продукта записи CNA (feeds.parse._affected) и то, что о них известно: default -
    defaultStatus записи (affected | unaffected | unknown | "" - не указан), truncated - строки обрезаны."""

    versions: list[str]
    default: str = ""
    truncated: bool = False


@dataclass
class _Parsed:
    ranges: list[tuple[str, str, bool]] = field(default_factory=list)  # затронуты: (lo, hi | *, включительно)
    exact: set[str] = field(default_factory=set)  # затронуты отдельные версии
    fixed: list[str] = field(default_factory=list)  # «1.26.2 (fixed)»: исправление в ветке (changes F5)
    unaffected: list[tuple[str, str]] = field(default_factory=list)  # (lo, hi | * | "" - точная версия)
    unknown: list[tuple[str, str]] = field(default_factory=list)  # статус unknown и прочие
    unparsed: bool = False  # строка, которую не разобрали


def _parse(entries: list[str]) -> _Parsed:
    out = _Parsed()
    for raw in entries:
        m = _RANGE.match(str(raw))
        if not m:
            out.unparsed = True
            continue
        lo_text, hi = _ver(m.group("lo") or ""), _ver(m.group("hi") or "")
        st = (m.group("st") or "affected").strip()
        lo = _lo(lo_text)
        if (hi and hi != "*" and not _numeric(hi)) or lo is None or (not hi and not _numeric(lo_text)) \
                or st.startswith("changes"):
            # непонятная строка о незатронутых версиях ничего не прячет, остальные - могут
            out.unparsed = out.unparsed or st != "unaffected"
            continue
        if st == "fixed":
            if hi:
                out.unparsed = True
            else:
                out.fixed.append(lo)
        elif st == "affected":
            if hi:
                out.ranges.append((lo, hi, m.group("eq") == "="))
            else:
                out.exact.add(lo)
        elif st == "unaffected":
            out.unaffected.append((lo, hi))
        else:
            out.unknown.append((lo, hi))
    return out


def _within(v: str, lo: str, hi: str, inc: bool = False) -> bool:
    cmp = versions.natural_compare
    if not hi:
        return cmp(v, lo) == 0
    return cmp(lo, v) <= 0 and (hi == "*" or cmp(v, hi) < 0 or (inc and cmp(v, hi) == 0))


def cna_known(entries: list[str]) -> bool:
    """Есть ли в строках versions записи CNA хоть одна понятная строка о затронутых версиях: диапазон, точная
    версия или исправление ветки в цифрах. Строки только «не затронута» (8.22.3 (unaffected)) и непонятные
    (R33 .. <*, «all versions») - нет: по ним cna_verdict не может сказать «не затронута» про другую версию."""
    p = _parse(entries)
    return bool(p.ranges or p.exact or p.fixed)


def cna_verdict(cna: CnaList | list[str], version: str) -> tuple[str, str]:
    """(AFFECTED | NOT_AFFECTED | UNKNOWN, версия исправления) по строкам versions записи CNA
    (feeds.parse._version_text): «1.30.0 .. <1.30.7», «8.0.0 .. <=8.22.1», «1.9.5 .. <*», «8.1.* .. <8.1.29»,
    «8.22.3 (unaffected)», «8.10.0», «1.26.2 (fixed)» (changes F5).

    Открытый диапазон «1.9.5 .. <*» у F5 значит «старые ветки без исправления»: версия в ветке, где исправление
    есть (1.30.7 при «1.30.0 .. <1.30.7» или «1.30.7 (fixed)»), или выше всех исправлений не затронута - но
    только если сама открытая ветка начинается не выше последнего исправления. «2.5.0 .. <*» при исправлениях
    2.4.x - новая ветка без исправления, 2.5.1 в ней затронута. defaultStatus affected (PHP) - такая же открытая
    ветка «0 .. <*». Версия вне всех строк: не затронута, если defaultStatus unaffected или не указан (строки -
    это затронутые версии); при unknown (F5) - не знаем. Строка «(unknown)» - не знаем, а не «не затронута».
    Список обрезан (truncated) или в нем есть непонятные строки - «не затронута» понижается до «не знаем»: нужный
    диапазон мог не попасть в список. Явное «(unaffected)» для этой версии остается ответом."""
    if not isinstance(cna, CnaList):
        cna = CnaList(list(cna))
    cmp = versions.natural_compare
    v = _ver(version)
    if not v:
        return UNKNOWN, ""
    p = _parse(cna.versions)
    doubt = cna.truncated or p.unparsed
    if v in p.exact:
        return AFFECTED, ""
    if any(_within(v, lo, hi) for lo, hi in p.unaffected):
        return NOT_AFFECTED, ""
    ranges = list(p.ranges)
    if cna.default == AFFECTED:
        ranges.append(("0", "*", False))
    bounded = [(lo, hi, inc) for lo, hi, inc in ranges if hi != "*"]
    fixes = [hi for _, hi, inc in bounded if not inc] + p.fixed
    # ветки с исправлением: «1.30.0 .. <1.30.7» и «1.30.7 (fixed)» -> 1.30
    branch_fix = {_branch(hi): hi for _, hi, inc in bounded if not inc}
    branch_fix.update({_branch(f): f for f in p.fixed})

    def fix_for() -> str:
        same = [f for f in fixes if _branch(f) == _branch(v) and cmp(f, v) > 0]
        above = sorted((f for f in fixes if cmp(f, v) > 0), key=_Key)
        return (same or above or [""])[0]

    # в ограниченном диапазоне или до исправления своей ветки (changes): затронута
    inside = [hi for lo, hi, inc in bounded if _within(v, lo, hi, inc)]
    if inside:
        own = [hi for hi in inside if cmp(v, hi) < 0]
        return AFFECTED, (sorted(own, key=_Key)[0] if own else fix_for())
    if any(_within(v, lo, hi) for lo, hi in p.unknown):
        return UNKNOWN, ""
    newest = max(fixes, key=_Key) if fixes else ""
    opened = [lo for lo, hi, _ in ranges if hi == "*" and cmp(lo, v) <= 0]
    if opened:
        fix = branch_fix.get(_branch(v))
        if fix is not None and cmp(v, fix) < 0:
            return AFFECTED, fix  # ветка с исправлением (changes F5), версия ниже него
        # открытая ветка - «старые ветки без исправления», только если начинается не выше последнего исправления
        if newest and all(cmp(lo, newest) <= 0 for lo in opened) and (fix is not None or cmp(v, newest) >= 0):
            return (UNKNOWN if doubt else NOT_AFFECTED), ""  # исправление своей ветки стоит или новее всех
        return AFFECTED, fix_for()
    # вне всех строк
    if doubt:
        return UNKNOWN, ""
    if cna.default == UNKNOWN:
        # F5: статус прочих версий не указан; версия новее последнего исправления все же не затронута
        return (NOT_AFFECTED if newest and cmp(v, newest) >= 0 else UNKNOWN), ""
    if not (p.ranges or p.exact or p.fixed or cna.default):
        return UNKNOWN, ""  # только «(unaffected)» о других версиях
    return NOT_AFFECTED, ""


def cna_hit(entries: CnaList | list[str], version: str) -> tuple[bool, str]:
    """(затронута ли версия, версия исправления): cna_verdict без различия «не затронута» и «не знаем»."""
    verdict, fix = cna_verdict(entries, version)
    return verdict == AFFECTED, fix


class _Key:
    def __init__(self, v: str):
        self.v = v

    def __lt__(self, other: "_Key") -> bool:
        return versions.natural_compare(self.v, other.v) < 0


def cna_products(affected: list, names: set[str]) -> list[CnaList]:
    """Строки versions записей CNA, где продукт - один из names, с defaultStatus и флагом обрезки."""
    out = []
    for a in affected if isinstance(affected, list) else []:
        if isinstance(a, dict) and str(a.get("product") or "").strip().lower() in names:
            default = str(a.get("default") or "")
            out.append(CnaList([str(x) for x in a.get("versions") or []],
                               default if default in (AFFECTED, "unaffected", UNKNOWN) else "",
                               a.get("truncated") is True))
    return out


# ---------------------------------------------------------------- находки
@dataclass
class Hit:
    cve: str
    fix: str = ""
    engines: list[str] = field(default_factory=list)
    cvss: float | None = None
    severity: str = ""
    confirmed: bool = True  # плагин WordPress: ссылка CVE на страницу именно этого плагина
    note: str = ""  # «вероятно затронут»: какие копии на сервере сайта в диапазоне CVE


def _vuln(v: Vuln | None) -> dict:
    if v is None:
        return {}
    return {"severity": v.severity, "cvss_score": v.cvss_score, "kev": v.kev, "epss": v.epss,
            "exploits": bool(v.exploits), "title": v.title, "description": v.description}


# CVE только для HTTP/2 (ngx_http_v2_module и т.п.): ключевое слово в названии или описании
HTTP2 = re.compile(r"http/2|http2|http_v2", re.I)


def http2_note(s: Service, v: dict) -> str:
    """Строка доказательства, если CVE про HTTP/2: видел ли скан HTTP/2 (ALPN h2) на службе."""
    if not HTTP2.search(f"{v.get('title') or ''} {v.get('description') or ''}"):
        return ""
    if s.cdn:
        return (f"the CVE needs HTTP/2: the port is behind a CDN ({s.cdn}), HTTP/2 in ALPN is the CDN's; "
                "check HTTP/2 on the origin server")
    if s.h2:
        return "the CVE needs HTTP/2: the server offers HTTP/2 (ALPN h2)"
    if s.tls:
        return "the CVE needs HTTP/2: HTTP/2 was not offered over TLS (no ALPN h2), check whether it is enabled"
    return "the CVE needs HTTP/2: not checked over plain HTTP"


def finding(s: Service, hit: Hit, v: dict, criticality: str, *, likely: bool = False) -> dict:
    sev = str(v.get("severity") or hit.severity or "medium").lower()
    if sev not in ("critical", "high", "medium", "low", "info"):
        sev = "medium"
    cvss = v.get("cvss_score") if v.get("cvss_score") is not None else hit.cvss
    kev = bool(v.get("kev"))
    review = likely or bool(s.distro) or hit.engines == ["cna"] or bool(s.known_at)
    shown = f"{s.name} {s.version}".strip()
    ports = ", ".join(str(p) for p in sorted(s.ports)[:10])
    ev = [f"{shown} on {s.ip} port {ports}", f"detected by {s.evidence}" if s.evidence else ""]
    if likely:
        sev = "high" if kev else "medium"
        prio = "P2" if kev else "P3"
        ev.append("version is hidden: product matched, version not confirmed")
        ev.append(hit.note)
        title = f"{s.name} may be affected by {hit.cve} (version hidden)"
        remediation = (f"Check the installed {s.name} version on the server; if it is in the affected range, "
                       "upgrade. Hiding the version does not fix the vulnerability.")
    else:
        prio = merge.priority(kev=kev, exploit=bool(v.get("exploits")), exposed=True, cvss=cvss,
                              epss=v.get("epss"), severity=sev, has_fix=True, criticality=criticality)
        if s.distro or s.known_at:
            # сборка дистрибутива (исправление могло прийти без смены номера) или версия скрыта и не подтверждена
            # агентом: не подтвержденная P1 - «срочно» только после разбора (задачи считают по важности)
            prio = max(prio, "P2")
            sev = "high" if sev == "critical" else sev
        elif kev:
            sev = "critical"  # активно эксплуатируется и доступно из интернета
        title = f"{hit.cve} in {shown}" + (" (version hidden)" if s.known_at else "")
        if s.known_at:
            ev.append(f"the version is no longer visible from outside; {shown} was last seen on {s.known_at}: "
                      "not confirmed, the finding stays open until the version is visible again, the server agent "
                      "reports it or the service is gone")
            if s.agent is not None and s.agent.note:
                ev.append(f"the server agent does not confirm the version: {s.agent.note}")
        elif s.hidden and s.agent is not None and s.agent.version:
            ev.append(f"the version is hidden outside, taken from the server agent: {s.agent.source()}")
        what = CATALOG.get(s.product, {}).get("upgrade") or s.name
        remediation = (f"Upgrade {what} to {hit.fix} or later." if hit.fix
                       else f"Upgrade {what} to a fixed version from the vendor advisory.")
        ev.append(f"fixed in {hit.fix}" if hit.fix else "fixed version: see the advisory")
    ev.append(http2_note(s, v))
    if s.distro:
        ev.append(f"{s.distro} build: the fix may be backported without a version change, check the package")
    if hit.engines == ["cna"]:
        ev.append("matched by the CNA record (NVD has not analyzed it yet)")
    if kev:
        ev.append("CISA KEV: exploited in the wild")
    ev.append("engines: " + ", ".join(hit.engines))
    return {
        "source": SOURCE,
        "rule_id": f"svc.likely.{hit.cve}" if likely else f"svc.{hit.cve}",
        "title": title[:300],
        "severity": sev,
        "location": s.location,
        "evidence": "; ".join(e for e in ev if e)[:2000],
        "description": (v.get("title") or v.get("description") or "")[:4000],
        "remediation": remediation,
        "cves": [hit.cve],
        "cvss": cvss if cvss is None or 0 <= cvss <= 10 else None,
        "references": [f"https://nvd.nist.gov/vuln/detail/{hit.cve}"],
        "priority": prio,
        "package": s.name[:200],
        "package_version": s.version[:200],
        "fix_version": hit.fix[:200],
        "engines": hit.engines,
        "needs_review": review,
        "exposed": True,
    }


async def recent_cna(db: AsyncSession, services: list[Service], now: datetime) -> list[Vuln]:
    """Свежие CVE, в записи CNA которых встречается название одного из продуктов."""
    products = {s.product for s in services if s.product in CATALOG}
    if not products:
        return []
    words = {KEYWORDS.get(p, p) for p in products}
    text_col = Vuln.affected.cast(Text)
    rows = await db.scalars(select(Vuln).where(
        Vuln.published >= now - timedelta(days=RECENT_DAYS), Vuln.state == "PUBLISHED",
        or_(*[text_col.ilike(f"%{w}%") for w in sorted(words)])).limit(5000))
    return list(rows.all())


# ---------------------------------------------------------------- скрытая версия
KNOWN_JOBS = 5  # сколько прошлых сканов объекта смотреть в поиске последней известной версии


_DISTRO = re.compile(r"^[a-z]{0,16}$")
_TS = re.compile(r"^\d{4}-\d\d-\d\dT[0-9:.+-]{1,24}$")


def _known_entries(result: dict | None, seen: str, at: str = "") -> list[tuple[str, str, str, str, str, str]]:
    """(адрес, продукт, версия, когда видели, сборка дистрибутива, время целиком) из прошлого скана: службы с
    версией и перенесенный вывод. Сборка дистрибутива («nginx/1.24.0 (Ubuntu)») переносится вместе с версией:
    без нее скрытая версия сборки Ubuntu сравнивалась бы с исправлениями апстрима как подтвержденная."""
    out = [(s.ip, s.product, s.version, seen, s.distro, at)
           for s in inventory(result) if s.version and s.product in CATALOG]
    carried = ((result or {}).get("svc_match") or {}).get("known") if isinstance(result, dict) else None
    for k in carried if isinstance(carried, list) else []:
        if not isinstance(k, dict):
            continue
        ip, product, version, when, distro, ts = (
            str(k.get(x) or "") for x in ("ip", "product", "version", "seen", "distro", "at"))
        if product in CATALOG and VERSION_RE.match(version) and len(ip) <= 64 and len(when) <= 10:
            out.append((ip, product, version, when, distro if _DISTRO.match(distro) else "",
                        ts if _TS.match(ts) else ""))
    return out


async def infer_hidden(db: AsyncSession, job: Job, services: list[Service]) -> list[dict]:
    """Службам без версии - последняя известная версия той же службы из прошлых сканов объекта (на месте:
    version и known_at). Тот же адрес и продукт; адрес новый (сайт за CDN, смена адреса) - продукт, если
    версия у него в том скане была одна. Разные версии продукта на других адресах - не угадываем.
    Возвращает вывод для result.svc_match.known: следующий скан со скрытой версией возьмет его отсюда."""
    hidden = [s for s in services if not s.version and s.product in CATALOG]
    for s in hidden:
        s.hidden = True
    if not hidden:
        return []
    rows = (await db.execute(
        select(Job.result, Job.finished_at).where(Job.asset_id == job.asset_id, Job.id < job.id,
                                                  Job.kind == "external", Job.status == "succeeded",
                                                  Job.svc_match != "")
        .order_by(Job.id.desc()).limit(KNOWN_JOBS))).all()
    left = list(hidden)
    for result, finished in rows:
        if not left:
            break
        entries = _known_entries(result, finished.date().isoformat() if finished else "",
                                 finished.isoformat() if finished else "")
        for s in list(left):
            same = [e for e in entries if e[0] == s.ip and e[1] == s.product]
            other = {e[2]: e for e in entries if e[1] == s.product}
            pick = same[0] if same else (next(iter(other.values())) if len(other) == 1 else None)
            if pick is not None:
                s.version, s.known_at, s.known_ts = pick[2], pick[3] or "?", pick[5]
                s.distro = s.distro or pick[4]
            if pick is not None or other:
                left.remove(s)  # нашли или версии продукта в этом скане разные: старее не ищем
    return [known_entry(s) for s in hidden if s.known_at]


def known_entry(s: Service) -> dict:
    """Вывод о скрытой версии для result.svc_match.known: его возьмет следующий скан, где версия скрыта."""
    out = {"ip": s.ip, "product": s.product, "version": s.version, "seen": s.known_at}
    if s.distro:
        out["distro"] = s.distro
    if s.known_ts:
        out["at"] = s.known_ts
    return out


# пакеты ОС и образы, в которых живет продукт (имя пакета или образа без реестра); по умолчанию - имя продукта
AGENT_PACKAGES = {"nginx": ("nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras"),
                  "apache_httpd": ("apache2", "httpd"), "openssh": ("openssh-server",),
                  "redis": ("redis-server", "redis"), "mysql": ("mysql-server",), "mariadb": ("mariadb-server",)}
AGENT_IMAGES = {"apache_httpd": ("httpd",), "openssh": ()}
MAX_AGENT_IMAGES = 20  # образов без версии в теге, чей SBOM читаем
_UPSTREAM = re.compile(r"^\d+(?:\.\d+)+(?:p\d+|[a-z](?![a-z]))?")


def upstream(version: str) -> str:
    """Версия апстрима из версии пакета или тега образа: 1:9.2p1-2+deb12u3 -> 9.2p1, 1.31.9-1~trixie -> 1.31.9,
    1.31.6-alpine -> 1.31.6. Нечисловое (latest) - пусто."""
    v = version.strip().lower()
    if re.match(r"^\d+:", v):
        v = v.split(":", 1)[1]
    m = _UPSTREAM.match(v.removeprefix("v"))
    return m.group(0) if m else ""


def _image_repo(image: str) -> tuple[str, str]:
    """(имя образа без реестра, тег): registry.example.invalid/lib/nginx:1.31.9@sha256:... -> (nginx, 1.31.9)."""
    ref = image.split("@", 1)[0]
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "")
    return name.rsplit("/", 1)[-1].lower(), tag


def _sbom_version(blob: bytes | None, names: tuple[str, ...]) -> str:
    try:
        doc = json.loads(gzip.decompress(blob)) if blob else {}
    except (OSError, ValueError, EOFError):
        return ""
    for c in doc.get("components") or [] if isinstance(doc, dict) else []:
        if isinstance(c, dict) and str(c.get("name") or "").lower() in names:
            if v := upstream(str(c.get("version") or "")):
                return v
    return ""


async def agent_versions(db: AsyncSession, asset: Asset | None,
                         products: set[str]) -> dict[str, list[tuple[str, str]]]:
    """Копии продуктов на сервере, на котором работает сайт (app/site_links.py), по последнему снимку агента:
    продукт -> [(версия апстрима или "" - неизвестна, где)]. Пакеты ОС и образы работающих контейнеров
    (версия из тега, без тега - из SBOM образа). Не сайт или сервера нет - пусто."""
    if asset is None or asset.kind != "site" or not products:
        return {}
    links = await site_links.load(db)
    host_ids = sorted({link.host_id for link in links.by_site.get(asset.id, [])})
    if not host_ids:
        return {}
    # последний принятый снимок (id) и его свежесть по времени приема: collected_at присылает агент, у него могут быть
    # неверные часы - снимок «из будущего» оставался бы последним и свежим
    snaps = (await db.execute(
        select(HostSnapshot.id, HostSnapshot.asset_id, HostSnapshot.received_at)
        .where(HostSnapshot.asset_id.in_(host_ids), HostSnapshot.mode != "k8s")
        .ext(distinct_on(HostSnapshot.asset_id))
        .order_by(HostSnapshot.asset_id, HostSnapshot.id.desc()))).all()
    # старый снимок не убирает «вероятно затронут»: сервер могли обновить или откатить после него
    since = utcnow() - AGENT_FRESH
    snaps = [(sid, aid) for sid, aid, at in snaps if at is not None and at >= since]
    if not snaps:
        return {}
    host_of = {sid: links.names.get(aid, (str(aid), ""))[0] for sid, aid in snaps}
    pkg_names = {n: p for p in products for n in AGENT_PACKAGES.get(p, (p,))}
    img_names = {n: p for p in products for n in AGENT_IMAGES.get(p, (p,))}
    out: dict[str, list[tuple[str, str]]] = {}
    for name, version, sid in (await db.execute(
            select(HostPackage.name, HostPackage.version, HostPackage.snapshot_id)
            .where(HostPackage.snapshot_id.in_(list(host_of)), HostPackage.origin == "os",
                   HostPackage.name.in_(list(pkg_names))))).all():
        out.setdefault(pkg_names[name], []).append(
            (upstream(version), f"package {name} {version[:60]} on {host_of[sid]}"))
    untagged: list[tuple[int, str, str, int]] = []
    for iid, image, sid in (await db.execute(
            select(ImageSbom.id, ImageSbom.image, ImageSbom.snapshot_id)
            .where(ImageSbom.snapshot_id.in_(list(host_of))))).all():
        repo, tag = _image_repo(image)
        if repo not in img_names:
            continue
        if v := upstream(tag):
            out.setdefault(img_names[repo], []).append((v, f"image {image[:100]} on {host_of[sid]}"))
        else:
            untagged.append((iid, image, img_names[repo], sid))
    blobs = dict((await db.execute(select(ImageSbom.id, ImageSbom.sbom).where(
        ImageSbom.id.in_([u[0] for u in untagged[:MAX_AGENT_IMAGES]])))).all()) if untagged else {}
    for iid, image, product, sid in untagged:
        v = _sbom_version(blobs.get(iid), AGENT_PACKAGES.get(product, (product,)))
        out.setdefault(product, []).append((v, f"image {image[:100]}" + (f" ({product} {v})" if v else "")
                                            + f" on {host_of[sid]}"))
    return out


# ---------------------------------------------------------------- версия от агента сервера
# Скан не видит версию (server_tokens off), а агент сервера знает, какой процесс слушает порт службы и какой
# пакет этого продукта стоит: версия для CVE берется у агента (сайт на рабочей панели, 15.12: nginx заменен пакетом
# nginx.org 1.30.9, а 32 находки висели по 1.24.0 из старого баннера). Связь «порт -> процесс -> пакет» должна
# быть однозначной: на порту только процессы продукта, у продукта на сервере одна версия (пакеты ОС, бинарники вне
# пакетов кроме старых копий, контейнеры в сети хоста). Иначе версия не берется, а в находке сказано почему.
# Пакет дистрибутива с переносом исправлений (1.24.0-2ubuntu7.21): номер апстрима ничего не говорит, CVE этой
# службы ведут находки пакета ОС с решением дистрибутива (OSV/Ubuntu), находок svc по версии нет (deferred).
# Процессы продукта (имя процесса, comm до 15 символов). Java-службы (tomcat, jenkins...) по процессу java не
# отличить - их здесь нет, и версия от агента для них не берется.
AGENT_PROCESSES = {"nginx": ("nginx",), "openresty": ("nginx", "openresty"), "apache_httpd": ("apache2", "httpd"),
                   "lighttpd": ("lighttpd",), "haproxy": ("haproxy",), "squid": ("squid",), "openssh": ("sshd",),
                   "proftpd": ("proftpd",), "vsftpd": ("vsftpd",), "exim": ("exim4", "exim"),
                   "dovecot": ("dovecot",), "mysql": ("mysqld",), "mariadb": ("mariadbd", "mysqld"),
                   "redis": ("redis-server",), "memcached": ("memcached",)}
AGENT_BINARIES = {"apache_httpd": ("httpd", "apache2"), "openssh": ("openssh", "sshd")}
# снимок агента старше - версия службы от агента не берется (agent_resolve) и копии не убирают «вероятно затронут»
# (agent_versions): службу могли обновить после него. Агент присылает снимок каждые сутки
AGENT_FRESH = timedelta(days=7)
LOOPBACK = ("127.", "::1", "localhost")


def distro_build(version: str) -> str:
    """Пакет из архива дистрибутива, в который переносят исправления без смены версии апстрима: Ubuntu (2ubuntu7.21),
    Debian (+deb12u3, ~deb12u1, ~bpo12+1), RHEL (.el9_4); "" - сторонняя сборка (nginx.org 1~noble, sury.org, MySQL
    APT 1ubuntu22.04, Remi) или без признаков. Классификация - одна на все сопоставление (versions.build_origin)."""
    return versions.build_origin(version).distro


@dataclass
class AgentView:
    """Что агент сервера знает о службе на порту. version "" - версию от агента не взяли (note - почему)."""

    version: str = ""
    build: str = ""  # package nginx 1.30.9-1~noble | binary /usr/local/sbin/nginx 1.27.0 | container web (nginx:1.27)
    distro: str = ""  # Ubuntu | Debian | RHEL: сборка дистрибутива
    host: str = ""
    snapshot: int = 0
    at: datetime | None = None
    process: str = ""
    ports: list[int] = field(default_factory=list)
    note: str = ""

    @property
    def day(self) -> str:
        return self.at.date().isoformat() if self.at else "?"

    def source(self) -> str:
        ports = ", ".join(str(p) for p in self.ports[:5])
        return (f"{self.build} on {self.host}, {self.process} listens on port {ports} "
                f"(server agent snapshot #{self.snapshot} of {self.day})")


def _listeners(rows, ports: list[int]) -> dict[int, set[str]]:
    """Порт -> процессы, которые слушают его не только на loopback (снимок агента - недоверенные данные)."""
    out: dict[int, set[str]] = {}
    for x in (rows if isinstance(rows, list) else [])[:2000]:
        if not isinstance(x, dict) or x.get("port") not in ports or str(x.get("proto") or "tcp") != "tcp":
            continue
        addr = str(x.get("address") or "")
        if addr.startswith(LOOPBACK):
            continue
        out.setdefault(x["port"], set()).add(str(x.get("process") or "?")[:64])
    return out


def _host_containers(rows, repos: tuple[str, ...]) -> list[tuple[str, str]]:
    """(версия из тега или "", что это) работающих контейнеров продукта в сети хоста: их процесс тоже виден
    слушающим порт сервера."""
    out = []
    for c in (rows if isinstance(rows, list) else [])[:500]:
        if not isinstance(c, dict) or c.get("state") != "running" or c.get("network_mode") != "host":
            continue
        image = str(c.get("image") or "")[:255]
        repo, tag = _image_repo(image)
        if repo in repos:
            out.append((upstream(tag), f"container {str(c.get('name') or '?')[:64]} ({image[:100]})"))
    return out


async def agent_resolve(db: AsyncSession, asset: Asset | None, services: list[Service]) -> None:
    """Агент сервера о службах скана (на месте: Service.agent). Сервер - сам объект, если это сервер, или
    серверы, на которых работает сайт (app/site_links.py). Последний снимок каждого сервера. Сайт за CDN не
    сопоставляется: снаружи виден CDN, а не процесс сервера."""
    from app import fix_tasks  # старые копии бинарников (резервные каталоги): не та программа, что слушает порт

    wanted = [s for s in services if s.product in AGENT_PROCESSES and not s.cdn and s.ports]
    if asset is None or not wanted:
        return
    if asset.kind == "host":
        names = {asset.id: asset.name}
    elif asset.kind == "site":
        links = await site_links.load(db)
        names = {link.host_id: links.names.get(link.host_id, (str(link.host_id), ""))[0]
                 for link in links.by_site.get(asset.id, [])}
    else:
        return
    if not names:
        return
    # последний принятый снимок сервера (id; свежесть - по received_at, а не по часам агента), не кластера
    # (k8s: узлы кластера, а не процессы этого сервера)
    snaps = (await db.execute(
        select(HostSnapshot.id, HostSnapshot.asset_id, HostSnapshot.received_at, HostSnapshot.report["listening"],
               HostSnapshot.report[("docker", "containers")])
        .where(HostSnapshot.asset_id.in_(sorted(names)), HostSnapshot.mode != "k8s")
        .ext(distinct_on(HostSnapshot.asset_id))
        .order_by(HostSnapshot.asset_id, HostSnapshot.id.desc()))).all()
    if not snaps:
        return
    since = utcnow() - AGENT_FRESH
    stale = [(aid, at) for _sid, aid, at, *_ in snaps if at is None or at < since]
    snaps = [sn for sn in snaps if sn[2] is not None and sn[2] >= since]
    if not snaps:
        # снимок старше AGENT_FRESH: службу могли обновить после него, версию агента не берем
        aid, at = stale[0]
        note = (f"the last server agent snapshot ({names[aid]}, {at.date().isoformat() if at else '?'}) is older "
                f"than {AGENT_FRESH.days} days")
        for s in wanted:
            s.agent = AgentView(note=note)
        return
    pkg_names = {n for s in wanted for n in AGENT_PACKAGES.get(s.product, (s.product,))}
    bin_names = {n for s in wanted for n in (*AGENT_BINARIES.get(s.product, ()), s.product)}
    pkgs: dict[int, list] = {}
    for row in (await db.execute(
            select(HostPackage.snapshot_id, HostPackage.origin, HostPackage.type, HostPackage.name,
                   HostPackage.version, HostPackage.location, HostPackage.owner)
            .where(HostPackage.snapshot_id.in_([sn[0] for sn in snaps]),
                   HostPackage.name.in_(sorted(pkg_names | bin_names))).order_by(HostPackage.id))).all():
        pkgs.setdefault(row.snapshot_id, []).append(row)
    for s in wanted:
        procs_ok = set(AGENT_PROCESSES[s.product])
        own_pkgs = AGENT_PACKAGES.get(s.product, (s.product,))
        own_bins = (*AGENT_BINARIES.get(s.product, ()), s.product)
        found, conflicts = [], []
        for sid, aid, at, listening, containers in snaps:
            procs = _listeners(listening, s.ports)
            if not procs:
                continue
            other = sorted({p for names_ in procs.values() for p in names_} - procs_ok)
            if other:
                conflicts.append(f"on {names[aid]} the port is served by {', '.join(other[:3])}")
                continue
            found.append((sid, aid, at, procs, containers))
        if not found:
            hosts = ", ".join(names[aid] for _sid, aid, *_ in snaps[:3])
            s.agent = AgentView(note="; ".join(conflicts) if conflicts else
                                f"the server agent ({hosts}) sees no process listening on port "
                                + ", ".join(str(p) for p in sorted(s.ports)[:5]))
            continue
        copies: list[tuple[str, str, str, int]] = []  # (версия апстрима, что это, дистрибутив, снимок)
        for sid, _aid, _at, _procs, containers in found:
            for r in pkgs.get(sid, []):
                if r.origin == "os" and r.name in own_pkgs:
                    copies.append((upstream(r.version), f"package {r.name} {r.version[:60]}", distro_build(r.version),
                                   sid))
                elif (r.origin == "sbom" and r.type == "binary" and r.name in own_bins and not r.owner
                      and not fix_tasks.is_stale(r.location)):
                    copies.append((upstream(r.version), f"binary /{r.location[:120]} {r.version[:40]}", "", sid))
            copies += [(v, what, "", sid) for v, what in _host_containers(
                containers, AGENT_IMAGES.get(s.product, (s.product,)))]
        view = AgentView(host=", ".join(names[f[1]] for f in found[:3]), snapshot=found[0][0], at=found[0][2],
                         process="/".join(sorted({p for f in found for n in f[3].values() for p in n})[:3]),
                         ports=sorted({p for f in found for p in f[3]}))
        versions_ = {c[0] for c in copies}
        if not copies:
            view.note = f"the server agent sees {view.process} on the port, but no {s.name} package or binary"
        elif len(copies) == 1 and not copies[0][0]:
            view.note = f"the server agent does not know the version of {copies[0][1]}"
        elif len(versions_) != 1 or "" in versions_:
            view.note = ("the server has several copies of " + s.name + ": "
                         + "; ".join(c[1] + ("" if c[0] else " (version unknown)") for c in copies[:4])
                         + " - which one listens on the port is not known")
        else:
            view.version = versions_.pop()
            first = next((c for c in copies if c[1].startswith("package ")), copies[0])
            view.build, view.snapshot = first[1], first[3]
            view.at = next(f[2] for f in found if f[0] == first[3])
            distros = {c[2] for c in copies}
            view.distro = distros.pop() if len(distros) == 1 else ""
        s.agent = view


def apply_agent(s: Service) -> None:
    """Версия агента вместо скрытой (или выведенной из прошлых сканов) версии. Видимая снаружи версия остается:
    скан смотрит на службу сейчас. Пакет дистрибутива с той же версией апстрима - deferred в обоих случаях."""
    v = s.agent
    if v is None or not v.version:
        return
    if s.version and not s.known_at:
        s.deferred = bool(v.distro) and v.version == s.version
        return
    if s.known_ts and v.at is not None and v.at < datetime.fromisoformat(s.known_ts) and v.version != s.version:
        # снимок старше, чем версию последний раз видели снаружи, и версия другая: после снимка службу обновили
        v.note = f"the agent snapshot of {v.day} is older than the version last seen outside ({s.known_at})"
        v.version = ""
        return
    s.version, s.known_at, s.known_ts, s.distro = v.version, "", "", ""
    s.deferred = bool(v.distro)


def agent_known(s: Service) -> dict | None:
    """Вывод для следующего скана со скрытой версией: версия от агента (на случай, если агента потом не станет)."""
    v = s.agent
    if not s.hidden or v is None or not v.version or s.known_at:
        return None
    out = {"ip": s.ip, "product": s.product, "version": v.version, "seen": v.day, "agent": v.snapshot}
    if v.distro:
        out["distro"] = v.distro.lower()
    if v.at is not None:
        out["at"] = v.at.isoformat()
    return out


def agent_wanted(services: list[Service]) -> int:
    """Сколько служб скана зависят от данных агента: версия скрыта или сборка дистрибутива (requeue_for_snapshot)."""
    return sum(1 for s in services if s.product in AGENT_PROCESSES and not s.cdn
               and (s.hidden or s.deferred or s.distro))


def agent_summary(services: list[Service]) -> list[dict]:
    """Что агент сказал о службах (result.svc_match.agent): видно, откуда взялась версия или почему не взялась."""
    out = []
    for s in services:
        v = s.agent
        if v is None or not (s.hidden or s.deferred):
            continue
        out.append({"ip": s.ip, "product": s.product, "version": v.version, "build": v.build, "distro": v.distro,
                    "snapshot": v.snapshot, "deferred": s.deferred, "note": v.note[:300]})
    return out[:20]


def gone_notes(services: list[Service]) -> dict[str, str]:
    """Место -> почему закрылась находка svc: версия от агента или CVE ведут находки пакета дистрибутива."""
    out: dict[str, str] = {}
    for s in services:
        v = s.agent
        if v is None or not v.version or not (s.hidden or s.deferred):
            continue
        if s.deferred:
            out[s.location] = (f"the service is the {v.distro} package ({v.source()}): its CVEs are tracked by the "
                               f"OS package findings with the {v.distro} fix decisions, not by the upstream version")
        else:
            out[s.location] = (f"not affected by {s.name} {v.version}: the version is hidden outside, taken from "
                               f"the server agent - {v.source()}")
    return out


async def requeue_for_snapshot(db: AsyncSession, asset: Asset) -> int:
    """Новый снимок агента сервера: последний сопоставленный внешний скан самого сервера и сайтов на нем, где
    есть службы, которым нужен агент (svc_match.agent_wanted: версия скрыта или сборка дистрибутива), снова в
    очередь: версия от агента могла смениться (обновили nginx - находки закрываются без нового внешнего скана).
    Без commit."""
    ids = [asset.id]
    if asset.kind == "host":
        links = await site_links.load(db)
        ids += [link.site_id for link in links.by_host.get(asset.id, [])]
    rows = (await db.execute(
        select(Job.id, Job.svc_match, Job.result[("svc_match", "agent_wanted")])
        .where(Job.asset_id.in_(ids), Job.svc_match != "")
        .ext(distinct_on(Job.asset_id)).order_by(Job.asset_id, Job.id.desc()))).all()
    due = [jid for jid, state, wanted in rows
           if state in ("done", "failed") and isinstance(wanted, int) and not isinstance(wanted, bool) and wanted > 0]
    for job in (await db.scalars(select(Job).where(Job.id.in_(due)).with_for_update(skip_locked=True))).all():
        if job.svc_match in ("done", "failed"):
            job.svc_match, job.svc_attempts = "queued", 0
    return len(due)


def match(services: list[Service], grype: list, cna_rows: list[Vuln], now: datetime,
          agent: dict[str, list[tuple[str, str]]] | None = None) -> dict[int, dict[str, Hit]]:
    """Совпадения по службам: индекс службы -> CVE -> Hit. likely - отдельно (ключ со знаком «?»).
    agent - копии продукта на сервере сайта (agent_versions): «вероятно затронут» только если CVE задевает
    хотя бы одну из них или версия копии неизвестна."""
    out: dict[int, dict[str, Hit]] = {}
    by_pv: dict[tuple[str, str], list[int]] = {}
    for i, s in enumerate(services):
        if not s.deferred:  # пакет дистрибутива: CVE ведут находки пакета ОС
            by_pv.setdefault((s.product, s.version), []).append(i)
    for m in grype:
        if not m.vuln_id.startswith("CVE-") or m.type == "npm":  # npm - фронтенд-библиотеки (match_libs)
            continue
        for i in by_pv.get((m.name, m.version), []):
            hit = out.setdefault(i, {}).setdefault(m.vuln_id, Hit(m.vuln_id))
            if "grype" not in hit.engines:
                hit.engines.append("grype")
            hit.fix = hit.fix or m.fix
            hit.cvss = hit.cvss if hit.cvss is not None else m.cvss
            hit.severity = hit.severity or m.severity
    likely_since = now - timedelta(days=LIKELY_DAYS)
    for v in cna_rows:
        for i, s in enumerate(services):
            cat = CATALOG.get(s.product)
            if cat is None or s.deferred:
                continue
            lists = cna_products(v.affected, cat["cna"])
            if not lists:
                continue
            if s.version:
                for entries in lists:
                    ok, fix = cna_hit(entries, s.version)
                    if ok:
                        hit = out.setdefault(i, {}).setdefault(v.id, Hit(v.id))
                        if "cna" not in hit.engines:
                            hit.engines.append("cna")
                        hit.fix = hit.fix or fix
                        break
            elif (s.confidence in LIKELY_CONFIDENCE and v.published and v.published >= likely_since
                  and (v.kev or (v.cvss_score or 0) >= 9)):
                note = ""
                if copies := (agent or {}).get(s.product):
                    # копия вне диапазона, только если записи понятны и все говорят «не затронута»: непонятные
                    # строки CNA (R33 .. <*, «all versions») и «не знаем» находку не убирают
                    known = [e for e in lists if cna_known(e.versions)]
                    inside = [(ver, where) for ver, where in copies
                              if not ver or not known or any(cna_verdict(e, ver)[0] != NOT_AFFECTED for e in known)]
                    if not inside:
                        continue  # все копии на сервере сайта вне диапазона CVE
                    note = "on the server of the site: " + "; ".join(
                        where + ("" if ver else " (version unknown)") for ver, where in inside[:3])
                    note += (f" and {len(inside) - 3} more" if len(inside) > 3 else "") + " - in the affected range"
                out.setdefault(i, {}).setdefault(f"?{v.id}", Hit(v.id, engines=["cna"], note=note[:600]))
    return out


def match_libs(libs: list[Lib], grype: list) -> dict[int, dict[str, Hit]]:
    """Совпадения Grype по библиотекам (компоненты npm): индекс библиотеки -> CVE (или GHSA без CVE) -> Hit."""
    out: dict[int, dict[str, Hit]] = {}
    by_nv: dict[tuple[str, str], list[int]] = {}
    for i, x in enumerate(libs):
        by_nv.setdefault((x.name, x.version), []).append(i)
    for m in grype:
        if m.type != "npm" or not m.vuln_id.startswith(("CVE-", "GHSA-")):
            continue
        for i in by_nv.get((m.name, m.version), []):
            hit = out.setdefault(i, {}).setdefault(m.vuln_id, Hit(m.vuln_id, engines=["grype"]))
            hit.fix = hit.fix or m.fix
            hit.cvss = hit.cvss if hit.cvss is not None else m.cvss
            hit.severity = hit.severity or m.severity
    return out


LIB_HOW_TEXT = {"filename": "file name or CDN path", "banner": "banner in the file",
                "query": "version parameter of the address"}


def lib_finding(x: Lib, hit: Hit, v: dict, criticality: str) -> dict:
    """Находка по библиотеке: важность и приоритет как у службы, открытой наружу (KEV - P1 и critical)."""
    sev = str(v.get("severity") or hit.severity or "medium").lower()
    if sev not in ("critical", "high", "medium", "low", "info"):
        sev = "medium"
    cvss = v.get("cvss_score") if v.get("cvss_score") is not None else hit.cvss
    kev = bool(v.get("kev"))
    prio = merge.priority(kev=kev, exploit=bool(v.get("exploits")), exposed=True, cvss=cvss, epss=v.get("epss"),
                          severity=sev, has_fix=True, criticality=criticality)
    if kev:
        sev = "critical"
    shown = f"{x.name} {x.version}"
    ports = ", ".join(str(p) for p in sorted(x.ports)[:10])
    ev = [f"JavaScript library {shown} on {x.ip} port {ports}",
          f"file {', '.join(x.urls[:3])}" if x.urls else "",
          f"detected by {LIB_HOW_TEXT[x.how]}" if x.how in LIB_HOW_TEXT else "",
          "the version is taken from the address parameter, check it in the file" if x.how == "query" else "",
          f"fixed in {hit.fix}" if hit.fix else "fixed version: see the advisory",
          "CISA KEV: exploited in the wild" if kev else "", "engines: grype"]
    ref = (f"https://nvd.nist.gov/vuln/detail/{hit.cve}" if hit.cve.startswith("CVE-")
           else f"https://github.com/advisories/{hit.cve}")
    return {
        "source": SOURCE,
        "rule_id": f"{LIB_RULE}{hit.cve}",
        "title": f"{hit.cve} in the JavaScript library {shown}"[:300],
        "severity": sev,
        "location": x.location,
        "evidence": "; ".join(e for e in ev if e)[:2000],
        "description": (v.get("title") or v.get("description") or "")[:4000],
        "remediation": (f"Upgrade {x.name} to {hit.fix} or later (package.json or the CDN link) and rebuild the site."
                        if hit.fix else f"Upgrade {x.name} to a fixed version from the advisory."),
        "cves": [hit.cve] if hit.cve.startswith("CVE-") else [],
        "cvss": cvss if cvss is None or 0 <= cvss <= 10 else None,
        "references": [ref],
        "priority": prio,
        "package": x.name[:200],
        "package_version": x.version[:200],
        "fix_version": hit.fix[:200],
        "engines": hit.engines,
        "needs_review": x.how == "query",
        "exposed": True,
    }


def match_tech(techs: list[Tech], grype: list) -> dict[int, dict[str, Hit]]:
    """Совпадения Grype по технологиям (компоненты tech:<ключ>): индекс -> CVE -> Hit. Несколько CPE плагина
    дают одну CVE несколько раз - одна запись; подтверждена, если подтверждена хоть одна. CVE, ссылки которой
    ведут только на другие плагины (advisory «other»), - чужая, не берется."""
    out: dict[int, dict[str, Hit]] = {}
    by_nv: dict[tuple[str, str], list[int]] = {}
    for i, t in enumerate(techs):
        by_nv.setdefault((tech_component(t), t.version), []).append(i)
    for m in grype:
        if not m.name.startswith("tech:") or not m.vuln_id.startswith("CVE-"):
            continue
        for i in by_nv.get((m.name, m.version), []):
            if techs[i].slug and m.advisory == "other":
                continue
            ok = not techs[i].slug or m.advisory == "slug"
            hit = out.setdefault(i, {}).get(m.vuln_id)
            if hit is None:
                hit = out[i][m.vuln_id] = Hit(m.vuln_id, engines=["grype"], confirmed=ok)
            hit.confirmed = hit.confirmed or ok
            hit.fix = hit.fix or m.fix
            hit.cvss = hit.cvss if hit.cvss is not None else m.cvss
            hit.severity = hit.severity or m.severity
    return out


def tech_finding(t: Tech, hit: Hit, v: dict, criticality: str) -> dict:
    """Находка по технологии: важность и приоритет как у службы, открытой наружу (KEV - P1 и critical).
    Плагин без подтверждения ссылкой CVE - на разбор и не выше P2."""
    sev = str(v.get("severity") or hit.severity or "medium").lower()
    if sev not in ("critical", "high", "medium", "low", "info"):
        sev = "medium"
    cvss = v.get("cvss_score") if v.get("cvss_score") is not None else hit.cvss
    kev = bool(v.get("kev"))
    prio = merge.priority(kev=kev, exploit=bool(v.get("exploits")), exposed=True, cvss=cvss, epss=v.get("epss"),
                          severity=sev, has_fix=True, criticality=criticality)
    if not hit.confirmed:
        prio = max(prio, "P2")
    elif kev:
        sev = "critical"
    ports = ", ".join(str(p) for p in sorted(t.ports)[:10])
    ev = [f"{t.shown} on {t.ip} port {ports}",
          (f"detected by the nuclei template {t.template}" if not t.template.startswith("edge.")
           else "detected by the scanner edge device check") if t.template else "",
          "version from the plugin readme.txt (Stable tag)" if t.slug else "",
          "" if hit.confirmed else ("matched by the plugin name only, the advisory does not link this plugin's page - "
                                    "check that it is the same plugin"),
          f"fixed in {hit.fix}" if hit.fix else "fixed version: see the advisory",
          "CISA KEV: exploited in the wild" if kev else "", "engines: grype"]
    what, how = (f"the {t.slug} plugin", f" (wp plugin update {t.slug})") if t.slug else (t.name, "")
    return {
        "source": SOURCE,
        "rule_id": f"{TECH_RULE}{hit.cve}",
        "title": f"{hit.cve} in {t.shown}"[:300],
        "severity": sev,
        "location": t.location,
        "evidence": "; ".join(e for e in ev if e)[:2000],
        "description": (v.get("title") or v.get("description") or "")[:4000],
        "remediation": (f"Upgrade {what} to {hit.fix} or later{how}." if hit.fix
                        else f"Upgrade {what} to a fixed version from the vendor advisory{how}."),
        "cves": [hit.cve],
        "cvss": cvss if cvss is None or 0 <= cvss <= 10 else None,
        "references": [f"https://nvd.nist.gov/vuln/detail/{hit.cve}"],
        "priority": prio,
        "package": t.name[:200],
        "package_version": t.version[:200],
        "fix_version": hit.fix[:200],
        "engines": hit.engines,
        "needs_review": not hit.confirmed,
        "exposed": True,
    }


def tech_complete(result: dict | None) -> bool:
    """Проход по технологиям прошел целиком (или скан старше и его не делал)."""
    tech = (result or {}).get("tech")
    return not isinstance(tech, dict) or tech.get("complete") is not False


async def build(db: AsyncSession, job: Job, grype: list, now: datetime,
                services: list[Service] | None = None) -> tuple[list[dict], frozenset[str]]:
    """(находки, отпечатки отброшенных сверх предела). services - инвентарь задачи с выведенными скрытыми версиями
    (_take); без него - прямо из результата. Сверх MAX_PER_SERVICE на службу и MAX_FINDINGS всего остаются самые
    срочные; отброшенные не записываются, но и не закрываются (findings.ingest over_limit, как service._cap). Раньше
    они закрывались как исправленные и открывались снова, когда сдвиг EPSS или KEV менял границу, - с оповещениями."""
    services = inventory(job.result) if services is None else services
    asset = await db.get(Asset, job.asset_id)
    if host := cdn_place.site_host(asset):
        for s in services:
            if s.cdn:
                s.place = cdn_place.place(host, min(s.ports))
    hidden = {s.product for s in services if not s.version and s.product in CATALOG
              and s.confidence in LIKELY_CONFIDENCE}
    agent = await agent_versions(db, asset, hidden) if hidden else {}
    cna_rows = await recent_cna(db, services, now)
    hits = match(services, grype, cna_rows, now, agent)
    libs = lib_inventory(job.result)
    lib_hits = match_libs(libs, grype)
    techs = tech_inventory(job.result, services)
    tech_hits = match_tech(techs, grype)
    ids = sorted({h.cve for per in (*hits.values(), *lib_hits.values(), *tech_hits.values()) for h in per.values()})
    vulns: dict[str, dict] = {}
    for k in range(0, len(ids), 2000):
        for v in (await db.scalars(select(Vuln).where(Vuln.id.in_(ids[k:k + 2000])))).all():
            vulns[v.id] = _vuln(v)
    crit = asset.criticality if asset is not None else "medium"
    items: list[dict] = []
    dropped: list[dict] = []
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    def rank(f: dict) -> tuple:
        return f["priority"] or "P9", order.get(f["severity"], 5), f["rule_id"], f["location"]

    groups = [[finding(services[i], h, vulns.get(h.cve, {}), crit, likely=key.startswith("?"))
               for key, h in per.items()] for i, per in hits.items()]
    groups += [[lib_finding(libs[i], h, vulns.get(h.cve, {}), crit) for h in per.values()]
               for i, per in lib_hits.items()]
    groups += [[tech_finding(techs[i], h, vulns.get(h.cve, {}), crit) for h in per.values()]
               for i, per in tech_hits.items()]
    for rows in groups:
        rows.sort(key=rank)
        items += rows[:MAX_PER_SERVICE]
        dropped += rows[MAX_PER_SERVICE:]
    items.sort(key=rank)
    dropped += items[MAX_FINDINGS:]
    return items[:MAX_FINDINGS], frozenset(findings.fingerprint(f["source"], f["rule_id"], f["location"])
                                           for f in dropped)


# ---------------------------------------------------------------- очередь в matcher
def queue(job: Job) -> None:
    """После приема внешнего скана: в очередь, если скан определял службы (coverage service).
    Пустой инвентарь тоже идет в очередь - прошлые находки по службам закроются."""
    if job.kind == "external" and job.status == "succeeded" and "service" in ((job.result or {}).get("coverage") or []):
        job.svc_match = "queued"


@dataclass(frozen=True)
class Inputs:
    """Метка базы уязвимостей, с которой сопоставлена задача (jobs.svc_inputs)."""

    grype: str  # версия базы Grype
    text: str


async def inputs(db: AsyncSession) -> Inputs:
    gens = []
    for key in (VULNS_GENERATION, CVE_GENERATION):
        row = await db.get(AppSetting, key)
        gens.append(row.value[:40] if row else "")
    grype = engines.db_version("grype")
    return Inputs(grype, f"rules={RULES}/{VERSION};grype={grype};vulns={gens[0]};cve={gens[1]}"[:200])


async def recover(db: AsyncSession, inp: Inputs, now: datetime) -> int:
    """Задачи, которые висят в running дольше STUCK_AFTER: matcher упал посреди сопоставления (или взял
    задачу до миграции 0061, и времени у нее нет). Возвращаются в очередь; после MAX_ATTEMPTS попыток -
    failed с причиной и текущей меткой базы: снова их возьмет только ретро-сопоставление при смене метки."""
    stuck = (await db.scalars(
        select(Job).where(Job.svc_match == "running", or_(Job.svc_at.is_(None), Job.svc_at < now - STUCK_AFTER))
        .order_by(Job.id).limit(100).with_for_update(skip_locked=True))).all()
    for job in stuck:
        if job.svc_attempts >= MAX_ATTEMPTS:
            job.svc_match = "failed"
            job.svc_inputs = inp.text
            job.svc_at = now
            job.result = {**(job.result or {}), "svc_match": {
                "error": f"matching did not finish in {job.svc_attempts} attempts", "attempts": job.svc_attempts}}
            log.warning("service match %s: stuck %s times, failed", job.id, job.svc_attempts)
        else:
            job.svc_match = "queued"
            job.svc_at = now
            log.warning("service match %s: stuck in running, queued again (attempt %s)", job.id, job.svc_attempts)
    return len(stuck)


def _newer_exists():
    """У объекта есть задача новее: скан со службами (в очереди, в работе или уже сопоставлен) или
    внешний скан в очереди или в работе - он принесет свежий инвентарь, повторять старый незачем."""
    newer = aliased(Job)
    return exists().where(newer.asset_id == Job.asset_id, newer.id > Job.id,
                          or_(newer.svc_match != "",
                              and_(newer.kind == "external", newer.status.in_(("queued", "running")))))


@dataclass
class _Taken:
    job_id: int
    attempt: int
    retro: bool
    services: list[Service]
    cache: dict | None
    libs: list[Lib] = field(default_factory=list)
    techs: list[Tech] = field(default_factory=list)
    tech_complete: bool = True
    known: list[dict] = field(default_factory=list)  # скрытые версии, выведенные из прошлых сканов


# _take: задачу взять не удалось (исключение при чтении инвентаря), она помечена failed - берем следующую
FAILED_TAKE = "failed"


async def _take(factory, inp: Inputs, *, retro: bool) -> _Taken | str | None:
    """Берет задачу короткой транзакцией: из очереди (новые сканы) или, при retro, последний скан
    объекта, сопоставленный с другой меткой базы (ретро-сопоставление). None - задач нет.

    Исключение при выводе скрытых версий или чтении данных агента (infer_hidden, agent_resolve) помечает задачу
    failed с причиной и текущей меткой базы, как сбой в _match, и возвращает FAILED_TAKE. Раньше транзакция
    откатывалась, задача оставалась queued без счетчика попыток, и следующий проход брал ее же: очередь
    сопоставления служб вставала целиком."""
    async with factory() as db:
        if retro:
            q = select(Job).where(Job.svc_match.in_(("done", "failed")), Job.svc_inputs != inp.text, ~_newer_exists())
        else:
            q = select(Job).where(Job.svc_match == "queued")
        job = await db.scalar(q.order_by(Job.id).limit(1).with_for_update(skip_locked=True, of=Job))
        if job is None:
            await db.rollback()
            return None
        job_id = job.id
        try:
            # номер попытки: задача из очереди копит их до MAX_ATTEMPTS (recover), ретро начинает заново
            job.svc_attempts = 1 if retro else job.svc_attempts + 1
            job.svc_match = "running"
            job.svc_at = utcnow()
            services = inventory(job.result)
            await infer_hidden(db, job, services)
            # версия от агента сервера: скрытая снаружи или пакет дистрибутива (agent_resolve)
            await agent_resolve(db, await db.get(Asset, job.asset_id), services)
            for s in services:
                apply_agent(s)
            known = [known_entry(s) for s in services if s.known_at]
            known += [k for s in services if (k := agent_known(s)) is not None]
            taken = _Taken(job.id, job.svc_attempts, retro, services, job.svc_cache, lib_inventory(job.result),
                           tech_inventory(job.result, services), tech_complete(job.result), known)
            await db.commit()
        except Exception as exc:  # noqa: BLE001 - задача упала, очередь идет дальше
            log.exception("service match %s: taking the job failed", job_id)
            await db.rollback()
            job = await db.get(Job, job_id, with_for_update=True)
            if job is None:
                return FAILED_TAKE
            job.svc_match = "failed"
            job.svc_inputs = inp.text
            job.svc_at = utcnow()
            job.svc_attempts = 0
            job.result = {**(job.result or {}), "svc_match": {"error": f"{type(exc).__name__} while reading the "
                                                                       "inventory", "retro": retro}}
            await db.commit()
            return FAILED_TAKE
    return taken


# type npm - библиотеки; advisory «slug» - плагин WordPress подтвержден ссылкой CVE
_CACHE_FIELDS = ("vuln_id", "name", "version", "fix", "severity", "type", "advisory")


def _to_cache(found: list) -> list[dict]:
    return [{**{k: getattr(m, k) for k in _CACHE_FIELDS}, "cvss": m.cvss} for m in found]


def _from_cache(cache: dict | None, db_version: str, digest: str) -> list | None:
    """Прошлый результат Grype, если тогда была та же база и тот же SBOM служб."""
    if not isinstance(cache, dict) or cache.get("db") != db_version or cache.get("sbom") != digest:
        return None
    out = []
    for m in cache.get("matches") or []:
        if isinstance(m, dict) and isinstance(m.get("vuln_id"), str):
            cvss = m.get("cvss")
            out.append(osv_engine.Match(engine="grype", pkg_key="",
                                        cvss=cvss if isinstance(cvss, int | float) else None,
                                        **{k: str(m.get(k) or "") for k in _CACHE_FIELDS}))
    return out


@dataclass
class _Grype:
    """Grype по задаче: совпадения, ошибка, новый кэш (None - прежний остается), взят ли из кэша,
    был ли SBOM служб (без него Grype не нужен)."""

    found: list = field(default_factory=list)
    error: str = ""
    cache: dict | None = None
    cached: bool = False
    has_sbom: bool = True


async def _grype_for(taken: list[_Taken]) -> dict[int, _Grype]:
    """Grype по задачам прохода: из кэша задачи, если база Grype и SBOM служб те же (сменились KEV или
    записи CNA), остальные - одним запуском на всех (run_grype_many). Транзакция не открыта."""
    version = engines.db_version("grype")
    out: dict[int, _Grype] = {}
    docs: dict[int, bytes] = {}
    digests: dict[int, str] = {}
    for t in taken:
        doc = sbom(t.services, t.libs, t.techs)
        if doc is None:
            out[t.job_id] = _Grype(has_sbom=False)
            continue
        digest = hashlib.sha256(doc).hexdigest()[:32]
        reuse = _from_cache(t.cache, version, digest)
        if reuse is not None:
            out[t.job_id] = _Grype(reuse, cached=True)
        else:
            docs[t.job_id], digests[t.job_id] = doc, digest
    for job_id, res in (await run_grype_many(docs) if docs else {}).items():
        if isinstance(res, engines.EngineError):
            out[job_id] = _Grype(error=str(res)[:300])
        elif isinstance(res, Exception):
            log.error("service match %s: grype failed", job_id, exc_info=res)
            out[job_id] = _Grype(error=type(res).__name__)
        else:
            out[job_id] = _Grype(res, cache={"db": version, "sbom": digests[job_id], "matches": _to_cache(res)})
    return out


async def _match(factory, t: _Taken, inp: Inputs, g: _Grype | None = None) -> bool:
    """Запись находок задачи по готовому результату Grype (без него - Grype только по этой задаче).
    False - задачу забрали или она устарела."""
    if g is None:
        g = (await _grype_for([t]))[t.job_id]
    services = t.services
    grype, error, cache, cached = g.found, g.error, g.cache, g.cached
    async with factory() as db:
        job = await db.get(Job, t.job_id, with_for_update=True)
        # задачу вернули в очередь (recover) и, может быть, взяли снова: пишет только последняя попытка
        if job is None or job.svc_match != "running" or job.svc_attempts != t.attempt:
            await db.rollback()
            return False
        now = utcnow()
        job.svc_inputs = inp.text
        job.svc_at = now
        job.svc_attempts = 0
        latest = await db.scalar(select(func.max(Job.id)).where(Job.asset_id == job.asset_id, Job.svc_match != ""))
        if latest != job.id:
            # у объекта уже есть скан новее: его инвентарь важнее, старый не пишет находки поверх
            job.svc_match = "done"
            if "svc_match" not in (job.result or {}):
                job.result = {**(job.result or {}), "svc_match": {"skipped": f"newer scan {latest}"}}
            await db.commit()
            log.info("service match job %s: newer scan %s of the asset, skipped", t.job_id, latest)
            return False
        try:
            items, over = await build(db, job, grype, now, services)
            # неполный проход по технологиям: исчезнувшая находка tech.* - не значит исправленная
            coverage = [] if error or not t.tech_complete else [SOURCE]
            # сайт за CDN: находки, которые лежали на адресе CDN, переезжают на имя сайта (app/cdn_place.py)
            host = cdn_place.site_host(await db.get(Asset, job.asset_id))
            ports = {(s.ip, p) for s in services if s.cdn for p in s.ports} if host else set()
            notes = gone_notes(services)

            def gone(f) -> str | None:
                return notes.get(f.location) if f.rule_id.startswith("svc.") else None

            stats = await findings.ingest(db, job, items, coverage, sources=[SOURCE], over_limit=over,
                                          moved=cdn_place.mover(ports, host), gone_note=gone)
            job.svc_match = "failed" if error else "done"
            if cache is not None:
                job.svc_cache = cache
            job.result = {**(job.result or {}), "svc_match": {
                "services": len(services), "versioned": sum(1 for s in services if s.version),
                "libs": len(t.libs), "techs": len(t.techs), "tech_complete": t.tech_complete,
                "findings": len(items), "engines": ["cna", *([] if error or not g.has_sbom else ["grype"])],
                "known": t.known, "agent": agent_summary(services), "agent_wanted": agent_wanted(services),
                "error": error, "retro": t.retro, "grype_cached": cached, **stats,
                **({"dropped": len(over)} if over else {})}}
        except Exception as exc:  # noqa: BLE001
            log.exception("service match %s failed", t.job_id)
            await db.rollback()
            job = await db.get(Job, t.job_id, with_for_update=True)
            if job is None:
                return False
            job.svc_match = "failed"
            job.svc_inputs = inp.text
            job.svc_at = utcnow()
            job.svc_attempts = 0
            job.result = {**(job.result or {}), "svc_match": {"error": type(exc).__name__}}
        await db.commit()
        log.info("service match job %s%s: %s", t.job_id, " (retro)" if t.retro else "",
                 (job.result or {}).get("svc_match"))
    return True


def _hold_cve(state: dict | None, inp: Inputs, now: datetime) -> Inputs:
    """Метка с прежней cve_generation, пока с ее смены прошло меньше CVE_RETRO_MIN (только в main: state)."""
    if state is None:
        return inp
    head, sep, cur = inp.text.rpartition(";cve=")
    if not sep:
        return inp
    held = state.get("cve")
    if held is None or (cur != held[0] and now - held[1] >= CVE_RETRO_MIN):
        state["cve"] = (cur, now)
        return inp
    return inp if cur == held[0] else Inputs(inp.grype, f"{head};cve={held[0]}")


def _retro_due(state: dict | None, inp: Inputs, now: datetime) -> bool:
    if state is None:
        return True
    idle = state.get("idle")
    return idle is None or idle[0] != inp.text or now - idle[1] > RETRO_RECHECK


async def tick(factory, state: dict | None = None) -> int:
    """Проход: зависшие задачи - в очередь, затем до BATCH задач: новые сканы, а когда их нет -
    ретро-сопоставление последних сканов. Grype - один запуск на задачи прохода и без открытой транзакции,
    находки пишутся по задаче.

    state - память между проходами (main): если ретро-кандидатов не нашлось, поиск не повторяется до
    смены метки базы или RETRO_RECHECK. Без state (тесты) кандидаты ищутся каждый проход."""
    now = utcnow()
    async with factory() as db:
        inp = _hold_cve(state, await inputs(db), now)
        await recover(db, inp, now)
        await db.commit()
    taken: list[_Taken] = []
    for _ in range(BATCH):
        t = await _take(factory, inp, retro=False)
        if t is None and _retro_due(state, inp, now):
            t = await _take(factory, inp, retro=True)
            if t is None and state is not None:
                state["idle"] = (inp.text, now)
        if t is None:
            break
        if isinstance(t, _Taken):
            taken.append(t)
    if not taken:
        return 0
    runs = await _grype_for(taken)
    done = 0
    for t in taken:
        if await _match(factory, t, inp, runs.pop(t.job_id)):
            done += 1
    return done
