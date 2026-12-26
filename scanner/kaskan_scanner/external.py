"""Внешний скан (этап 2).

passive:  DNS, почта домена (SPF, DMARC, DKIM по распространенным селекторам, запись MTA-STS, TLS-RPT; mail.py),
          поддомены и сертификаты из Certificate Transparency (crt.sh; ct.py, источник ct: действующий
          сертификат от УЦ, которого не разрешает CAA), захват поддоменов по висящему CNAME, висящие MX и NS
          (имя без адреса, домен, который можно зарегистрировать; dangling.py, источник dns_dangling) - только
          запросы к резолверу. К цели и к найденным в CT именам не обращаемся.
standard: + передача зоны (AXFR) с NS зоны, NS, которые не отвечают за зону (SOA напрямую к NS; источник
          dns_lame), security.txt сайта, политика MTA-STS (один GET, если домен
          опубликовал _mta-sts; источник mta_sts),
          TCP-порты (у сервера 1-1024 и инфраструктурные: Puppet, Salt, Consul, Vault, etcd,
          Zabbix, Prometheus, Kubernetes, Docker API...), определение службы на каждом открытом
          порту (fingerprint: приветствие, TLS с ALPN, GET /), сервисы без пароля, HTTP-проверки,
          сертификаты, testssl.sh, ssh-audit, Nuclei (безопасный набор; шаблоны семейств продуктов, которых на
          порту не видно, не запускаются - tools.NUCLEI_FAMILIES), открытые файлы, документация API,
          логи и служебные страницы (отобранные шаблоны nuclei уровня info, источник nuclei_expose), обход
          сайта GET-ом: секреты в коде страниц и своих JS-файлов, открытые source maps (webleaks.py,
          источник webcrawl; найденный ключ у его сервиса не проверяется), проверки 1С-Битрикс на портах, где
          он найден по главной странице (bitrix.py, источник bitrix: служебные скрипты, исходники настроек,
          листинги резервных копий, логи, админка, доступные скрипты модулей с известными CVE), публикации
          1С:Предприятия на веб-портах (onec.py, источник onec: веб-клиент, список пользователей, OData без входа,
          default.vrd, сервисы, пароль по HTTP) и открытые порты кластера 1С, пограничные устройства и почта
          (edge.py, источник edge: шлюзы VPN, межсетевые экраны, Exchange, Zimbra, RD Web Access, VMware - продукт,
          версия из явной строки, CPE в технологии порта; открытый вход в управление, Exchange вне поддержки,
          порты Winbox MikroTik; версия Windows по рукопожатию RDP до NTLM CHALLENGE без входа или по версии IIS -
          Windows вне поддержки, winver.py; один открытый, но не ответивший вовремя или оборвавший соединение 3389
          держит неполным покрытие edge всего адреса - прежние находки edge этого адреса не закрываются),
          облачные хранилища из ссылок страниц и JS сайта (storage.py, источник storage:
          один анонимный GET листинга на бакет у провайдера из белого списка - открытый список файлов и бакет,
          которого нет, а имя может занять кто угодно; S3-совместимое хранилище на самих веб-портах),
          документация API и служебные эндпоинты на веб-портах (apidocs.py, источник
          apidocs: разбор спецификации OpenAPI/Swagger - пути, изменяющие операции без security, внутренние
          серверы; интроспекция GraphQL GET-запросом; список и env Spring Boot Actuator; страница 404 в режиме
          отладки Django и Rails; операции API не вызываются), старые адреса сайта из веб-архива (wayback.py,
          источник wayback: один запрос CDX к web.archive.org по имени хоста - только имя, фоном с начала скана
          портов, до двух повторов; свежий список из кэша бэкенда (7 дней) - без запроса, архив не ответил -
          Common Crawl; отобранные из архива дампы, резервные копии, .env, ключи, конфиги, логи, служебные страницы,
          старые админки и API - по одному GET на адрес с базовым ответом против заглушек и проверкой содержимого;
          старые JS-файлы - в поиск секретов, адреса с параметрами - в DAST). Только объекты с доменным именем.
          Пути API, которые называет код JS-файлов сайта (jsapi.py, источник jsapi: файлы те же, что скачал поиск
          секретов; по одному GET без входа, без параметров и тела; находка - ответ 200 с данными JSON).
deep:     у сервера - все порты TCP 1-65535 (connect-скан с ограничением темпа и времени),
          больше точек для testssl и Nuclei, полный набор шаблонов Nuclei без отбора.
active:   отдельный флаг spec["active"] (включает бэкенд по разрешению объекта, только site/host):
          к стандартному/глубокому добавляется DAST-набор Nuclei по адресам из обхода сайта (на первых
          портах обход шире) (инъекции, XSS, обход путей, редиректы). Источник находок - dast,
          в coverage - "dast", сводка - в result["active"] (oast - была ли включена своя служба
          interactsh). Публичные OAST не используются; при настроенной своей службе interactsh
          (spec["oast"], бэкенд кладет только для активного скана) идут и слепые проверки
          (blind SSRF/SSTI/command injection/XXE) через обратные колбэки, иначе их нет (-ni). Без форм POST.

Инвентарь служб (hosts[].open_ports[].svc: продукт, версия, доказательство), JS-библиотек веб-портов
(hosts[].open_ports[].libs, weblibs.py) и технологий веб-портов (hosts[].open_ports[].tech: CPE шаблона nuclei
или плагин WordPress, версия; result["tech"].complete - прошел ли проход целиком) панель сопоставляет
с базой CVE (backend app/match/services.py).

Для сайтов и кластеров проверяются только веб-порты: подтвержденный домен
может стоять за CDN, и полный скан портов задел бы чужую инфраструктуру.

В результате:
- findings - найденные проблемы;
- coverage - какие источники отработали полностью. Бэкенд закрывает
  исчезнувшие находки только для этих источников, поэтому упавший
  инструмент не превращает открытые проблемы в «исправленные»;
- unchecked_by - что этот скан не проверил, хотя источник в coverage (их прошлые находки бэкенд не закрывает,
  app/findings.parse_unchecked):
  - all - начала мест (location), не проверенных ни одним источником: порт с ошибкой HTTP или без ответа HTTP,
    порт, разбор которого упал, адрес без маршрута (IPv6 у сканера выключен), SYN-прокси;
  - sources - записи {"source", "place", "rules"?}: место не досмотрел один источник (прогон nuclei снял адрес
    по -mhe, много ошибок), а с rules - только эти правила (начала rule_id): шаблоны nuclei (network, http, panels,
    expose, dast), упавшие на месте по сети (tools.network_gaps, tools.http_gaps). Находки других источников и
    других шаблонов на месте закрываются;
- unchecked - все места из unchecked_by одним списком (формат 1.1.0): бэкенд 1.1.0 и раньше читает только его и не
  закрывает на этих местах находки всех источников, как раньше;
- truncated - находки сверх предела (findings.MAX_ITEMS или размер итога) отброшены, их источники
  убраны из coverage (findings.cap, findings.fit);
- web_only - сервер по имени, которого пускает только подтвержденное владение: проверены одни веб-порты
  (app/scope.py бэкенда);
- scanned_ports - порты, проверенные на всех адресах; scanned_by_ip - по адресам, если они проверены по-разному
  (бэкенд не закрывает находки на портах, которых скан не проверял, app/findings.port_scope);
- timings - сколько секунд занял каждый этап (dns, ports, nuclei http, web crawl...);
- nuclei_http - отбор шаблонов основного прогона: был ли (selection, иначе reason), сколько своих проб,
  прогоны (целей, пропущенные семейства, шаблонов и запросов по статистике nuclei);
- storage - облачные хранилища из ссылок сайта: найдено и проверено бакетов, запросов, ответ по каждому,
  полный ли проход;
- wayback - старые адреса из веб-архива: откуда список (origin: archive, cache, commoncrawl), сколько адресов хоста
  в архиве, кандидатов, проверено, живых, JS-файлов, адресов для DAST, запросов, живые адреса, полный ли проход,
  ошибка архива;
- jsapi - пути API из JS-файлов сайта: веб-портов, разобрано файлов, путей, отобрано, проверено, закрыто входом,
  находок, запросов, проверенные адреса, полный ли проход.
"""

import asyncio
import ipaddress
import json
import logging
import resource
import shutil
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from kaskan_scanner import (
    apidocs,
    bitrix,
    checks,
    crawl,
    ct,
    dangling,
    discovery,
    dnsx,
    edge,
    fingerprint,
    jsapi,
    mail,
    onec,
    storage,
    tools,
    wayback,
    webleaks,
    weblibs,
    winver,
)
from kaskan_scanner import findings as findings_mod
from kaskan_scanner.discovery import Report
from kaskan_scanner.guard import Guard, Refused, ip_class, routable
from kaskan_scanner.panel_errors import TargetError
from kaskan_scanner.text import clean

log = logging.getLogger("kaskan.scanner.external")

HOST_PORTS = sorted({
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 636, 873, 993, 995,
    1080, 1194, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 2181, 2375, 2376, 2379, 2380, 3000, 3128, 3306,
    3389, 4369, 4443, 5000, 5001, 5432, 5601, 5672, 5900, 5984, 6000, 6379, 6443, 7001, 7474, 8000, 8008,
    8080, 8081, 8086, 8088, 8443, 8500, 8888, 9000, 9090, 9092, 9100, 9200, 9300, 9443, 10000,
    10250, 10255, 11211, 15672, 27017, 50000,
})
# Управляющие и инфраструктурные службы: их не должно быть видно из интернета, и именно их
# не находил прежний короткий список (Puppet 8140 и т.п.)
INFRA_PORTS = {
    8140, 8142, 8143, 8170, 4433,  # Puppet Server, PE orchestrator, Code Manager, console API
    4505, 4506,  # Salt master (ZeroMQ)
    9631, 9638,  # Chef Habitat supervisor
    8300, 8301, 8302, 8500, 8501, 8502, 8600,  # Consul
    4646, 4647, 4648,  # Nomad
    8200, 8201,  # Vault
    2379, 2380,  # etcd
    10050, 10051,  # Zabbix agent / server
    9090, 9091, 9093, 9094, 9100, 9104, 9113, 9115, 9116, 9121, 9182, 9187, 9216, 9308,  # Prometheus и exporters
    3000, 3100,  # Grafana, Loki
    8080, 50000, 8081,  # Jenkins
    8929, 8181, 9252,  # GitLab
    6443, 8001, 10250, 10255, 10256, 10257, 10259,  # Kubernetes
    2375, 2376, 2377, 4243, 5000, 5001,  # Docker API, Swarm, Registry
    4440, 8052, 8006, 9443, 10000, 2086, 2087, 8880, 4848, 7001, 9060, 9043,  # панели управления
    5601, 9600, 5044, 9200, 9300,  # ELK
    2181, 2888, 3888, 9092, 5672, 15672, 25672, 4222, 6222, 8222, 8161, 61616, 1883, 8883,  # очереди
    1433, 1521, 3306, 5432, 6379, 6380, 7000, 9042, 8086, 8123, 9440, 26257, 27017, 27018, 28015, 5984,
    7474, 7687, 11211,  # базы
    3389, 5900, 5901, 5985, 5986,  # удаленный доступ
    8088, 9870, 50070, 8042, 7077, 4040, 18080,  # Hadoop, Spark
    2049, 9418, 9001, 8834, 9392, 2221, 2222, 8009, 8089, 3128, 8118, 1080,
    1540, 1541, 1545, 1560,  # кластер 1С:Предприятия: ragent, rmngr, RAS, первый rphost
    8291, 8728, 8729, 10443, 7071,  # пограничные устройства: Winbox и API MikroTik, SSL VPN FortiGate, админка Zimbra
}
NETWORK_PORTS = [21, 22, 23, 80, 443, 445, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017]
WEB_PORTS = {80, 443, 8080, 8443}
HTTP_PORTS = {80, 81, 3000, 5000, 5601, 7474, 8000, 8008, 8080, 8081, 8086, 8088, 8500, 8888, 9000, 9090,
              10255, 15672}
HTTPS_PORTS = {443, 2083, 4443, 6443, 8443, 9443, 10250}
MAX_TLS_ENDPOINTS = 4
MAX_HTTP_ENDPOINTS = 10
# глубокий профиль: шире список портов и точек, дольше Nuclei. Опасные шаблоны
# (dos, fuzz, intrusive, brute-force) исключены так же, как в стандартном.
DEEP_EXTRA_PORTS = {1080, 1194, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 2379, 2380, 3000, 3001, 3128,
                    3306, 3389, 4000, 4369, 4443, 4848, 5000, 5001, 5432, 5601, 5672, 5900, 5984, 5985, 5986,
                    6000, 6379, 6443, 7000, 7001, 7070, 7443, 7474, 8000, 8008, 8009, 8080, 8081, 8082, 8086,
                    8088, 8089, 8161, 8180, 8443, 8500, 8834, 8880, 8888, 9000, 9001, 9042, 9090, 9091, 9092,
                    9100, 9200, 9300, 9418, 9443, 9999, 10000, 10250, 10255, 11211, 15672, 25565, 27017, 28017,
                    32400}
DEEP_WEB_PORTS = {80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9443}
DEEP_TLS_ENDPOINTS = 16
DEEP_HTTP_ENDPOINTS = 40
ALL_PORTS = range(1, 65536)
# Активные проверки (DAST), только при spec["active"]: с каждого веб-порта - обход GET-ом и фаззинг
# собранных адресов. Стандартный профиль скромнее глубокого.
ACTIVE_BASES = 3
DEEP_ACTIVE_BASES = 8
CRAWL_PAGES = 60
DEEP_CRAWL_PAGES = 150
CRAWL_BUDGET = 60.0
DEEP_CRAWL_BUDGET = 240.0
MAX_DAST_URLS = 60
DEEP_DAST_URLS = 200
# Обход сайта на каждом стандартном/глубоком скане (секреты в коде, source maps): уже, чем для DAST
WEB_PAGES = 30
DEEP_WEB_PAGES = 100
WEB_BUDGET = 30.0
DEEP_WEB_BUDGET = 120.0
DEEP_LEAKS_BUDGET = 180.0
CRAWL_CONCURRENCY = 4
# Темп и время скана портов. Connect-скан: соединение открывается и сразу закрывается, данных нет.
# Глубокий скан сервера - все 65535 портов на первых DEEP_FULL_IPS адресах (остальные - стандартный
# список). Худший случай - все порты молча отбрасываются (DROP): 65535 / 512 * 1.5 с ~ 3.2 мин на
# адрес; RST от закрытых портов приходит сразу, и тогда держит темп (RATE): ~1 мин на адрес.
CONCURRENCY = 128
DEEP_CONCURRENCY = 512
CONNECT_TIMEOUT = 2.5
DEEP_CONNECT_TIMEOUT = 1.5
RATE = 1000  # новых соединений в секунду на задачу
DEEP_FULL_IPS = 4
PORTS_BUDGET = 8 * 60  # секунд на весь скан портов задачи: дальше скан обрывается, покрытие неполное
DEEP_PORTS_BUDGET = 25 * 60
# Если адрес «открыт» почти на каждом проверенном порту (больше TARPIT_SHARE и больше TARPIT_MIN_PORTS) или на
# сотнях портов, это SYN-прокси или ловушка (tarpit), а не службы: порты не разбираются, находок по ним (открытые
# порты, управляющие службы) нет, прошлые находки адреса не закрываются (answers_all). Доля, а не число: стандартный
# список подсети - около 150 портов, сайта - 4-13, и порог в 512 портов на них не срабатывал никогда.
MAX_OPEN_PORTS = 512
TARPIT_SHARE = 0.8
TARPIT_MIN_PORTS = 50
# определение службы: сколько открытых портов на адрес разбирать и сколько проб одновременно
MAX_FP_PORTS = 64
DEEP_MAX_FP_PORTS = 160
FP_CONCURRENCY = 16
# портов сервера от панели (listen_ports) не больше этого
MAX_LISTEN_PORTS = 256
MAX_SSH_AUDIT = 5  # портов SSH на задачу для ssh-audit; остальные - в unchecked
# Общий срок задачи: пределы этапов вместе (~9300 с у стандартного профиля) больше срока (90 минут). Каждый этап
# ограничен остатком срока, а за FINISH_RESERVE секунд до него идущий этап останавливается и сдается частичный
# итог: coverage - только у пройденных этапов (их источники закрывают исчезнувшие находки), остальное - в errors.
# Запас - на остановку процессов (tools.KILL_GRACE x 2) и сдачу итога.
FINISH_RESERVE = 60.0


def answers_all(open_n: int, checked_n: int) -> bool:
    """Адрес принимает соединения почти на любой порт (SYN-прокси, tarpit): open_n открытых из checked_n."""
    return open_n > MAX_OPEN_PORTS or (open_n > TARPIT_MIN_PORTS and open_n > TARPIT_SHARE * checked_n)


def port_places(ip: str, port: int, hostname: str | None) -> list[str]:
    """Начала мест находок одного порта: «ip:порт», http(s)://ip:порт и http(s)://имя:порт (веб-проверки по имени)."""
    hp = f"[{ip}]" if ":" in ip else ip
    out = [f"{hp}:{port}", f"http://{hp}:{port}", f"https://{hp}:{port}"]
    if hostname:
        out += [f"http://{hostname}:{port}", f"https://{hostname}:{port}"]
    return out


def _tool_failed(result: dict, spec: dict, tool: str, where: str, exc: BaseException) -> None:
    """Инструмент не дал результата: строка в errors задачи. Таймаут - ожидаемый итог проверки,
    а упавший инструмент или непонятный вывод (ToolError) - сбой сканера, его видно и в журнале
    ошибок панели."""
    text = clean(str(exc) or "timeout", 200)
    # текст ToolError от tools.tool_failure сам начинается с имени прогона («nuclei panels exit -9»): без
    # повтора в строке «nuclei panels: nuclei panels exit -9 (SIGKILL)»
    if text.startswith(where + " "):
        text = text[len(where) + 1:]
    result["errors"].append(f"{where}: {text}")
    if isinstance(exc, tools.ToolError):
        log.error("%s: %s", where, text, extra={"panel_action": f"tool {tool}", "job_id": spec.get("id")})


def _versions() -> dict:
    try:
        lines = Path("/opt/tool-versions").read_text().splitlines()
    except OSError:
        return {}
    out = dict(line.split("=", 1) for line in lines if "=" in line)
    _path, version = tools.templates()
    if version != "builtin":
        out["templates"] = version
    return out


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
    except ValueError:
        return False
    return True


def _url(scheme: str, ip: str, port: int) -> str:
    host = f"[{ip}]" if ":" in ip else ip
    return f"{scheme}://{host}:{port}"


def ip_prefixes(ip: str) -> list[str]:
    """Начала мест находок по адресу: «ip:порт» и «http(s)://ip:порт» (у IPv6 адрес в скобках)."""
    hp = f"[{ip}]" if ":" in ip else ip
    return [f"{hp}:", f"http://{hp}:", f"https://{hp}:"]


def _origin(url: str) -> tuple[str, str, int]:
    try:
        u = urlsplit(url)
        return u.scheme, (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return "", url, 0


def drop_bitrix_panel_dups(findings: list[dict]) -> None:
    """Вход в админку 1С-Битрикс уже нашла проверка bitrix.admin_exposed (со своими советами): шаблон nuclei
    bitrix-login на том же сайте и порту - вторая задача о том же, ее убираем. Без проверки Битрикса
    (он не определился по главной) находка nuclei остается."""
    admin = {_origin(f["location"]) for f in findings if f["rule_id"] == "bitrix.admin_exposed"}
    if admin:
        findings[:] = [f for f in findings
                       if not (f["rule_id"] == "panel.bitrix-login" and _origin(f["location"]) in admin)]


def port_list(asset: dict, deep: bool) -> list[int]:
    """Какие порты проверять. У сервера к списку добавляются порты, на которых он слушает по
    данным коллектора (listen_ports от панели): так видно, какие его службы доступны снаружи.

    Сервер: стандартный - 1-1024, HOST_PORTS, INFRA_PORTS и DEEP_EXTRA_PORTS (~1200 портов),
    глубокий - все 1-65535 (full_ports). Подсеть: короткий список и инфраструктурные порты,
    глубокий - HOST_PORTS с ними же. Сайт, кластер и сервер с web_only - только веб-порты (CDN)."""
    kind = asset["kind"]
    if kind == "network":
        return sorted((set(HOST_PORTS) if deep else set(NETWORK_PORTS)) | INFRA_PORTS)
    if kind in ("site", "cluster") or asset.get("web_only"):
        # сервер по имени с одним подтверждением владения (web_only) - как сайт: имя может стоять на CDN
        port = asset.get("port")
        return sorted((DEEP_WEB_PORTS if deep else WEB_PORTS) | ({port} if isinstance(port, int) else set()))
    if deep:
        return list(ALL_PORTS)
    base = set(range(1, 1025)) | set(HOST_PORTS) | INFRA_PORTS | DEEP_EXTRA_PORTS
    extra = asset.get("listen_ports") or []
    listen = {p for p in extra[:MAX_LISTEN_PORTS] if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536}
    return sorted(base | listen)


RESULT_BUDGET = 360_000  # байт JSON без находок: бэкенд принимает результат до 512 КБ вместе с ними
SCANNED_BY_IP_BUDGET = 60_000  # байт JSON портов по адресам (result["scanned_by_ip"])


def fit(result: dict) -> None:
    """Инвентарь служб не должен переполнить результат: сначала уходят второстепенные записи
    (services, follow), потом заголовки HTTP; продукт и версия (svc) остаются."""
    def size() -> int:
        return len(json.dumps({k: v for k, v in result.items() if k != "findings"}))

    for drop in (("services", "follow", "error_pages"), ("headers",)):
        if size() <= RESULT_BUDGET:
            return
        for h in result["hosts"]:
            for item in h["open_ports"]:
                for key in drop:
                    item.pop(key, None)
                    if isinstance(item.get("http"), dict):
                        item["http"].pop(key, None)
        result["errors"].append(f"result trimmed: {', '.join(drop)} dropped to fit the size limit")


def attach_tech(result: dict, tech: dict[tuple[str, int], list[dict]]) -> None:
    """Технологии - в порт результата (hosts[].open_ports[].tech): по продукту (CPE или плагин) все найденные
    версии, а запись без версии - только если версии нет ни у одной. С версией - первыми (обрезка по MAX_TECH)."""
    for h in result["hosts"]:
        for item in h["open_ports"]:
            by_product: dict[str, dict[str, dict]] = {}
            for x in tech.get((str(h.get("ip") or ""), item.get("port"))) or []:
                by_product.setdefault(x.get("cpe") or x.get("slug") or "", {}).setdefault(x.get("version", ""), x)
            rows = []
            for versions in by_product.values():
                rows += [x for v, x in versions.items() if v] or list(versions.values())[:1]
            rows.sort(key=lambda x: not x.get("version"))
            if rows:
                item["tech"] = rows[:tools.MAX_TECH]


def port_signs(result: dict) -> dict[tuple[str, int], set[str]]:
    """Признаки продуктов по определению службы (fingerprint): продукт, другие службы порта, CDN."""
    out: dict[tuple[str, int], set[str]] = {}
    for h in result["hosts"]:
        for item in h["open_ports"]:
            products = [s.get("product") for s in [item.get("svc") or {}, *(item.get("services") or [])]]
            out[(str(h.get("ip") or ""), item.get("port"))] = tools.sign_words(products, item.get("cdn"))
    return out


async def nuclei_plan(guard: Guard, targets: list[str], hostname: str | None,
                      signs: dict[tuple[str, int], set[str]], select: bool,
                      full: set[str] | frozenset[str] = frozenset()) -> tuple[list[tuple[str, tuple]], int]:
    """Отбор шаблонов nuclei http по целям: (цель, семейства продуктов, которых на ней не видно) и число своих
    GET-проб. select=False (глубокий профиль, неполное определение технологий) - полный набор на всех целях,
    full - цели, где определение неполное (упал шаблон panels или tech): на них тоже полный набор."""
    if not select:
        return [(url, ()) for url in targets], 0
    sem = asyncio.Semaphore(CRAWL_CONCURRENCY)
    server_name = hostname if hostname and not _is_ip(hostname) else None

    async def one(url: str) -> tuple[tuple[str, ...], int]:
        scheme, ip, port = _origin(url)
        ip = ip.strip("[]")
        host_header = hostname or (f"[{ip}]" if ":" in ip else ip)

        async def fetch(path: str, extra: dict[str, str]) -> tuple[int | None, dict[str, str], str]:
            return await fingerprint.http_request(guard, ip, port, "GET", path, host_header, scheme == "https",
                                                  server_name, extra or None)

        async with sem:
            try:
                return await tools.skip_families(fetch, signs.get((ip, port), set()))
            except Exception as exc:  # пробы не должны ронять скан: без них - полный набор
                log.warning("nuclei plan %s: %s", url, exc)
                return (), 0

    async def plain() -> tuple[tuple[str, ...], int]:
        return (), 0

    done = await asyncio.gather(*(plain() if url in full else one(url) for url in targets))
    return [(url, skip) for url, (skip, _n) in zip(targets, done, strict=True)], sum(n for _skip, n in done)


def compact_ports(ports: set[int] | list[int]) -> list:
    """Список портов для результата: отдельные порты и диапазоны [от, до]. 65535 портов
    глубокого скана - это [[1, 65535]], а не 400 КБ чисел (результат задачи ограничен 512 КБ)."""
    out: list = []
    for p in sorted(set(ports)):
        last = out[-1] if out else None
        if isinstance(last, list) and last[1] == p - 1:
            last[1] = p
        elif isinstance(last, int) and last == p - 1:
            out[-1] = [last, p]
        else:
            out.append(p)
    return out


class Pacer:
    """Не больше rate новых соединений в секунду на задачу."""

    def __init__(self, rate: float):
        self.interval = 1 / rate
        self.next = 0.0
        self.lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self.lock:
            now = asyncio.get_running_loop().time()
            if self.next > now:
                await asyncio.sleep(self.next - now)
                now = self.next
            self.next = now + self.interval


def _fd_limit(want: int) -> int:
    """Одновременных соединений не больше, чем позволяет лимит открытых файлов процесса."""
    try:
        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return want
    if soft == resource.RLIM_INFINITY:
        return want
    return max(16, min(want, soft - 128))


async def sweep(guard: Guard, plan: list[tuple[str, list[int]]], report: Report, *, concurrency: int,
                connect_s: float, budget: float) -> tuple[dict[str, list[int]], dict[str, set[int]], bool]:
    """Connect-скан по плану (адрес, порты). Пул воркеров, а не задача на порт: 65535 портов на
    адрес не создают сотни тысяч объектов. Возвращает открытые порты, проверенные порты по адресам
    и признак, что план пройден целиком (иначе сработал предел времени)."""
    open_by_ip: dict[str, list[int]] = {ip: [] for ip, _ in plan}
    done_by_ip: dict[str, set[int]] = {ip: set() for ip, _ in plan}
    total = sum(len(ports) for _, ports in plan)
    if not total:
        return open_by_ip, done_by_ip, True
    todo = iter([(ip, port) for ip, ports in plan for port in ports])
    pacer = Pacer(RATE)
    step = max(1, total // 8)
    counter = [0]

    async def worker() -> None:
        for ip, port in todo:
            await pacer.wait()
            if await discovery.tcp_open(guard, ip, port, connect_s):
                open_by_ip[ip].append(port)
            done_by_ip[ip].add(port)
            counter[0] += 1
            if counter[0] % step == 0:
                await report(8 + int(22 * counter[0] / total), f"ports {counter[0]}/{total}")

    workers = [asyncio.create_task(worker()) for _ in range(min(_fd_limit(concurrency), total))]
    complete = True
    try:
        await asyncio.wait_for(asyncio.gather(*workers), budget)
    except TimeoutError:
        complete = False
    finally:
        for w in workers:
            w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
    return open_by_ip, done_by_ip, complete


async def web_probes(guard: Guard, ip: str, port: int, host_header: str, tls: bool, server_name: str | None,
                     http: dict) -> None:
    """Два запроса только для чтения к веб-порту: GET / с чужим Origin (CORS) и TRACE / (отражает ли
    сервер запрос). В http добавляются cors (два заголовка ответа) и trace (статус, если включен)."""
    _status, headers, _body = await fingerprint.http_request(
        guard, ip, port, "GET", "/", host_header, tls, server_name, {"Origin": checks.CORS_PROBE_ORIGIN})
    cors = {k: headers[h] for k, h in (("acao", "access-control-allow-origin"),
                                       ("acac", "access-control-allow-credentials")) if h in headers}
    if cors:
        http["cors"] = cors
    status, _headers, body = await fingerprint.http_request(guard, ip, port, "TRACE", "/", host_header, tls,
                                                            server_name)
    # включен - если сервер вернул наш запрос: 200 и эхо строки запроса (SPA отвечает 200 на все подряд)
    # (в начале тела может стоять размер чанка)
    if status == 200 and "TRACE / HTTP/1." in body[:300]:
        http["trace"] = status


async def inspect_port(guard: Guard, ip: str, port: int, hostname: str | None, site_port: int | None,
                       site_scheme: str | None) -> tuple[dict, list[dict]]:
    """Что за служба на открытом порту: не по номеру, а по ответу (fingerprint).

    Порты известных веб-служб сразу получают GET /; на остальных - сначала ждем приветствия
    (SSH, FTP, SMTP, MySQL...), молчащий порт пробуем как TLS (с ALPN), иначе - как HTTP.
    Возвращает запись порта для результата и находки проверок доступа без пароля."""
    item: dict = {"port": port, "service": discovery.SERVICE.get(port, "")}
    services: list[dict] = []
    if port in winver.RDP_PORTS:
        # RDP молчит до запроса клиента: сначала его рукопожатие (без входа), остальные пробы RDP ни к чему
        if (rdp := await winver.probe(guard, ip, port)) is not None:
            item["rdp"] = rdp
            if rdp.get("protocol"):
                item["service"] = "rdp"
                return item, []
    is_https = port in HTTPS_PORTS or (port == site_port and site_scheme == "https")
    is_http = not is_https and (port in HTTP_PORTS or (port == site_port and site_scheme == "http"))
    server_name = hostname if hostname and not _is_ip(hostname) else None
    alpn: str | None = None
    if not is_https and not is_http:
        wait = discovery.READ_TIMEOUT if port in discovery.BANNER_PORTS else fingerprint.GREETING_TIMEOUT
        raw = await fingerprint.greeting(guard, ip, port, wait)
        if raw:
            item["banner"] = clean(raw.split(b"\n", 1)[0][:255])
            services = fingerprint.from_banner(raw)
        else:
            alpn = await fingerprint.tls_alpn(guard, ip, port, server_name)
            is_https = alpn is not None
            is_http = not is_https
    elif is_https:
        alpn = await fingerprint.tls_alpn(guard, ip, port, server_name)
    if is_https or is_http:
        http = await discovery.http_probe(guard, ip, port, is_https, hostname, keep_body=True)
        page: str = http.pop("body", "")  # тело главной страницы - только для weblibs и bitrix, в результат не идет
        all_headers: dict[str, str] = http.pop("all_headers", {})
        services += http.pop("services", [])
        signs: list[dict] = http.pop("signs", [])
        cdn: str = http.pop("cdn", "")
        item["service"] = item["service"] or ("https" if is_https else "http")
        if is_https and alpn:
            item["alpn"] = alpn
        web_port = port in HTTPS_PORTS or port in HTTP_PORTS or port == site_port
        if http.get("status") is None and not http.get("error") and (services or not web_port):
            # ответ не HTTP (Redis и т.п.) или молчание: веб-проверки к нему не относятся.
            # Redis 7 на GET с Host: закрывает соединение молча - спрашиваем его на его языке
            if not services and (found := await fingerprint.redis_info(guard, ip, port)):
                services.append(found)
            item["service"] = discovery.SERVICE.get(port, "")
            if services:
                item["banner"] = clean(services[0].get("evidence", ""), 255)
        else:
            item["http"] = http
            item["scheme"] = "https" if is_https else "http"
        if http.get("status") is not None:
            host_header = hostname or (f"[{ip}]" if ":" in ip else ip)
            follow = []
            for path in fingerprint.follow_paths(services, port, http.get("headers") or {}):
                status, headers, body = await fingerprint.http_get(guard, ip, port, path, host_header, is_https,
                                                                   server_name)
                services += fingerprint.from_http(status, headers, body)
                follow.append({"path": path, "status": status,
                               "headers": {k: headers[k] for k in fingerprint.DISCLOSURE_HEADERS if k in headers}})
            if follow:
                item["follow"] = follow
            if fingerprint.needs_error_probes(services):
                # сервер не назвал себя: стоковые страницы ошибок и формат ETag (до трех GET)
                named, more, asked, edge_cdn = await fingerprint.error_probes(guard, ip, port, host_header, is_https,
                                                                              server_name)
                services += named
                signs += more
                cdn = cdn or edge_cdn
                item["error_pages"] = asked
            if signs and fingerprint.needs_error_probes(services) and (
                    hidden := fingerprint.hidden_server(signs, cdn)):
                # признаки подробнее одного ETag из from_http: та запись того же продукта уходит
                services = [s for s in services if not (s["product"] == hidden["product"] and s["how"] == "etag")]
                services.append(hidden)
            if item.get("http") is http:
                await web_probes(guard, ip, port, host_header, is_https, server_name, http)
                try:
                    if libs := await weblibs.find(guard, ip, port, host_header, is_https, server_name, page):
                        item["libs"] = libs
                except Exception as exc:  # разбор библиотек не должен ронять скан
                    log.warning("weblibs %s:%s: %s", ip, port, exc)
                # 1С-Битрикс - по тому же ответу, без запросов; проверки - отдельным этапом run()
                if found_bx := bitrix.detect(all_headers, http.get("cookies") or [], page, host_header):
                    item["bitrix"] = found_bx
                # 1С:Предприятие - имена баз из ссылок и редиректа главной (без запросов); поиск - этапом onec
                if found_1c := onec.hints(all_headers, page, host_header):
                    item["onec"] = found_1c
                # пограничные устройства и почта - по тому же ответу и сертификату; пробы - этапом edge
                if found_edge := edge.detect(all_headers, http.get("cookies") or [], page, http.get("title", ""),
                                             http.get("tls")):
                    item["edge"] = found_edge
                # S3-совместимое хранилище на порту - по тому же ответу; бакеты из ссылок сайта - этапом web storage
                if found_s3 := storage.detect(http.get("status"), all_headers, page):
                    item["storage"] = found_s3
                # признаки Java/Spring - повод спросить /actuator на этапе apidocs (без запросов)
                if found_api := apidocs.hints(all_headers, http.get("cookies") or [], page, services):
                    item["apidocs"] = found_api
        if cdn:
            item["cdn"] = cdn
    if (port not in winver.RDP_PORTS and not services and "banner" not in item and alpn is None
            and (item.get("http") or {}).get("status") is None):
        # молчащий порт, служба не узнана: может быть RDP на нестандартном порту (рукопожатие без входа)
        if (rdp := await winver.probe(guard, ip, port)) is not None:
            item["rdp"] = rdp
            if rdp.get("protocol"):
                item["service"] = "rdp"
                item.pop("http", None)
                item.pop("scheme", None)
    products = {s["product"] for s in services}
    if "redis" in products and not any(s["product"] == "redis" and s["version"] for s in services):
        if found := await fingerprint.redis_info(guard, ip, port):
            services.append(found)
    if port == 11211 or "memcached" in products:
        if found := await fingerprint.memcached_version(guard, ip, port):
            services.append(found)
    if "zeromq" in products and port in (4505, 4506):
        services.append(fingerprint.svc("salt", "", f"ZeroMQ on the Salt master port {port}", "banner", "medium"))
    services = fingerprint._dedup(services)
    if services:
        main = fingerprint.primary(services)
        item["svc"] = main
        item["service"] = item["service"] or main["product"]
        if others := [s for s in services if s is not main][:3]:
            item["services"] = others
    product = (item.get("svc") or {}).get("product", "")
    return item, await checks.service_checks(guard, ip, port, product)


async def inspect_safe(guard: Guard, ip: str, port: int, hostname: str | None, site_port: int | None,
                       site_scheme: str | None) -> tuple[dict, list[dict]]:
    """inspect_port, сбой которого остается в записи порта: кривой ответ одного порта (RecursionError в JSON,
    неожиданный формат) не роняет скан остальных портов и адресов. Отказ Guard - не сбой порта, он выше."""
    try:
        return await inspect_port(guard, ip, port, hostname, site_port, site_scheme)
    except Refused:
        raise
    except Exception as exc:  # noqa: BLE001
        log.warning("inspect %s:%s: %s: %s", ip, port, type(exc).__name__, exc)
        return {"port": port, "service": discovery.SERVICE.get(port, ""),
                "error": clean(f"inspect failed: {type(exc).__name__}", 120)}, []


def port_unchecked(item: dict, ip: str, hostname: str | None) -> list[str]:
    """Места порта, которые скан не проверил, хотя источник в coverage (result["unchecked"]):
    - разбор порта упал (inspect_safe) - все места порта;
    - веб-порт без ответа HTTP (сбой соединения, обрыв, молчание) или с неразобранным сертификатом -
      место веб-проверок: HSTS, заголовки и сертификат не проверены, это не «исправлено». Цель может
      вызвать такое сама, и без этого ее находки закрывались бы и открывались снова."""
    port = item["port"]

    def web(scheme: str) -> str:
        return f"{scheme}://{hostname}:{port}" if hostname else _url(scheme, ip, port)

    if item.get("error"):
        return [_url("x", ip, port).split("://", 1)[1], web("http"), web("https")]
    http = item.get("http")
    if not isinstance(http, dict):
        return []
    is_https = item.get("scheme") == "https"
    if http.get("error") or http.get("status") is None:
        return [web("https" if is_https else "http")]
    if is_https and (http.get("tls") or {}).get("parse_error"):
        return [web("https")]
    return []


MAX_UNCHECKED = 2000  # мест в unchecked и записей в unchecked_by (столько принимает бэкенд)
MAX_UNCHECKED_RULES = 3000  # правил во всех записях unchecked_by: дальше записи без правил (все правила источника)


def scoped_unchecked(result: dict, every: list[str], by_source: list[dict]) -> None:
    """unchecked_by (all и sources) и unchecked (все места одним списком, для бэкенда 1.1.0 и раньше). Сверх
    предела правил записи с самым длинным списком теряют правила: держится весь источник на месте - лишний раз
    не закрыть надежнее, чем закрыть ложно."""
    every = list(dict.fromkeys(every))[:MAX_UNCHECKED]
    entries: dict[tuple[str, str], dict] = {}
    for e in by_source:
        key = (e["source"], e["place"])
        have = entries.get(key)
        if have is None:
            entries[key] = dict(e)
        elif "rules" in have:
            if "rules" in e:
                have["rules"] = sorted({*have["rules"], *e["rules"]})
            else:
                have.pop("rules")  # место целиком сильнее отдельных правил
    rows = list(entries.values())[:MAX_UNCHECKED]
    total = sum(len(r.get("rules", ())) for r in rows)
    for r in sorted(rows, key=lambda r: -len(r.get("rules", ()))):
        if total <= MAX_UNCHECKED_RULES:
            break
        total -= len(r.pop("rules", ()))
    if every or rows:
        result["unchecked_by"] = {"all": every, "sources": rows}
        result["unchecked"] = list(dict.fromkeys([*every, *(r["place"] for r in rows)]))[:MAX_UNCHECKED]


def stage_of(message: str) -> str:
    """Этап по сообщению прогресса: «ports 3/10» - ports, «testssl 192.0.2.1:443» - testssl,
    «nuclei http», «web crawl», «dns axfr» - как есть (первые два слова)."""
    words = message.split()
    if not words:
        return ""
    return " ".join(words[:2]) if words[0] in ("nuclei", "dns", "web", "active") else words[0]


def timed(report: Report, timings: dict[str, float],
          clock: Callable[[], float] = time.monotonic) -> tuple[Report, Callable[[], None]]:
    """Время этапов скана в секундах (result["timings"]): по нему видно, какой этап тормозит на реальных
    объектах. Возвращает обертку над report и функцию, закрывающую последний этап."""
    state: dict = {"stage": "", "t": clock()}

    def close(stage: str = "") -> None:
        now = clock()
        if state["stage"] and state["stage"] != "done":
            timings[state["stage"]] = timings.get(state["stage"], 0.0) + now - state["t"]
        state["stage"], state["t"] = stage, now

    async def wrapped(progress: int, message: str) -> None:
        stage = stage_of(message)
        if stage != state["stage"]:
            close(stage)
        await report(progress, message)

    return wrapped, close


async def run(spec: dict, guard: Guard, report: Report, *, deadline: float | None = None) -> dict:
    """Внешний скан. deadline - срок задачи по часам цикла событий (loop.time()): этапы ограничены его остатком,
    а за FINISH_RESERVE секунд до срока идущий этап останавливается и сдается частичный итог (result["partial"]):
    находки, coverage пройденных этапов, причина в errors. Без срока - до конца."""
    result: dict = {"profile": spec["profile"], "dns": {}, "ptr": {}, "subdomains": [], "hosts": [], "tls": {},
                    "findings": [], "coverage": [], "errors": [], "tools": _versions()}
    stage = {"message": "start"}

    async def tracked(progress: int, message: str) -> None:
        stage["message"] = message
        await report(progress, message)

    body = asyncio.create_task(_scan(spec, guard, tracked, result, deadline))
    try:
        if deadline is None:
            return await body
        loop = asyncio.get_running_loop()
        await asyncio.wait({body}, timeout=max(0.0, deadline - FINISH_RESERVE - loop.time()))
        if not body.done():
            # процессы этапа останавливаются (tools.run: SIGTERM, затем SIGKILL), finally скана дописывает
            # unchecked и timings и убирает каталог задачи
            body.cancel()
            await asyncio.wait({body})
    except asyncio.CancelledError:
        body.cancel()
        await asyncio.wait({body})
        raise
    if not body.cancelled():
        return body.result()  # успел сам или упал сам (TargetError, отмена пользователем) - как есть
    result["partial"] = True
    result["errors"].append(f"time limit: the scan was stopped at «{clean(stage['message'], 60)}» to hand in "
                            "a partial result; the stopped and later stages are not in coverage")
    result["summary"] = {
        "hosts_up": sum(1 for h in result["hosts"] if h["open_ports"]),
        "open_ports": sum(len(h["open_ports"]) for h in result["hosts"]),
    }
    fit(result)
    return result


async def _scan(spec: dict, guard: Guard, report: Report, result: dict, deadline: float | None) -> dict:
    asset = spec["asset"]
    kind = asset["kind"]
    host = asset.get("host")
    hostname = host if host and not _is_ip(host) else None
    loop = asyncio.get_running_loop()

    def limit(seconds: float) -> float:
        """Предел этапа: свой, но не больше остатка срока задачи без запаса на сдачу итога."""
        if deadline is None:
            return seconds
        return max(1.0, min(seconds, deadline - FINISH_RESERVE - loop.time()))

    timings: dict[str, float] = {}
    report, close_stage = timed(report, timings)
    findings: list[dict] = result["findings"]
    coverage: list[str] = result["coverage"]
    unchecked: list[str] = []  # не проверено ни одним источником
    unchecked_src: list[dict] = []  # не проверено одним источником (а с rules - его отдельными правилами)

    def hold(source: str, places: list[str], rules: dict[str, list[str]] | None = None) -> None:
        unchecked_src.extend({"source": source, "place": p} for p in places)
        unchecked_src.extend({"source": source, "place": p, "rules": r} for p, r in (rules or {}).items())

    workdir = Path(tempfile.mkdtemp(prefix=f"kaskan-{spec['id']}-"))
    wb_task: asyncio.Task | None = None  # запрос к веб-архиву идет фоном, пока сканируются порты
    try:
        # ------------------------------------------------ DNS и почта
        await report(3, "dns")
        if hostname:
            result["dns"] = await discovery.dns_records(hostname)
            dns_ok = True
            zone = ""
            has_address = bool(result["dns"].get("A") or result["dns"].get("AAAA"))
            if has_address:
                zone = await discovery.zone_of(hostname)
                caa = await discovery.caa_present(hostname)
                dnssec = await discovery.dnssec_signed(zone)
                findings += checks.dns_checks(hostname, result["dns"], caa, zone, dnssec)
                # DNS не ответил: прежние находки CAA и DNSSEC не закрываем по пустому ответу
                dns_ok = caa is not None and dnssec is not None
            # почта домена: SPF, DMARC (источник dns - прежние правила), глубже SPF и DMARC, DKIM, MTA-STS, TLS-RPT
            # (mail, mta_sts). Политику MTA-STS по HTTPS - только не в пассивном профиле
            await report(4, "dns mail")
            try:
                async with asyncio.timeout(mail.BUDGET + 30):
                    got = await mail.scan(hostname, has_address, fetch=spec["profile"] in ("standard", "deep"),
                                          guard=guard)
            except TimeoutError:
                got = mail.Result(base_ok=False, mail_ok=False, policy_ok=False)
                result["errors"].append("dns mail: time limit")
            findings += got.findings
            result["mail"] = got.info
            if got.mail_ok:
                coverage.append("mail")
            if got.policy_ok:
                coverage.append("mta_sts")
            if dns_ok and got.base_ok:
                coverage.append("dns")
            subs: list[str] | None = []
            ct_rows: list[dict] | None = None
            if kind in ("site", "cluster"):
                ct_rows = await ct.fetch(hostname)
                subs = ct.names(ct_rows, hostname) if ct_rows is not None else None
                result["subdomains"] = subs or []
            # сертификаты из CT (тот же ответ crt.sh): УЦ против CAA имен, только запросы к резолверу
            if ct_rows is not None:
                await report(5, "dns ct")
                try:
                    async with asyncio.timeout(ct.BUDGET + 30):
                        got_ct = await ct.check(hostname, ct_rows)
                except TimeoutError:
                    got_ct = ct.Result(ok=False)
                    result["errors"].append("dns ct: time limit")
                findings += got_ct.findings
                result["ct"] = got_ct.info
                if got_ct.ok:
                    coverage.append(ct.SOURCE)
            # захват поддоменов по висящему CNAME: только запросы к резолверу, к поддоменам не подключаемся.
            # crt.sh не ответил - имена неполные, прошлые находки не закрываем
            await report(5, "dns takeover")
            found, ok = await dnsx.takeover_checks([hostname, *result["subdomains"]])
            findings += found
            if ok and subs is not None:
                coverage.append("takeover")
            # висящие MX и NS - запросы к резолверу; NS, которые не отвечают за зону, - SOA напрямую к NS
            # (как AXFR, только стандартный и глубокий профиль)
            zone = zone or await discovery.zone_of(hostname)
            direct = spec["profile"] in ("standard", "deep")
            await report(6, "dns dangling")
            try:
                async with asyncio.timeout(dangling.BUDGET + 30):
                    got_dg = await dangling.scan(hostname, zone, direct=direct)
            except TimeoutError:
                got_dg = dangling.Result(ok=False)
                result["errors"].append("dns dangling: time limit")
            findings += got_dg.findings
            result["dangling"] = got_dg.info
            if got_dg.ok:
                coverage.append(dangling.SOURCE)
            if got_dg.lame_ok:
                coverage.append(dangling.LAME_SOURCE)
            # передача зоны (AXFR) - прямой запрос к NS зоны, как dig axfr: только стандартный и глубокий профиль
            if direct:
                await report(6, "dns axfr")
                found, ok = await dnsx.axfr_checks(zone)
                findings += found
                if ok:
                    coverage.append("dns_axfr")
        elif host:
            result["ptr"][host] = await discovery.ptr(host)
        if spec["profile"] not in ("standard", "deep"):
            return result
        deep = spec["profile"] == "deep"
        # активные проверки включает бэкенд (разрешение объекта); для сетей их не делаем
        active = bool(spec.get("active")) and kind in ("site", "host")
        max_tls = DEEP_TLS_ENDPOINTS if deep else MAX_TLS_ENDPOINTS
        max_http = DEEP_HTTP_ENDPOINTS if deep else MAX_HTTP_ENDPOINTS
        if hostname and kind != "network":
            # к web.archive.org, не к цели: в запросе только имя хоста; ответ нужен на этапе web wayback
            # (или Common Crawl, если архив не ответил); свежий список из кэша бэкенда - без запроса
            wb_task = asyncio.create_task(wayback.fetch(hostname, wayback.DEEP_MAX_ROWS if deep else wayback.MAX_ROWS,
                                                        job_id=spec["id"]))

        # ------------------------------------------------ порты
        ips: list[str] = spec["targets"]["ips"][:256]
        # адрес без маршрута (AAAA при выключенном в сети сканера IPv6) показался бы «все закрыто»: не сканируем,
        # его прошлые находки не закрываем
        if no_route := [ip for ip in ips if not routable(ip)]:
            ips = [ip for ip in ips if ip not in no_route]
            result["skipped_ips"] = no_route[:64]
            result["errors"].append(f"no route from the scanner to {len(no_route)} address(es) "
                                    f"(IPv6 is off in the scanner network?): {', '.join(no_route[:4])}")
            for ip in no_route:
                unchecked += ip_prefixes(ip)
            if not ips:
                raise TargetError(f"no route from the scanner to the target addresses: {', '.join(no_route[:4])}")
        if asset.get("web_only"):
            result["web_only"] = True
        ports = port_list(asset, deep)
        if deep and kind == "host" and len(ips) > DEEP_FULL_IPS:
            # все 65535 портов - только на первых адресах, остальным стандартный список
            short = port_list(asset, False)
            plan = [(ip, ports if n < DEEP_FULL_IPS else short) for n, ip in enumerate(ips)]
        else:
            plan = [(ip, ports) for ip in ips]
        await report(8, "ports")
        ports_budget = limit(DEEP_PORTS_BUDGET if deep else PORTS_BUDGET)
        open_by_ip, done_by_ip, complete = await sweep(
            guard, plan, report, concurrency=DEEP_CONCURRENCY if deep else CONCURRENCY,
            connect_s=DEEP_CONNECT_TIMEOUT if deep else CONNECT_TIMEOUT, budget=ports_budget)
        # какие порты проверялись на всех адресах: панель сравнивает сканы только по общим портам
        common = set.intersection(*done_by_ip.values()) if done_by_ip else set()
        result["scanned_ports"] = compact_ports(common)
        if any(done != common for done in done_by_ip.values()):
            # адреса проверены по-разному (глубокий скан: все порты только на первых адресах, срок скана портов):
            # по ним бэкенд не закрывает находки на портах, которых этот скан на адресе не проверял (port_scope)
            by_ip = {ip: compact_ports(done) for ip, done in done_by_ip.items()}
            if len(json.dumps(by_ip)) <= SCANNED_BY_IP_BUDGET:  # больше - бэкенд держит по общим портам, это надежнее
                result["scanned_by_ip"] = by_ip
        if complete:
            coverage.append("ports")
        else:
            result["errors"].append(f"ports: time limit {int(ports_budget) // 60} min, "
                                    f"checked {len(common)} ports on every address")

        # ------------------------------------------------ службы, HTTP, сертификаты
        await report(32, "services")
        http_targets: list[str] = []
        tls_targets: list[tuple[str, int]] = []
        ssh_targets: list[tuple[str, int]] = []
        other_targets: list[str] = []
        web_bases: list[tuple[str, int, bool]] = []  # (ip, port, https) для активных проверок
        web_items: dict[tuple[str, int, bool], dict] = {}  # записи веб-портов (подсказки 1С:Предприятия)
        bitrix_ports: list[tuple[str, int, bool, dict]] = []  # веб-порты, где найден 1С-Битрикс (и их записи)
        site_scheme, site_port = asset.get("scheme"), asset.get("port")
        max_fp = DEEP_MAX_FP_PORTS if deep else MAX_FP_PORTS
        sem = asyncio.Semaphore(FP_CONCURRENCY)
        known = set(HOST_PORTS) | INFRA_PORTS | WEB_PORTS | set(asset.get("listen_ports") or [])

        async def one(ip: str, port: int, full: bool) -> tuple[dict, list[dict]]:
            async with sem:
                if not full:
                    return {"port": port, "service": discovery.SERVICE.get(port, "")}, []
                return await inspect_safe(guard, ip, port, hostname, site_port, site_scheme)

        for ip in ips:
            open_ports = sorted(open_by_ip[ip])
            if not open_ports and kind == "network":
                continue
            entry: dict = {"ip": ip, "open_ports": []}
            if answers_all(len(open_ports), len(done_by_ip[ip])):
                # SYN-прокси или ловушка: «открытые» порты ничего не говорят о службах. Не разбираем их и не даем
                # находок (открытые порты, управляющие службы); прошлые находки адреса не закрываются
                entry["answers_all"] = len(open_ports)
                result["errors"].append(f"{ip}: {len(open_ports)} of {len(done_by_ip[ip])} ports accept connections "
                                        "(SYN proxy or tarpit), the ports are not inspected")
                unchecked += ip_prefixes(ip) + ([f"http://{hostname}:", f"https://{hostname}:"] if hostname else [])
                result["hosts"].append(entry)
                continue
            findings += checks.exposure_checks(ip, open_ports)
            # разбираются сначала известные порты, потом остальные по возрастанию
            order = sorted(open_ports, key=lambda p: (p not in known, p))
            full = set(order[:max_fp])
            # порты сверх max_fp не разобраны: их прошлые находки не закрываются
            for port in order[max_fp:]:
                unchecked += port_places(ip, port, hostname)
            https_open = any(p in HTTPS_PORTS or (p == site_port and site_scheme == "https") for p in open_ports)
            done = await asyncio.gather(*(one(ip, port, port in full) for port in open_ports))
            for item, extra in done:
                port = item["port"]
                findings += extra
                loc = f"{_url('x', ip, port).split('://', 1)[1]}"
                http = item.get("http")
                unchecked += port_unchecked(item, ip, hostname)
                if isinstance(http, dict):
                    is_https = item.get("scheme") == "https"
                    scheme = "https" if is_https else "http"
                    web_loc = f"{scheme}://{hostname}:{port}" if hostname else _url(scheme, ip, port)
                    findings += checks.http_checks(web_loc, http, tls=is_https)
                    for follow in item.get("follow") or []:
                        findings += checks.version_disclosure(web_loc, follow.get("headers") or {})
                    if not is_https and port == 80:
                        findings += checks.plain_http_check(web_loc, http, https_open)
                    if is_https and http.get("tls"):
                        findings += checks.cert_checks(web_loc, http["tls"], bool(hostname))
                        findings += checks.tls_checks(web_loc, http["tls"])
                        tls_targets.append((ip, port))
                    if not http.get("error") and http.get("status") is not None:
                        http_targets.append(_url(scheme, ip, port))
                        web_bases.append((ip, port, is_https))
                        web_items[(ip, port, is_https)] = item
                        if item.get("bitrix"):
                            bitrix_ports.append((ip, port, is_https, item))
                    elif not http.get("error"):
                        other_targets.append(loc)
                else:
                    if str(item.get("banner", "")).startswith("SSH-"):
                        ssh_targets.append((ip, port))
                    other_targets.append(loc)
                findings += checks.mgmt_checks(ip, port, item.get("svc"))
                entry["open_ports"].append(item)
            # порты кластера 1С - по раскладке открытых портов, без обмена с кластером (не у SYN-прокси)
            if not entry.get("answers_all"):
                findings += onec.cluster_findings(ip, entry["open_ports"],
                                                  ip_class(ipaddress.ip_address(ip)) == "public")
            result["hosts"].append(entry)
        if all(e.get("answers_all") is None for e in result["hosts"]):
            coverage.append("service")
        # места с ошибкой HTTP на порту - в unchecked (выше): их прошлые находки http и tls_cert остаются
        coverage += ["http", "tls_cert"]
        # security.txt (RFC 9116): один GET на сайт - на HTTPS-порт, если он есть, иначе на HTTP
        if kind == "site" and hostname and web_bases:
            ip, port, https = min(web_bases, key=lambda b: (not b[2], b[1] != site_port, b[1] not in (80, 443)))
            scheme = "https" if https else "http"
            status, headers, body = await fingerprint.http_get(guard, ip, port, checks.SECURITY_TXT, hostname, https,
                                                               hostname)
            found = checks.security_txt_check(f"{scheme}://{hostname}:{port}", status, headers, body)
            if found is not None:
                findings += found
                coverage.append("security_txt")

        # ------------------------------------------------ 1С-Битрикс: только на портах, где он найден
        await report(36, "bitrix")
        checked = set(web_bases[:max_http])
        bx_targets = [b for b in bitrix_ports if b[:3] in checked]
        bx_sem = asyncio.Semaphore(CRAWL_CONCURRENCY)

        async def bx_scan(ip: str, port: int, https: bool) -> bitrix.Result | None:
            scheme = "https" if https else "http"
            web_loc = f"{scheme}://{hostname}:{port}" if hostname else _url(scheme, ip, port)
            async with bx_sem:
                try:
                    return await bitrix.scan(guard, ip, port, hostname or (f"[{ip}]" if ":" in ip else ip), https,
                                             hostname if hostname and not _is_ip(hostname) else None, web_loc)
                except Exception as exc:  # проверки Битрикса не должны ронять скан
                    log.warning("bitrix %s:%s: %s", ip, port, exc)
                    return None

        bx_done = await asyncio.gather(*(bx_scan(ip, port, https) for ip, port, https, _item in bx_targets))
        # неполный проход (таймаут, сбой, порты сверх max_http) не закрывает прошлые находки; главная с ошибкой 5xx -
        # Битрикс на порту не определить, и его прошлые находки тоже не закрываются
        bx_ok = len(web_bases) <= max_http
        for h in result["hosts"]:
            for item in h["open_ports"]:
                status = (item.get("http") or {}).get("status")
                if (h["ip"], item["port"], item.get("scheme") == "https") in checked and status and status >= 500:
                    bx_ok = False
        bx_requests = 0
        for (_ip, _port, _https, item), res in zip(bx_targets, bx_done, strict=True):
            if res is None:
                bx_ok = False
                continue
            findings += bitrix.findings(res)
            bx_ok = bx_ok and res.complete
            bx_requests += res.requests
            item["bitrix"]["checked"] = res.complete
        result["bitrix"] = {"ports": len(bx_targets), "requests": bx_requests, "complete": bx_ok}
        if bx_ok:
            coverage.append(bitrix.SOURCE)

        # ------------------------------------------------ 1С:Предприятие: на каждом проверенном веб-порту
        await report(37, "onec")
        oc_targets = list(web_bases[:max_http])

        async def oc_scan(ip: str, port: int, https: bool) -> onec.Result | None:
            scheme = "https" if https else "http"
            web_loc = f"{scheme}://{hostname}:{port}" if hostname else _url(scheme, ip, port)
            async with bx_sem:
                try:
                    return await onec.scan(guard, ip, port, hostname or (f"[{ip}]" if ":" in ip else ip), https,
                                           hostname if hostname and not _is_ip(hostname) else None, web_loc,
                                           web_items[(ip, port, https)].get("onec"))
                except Exception as exc:  # проверки 1С не должны ронять скан
                    log.warning("onec %s:%s: %s", ip, port, exc)
                    return None

        oc_done = await asyncio.gather(*(oc_scan(ip, port, https) for ip, port, https in oc_targets))
        # как у Битрикса: порты сверх max_http, главная с 5xx, таймаут, 5xx или сбой на пути проверки - покрытие
        # неполное; порты кластера ищет скан портов, поэтому и он должен пройти целиком
        oc_ok = len(web_bases) <= max_http and complete
        for h in result["hosts"]:
            for item in h["open_ports"]:
                status = (item.get("http") or {}).get("status")
                if (h["ip"], item["port"], item.get("scheme") == "https") in checked and status and status >= 500:
                    oc_ok = False
        oc_requests = 0
        for key, res in zip(oc_targets, oc_done, strict=True):
            item = web_items[key]
            item.pop("onec", None)
            if res is None:
                oc_ok = False
                continue
            findings += onec.findings(res)
            oc_ok = oc_ok and res.complete
            oc_requests += res.requests
            if res.bases:
                item["onec"] = {"bases": res.bases, "checked": res.complete}
        for item in web_items.values():
            if "bases" not in (item.get("onec") or {}):
                item.pop("onec", None)  # подсказки главной в результат не идут
        result["onec"] = {"ports": len(oc_targets), "requests": oc_requests, "complete": oc_ok}
        if oc_ok:
            coverage.append(onec.SOURCE)

        # ------------------------------------------------ пограничные устройства и почта: признаки главной есть на
        # каждом веб-порту, пробы - только там, где продукт заподозрен
        await report(38, "edge")
        ed_targets = [b for b in web_bases[:max_http] if web_items[b].get("edge")]

        async def ed_scan(ip: str, port: int, https: bool) -> edge.Result | None:
            scheme = "https" if https else "http"
            web_loc = f"{scheme}://{hostname}:{port}" if hostname else _url(scheme, ip, port)
            async with bx_sem:
                try:
                    return await edge.scan(guard, ip, port, hostname or (f"[{ip}]" if ":" in ip else ip), https,
                                           hostname if hostname and not _is_ip(hostname) else None, web_loc,
                                           web_items[(ip, port, https)].get("edge"))
                except Exception as exc:  # проверки устройств не должны ронять скан
                    log.warning("edge %s:%s: %s", ip, port, exc)
                    return None

        ed_done = await asyncio.gather(*(ed_scan(ip, port, https) for ip, port, https in ed_targets))
        # порты сверх max_http и сбой пробы - покрытие неполное; Winbox ищет скан портов, он тоже должен пройти
        ed_ok = len(web_bases) <= max_http and complete
        edge_tech: dict[tuple[str, int], list[dict]] = {}
        ed_requests = 0
        for key, res in zip(ed_targets, ed_done, strict=True):
            item = web_items[key]
            if res is None:
                ed_ok = False
                continue
            findings += edge.findings(res)
            ed_ok = ed_ok and res.complete
            ed_requests += res.requests
            if found := edge.inventory(res):
                item["edge"] = found
            if rows := edge.tech(res):
                edge_tech[(key[0], key[1])] = rows
        for item in web_items.values():
            if not isinstance(item.get("edge"), list):
                item.pop("edge", None)  # подсказки главной в результат не идут
        for h in result["hosts"]:
            if not h.get("answers_all"):
                findings += edge.winbox_findings(h["ip"], h["open_ports"],
                                                 ip_class(ipaddress.ip_address(h["ip"])) == "public")
            # Windows вне поддержки: версия по RDP (inspect_port) или по IIS; RDP не ответил вовремя - покрытие неполное
            findings += winver.findings(h["ip"], h["open_ports"], hostname)
            ed_ok = ed_ok and winver.complete(h["open_ports"])
        result["edge"] = {"ports": len(ed_targets), "requests": ed_requests, "complete": ed_ok}
        if ed_ok:
            coverage.append(edge.SOURCE)

        # ------------------------------------------------ ssh-audit
        await report(40, "ssh-audit")
        ok = True
        for ip, port in ssh_targets[:MAX_SSH_AUDIT]:
            guard.check(ip)
            try:
                found, _banner = await tools.ssh_audit(ip, port, workdir, limit(90))
                findings += found
            except (tools.ToolError, TimeoutError) as exc:
                ok = False
                _tool_failed(result, spec, "ssh-audit", f"ssh-audit {ip}:{port}", exc)
        # порты SSH сверх предела ssh-audit не проверял: их прошлые находки ssh не закрываются
        for ip, port in ssh_targets[MAX_SSH_AUDIT:]:
            unchecked.append(f"{f'[{ip}]' if ':' in ip else ip}:{port}")
        if ok:
            coverage.append("ssh")

        # ------------------------------------------------ testssl.sh
        ok = True
        for n, (ip, port) in enumerate(tls_targets[:max_tls]):
            await report(45 + n * 5, f"testssl {ip}:{port}")
            guard.check(ip)
            try:
                found, grade = await tools.testssl(ip, port, hostname, workdir, limit(420))
                findings += found
                result["tls"][f"{ip}:{port}"] = {"grade": grade}
            except (tools.ToolError, TimeoutError) as exc:
                ok = False
                _tool_failed(result, spec, "testssl", f"testssl {ip}:{port}", exc)
        if ok and len(tls_targets) <= max_tls:
            coverage.append("testssl")

        # ------------------------------------------------ Nuclei: сначала панели и технологии (по ним отбор
        # шаблонов основного прогона), затем основной прогон http
        for url in http_targets:
            guard.check(url.split("://", 1)[1].rsplit(":", 1)[0].strip("[]"))
        await report(66, "nuclei panels")
        tech: dict[tuple[str, int], list[dict]] = {}
        signs = port_signs(result)
        tech_ok = len(http_targets) <= max_http
        detect_ok = True  # проходы panels и tech отработали: по ним можно отбирать шаблоны
        undetected: set[str] = set()  # цели, где упал шаблон panels или tech: на них полный набор шаблонов http
        try:
            # панели управления, видные из интернета (шаблоны уровня info; уровни low и выше - в прогоне http)
            partial: list[str] = []
            failed_p: dict[str, list[str]] = {}
            findings += await tools.nuclei_panels(http_targets[:max_http], workdir, hostname,
                                                  limit(1800 if deep else 600), tech, signs, incomplete=partial,
                                                  failed=failed_p)
            drop_bitrix_panel_dups(findings)
            edge.drop_panel_dups(findings, hostname)
            # адрес снят с прогона (-mhe), ошибок много или упали отдельные шаблоны: находки упавших не закрываются,
            # признаки и технологии по цели неполные
            hold("nuclei_panels", partial, failed_p)
            if partial or failed_p:
                tech_ok = False
                undetected |= {*partial, *failed_p}
            if partial:
                result["errors"].append(f"nuclei panels: {len(partial)} target(s) checked partly (network errors)")
            if failed_p:
                result["errors"].append(f"nuclei panels: {sum(len(r) for r in failed_p.values())} template(s) failed "
                                        f"on {len(failed_p)} target(s) (network errors), their findings are kept")
            if len(http_targets) <= max_http:
                coverage.append("nuclei_panels")
        except (tools.ToolError, TimeoutError) as exc:
            tech_ok = detect_ok = False
            _tool_failed(result, spec, "nuclei", "nuclei panels", exc)
        await report(70, "nuclei tech")
        try:
            # технологии с версиями (CMS, фреймворки, плагины WordPress): CVE по ним ищет панель
            partial = []
            for where, items in (await tools.nuclei_tech(http_targets[:max_http], workdir, hostname,
                                                         limit(1800 if deep else 900), signs,
                                                         incomplete=partial)).items():
                tech.setdefault(where, []).extend(items)
            if partial:
                tech_ok = False
                undetected |= set(partial)
                result["errors"].append(f"nuclei tech: {len(partial)} target(s) checked partly (network errors)")
        except (tools.ToolError, TimeoutError) as exc:
            tech_ok = detect_ok = False
            _tool_failed(result, spec, "nuclei", "nuclei tech", exc)
        # продукты этапа edge - в те же технологии порта; версии, которые шаблоны nuclei извлекают ошибочно, убираются
        edge.fix_nuclei_tech(tech)
        for where, items in edge_tech.items():
            tech.setdefault(where, []).extend(items)
        attach_tech(result, tech)
        # неполный проход: панель не закрывает прошлые находки по технологиям (match/services.py)
        result["tech"] = {"targets": min(len(http_targets), max_http), "complete": tech_ok and ed_ok}
        if tech_ok:
            coverage.append("nuclei_tech")
        await report(72, "nuclei http")
        # отбор шаблонов: семейства продуктов, которых на цели не видно, не запускаются (tools.NUCLEI_FAMILIES).
        # Глубокий профиль и неполное определение (упал проход panels или tech) - полный набор
        select = not deep and detect_ok
        plan, probes = await nuclei_plan(guard, http_targets[:max_http], hostname, signs, select, undetected)
        runs: list[dict] = []
        result["nuclei_http"] = {"selection": select, "probes": probes, "runs": runs,
                                 "reason": "" if select else ("deep" if deep else "detection incomplete")}
        if select and undetected:
            result["nuclei_http"]["full"] = len(undetected)
        try:
            partial = []
            failed_h: dict[str, list[str]] = {}
            await tools.nuclei_http(plan, workdir, hostname, limit(7200 if deep else 2400), findings, runs, partial,
                                    failed_h)
            hold("nuclei", partial, failed_h)
            result["nuclei_http"]["failed_templates"] = sum(len(r) for r in failed_h.values())
            if partial:
                result["errors"].append(f"nuclei http: {len(partial)} target(s) checked partly (network errors)")
            if failed_h:
                result["errors"].append(f"nuclei http: {result['nuclei_http']['failed_templates']} template(s) "
                                        f"failed on {len(failed_h)} target(s) (network errors), "
                                        "their findings are kept")
            if len(http_targets) <= max_http:
                coverage.append("nuclei")
        except (tools.ToolError, TimeoutError) as exc:
            _tool_failed(result, spec, "nuclei", "nuclei http", exc)
        # ------------------------------------------------ обход сайта: секреты в коде, source maps
        await report(91, "web crawl")
        n_active = DEEP_ACTIVE_BASES if deep else ACTIVE_BASES
        crawl_sem = asyncio.Semaphore(CRAWL_CONCURRENCY)
        # ссылки на облачные хранилища - из тех же страниц и JS-файлов (storage.py), без своих запросов к сайту
        refs = storage.Refs(own_hosts={h.lower() for h in [hostname, *ips] if h},
                            own_ports={b[1] for b, it in web_items.items() if b in web_bases[:max_http]
                                       and (it.get("storage") or {}).get("product") not in (None, "Amazon S3")})
        api_links: dict[tuple[str, int, bool], list[str]] = {}  # пути документации и GraphQL со страниц обхода
        api_pages: dict[tuple[str, int, bool], dict[str, str]] = {}  # страницы обхода, которые сами - UI документации
        crawled: dict[tuple[str, int, bool], set[str]] = {}  # страницы обхода: на них сайт ссылается сейчас (wayback)
        # пути API из JS-файлов, которые скачал поиск секретов (jsapi.py), - без своих запросов к сайту
        js_api: dict[tuple[str, int, bool], jsapi.Paths] = {}

        async def walk(n: int, ip: str, port: int, https: bool) -> tuple | None:
            wide = active and n < n_active  # адреса этого порта пойдут в DAST: обход шире
            scheme = "https" if https else "http"
            web_loc = f"{scheme}://{hostname}:{port}" if hostname else _url(scheme, ip, port)
            host_header = hostname or (f"[{ip}]" if ":" in ip else ip)
            server_name = hostname if hostname and not _is_ip(hostname) else None
            bodies: dict[str, str] = {}
            api_js = js_api[(ip, port, https)] = jsapi.Paths.of(
                host_header, ip, port, https, jsapi.DEEP_MAX_JS_FILES if deep else jsapi.MAX_JS_FILES)

            def on_js(body: str, where: str) -> None:
                refs.add(body, where)
                api_js.add(body, where)

            async with crawl_sem:
                try:
                    urls, stats = await crawl.crawl(
                        guard, ip, port, hostname, https,
                        max_pages=(DEEP_CRAWL_PAGES if deep else CRAWL_PAGES) if wide else
                        (DEEP_WEB_PAGES if deep else WEB_PAGES),
                        budget_s=(DEEP_CRAWL_BUDGET if deep else CRAWL_BUDGET) if wide else
                        (DEEP_WEB_BUDGET if deep else WEB_BUDGET),
                        bodies=bodies)
                    for path, body in bodies.items():
                        refs.add(body, web_loc + path.split("?", 1)[0])
                    crawled[(ip, port, https)] = set(bodies)
                    api_links[(ip, port, https)] = apidocs.links(
                        bodies, host_header, ip, port, https,
                        limit=apidocs.DEEP_MAX_LINKS if deep else apidocs.MAX_LINKS)
                    api_pages[(ip, port, https)] = apidocs.ui_pages(bodies)
                    leaks = await webleaks.scan(
                        guard, ip, port, host_header, https, server_name, web_loc, bodies, stats["scripts"],
                        max_js=webleaks.DEEP_MAX_JS_FILES if deep else webleaks.MAX_JS_FILES,
                        budget_s=DEEP_LEAKS_BUDGET if deep else webleaks.BUDGET, on_js=on_js)
                except Exception as exc:  # обход не должен ронять скан
                    log.warning("crawl %s:%s: %s", ip, port, exc)
                    return None
            return ip, port, https, urls, stats, web_loc, leaks

        walked = await asyncio.gather(*(walk(n, ip, port, https)
                                        for n, (ip, port, https) in enumerate(web_bases[:max_http])))
        web_ok = len(web_bases) <= max_http
        web_stats = {"bases": len(walked), "pages": 0, "scripts": 0, "maps": 0, "secrets": 0}
        for got in walked:
            if got is None:
                web_ok = False
                continue
            *_, stats, web_loc, leaks = got
            findings += webleaks.findings(leaks, web_loc)
            web_ok = web_ok and leaks.complete
            web_stats["pages"] += stats["pages"]
            web_stats["scripts"] += leaks.js_files
            web_stats["maps"] += len(leaks.maps)
            web_stats["secrets"] += len(leaks.secrets)
        result["web"] = {**web_stats, "complete": web_ok}
        if web_ok:
            coverage.append(webleaks.SOURCE)
        # ------------------------------------------------ облачные хранилища из ссылок сайта и S3 на веб-портах
        await report(92, "web storage")
        own_s3: list[storage.OwnPort] = []
        for item, (ip, port, https) in [(it, (h["ip"], it["port"], it.get("scheme") == "https"))
                                        for h in result["hosts"] for it in h["open_ports"]]:
            hint = item.get("storage")
            if not isinstance(hint, dict):
                continue
            scheme = "https" if https else "http"
            root = storage.Answer(**hint["root"]) if hint.get("root") else None
            if (ip, port, https) in web_bases[:max_http]:
                own_s3.append(storage.OwnPort(
                    ip, port, https, hostname or (f"[{ip}]" if ":" in ip else ip),
                    hostname if hostname and not _is_ip(hostname) else None,
                    f"{scheme}://{hostname}:{port}" if hostname else _url(scheme, ip, port), hint["product"], root))
            item["storage"] = {"product": hint["product"], **({"listing": True} if root else {})}
        st_budget = limit(storage.DEEP_BUDGET if deep else storage.BUDGET)
        try:
            async with asyncio.timeout(st_budget + 30):
                got_st = await storage.scan(refs, own_s3, guard, budget_s=st_budget)
        except TimeoutError:
            got_st = storage.Result(ok=False, info={"complete": False})
            result["errors"].append("web storage: time limit")
        except Exception as exc:  # проверка хранилищ не должна ронять скан
            log.warning("storage: %s", exc)
            got_st = storage.Result(ok=False, info={"complete": False})
        findings += got_st.findings
        storage.drop_nuclei_dups(findings, {("https" if op.tls else "http", op.port) for op in own_s3 if op.root})
        # ссылки берутся из обхода: неполный обход - неполный список бакетов, прошлые находки не закрываем
        result["storage"] = {**got_st.info, "complete": got_st.ok and web_ok}
        if got_st.ok and web_ok:
            coverage.append(storage.SOURCE)

        # ------------------------------------------------ документация API и служебные эндпоинты: на каждом
        # проверенном веб-порту (ссылки - из обхода выше)
        await report(92, "apidocs")
        ad_targets = list(web_bases[:max_http])
        own_names = {*ips, *([hostname] if hostname else [])}

        async def ad_scan(ip: str, port: int, https: bool) -> apidocs.Result | None:
            scheme = "https" if https else "http"
            web_loc = f"{scheme}://{hostname}:{port}" if hostname else _url(scheme, ip, port)
            async with bx_sem:
                try:
                    return await apidocs.scan(guard, ip, port, hostname or (f"[{ip}]" if ":" in ip else ip), https,
                                              hostname if hostname and not _is_ip(hostname) else None, web_loc,
                                              web_items[(ip, port, https)].get("apidocs"),
                                              api_links.get((ip, port, https)), deep=deep, own=own_names,
                                              pages=api_pages.get((ip, port, https)))
                except Exception as exc:  # проверки документации API не должны ронять скан
                    log.warning("apidocs %s:%s: %s", ip, port, exc)
                    return None

        ad_done = await asyncio.gather(*(ad_scan(ip, port, https) for ip, port, https in ad_targets))
        # порты сверх max_http, таймаут, сбой или 5xx на пути проверки - покрытие неполное
        ad_ok = len(web_bases) <= max_http
        ad_requests = 0
        for h in result["hosts"]:
            for item in h["open_ports"]:
                item.pop("apidocs", None)  # признаки главной в результат не идут
        for key, res in zip(ad_targets, ad_done, strict=True):
            if res is None:
                ad_ok = False
                continue
            findings += apidocs.findings(res)
            ad_ok = ad_ok and res.complete
            ad_requests += res.requests
            if found := apidocs.inventory(res):
                web_items[key]["apidocs"] = found
        result["apidocs"] = {"ports": len(ad_targets), "requests": ad_requests, "complete": ad_ok}
        if ad_ok:
            coverage.append(apidocs.SOURCE)
        # ------------------------------------------------ пути API из JS-файлов сайта: по одному GET без входа
        await report(92, "web jsapi")
        js_ports = []
        for ip, port, https in web_bases[:max_http]:
            if (ip, port, https) in js_api:
                scheme = "https" if https else "http"
                js_ports.append(jsapi.WebPort(ip, port, https, f"{scheme}://{hostname}:{port}" if hostname
                                              else _url(scheme, ip, port), js_api[(ip, port, https)]))

        def js_get(wp: jsapi.WebPort) -> jsapi.Get:
            host_header = hostname or (f"[{wp.ip}]" if ":" in wp.ip else wp.ip)
            server_name = hostname if hostname and not _is_ip(hostname) else None

            async def get(path: str, limit: int) -> tuple[int | None, dict[str, str], bytes]:
                return await fingerprint.http_get_raw(guard, wp.ip, wp.port, path, host_header, wp.https, server_name,
                                                      limit)
            return get

        try:
            got_js = await jsapi.stage(js_ports, js_get, deep=deep, sem=bx_sem)
        except Exception as exc:  # проверка путей API не должна ронять скан; источник не в coverage
            log.warning("jsapi stage: %s", exc)
            result["errors"].append(f"web jsapi: check failed ({type(exc).__name__})")
        else:
            findings += got_js.findings
            # пути берутся из JS-файлов обхода: неполный обход - неполный список путей, прошлые находки не закрываем
            result["jsapi"] = {**got_js.info, "complete": got_js.ok and web_ok}
            if got_js.ok and web_ok:
                coverage.append(jsapi.SOURCE)
        for key, port_js in js_api.items():  # на эти пути сайт ссылается сейчас: старыми из веб-архива они не считаются
            crawled.setdefault(key, set()).update(path for path, _ in port_js.found.values())
        await report(92, "nuclei expose")
        try:
            # открытые файлы, документация API, логи, служебные страницы (отобранные шаблоны уровня info)
            partial = []
            failed_e: dict[str, list[str]] = {}
            findings += await tools.nuclei_expose(http_targets[:max_http], workdir, hostname,
                                                  limit(1800 if deep else 600), incomplete=partial, failed=failed_e)
            hold("nuclei_expose", partial, failed_e)
            if partial:
                result["errors"].append(f"nuclei expose: {len(partial)} target(s) checked partly (network errors)")
            if failed_e:
                result["errors"].append(f"nuclei expose: {sum(len(r) for r in failed_e.values())} template(s) failed "
                                        f"on {len(failed_e)} target(s) (network errors), their findings are kept")
            if len(http_targets) <= max_http:
                coverage.append("nuclei_expose")
        except (tools.ToolError, TimeoutError) as exc:
            _tool_failed(result, spec, "nuclei", "nuclei expose", exc)
        # то же, что разобрал этап apidocs (документация, GraphQL GET, Django DEBUG, эндпоинты actuator), - одна
        # задача, а не две
        apidocs.drop_nuclei_dups(findings, hostname)
        # ------------------------------------------------ старые адреса из веб-архива: кандидаты из ответа архива, по
        # одному GET на адрес к своему веб-порту; после nuclei и своих проверок, чтобы не дублировать их находки
        wb_params: dict[tuple[str, int, bool], list[str]] = {}  # живые адреса с параметрами из архива - в DAST
        if wb_task is not None:
            await report(93, "web wayback")
            try:
                archive = await wb_task
            except Exception as exc:  # запрос к архиву не должен ронять скан
                log.warning("wayback: %s", exc)
                archive = wayback.Archive(error="archive request failed")
            if archive.rows is None:
                result["errors"].append(f"web wayback: {archive.error}")
            wb_ports = []
            for n, (ip, port, https) in enumerate(web_bases[:max_http]):
                got_walk = walked[n] if n < len(walked) else None
                wb_ports.append(wayback.WebPort(ip, port, https, linked=crawled.get((ip, port, https), set()),
                                                known_js=set(got_walk[4]["scripts"]) if got_walk else set(),
                                                dast=active and n < n_active))

            def wb_get(wp: wayback.WebPort) -> wayback.Get:
                async def get(path: str, limit: int) -> tuple[int | None, dict[str, str], bytes]:
                    return await fingerprint.http_get_raw(guard, wp.ip, wp.port, path, hostname, wp.https, hostname,
                                                          limit)
                return get

            try:
                got_wb = await wayback.stage(archive, hostname, wb_ports, wb_get, deep=deep, sem=bx_sem,
                                             all_ports=len(web_bases) <= max_http)
            except Exception as exc:  # проверка адресов архива не должна ронять скан; источник не в coverage
                log.warning("wayback stage: %s", exc)
                result["errors"].append(f"web wayback: check failed ({type(exc).__name__})")
                got_wb = None
            if got_wb is not None:
                findings += got_wb.findings
                wayback.drop_dups(findings, hostname, set(ips))
                wb_params = got_wb.params
                result["wayback"] = {**got_wb.info, "complete": got_wb.ok}
                if got_wb.ok:
                    coverage.append(wayback.SOURCE)
        await report(93, "nuclei network")
        try:
            n_net = 120 if deep else 40
            partial = []
            failed: dict[str, list[str]] = {}
            findings += await tools.nuclei("network", other_targets[:n_net], workdir, None,
                                           limit(1800 if deep else 420), incomplete=partial, failed=failed)
            # шаблон, упавший на порту по сети (таймаут, обрыв), не проверил только свое: не закрываются его находки
            # там, а не все находки порта (tools.network_gaps)
            hold("nuclei_network", partial, failed)
            result["nuclei_network"] = {"targets": min(len(other_targets), n_net), "partial": len(partial),
                                        "failed_templates": sum(len(r) for r in failed.values())}
            if partial:
                result["errors"].append(f"nuclei network: {len(partial)} target(s) checked partly (network errors)")
            if len(other_targets) <= n_net:
                coverage.append("nuclei_network")
        except (tools.ToolError, TimeoutError) as exc:
            _tool_failed(result, spec, "nuclei", "nuclei network", exc)

        # ------------------------------------------------ активные проверки (DAST), только по разрешению
        if active and web_bases:
            await report(94, "active crawl")
            pages = urls_n = skipped = archived = 0
            targets_by_origin: list[tuple[str, str | None, list[str]]] = []
            # адреса из обхода выше (на первых n_active портах он шире), второй раз не обходим
            for got in walked[:n_active]:
                if got is None:
                    continue
                ip, port, https, urls, stats, *_ = got
                pages += stats["pages"]
                urls_n += stats["urls"]
                skipped += stats["skipped"]
                origin = _url("https" if https else "http", ip, port)
                # живые адреса с параметрами из веб-архива: после адресов обхода, без повторов эндпоинтов
                have = {crawl.endpoint_key(u) for u in urls}
                old = [origin + u for u in wb_params.get((ip, port, https), [])
                       if crawl.endpoint_key(origin + u) not in have]
                archived += len(old)
                targets_by_origin.append((origin, hostname, urls[:-1] + old + urls[-1:] if old else urls))
            await report(96, "dast")
            max_urls = DEEP_DAST_URLS if deep else MAX_DAST_URLS
            # Своя служба interactsh (self-hosted OAST) для слепых проверок: бэкенд кладет ее в задачу
            # только когда настроена и только для активного скана. Нет - слепые проверки не идут (-ni).
            oast = spec["oast"] if isinstance(spec.get("oast"), dict) else None
            dast_ok, fuzzed = True, 0
            for origin, host, urls in targets_by_origin:
                take = urls[:max(1, max_urls // max(1, len(targets_by_origin)))]
                fuzzed += len(take)
                try:
                    partial = []
                    failed_d: dict[str, list[str]] = {}
                    findings += await tools.nuclei_dast(take, workdir, host, origin, limit(5400 if deep else 1800),
                                                         oast=oast, incomplete=partial, failed=failed_d)
                    hold("dast", partial, failed_d)
                    if partial:
                        result["errors"].append(f"dast {origin}: checked partly (network errors)")
                    elif failed_d:
                        result["errors"].append(f"dast {origin}: {sum(len(r) for r in failed_d.values())} template(s) "
                                                "failed (network errors), their findings are kept")
                except (tools.ToolError, TimeoutError) as exc:
                    dast_ok = False
                    _tool_failed(result, spec, "nuclei", f"dast {origin}", exc)
            if dast_ok:
                coverage.append("dast")
            result["active"] = {"pages": pages, "urls": urls_n, "fuzzed": fuzzed, "skipped": skipped,
                                "archived": archived, "oast": tools.oast_enabled(oast),
                                "error": "" if dast_ok else "часть целей не проверена"}

        result["summary"] = {
            "hosts_up": sum(1 for h in result["hosts"] if h["open_ports"]),
            "open_ports": sum(len(h["open_ports"]) for h in result["hosts"]),
        }
        fit(result)
        await report(98, "done")
        return result
    finally:
        if wb_task is not None and not wb_task.done():
            wb_task.cancel()
            await asyncio.gather(wb_task, return_exceptions=True)
        # убираем дубли одной находки, найденной разными путями
        seen, unique = set(), []
        for f in result["findings"]:
            key = (f["source"], f["rule_id"], f["location"])
            if key not in seen:
                seen.add(key)
                unique.append(f)
        result["findings"] = unique
        # сверх предела - самые важные; источники отброшенных уходят из coverage, их находки не закроются
        findings_mod.cap(result)
        scoped_unchecked(result, unchecked, unchecked_src)
        close_stage()
        result["timings"] = {k: round(v) for k, v in timings.items()}
        shutil.rmtree(workdir, ignore_errors=True)
