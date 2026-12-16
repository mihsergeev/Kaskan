"""Облачные хранилища (бакеты), на которые ссылается сайт объекта (внешний скан, источник storage).

Ссылки берутся из того, что уже скачал обход сайта (crawl.py: начала HTML-страниц, webleaks.py: свои JS-файлы),
новых запросов к сайту нет. Провайдеры - строгий белый список адресов (ENDPOINTS): Amazon S3, Yandex Object Storage,
VK Cloud, Selectel, Timeweb Cloud, Google Cloud Storage, Azure Blob Storage, DigitalOcean Spaces. Произвольные хосты
не трогаем. Cloudflare R2 (pub-*.r2.dev) не проверяется: публичный адрес R2 список файлов не отдает, а имя бакета
в нем - случайное, занять его нельзя.

На бакет - один анонимный GET листинга (S3 и совместимые: ?list-type=2&max-keys=LIST_KEYS, Azure:
?restype=container&comp=list&maxresults=LIST_KEYS; Google Cloud Storage понимает тот же XML API, что S3). Без
ключей, без PUT/POST/DELETE, содержимое файлов не скачивается. Перенаправление S3 на endpoint региона
(PermanentRedirect) выполняется один раз и только на адрес из того же белого списка для того же бакета.
Хост провайдера - не цель скана, поэтому Guard к нему не применяется (как к политике MTA-STS в mail.py): адрес
берется из DNS, соединение - только на публичный адрес вне сетей сканера, сертификат проверяется. Ответ - не
больше MAX_LIST байт, бакетов на скан - не больше MAX_BUCKETS, на все - BUDGET секунд.

S3-совместимое хранилище на самих веб-портах объекта (MinIO, Ceph и т.п.: заголовки Server, x-amz-request-id,
XML-ответ S3 на GET /) узнается по ответу главной без запросов (detect). Список файлов или бакетов в корне - из того
же ответа, бакеты из ссылок сайта на этот же хост и порт - GET листинга через Guard.

Находки (location - адрес бакета, одна на бакет):
- storage.listing - бакет отдает список файлов любому: high; critical, если среди имен первой страницы видны
  резервные копии, дампы баз, выгрузки, .env или ключи (по ним скачивают данные целиком); medium, если бакет пуст;
- storage.takeover - бакета, на который ссылается сайт, нет (NoSuchBucket, у Azure - нет учетной записи в DNS), а
  имя может занять кто угодно: high, если ссылка в <script src>/<link href> или на .js/.css (чужой код на страницах
  сайта), иначе medium. Имена, которые занять нельзя (зарезервированные, у GCS - с точками и google), не находка.
  Path-style Selectel (s3.<пул>.storage.selcloud.ru/<бакет>) на несуществующий бакет отвечает AccessDenied, поэтому
  бакет Selectel всегда спрашивается virtual-hosted: имя без точек - своим хостом, с точками - заголовком Host на
  соединении с endpoint (сертификат *.endpoint к такому имени не подходит).
«Доступ запрещен» - не находка, только сведения в result["storage"].
"""

import asyncio
import html
import ipaddress
import re
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field

import dns.asyncresolver
import dns.exception
import dns.resolver

from kaskan_scanner import fingerprint
from kaskan_scanner.findings import make
from kaskan_scanner.guard import Guard, ip_class
from kaskan_scanner.text import clean

SOURCE = "storage"
MAX_BUCKETS = 20  # бакетов на скан: ссылок больше - проход неполный
MAX_REFS = 200  # разных бакетов в памяти сбора ссылок
MAX_LIST = 256 * 1024  # байт ответа листинга
LIST_KEYS = 100  # имен на первой странице: хватает, чтобы заметить резервные копии
SHOW_KEYS = 5  # имен в доказательстве
BUDGET = 60.0
DEEP_BUDGET = 120.0
CONCURRENCY = 4
CONNECT_TIMEOUT = 6.0
MAX_TEXT = 4 * 1024 * 1024  # символов одного текста для поиска ссылок
LIST_QUERY = f"?list-type=2&max-keys={LIST_KEYS}"
AZURE_QUERY = f"?restype=container&comp=list&maxresults={LIST_KEYS}"
AZURE_VERSION = "2021-08-06"  # без версии анонимный листинг новых типов блобов отвечает FeatureVersionMismatch

PROVIDERS = {
    "aws": "Amazon S3", "yandex": "Yandex Object Storage", "vk": "VK Cloud Object Storage",
    "selectel": "Selectel S3", "timeweb": "Timeweb Cloud S3", "gcs": "Google Cloud Storage",
    "azure": "Azure Blob Storage", "digitalocean": "DigitalOcean Spaces", "self": "S3-compatible storage",
}

# ---------------------------------------------------------------- белый список адресов
_REGION = r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-\d{1,2}"
_AWS = re.compile(rf"^(?:(?P<b>.+)\.)?s3(?:-accelerate(?:\.dualstack)?|(?:\.dualstack)?[.-](?P<r>{_REGION})"
                  rf"|-website[.-](?P<w>{_REGION}))?\.amazonaws\.com$")
_YANDEX = re.compile(r"^(?:(?P<b>.+)\.)?(?:storage|website)\.yandexcloud\.net$")
_VK = re.compile(r"^(?:(?P<b>.+)\.)?(?P<e>hb(?:\.[a-z]{2}-[a-z]{3,6})?\.(?:bizmrg\.com|vkcs\.cloud))$")
# пулы S3 Selectel: s3[.<пул>].storage.selcloud.ru, Ташкент и Алматы - s3.<пул>.srvstorage.uz|kz
_SELECTEL = re.compile(r"^(?:(?P<b>.+)\.)?(?P<e>s3(?:\.[a-z]{2,4}-\d{1,2})?\.storage\.selcloud\.ru"
                       r"|s3\.[a-z]{2}-\d{1,2}\.srvstorage\.(?:uz|kz))$")
_SELCDN = re.compile(r"^s3\.selcdn\.ru$")  # старое хранилище: только path-style, у бакетов нет своих имен в TLS
# публичный домен бакета <uuid>.selstorage.ru (Ташкент, Алматы - srvstatic.uz|kz): uuid выдает Selectel
_SELSTORAGE = re.compile(r"^(?P<b>[a-z0-9][a-z0-9-]{2,62})\.(?:selstorage\.ru|srvstatic\.(?:uz|kz))$")
_SELECTEL_PUBLIC = (".selstorage.ru", ".srvstatic.uz", ".srvstatic.kz")
_TIMEWEB = re.compile(r"^(?:(?P<b>.+)\.)?(?P<e>s3\.(?:timeweb\.cloud|twcstorage\.ru))$")
_GCS = re.compile(r"^(?:(?P<b>.+)\.)?storage\.googleapis\.com$")
_AZURE = re.compile(r"^(?P<a>[a-z0-9]{3,24})\.blob\.core\.windows\.net$")
_DO = re.compile(r"^(?:(?P<b>.+)\.)?(?P<r>[a-z]{3}\d)(?:\.cdn)?\.digitaloceanspaces\.com$")

_SUFFIXES = (r"amazonaws\.com|yandexcloud\.net|bizmrg\.com|vkcs\.cloud|selcloud\.ru|selcdn\.ru|selstorage\.ru|"
             r"srvstorage\.(?:uz|kz)|srvstatic\.(?:uz|kz)|timeweb\.cloud|twcstorage\.ru|googleapis\.com|"
             r"blob\.core\.windows\.net|digitaloceanspaces\.com")
_QUICK = re.compile(rf"(?i)\.(?:{_SUFFIXES})")
# хост из белого списка (с меткой бакета перед ним), необязательный порт 443 и путь
URL_RX = re.compile(rf"(?i)(?<![a-z0-9.\-_])((?:[a-z0-9_](?:[a-z0-9_-]{{0,61}}[a-z0-9_])?\.){{1,10}}(?:{_SUFFIXES}))"
                    r"(?!\.?[a-z0-9_\-])(?::443)?(/[^\s\"'<>`\\()\[\]{}|^,;]{0,300})?")
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$")
_S3_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")  # имя, которое можно создать сегодня
_AZ_CONTAINER = re.compile(r"^(?:\$root|\$web|[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){2,62})$")
# не бакеты: пространство имен XML S3 в коде SDK (http://s3.amazonaws.com/doc/2006-03-01/)
NOT_BUCKETS = {"doc"}


@dataclass(frozen=True)
class Bucket:
    """Что проверять: провайдер, хост и путь запроса листинга (path - "/" у virtual-hosted, "/<бакет>" у path-style),
    имя бакета (у Azure - "учетная запись/контейнер"), регион S3 (для перенаправления). vhost - бакет Selectel с
    точками в имени: соединение и сертификат - по хосту endpoint, запрос - на "/" с заголовком Host vhost (path-style
    Selectel на несуществующий бакет отвечает AccessDenied, а не NoSuchBucket, и захват не виден)."""
    provider: str
    host: str
    path: str
    name: str
    region: str = ""
    vhost: str = ""

    @property
    def url(self) -> str:
        return f"https://{self.host}{self.path}"

    @property
    def query(self) -> str:
        if self.provider == "azure":
            return AZURE_QUERY if self.path != "/" else ""
        return LIST_QUERY


def _dotless(name: str) -> bool:
    return "." not in name


def _virtual_or_path(provider: str, endpoint: str, name: str, region: str = "") -> Bucket:
    """Сертификат *.endpoint не подходит к имени с точками: такие бакеты - path-style (у Selectel - с Host
    virtual-hosted на соединении с endpoint, см. Bucket.vhost)."""
    if _dotless(name):
        return Bucket(provider, f"{name}.{endpoint}", "/", name, region)
    return Bucket(provider, endpoint, f"/{name}", name, region, f"{name}.{endpoint}" if provider == "selectel" else "")


def aws_bucket(name: str, region: str = "") -> Bucket:
    return _virtual_or_path("aws", f"s3.{region}.amazonaws.com" if region else "s3.amazonaws.com", name, region)


def classify(host: str, path: str) -> Bucket | None:
    """Бакет по хосту и пути ссылки или None - адрес не из белого списка или в нем нет имени бакета."""
    host = host.lower().rstrip(".")
    segs = [s for s in (path or "").split("?", 1)[0].split("#", 1)[0].split("/") if s]
    first = segs[0].lower() if segs and _BUCKET.match(segs[0].lower()) else ""

    def pick(b: str | None) -> str:
        name = (b or first or "").lower()
        return name if _BUCKET.match(name) and ".." not in name else ""

    if m := _AWS.match(host):
        name = pick(m.group("b"))
        if not name or name in NOT_BUCKETS:
            return None
        return aws_bucket(name, m.group("r") or m.group("w") or "")
    if m := _YANDEX.match(host):
        name = pick(m.group("b"))
        return _virtual_or_path("yandex", "storage.yandexcloud.net", name) if name else None
    if m := _VK.match(host):
        name = pick(m.group("b"))
        return _virtual_or_path("vk", m.group("e"), name) if name else None
    if m := _SELECTEL.match(host):
        name = pick(m.group("b"))
        return _virtual_or_path("selectel", m.group("e"), name) if name else None
    if _SELCDN.match(host):
        return Bucket("selectel", host, f"/{first}", first) if first else None
    if m := _SELSTORAGE.match(host):
        return Bucket("selectel", host, "/", m.group("b"))
    if m := _TIMEWEB.match(host):
        name = pick(m.group("b"))
        return _virtual_or_path("timeweb", m.group("e"), name) if name else None
    if m := _GCS.match(host):
        if not m.group("b") and segs[:3] == ["storage", "v1", "b"] and len(segs) > 3:
            first = segs[3].lower()  # JSON API: /storage/v1/b/<бакет>/o
        name = pick(m.group("b"))
        return Bucket("gcs", "storage.googleapis.com", f"/{name}", name) if name else None
    if m := _AZURE.match(host):
        account = m.group("a")
        container = segs[0] if segs and _AZ_CONTAINER.match(segs[0]) else ""
        if container:
            return Bucket("azure", host, f"/{container}", f"{account}/{container}")
        return Bucket("azure", host, "/", account)  # только учетная запись: проверяется ее имя в DNS
    if m := _DO.match(host):
        name = pick(m.group("b"))
        return _virtual_or_path("digitalocean", f"{m.group('r')}.digitaloceanspaces.com", name) if name else None
    return None


def claimable(b: Bucket) -> bool:
    """Может ли кто угодно создать бакет с этим именем (пространство имен провайдера общее)."""
    name = b.name
    if b.provider == "azure":
        # занять можно только имя учетной записи (его нет в DNS), контейнер создает лишь ее владелец
        return bool(re.fullmatch(r"[a-z0-9]{3,24}", name.split("/", 1)[0]))
    if b.provider == "selectel" and b.host.endswith((*_SELECTEL_PUBLIC, "s3.selcdn.ru")):
        return False  # домен контейнера выдает Selectel, старое хранилище не отвечает NoSuchBucket
    if not _S3_NAME.match(name) or ".." in name or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", name):
        return False
    if b.provider == "aws" and (name.startswith(("xn--", "sthree-", "amzn-s3-demo-"))
                                or name.endswith(("-s3alias", "--ol-s3", "--x-s3", "--table-s3"))):
        return False
    if b.provider == "gcs" and ("." in name or name.startswith("goog") or "google" in name):
        return False  # имя с точками - только после подтверждения домена, google зарезервировано
    return True


# ---------------------------------------------------------------- ссылки в страницах и JS
@dataclass
class Seen:
    where: str  # первая страница или JS-файл со ссылкой
    strong: bool  # ссылка подключает код или стили: <script src>, <link href>, .js/.css


_TAG = re.compile(r"<\s*([a-zA-Z]+)")
_CODE_EXT = re.compile(r"\.(?:m?js|css)$", re.I)


def _strong(text: str, start: int, path: str) -> bool:
    if _CODE_EXT.search((path or "").split("?", 1)[0]):
        return True
    lt = text.rfind("<", max(0, start - 600), start)
    if lt < 0 or ">" in text[lt:start]:
        return False
    m = _TAG.match(text, lt)
    return bool(m) and m.group(1).lower() in ("script", "link")


@dataclass
class Refs:
    """Бакеты из ссылок сайта. own_hosts/own_ports - имя и адреса объекта и веб-порты с S3-совместимым хранилищем:
    ссылки на них (http(s)://<хост>:<порт>/<бакет>/...) - бакеты на самом объекте."""
    own_hosts: set[str] = field(default_factory=set)
    own_ports: set[int] = field(default_factory=set)
    buckets: dict[Bucket, Seen] = field(default_factory=dict)
    own: dict[tuple[int, str], Seen] = field(default_factory=dict)  # (порт, бакет) -> где
    overflow: bool = False
    _rx: re.Pattern | None = field(default=None, init=False, repr=False)

    def _own_rx(self) -> re.Pattern | None:
        if not self.own_hosts or not self.own_ports:
            return None
        if self._rx is not None:
            return self._rx
        hosts = "|".join(re.escape(h if ":" not in h else f"[{h}]") for h in sorted(self.own_hosts))
        self._rx = re.compile(rf"(?i)(https?)://(?:{hosts})(?::(\d{{1,5}}))?/"
                              r"([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])(?=[/?\"'\s<>]|$)")
        return self._rx

    def _note(self, key, store: dict, where: str, strong: bool) -> None:
        if isinstance(key, Bucket):
            # тот же бакет в другой записи (path-style и virtual-hosted, другой регион) - одна проверка, первая запись
            key = next((b for b in store if (b.provider, b.name) == (key.provider, key.name)), key)
        if key in store:
            store[key].strong = store[key].strong or strong
            return
        if len(self.buckets) + len(self.own) >= MAX_REFS:
            self.overflow = True
            return
        store[key] = Seen(clean(where, 300), strong)

    def add(self, text: str, where: str) -> None:
        """Ссылки на бакеты в тексте страницы или JS-файла (where - его адрес)."""
        text = text[:MAX_TEXT]
        if "\\/" in text:
            text = text.replace("\\/", "/")  # адреса в строках JS и JSON
        if _QUICK.search(text):
            for m in URL_RX.finditer(text):
                b = classify(m.group(1), m.group(2) or "")
                if b is not None:
                    self._note(b, self.buckets, where, _strong(text, m.start(), m.group(2) or ""))
        if rx := self._own_rx():
            for m in rx.finditer(text):
                port = int(m.group(2)) if m.group(2) else (443 if m.group(1).lower() == "https" else 80)
                if port in self.own_ports:
                    self._note((port, m.group(3).lower()), self.own, where, _strong(text, m.start(), ""))


# ---------------------------------------------------------------- S3-совместимое хранилище на портах объекта
_S3_ERROR = re.compile(r"<Error>\s*<Code>(?:AccessDenied|NoSuchBucket|NoSuchKey|InvalidRequest|AllAccessDisabled|"
                       r"SignatureDoesNotMatch|InvalidAccessKeyId|MethodNotAllowed)</Code>.{0,600}?<(?:RequestId|"
                       r"Resource|BucketName)>", re.S)
_S3_LIST = re.compile(r"<(?:ListAllMyBucketsResult|ListBucketResult)\b")


def detect(status: int | None, headers: dict[str, str], body: str) -> dict | None:
    """S3-совместимое хранилище на веб-порту по ответу GET / (без запросов): {"product", "root"?} или None.
    root - листинг корня из того же ответа (порт сам отдает список файлов или бакетов), поля Answer."""
    server = headers.get("server", "").lower()
    head = body[:8192]
    if "minio" in server or any(h.startswith("x-minio-") for h in headers):
        product = "MinIO"
    elif "amazons3" in server:
        product = "Amazon S3"
    elif "ceph" in server or "radosgw" in server:
        product = "Ceph RGW"
    elif "x-amz-request-id" in headers or _S3_LIST.search(head) or _S3_ERROR.search(head):
        product = "S3"
    else:
        return None
    out: dict = {"product": product}
    ans = parse(status, headers, body)
    if ans.state == "open" and (ans.keys or ans.kind == "object"):
        out["root"] = asdict(ans)
    return out


# ---------------------------------------------------------------- разбор ответа листинга
@dataclass
class Answer:
    state: str  # open, closed (доступ запрещен, нет контейнера и т.п.), missing (бакета нет), redirect, unknown
    code: str = ""
    keys: list[str] = field(default_factory=list)
    count: int = 0
    truncated: bool = False
    kind: str = "object"  # object - список файлов, bucket - список бакетов (ListAllMyBuckets)
    endpoint: str = ""  # перенаправление S3: адрес из ответа
    region: str = ""


_CODE = re.compile(r"<Code>\s*([A-Za-z0-9.]{1,64})\s*</Code>")
_KEY = re.compile(r"<Key>(.{0,2048}?)</Key>", re.S)
_BLOB_NAME = re.compile(r"<(?:Blob|BlobPrefix)>\s*<Name>(.{0,2048}?)</Name>", re.S)
_BUCKET_NAME = re.compile(r"<Bucket>\s*<Name>(.{0,255}?)</Name>", re.S)
_KEY_COUNT = re.compile(r"<KeyCount>\s*(\d{1,9})\s*</KeyCount>")
_ENDPOINT = re.compile(r"<Endpoint>\s*([A-Za-z0-9.-]{1,253})\s*</Endpoint>")
MISSING = {"NoSuchBucket"}
# доступ закрыт или ресурса нет у существующей учетной записи - ответ определенный, но не находка
CLOSED = {"AccessDenied", "AllAccessDisabled", "NoAuthenticationInformation", "PublicAccessNotPermitted",
          "AuthenticationFailed", "AuthorizationPermissionMismatch", "AuthorizationFailure", "ResourceNotFound",
          "ContainerNotFound", "AccountIsDisabled", "InvalidBucketName", "InvalidAccessKeyId", "NoSuchKey",
          "AuthorizationHeaderMalformed", "SignatureDoesNotMatch", "InvalidRequest", "UserProjectAccountProblem",
          "AccountRequiresHttps", "MethodNotAllowed", "NotImplemented", "InvalidArgument", "UserSuspended",
          "AccountProblem", "InvalidQueryParameterValue", "UnsupportedHttpVerb"}
REDIRECT = {"PermanentRedirect", "TemporaryRedirect", "IllegalLocationConstraintException"}


def _names(rx: re.Pattern, body: str) -> list[str]:
    return [clean(html.unescape(x), 2048) for x in rx.findall(body)]


def parse(status: int | None, headers: dict[str, str], body: str) -> Answer:
    """Ответ на GET листинга (S3, GCS, Azure, S3-совместимые). Тело - недоверенный ввод: только регулярные
    выражения с ограничениями, никакого XML-парсера (сущности, глубина)."""
    if status is None:
        return Answer("unknown", "no HTTP response")
    body = body.lstrip("\ufeff \r\n\t")
    if status == 200 and "<ListBucketResult" in body[:2048]:
        keys = _names(_KEY, body)
        m = _KEY_COUNT.search(body)
        truncated = bool(re.search(r"<IsTruncated>\s*true\s*</IsTruncated>", body)) or len(body) >= MAX_LIST
        return Answer("open", keys=keys, count=int(m.group(1)) if m else len(keys), truncated=truncated)
    if status == 200 and "<EnumerationResults" in body[:2048]:
        keys = _names(_BLOB_NAME, body)
        truncated = bool(re.search(r"<NextMarker>\s*[^<\s]", body)) or len(body) >= MAX_LIST
        return Answer("open", keys=keys, count=len(keys), truncated=truncated)
    if status == 200 and "<ListAllMyBucketsResult" in body[:2048]:
        names = _names(_BUCKET_NAME, body)
        return Answer("open", keys=names, count=len(names), kind="bucket", truncated=len(body) >= MAX_LIST)
    m = _CODE.search(body[:4096])
    code = m.group(1) if m else clean(headers.get("x-ms-error-code", ""), 64)
    region = clean(headers.get("x-amz-bucket-region", ""), 32)
    if code in MISSING:
        return Answer("missing", code)
    if code in REDIRECT or status in (301, 307) and (region or headers.get("location")):
        e = _ENDPOINT.search(body[:4096])
        return Answer("redirect", code or str(status), endpoint=e.group(1).lower() if e else "", region=region)
    if code in CLOSED or status in (401, 403):
        return Answer("closed", code or str(status))
    if 500 <= status < 600 or status == 429:
        return Answer("unknown", code or str(status))
    # другой определенный ответ (страница сайта, 404 без кода S3): листинга нет
    return Answer("closed", code or str(status))


# ---------------------------------------------------------------- запросы к провайдерам
# (хост, путь со строкой запроса или None - только имя в DNS, заголовки) -> (состояние, статус, заголовки, тело)
Fetch = Callable[[str, str | None, dict[str, str]], Awaitable[tuple[str, int | None, dict[str, str], str]]]


def _public(addr: str, guard: Guard | None) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip_class(ip) != "public":
        return False
    v4 = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    nets = guard.own_networks if guard is not None else []
    return not (v4.version == 4 and any(v4 in n for n in nets))


async def _connect(ip: str, host: str):
    ctx = ssl.create_default_context()  # цепочка и имя проверяются: адрес бакета - чужой хост
    return await asyncio.wait_for(asyncio.open_connection(ip, 443, ssl=ctx, server_hostname=host), CONNECT_TIMEOUT)


def make_fetch(guard: Guard | None, resolver: dns.asyncresolver.Resolver | None = None) -> Fetch:
    """GET https://host/path_query к хосту провайдера: (состояние, статус, заголовки, тело). Состояние: ok,
    nxdomain (имени нет в DNS), tls (сертификат не подошел), error (сеть, DNS не ответил). path_query None -
    только запрос к DNS (есть ли имя учетной записи Azure), к хосту не подключаемся. Host в extra - свой заголовок
    Host (Bucket.vhost); DNS, соединение и сертификат - по host."""
    res = resolver or dns.asyncresolver.Resolver()
    res.lifetime = 5.0

    async def fetch(host: str, path_query: str | None,
                    extra: dict[str, str]) -> tuple[str, int | None, dict[str, str], str]:
        addrs: list[str] = []
        for rtype in ("A", "AAAA"):
            try:
                ans = await res.resolve(host, rtype)
            except dns.resolver.NXDOMAIN:
                return "nxdomain", None, {}, ""
            except dns.resolver.NoAnswer:
                continue
            except (dns.exception.DNSException, OSError):
                return "error", None, {}, ""
            addrs += [r.to_text() for r in ans]
            if addrs:
                break
        if path_query is None:
            return ("ok" if addrs else "error"), None, {}, ""
        public = [a for a in addrs if _public(a, guard)]
        if not public:
            return "error", None, {}, ""
        try:
            reader, writer = await _connect(public[0], host)
        except ssl.SSLCertVerificationError:
            return "tls", None, {}, ""
        except (OSError, TimeoutError, ssl.SSLError):
            return "error", None, {}, ""
        try:
            more = "".join(f"{k}: {v}\r\n" for k, v in extra.items() if k != "Host")
            writer.write(f"GET {path_query} HTTP/1.1\r\nHost: {extra.get('Host', host)}\r\nUser-Agent: Kaskan-scan\r\n"
                         f"Accept: application/xml\r\n{more}Connection: close\r\n\r\n".encode())
            await writer.drain()
            raw = await fingerprint._read(reader, MAX_LIST + 16384, fingerprint.READ_TIMEOUT)
        except (OSError, ssl.SSLError):
            raw = b""
        finally:
            writer.close()
        status, headers, body = fingerprint.parse_response(raw, MAX_LIST)
        return ("ok" if status is not None else "error"), status, headers, body

    return fetch


def _follow(b: Bucket, ans: Answer) -> Bucket | None:
    """Куда идти после перенаправления S3: тот же бакет у endpoint региона из белого списка, иначе None."""
    if b.provider == "aws" and ans.region and ans.region != b.region:
        return aws_bucket(b.name, ans.region)
    if ans.endpoint:
        to = classify(ans.endpoint, b.path if b.path != "/" else "")
        if to is None and b.path == "/":
            to = classify(ans.endpoint, f"/{b.name}")
        if to is not None and to.provider == b.provider and to.name == b.name and to != b:
            return to
    return None


async def check_one(b: Bucket, fetch: Fetch) -> tuple[Answer, int]:
    """Один бакет: GET листинга (и не больше одного перенаправления). (ответ, число запросов)."""
    requests = 0
    account_only = b.provider == "azure" and b.path == "/"
    for _ in range(2):
        extra = {"x-ms-version": AZURE_VERSION} if b.provider == "azure" else {"Host": b.vhost} if b.vhost else {}
        requests += 0 if account_only else 1
        path = "/" if b.vhost else b.path
        state, status, headers, body = await fetch(b.host, None if account_only else path + b.query, extra)
        if state == "nxdomain":
            # у Azure имя учетной записи - свое имя в DNS: его нет - учетную запись может создать кто угодно
            return (Answer("missing", "NXDOMAIN") if b.provider == "azure" else Answer("closed", "NXDOMAIN")), requests
        if state == "tls":
            return Answer("closed", "certificate"), requests
        if state != "ok":
            return Answer("unknown", "no answer"), requests
        if account_only:
            return Answer("closed", "account exists"), requests  # учетная запись есть, контейнер не назван
        ans = parse(status, headers, body)
        if ans.state != "redirect":
            return ans, requests
        nxt = _follow(b, ans)
        if nxt is None:
            return Answer("closed", ans.code or "redirect"), requests
        b = nxt
    return Answer("closed", "redirect"), requests


# ---------------------------------------------------------------- находки
# резервные копии, дампы и выгрузки, секреты: по имени файла
SENSITIVE = re.compile(
    r"(?i)(?:\.(?:sql|sqlite3?|mdb|bak|backup|dump|dmp|env|pem|p12|pfx|jks|kdbx|ovpn|tfstate|htpasswd)"
    r"(?:\.(?:gz|bz2|xz|zst|zip|7z))?$|(?:^|/)[^/]{0,60}(?:private|priv|server|ssl|tls)[^/]{0,60}\.key$"
    r"|(?:^|/)\.(?:env(?:\.[a-z]+)?|git/config|aws/credentials|npmrc|pgpass|my\.cnf|htpasswd)$"
    r"|(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$|(?:^|/)(?:wp-config\.php|credentials(?:\.json)?|secrets?\.(?:json|ya?ml))$"
    r"|(?:backup|dump|export|bak|database|db[-_]|mysql|pg_?dump|выгрузка|бэкап|архив)[^/]{0,80}"
    r"\.(?:zip|tar|tgz|tar\.gz|gz|7z|rar|bz2|xz|zst|sql|csv|xlsx?|json)$)")


def sensitive(keys: list[str]) -> list[str]:
    return [k for k in keys if SENSITIVE.search(k)]


def _shown(keys: list[str]) -> str:
    # опасные имена первыми, каждое обрезано: в доказательстве - только имена, без содержимого
    first = sensitive(keys)
    rest = [k for k in keys if k not in first]
    return ", ".join(clean(k, 80) + ("…" if len(k) > 80 else "") for k in (first + rest)[:SHOW_KEYS])


def listing_finding(provider: str, url: str, name: str, ans: Answer, seen: Seen | None) -> dict:
    label = PROVIDERS.get(provider, provider)
    risky = sensitive(ans.keys) if ans.kind == "object" else []
    if ans.kind == "bucket":
        what = f"{ans.count} buckets listed"
    else:
        more = " (more on next pages)" if ans.truncated else ""
        what = f"{ans.count} keys on the first page{more}"
    shown = _shown(ans.keys)
    evidence = f"{label} {name}: {what}" + (f": {shown}" if shown else "")
    if risky:
        evidence += f"; backups, dumps or secrets among the names: {len(risky)}"
    if seen:
        evidence += f"; linked from {seen.where}"
    severity = "critical" if risky else "high" if ans.count or ans.kind == "bucket" else "medium"
    return make(
        SOURCE, "storage.listing", "Cloud storage bucket lists its files to anyone", severity, url,
        evidence=evidence,
        description=f"Anonymous GET of the {label} bucket returns the list of its files: anyone can enumerate the "
                    "names and download every file readable without a key, including files the site never links.",
        remediation="Turn off public listing (remove ListBucket / s3:ListBucket for everyone, or set the container "
                    "access level to blob or private); keep only the files the site needs public, move backups and "
                    "exports out of the bucket.")


def takeover_finding(b: Bucket, ans: Answer, seen: Seen) -> dict:
    label = PROVIDERS.get(b.provider, b.provider)
    what = "storage account does not exist (no DNS name)" if ans.code == "NXDOMAIN" else "bucket does not exist"
    return make(
        SOURCE, "storage.takeover", "Site links to a cloud storage bucket that anyone can claim",
        "high" if seen.strong else "medium", b.url,
        evidence=f"{label} {b.name}: {what} ({ans.code}); linked from {seen.where}"
                 + (" (script or stylesheet)" if seen.strong else ""),
        description=f"The site refers to a {label} bucket that no longer exists. Anyone can create a bucket with "
                    "this name and serve their own files to visitors of the site"
                    + (": the link loads code or styles, so it runs as the site's own." if seen.strong else "."),
        remediation="Remove the link from the site, or create the bucket with this name in your own account "
                    "first and keep it.")


@dataclass
class Result:
    findings: list[dict] = field(default_factory=list)
    info: dict = field(default_factory=dict)
    ok: bool = True


@dataclass
class OwnPort:
    """Веб-порт объекта с S3-совместимым хранилищем."""
    ip: str
    port: int
    tls: bool
    host_header: str
    server_name: str | None
    web_loc: str
    product: str
    root: Answer | None = None


async def scan(refs: Refs, own: list[OwnPort], guard: Guard, *, fetch: Fetch | None = None,
               budget_s: float = BUDGET, max_buckets: int = MAX_BUCKETS) -> Result:
    """Проверка бакетов из ссылок (сначала подключающие код) и S3 на портах объекта."""
    res = Result()
    fetch = fetch or make_fetch(guard)
    items: list[dict] = []
    requests = 0
    # корень порта объекта - из ответа главной, без запроса
    for op in own:
        if op.root is not None:
            res.findings.append(listing_finding("self", op.web_loc + "/", op.product, op.root, None))
            items.append({"url": op.web_loc + "/", "provider": op.product, "state": "open",
                          "keys": op.root.count})
    third = sorted(refs.buckets.items(), key=lambda kv: not kv[1].strong)
    by_port = {op.port: op for op in own if op.product != "Amazon S3"}
    own_refs = [(by_port[port], name, seen) for (port, name), seen in refs.own.items() if port in by_port]
    total = len(third) + len(own_refs)
    if total > max_buckets or refs.overflow:
        res.ok = False
    own_refs = own_refs[:max_buckets]
    third = third[:max(0, max_buckets - len(own_refs))]
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_s
    sem = asyncio.Semaphore(CONCURRENCY)

    async def ext(b: Bucket) -> tuple[Answer, int]:
        async with sem:
            left = deadline - loop.time()
            if left <= 0:
                return Answer("unknown", "time limit"), 0
            try:
                return await asyncio.wait_for(check_one(b, fetch), left)
            except TimeoutError:
                return Answer("unknown", "time limit"), 1

    async def mine(op: OwnPort, name: str) -> tuple[Answer, int]:
        async with sem:
            left = deadline - loop.time()
            if left <= 0:
                return Answer("unknown", "time limit"), 0
            try:
                status, headers, body = await asyncio.wait_for(fingerprint.http_get(
                    guard, op.ip, op.port, f"/{name}{LIST_QUERY}", op.host_header, op.tls, op.server_name,
                    limit=MAX_LIST), left)
            except TimeoutError:
                return Answer("unknown", "time limit"), 1
            ans = parse(status, headers, body)
            # на своем сервере нет бакета - не захват (создать его может только владелец), перенаправление не идем
            return (Answer("closed", ans.code) if ans.state in ("missing", "redirect") else ans), 1

    got_ext = await asyncio.gather(*(ext(b) for b, _seen in third))
    got_own = await asyncio.gather(*(mine(op, name) for op, name, _seen in own_refs))
    for (b, seen), (ans, n) in zip(third, got_ext, strict=True):
        requests += n
        items.append({"url": b.url, "provider": b.provider, "state": ans.state, "keys": ans.count,
                      "code": clean(ans.code, 64)})
        if ans.state == "unknown":
            res.ok = False
        elif ans.state == "open":
            res.findings.append(listing_finding(b.provider, b.url, b.name, ans, seen))
        elif ans.state == "missing" and claimable(b):
            res.findings.append(takeover_finding(b, ans, seen))
    for (op, name, seen), (ans, n) in zip(own_refs, got_own, strict=True):
        requests += n
        url = f"{op.web_loc}/{name}"
        items.append({"url": url, "provider": op.product, "state": ans.state, "keys": ans.count,
                      "code": clean(ans.code, 64)})
        if ans.state == "unknown":
            res.ok = False
        elif ans.state == "open":
            res.findings.append(listing_finding("self", url, name, ans, seen))
    res.info = {"found": total, "checked": len(third) + len(own_refs), "requests": requests,
                "complete": res.ok, "items": items[:max_buckets + len(own)]}
    return res


_NUCLEI_LISTING = ("nuclei.aws-object-listing", "nuclei.gcs-bucket-listing", "nuclei.alibaba-bucket-listing",
                   "nuclei.ibm-cloud-bucket-exposure")


def drop_nuclei_dups(found: list[dict], ports: set[tuple[str, int]]) -> None:
    """Листинг в корне веб-порта уже нашла эта проверка (storage.listing, с уровнем по содержимому): находка
    шаблона nuclei aws-object-listing на том же порту - вторая задача о том же, ее убираем. ports - (схема, порт)."""
    if not ports:
        return

    def dup(f: dict) -> bool:
        if not f["rule_id"].startswith(_NUCLEI_LISTING):
            return False
        loc = f["location"]
        scheme = loc.split("://", 1)[0]
        hostport = loc.split("://", 1)[-1].split("/", 1)[0]
        port = hostport.rsplit(":", 1)[-1] if not hostport.endswith("]") and ":" in hostport else ""
        return (scheme, int(port) if port.isdigit() else (443 if scheme == "https" else 80)) in ports

    found[:] = [f for f in found if not dup(f)]
