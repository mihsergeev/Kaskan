"""Облачные хранилища из ссылок сайта (storage.py): белый список адресов, ссылки в страницах и JS, разбор ответов
провайдеров, один GET листинга, находки и уровни, лимиты, S3 на портах объекта.

Сеть не используется: запросы к провайдерам и к порту объекта подменяются. Ответы - синтетические, по образцу
настоящих (S3, GCS, Yandex, Azure с BOM). Домены - example.invalid, бакеты - example-bucket, адреса - 192.0.2.0/24."""

import asyncio
import json

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from kaskan_scanner import fingerprint, storage
from kaskan_scanner.guard import Guard

GUARD = Guard(["192.0.2.10"], own_networks=[])
PAGE = "https://www.example.invalid:443/"


def s3_list(keys: list[str], truncated: bool = False) -> str:
    items = "".join(f"<Contents><Key>{k}</Key><Size>10</Size></Contents>" for k in keys)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<Name>example-bucket</Name><KeyCount>{len(keys)}</KeyCount><MaxKeys>100</MaxKeys>"
            f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>{items}</ListBucketResult>")


def s3_error(code: str, extra: str = "") -> str:
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>{code}</Code><Message>m</Message>{extra}'
            "<RequestId>X1</RequestId></Error>")


AZURE_LIST = ('\ufeff<?xml version="1.0" encoding="utf-8"?><EnumerationResults ServiceEndpoint='
              '"https://exampleacc.blob.core.windows.net/" ContainerName="media"><MaxResults>100</MaxResults><Blobs>'
              "<Blob><Name>img/a.png</Name></Blob><Blob><Name>db/site.sql.gz</Name></Blob></Blobs><NextMarker />"
              "</EnumerationResults>")


class FakeFetch:
    """Ответы провайдеров по (хост, путь со строкой запроса); запоминает запросы."""

    def __init__(self, answers: dict[tuple[str, str | None], tuple]):
        self.answers = answers
        self.asked: list[tuple[str, str | None, dict]] = []

    async def __call__(self, host, path_query, extra):
        self.asked.append((host, path_query, dict(extra)))
        return self.answers.get((host, path_query), ("error", None, {}, ""))


def ok(status: int, body: str, headers: dict | None = None) -> tuple:
    return "ok", status, {"content-type": "application/xml", **(headers or {})}, body


# ---------------------------------------------------------------- белый список адресов
@pytest.mark.parametrize(("host", "path", "provider", "url"), [
    ("example-bucket.s3.amazonaws.com", "/js/app.js", "aws", "https://example-bucket.s3.amazonaws.com/"),
    ("s3.eu-west-1.amazonaws.com", "/example-bucket/a.png", "aws",
     "https://example-bucket.s3.eu-west-1.amazonaws.com/"),
    ("example-bucket.s3-eu-west-1.amazonaws.com", "", "aws", "https://example-bucket.s3.eu-west-1.amazonaws.com/"),
    ("example-bucket.s3.dualstack.us-east-2.amazonaws.com", "/", "aws",
     "https://example-bucket.s3.us-east-2.amazonaws.com/"),
    ("example-bucket.s3-website-us-east-1.amazonaws.com", "/", "aws",
     "https://example-bucket.s3.us-east-1.amazonaws.com/"),
    # имя с точками: сертификат *.s3.amazonaws.com к нему не подходит - path-style
    ("files.example.invalid.s3.amazonaws.com", "/a", "aws", "https://s3.amazonaws.com/files.example.invalid"),
    ("storage.yandexcloud.net", "/example-bucket/a", "yandex", "https://example-bucket.storage.yandexcloud.net/"),
    ("example-bucket.website.yandexcloud.net", "/", "yandex", "https://example-bucket.storage.yandexcloud.net/"),
    ("hb.bizmrg.com", "/example-bucket/a", "vk", "https://example-bucket.hb.bizmrg.com/"),
    ("example-bucket.hb.ru-msk.vkcs.cloud", "/", "vk", "https://example-bucket.hb.ru-msk.vkcs.cloud/"),
    ("s3.storage.selcloud.ru", "/example-bucket/a", "selectel", "https://example-bucket.s3.storage.selcloud.ru/"),
    ("example-bucket.s3.ru-1.storage.selcloud.ru", "/", "selectel",
     "https://example-bucket.s3.ru-1.storage.selcloud.ru/"),
    ("s3.selcdn.ru", "/example-bucket/a", "selectel", "https://s3.selcdn.ru/example-bucket"),
    ("example-bucket.selstorage.ru", "/a", "selectel", "https://example-bucket.selstorage.ru/"),
    ("s3.kz-1.srvstorage.kz", "/example-bucket/a", "selectel", "https://example-bucket.s3.kz-1.srvstorage.kz/"),
    ("example-bucket.s3.uz-2.srvstorage.uz", "/", "selectel", "https://example-bucket.s3.uz-2.srvstorage.uz/"),
    ("example-bucket.srvstatic.kz", "/a", "selectel", "https://example-bucket.srvstatic.kz/"),
    # имя с точками у Selectel: path-style адрес, запрос - с Host virtual-hosted (Bucket.vhost)
    ("s3.ru-1.storage.selcloud.ru", "/files.example.invalid/a", "selectel",
     "https://s3.ru-1.storage.selcloud.ru/files.example.invalid"),
    ("s3.timeweb.cloud", "/example-bucket/a", "timeweb", "https://example-bucket.s3.timeweb.cloud/"),
    ("example-bucket.s3.twcstorage.ru", "/", "timeweb", "https://example-bucket.s3.twcstorage.ru/"),
    ("storage.googleapis.com", "/example-bucket/a.js", "gcs", "https://storage.googleapis.com/example-bucket"),
    ("example-bucket.storage.googleapis.com", "/", "gcs", "https://storage.googleapis.com/example-bucket"),
    ("storage.googleapis.com", "/storage/v1/b/example-bucket/o", "gcs",
     "https://storage.googleapis.com/example-bucket"),
    ("exampleacc.blob.core.windows.net", "/media/a.png", "azure", "https://exampleacc.blob.core.windows.net/media"),
    ("example-bucket.fra1.cdn.digitaloceanspaces.com", "/a", "digitalocean",
     "https://example-bucket.fra1.digitaloceanspaces.com/"),
    ("fra1.digitaloceanspaces.com", "/example-bucket/a", "digitalocean",
     "https://example-bucket.fra1.digitaloceanspaces.com/"),
])
def test_classify(host, path, provider, url):
    b = storage.classify(host, path)
    assert b is not None and b.provider == provider and b.url == url


@pytest.mark.parametrize(("host", "path"), [
    ("s3.amazonaws.com", ""),  # endpoint без бакета
    ("s3.amazonaws.com", "/doc/2006-03-01/"),  # пространство имен XML S3 в коде SDK
    ("cognito-idp.us-east-1.amazonaws.com", "/x"),  # другой сервис AWS
    ("fonts.googleapis.com", "/css"),
    ("example-bucket.s3.amazonaws.com.example.invalid", "/"),  # чужой хост с похожим началом
    ("cdn.example.invalid", "/example-bucket/a"),
    ("storage.yandexcloud.net", "/"),
    ("pub-0123456789abcdef.r2.dev", "/a.js"),  # R2: листинга нет, имя не занять
])
def test_classify_not_buckets(host, path):
    assert storage.classify(host, path) is None


def test_refs_from_pages_and_js():
    refs = storage.Refs()
    refs.add('<script defer src="https://example-bucket.s3.amazonaws.com/app.js"></script>'
             '<link rel="stylesheet" href="https://css-bucket.storage.yandexcloud.net/site">'
             '<img src="//img-bucket.hb.bizmrg.com/logo.png"><a href="https://cdn.example.invalid/x">x</a>', PAGE)
    refs.add('cfg={"files":"https:\\/\\/storage.googleapis.com\\/data-bucket\\/list.json"};'
             'load("https://chunk-bucket.s3.eu-west-1.amazonaws.com/c.3f2a.css");'
             'ns="http://s3.amazonaws.com/doc/2006-03-01/"; tpl=`${b}.s3.amazonaws.com`', PAGE + "app.js")
    got = {b.name: (b.provider, seen.strong, seen.where) for b, seen in refs.buckets.items()}
    assert got == {
        "example-bucket": ("aws", True, PAGE),  # <script src>
        "css-bucket": ("yandex", True, PAGE),  # <link href>
        "img-bucket": ("vk", False, PAGE),
        "data-bucket": ("gcs", False, PAGE + "app.js"),  # экранированный адрес в JSON
        "chunk-bucket": ("aws", True, PAGE + "app.js"),  # .css из JS
    }
    # второй раз тот же бакет: где - первое место, подключение кода - если хоть одна ссылка такая
    refs.add('<script src="https://img-bucket.hb.bizmrg.com/x.js"></script>', PAGE + "other")
    seen = next(s for b, s in refs.buckets.items() if b.name == "img-bucket")
    assert seen.strong and seen.where == PAGE


def test_refs_limit_and_own_storage():
    refs = storage.Refs(own_hosts={"www.example.invalid", "192.0.2.10"}, own_ports={9000})
    refs.add('<img src="https://www.example.invalid:9000/media/a.png"><img src="http://192.0.2.10:9000/static/b.js">'
             '<img src="https://www.example.invalid/media/c.png"><img src="https://other.example.invalid:9000/x/y">',
             PAGE)
    assert set(refs.own) == {(9000, "media"), (9000, "static")}
    many = "".join(f'<img src="https://b{n:03d}-bucket.s3.amazonaws.com/a.png">' for n in range(storage.MAX_REFS + 5))
    refs.add(many, PAGE)
    assert len(refs.buckets) + len(refs.own) == storage.MAX_REFS and refs.overflow


# ---------------------------------------------------------------- разбор ответов
def test_parse_answers():
    a = storage.parse(200, {}, s3_list(["a.txt", "b&amp;c.png"], truncated=True))
    assert (a.state, a.count, a.keys, a.truncated) == ("open", 2, ["a.txt", "b&c.png"], True)
    a = storage.parse(200, {}, AZURE_LIST)
    assert (a.state, a.keys) == ("open", ["img/a.png", "db/site.sql.gz"]) and not a.truncated
    gone = s3_error("NoSuchBucket", "<BucketName>example-bucket</BucketName>")
    assert storage.parse(404, {}, gone).state == "missing"
    assert storage.parse(403, {}, s3_error("AccessDenied")).state == "closed"
    assert storage.parse(401, {"x-ms-error-code": "NoAuthenticationInformation"}, "\ufeff").state == "closed"
    assert storage.parse(409, {}, "\ufeff" + s3_error("PublicAccessNotPermitted")).state == "closed"
    r = storage.parse(301, {"x-amz-bucket-region": "eu-west-1"},
                      s3_error("PermanentRedirect", "<Endpoint>example-bucket.s3.eu-west-1.amazonaws.com</Endpoint>"))
    assert (r.state, r.region, r.endpoint) == ("redirect", "eu-west-1", "example-bucket.s3.eu-west-1.amazonaws.com")
    assert storage.parse(503, {}, s3_error("SlowDown")).state == "unknown"
    assert storage.parse(None, {}, "").state == "unknown"
    assert storage.parse(200, {"content-type": "text/html"}, "<html>site</html>").state == "closed"
    b = storage.parse(200, {}, "<ListAllMyBucketsResult><Buckets><Bucket><Name>example-bucket</Name>"
                               "<CreationDate>x</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>")
    assert (b.state, b.kind, b.keys) == ("open", "bucket", ["example-bucket"])


def test_sensitive_names():
    names = ["backup/db-2026.sql.gz", "Thumbs.db", "exports/export_users.csv", "img/a.png", ".env", "certs/server.key",
             "talks/keynote.key", "wp-config.php", "dump.tar.gz", "site.zip", "css/app.css"]
    assert storage.sensitive(names) == ["backup/db-2026.sql.gz", "exports/export_users.csv", ".env",
                                        "certs/server.key", "wp-config.php", "dump.tar.gz"]


def test_claimable_names():
    aws = storage.aws_bucket
    assert storage.claimable(aws("example-bucket"))
    assert not storage.claimable(aws("Example_Bucket"))  # старое имя: создать такое сегодня нельзя
    assert not storage.claimable(aws("xn--example-bucket"))
    assert not storage.claimable(aws("example-bucket--ol-s3"))
    gcs = storage.classify("storage.googleapis.com", "/example-bucket/x")
    assert storage.claimable(gcs)
    assert not storage.claimable(storage.classify("storage.googleapis.com", "/files.example.invalid/x"))
    assert not storage.claimable(storage.classify("storage.googleapis.com", "/google-example/x"))
    assert not storage.claimable(storage.classify("example-bucket.selstorage.ru", "/"))
    assert not storage.claimable(storage.classify("example-bucket.srvstatic.kz", "/"))


# ---------------------------------------------------------------- один GET листинга на бакет
async def test_check_one_follows_region_once():
    b = storage.aws_bucket("example-bucket")
    fetch = FakeFetch({
        ("example-bucket.s3.amazonaws.com", "/" + storage.LIST_QUERY): ok(301, s3_error("PermanentRedirect"),
                                                                    {"x-amz-bucket-region": "eu-west-1"}),
        ("example-bucket.s3.eu-west-1.amazonaws.com", "/" + storage.LIST_QUERY): ok(200, s3_list(["a.txt"])),
    })
    ans, n = await storage.check_one(b, fetch)
    assert ans.state == "open" and n == 2
    assert [a[1] for a in fetch.asked] == ["/?list-type=2&max-keys=100"] * 2
    # перенаправление на адрес не из белого списка - не идем
    fetch = FakeFetch({("example-bucket.s3.amazonaws.com", "/" + storage.LIST_QUERY): ok(
        301, s3_error("PermanentRedirect", "<Endpoint>example-bucket.example.invalid</Endpoint>"))})
    ans, n = await storage.check_one(b, fetch)
    assert ans.state == "closed" and n == 1 and len(fetch.asked) == 1


async def test_check_one_azure():
    b = storage.classify("exampleacc.blob.core.windows.net", "/media/a.png")
    fetch = FakeFetch({("exampleacc.blob.core.windows.net", "/media" + storage.AZURE_QUERY): ok(200, AZURE_LIST)})
    ans, _ = await storage.check_one(b, fetch)
    assert ans.state == "open" and fetch.asked[0][2] == {"x-ms-version": storage.AZURE_VERSION}
    # нет имени учетной записи в DNS - ее может создать кто угодно; без контейнера - только DNS, без GET
    only = storage.classify("exampleacc.blob.core.windows.net", "")
    fetch = FakeFetch({("exampleacc.blob.core.windows.net", None): ("nxdomain", None, {}, "")})
    ans, n = await storage.check_one(only, fetch)
    assert (ans.state, ans.code, n) == ("missing", "NXDOMAIN", 0) and fetch.asked[0][1] is None


# ---------------------------------------------------------------- находки
def refs_of(*items: tuple[str, str, bool]) -> storage.Refs:
    refs = storage.Refs()
    for host, path, strong in items:
        b = storage.classify(host, path)
        refs.buckets[b] = storage.Seen(PAGE, strong)
    return refs


async def test_scan_findings_and_levels():
    refs = refs_of(("open-bucket.s3.amazonaws.com", "/", False), ("dump-bucket.s3.amazonaws.com", "/", False),
                   ("empty-bucket.s3.amazonaws.com", "/", False), ("gone-js.s3.amazonaws.com", "/app.js", True),
                   ("gone-img.s3.amazonaws.com", "/a.png", False), ("private-bucket.s3.amazonaws.com", "/", False),
                   ("storage.googleapis.com", "/google-assets/a.png", True))
    q = storage.LIST_QUERY
    fetch = FakeFetch({
        ("open-bucket.s3.amazonaws.com", "/" + q): ok(200, s3_list([f"img/{n}.png" for n in range(8)], truncated=True)),
        ("dump-bucket.s3.amazonaws.com", "/" + q): ok(200, s3_list(["a.png", "backup/site-2026.sql.gz"])),
        ("empty-bucket.s3.amazonaws.com", "/" + q): ok(200, s3_list([])),
        ("gone-js.s3.amazonaws.com", "/" + q): ok(404, s3_error("NoSuchBucket")),
        ("gone-img.s3.amazonaws.com", "/" + q): ok(404, s3_error("NoSuchBucket")),
        ("private-bucket.s3.amazonaws.com", "/" + q): ok(403, s3_error("AccessDenied")),
        ("storage.googleapis.com", "/google-assets" + q): ok(404, s3_error("NoSuchBucket")),
    })
    res = await storage.scan(refs, [], GUARD, fetch=fetch)
    got = {f["location"]: f for f in res.findings}
    assert res.ok and len(fetch.asked) == 7  # один GET на бакет
    assert got["https://open-bucket.s3.amazonaws.com/"]["severity"] == "high"
    assert "8 keys on the first page (more on next pages)" in got["https://open-bucket.s3.amazonaws.com/"]["evidence"]
    dump = got["https://dump-bucket.s3.amazonaws.com/"]
    assert dump["severity"] == "critical" and dump["evidence"].index("backup/") < dump["evidence"].index("a.png")
    assert got["https://empty-bucket.s3.amazonaws.com/"]["severity"] == "medium"
    assert got["https://gone-js.s3.amazonaws.com/"]["rule_id"] == "storage.takeover"
    assert got["https://gone-js.s3.amazonaws.com/"]["severity"] == "high"
    assert got["https://gone-img.s3.amazonaws.com/"]["severity"] == "medium"
    # доступ запрещен и имя, которое занять нельзя (google) - не находки
    assert "https://private-bucket.s3.amazonaws.com/" not in got and len(got) == 5
    assert {f["source"] for f in res.findings} == {"storage"}
    states = {i["url"]: i["state"] for i in res.info["items"]}
    assert states["https://private-bucket.s3.amazonaws.com/"] == "closed"
    assert res.info["requests"] == 7 and res.info["found"] == 7


async def test_scan_evidence_is_short_and_clean():
    hostile = ["<img src=x onerror=alert(1)>\x1b[31m.png", "a" * 300 + ".txt"] + [f"f{n}.txt" for n in range(10)]
    refs = refs_of(("example-bucket.s3.amazonaws.com", "/", False))
    body = s3_list([k.replace("<", "&lt;").replace(">", "&gt;") for k in hostile])
    fetch = FakeFetch({("example-bucket.s3.amazonaws.com", "/" + storage.LIST_QUERY): ok(200, body)})
    res = await storage.scan(refs, [], GUARD, fetch=fetch)
    ev = res.findings[0]["evidence"]
    assert "\x1b" not in ev and "a" * 81 not in ev and "f4.txt" not in ev  # до 5 имен, каждое до 80 символов
    assert "<img src=x onerror=alert(1)>" in ev  # текст как есть: экранирует тот, кто выводит (отчет, интерфейс)
    assert "12 keys on the first page" in ev and len(ev) < 1000


async def test_scan_incomplete():
    # сеть не ответила - проход неполный, прошлые находки не закрываются
    refs = refs_of(("example-bucket.s3.amazonaws.com", "/", False))
    res = await storage.scan(refs, [], GUARD, fetch=FakeFetch({}))
    assert not res.ok and res.info["items"][0]["state"] == "unknown"
    # бакетов больше лимита: проверяются первые (подключающие код - первыми), проход неполный
    refs = refs_of(*[(f"b{n}-bucket.s3.amazonaws.com", "/", n == 4) for n in range(5)])
    fetch = FakeFetch({(f"b{n}-bucket.s3.amazonaws.com", "/" + storage.LIST_QUERY): ok(403, s3_error("AccessDenied"))
                       for n in range(5)})
    res = await storage.scan(refs, [], GUARD, fetch=fetch, max_buckets=2)
    assert not res.ok and len(fetch.asked) == 2 and fetch.asked[0][0] == "b4-bucket.s3.amazonaws.com"

    # время вышло
    async def slow(host, path_query, extra):
        await asyncio.sleep(5)

    res = await storage.scan(refs_of(("example-bucket.s3.amazonaws.com", "/", False)), [], GUARD, fetch=slow,
                             budget_s=0.05)
    assert not res.ok


# ---------------------------------------------------------------- S3 на веб-портах объекта
def test_detect_storage_on_port():
    assert storage.detect(200, {"server": "nginx"}, "<html><title>Site</title></html>") is None
    minio = storage.detect(403, {"server": "MinIO", "x-amz-request-id": "1"}, s3_error("AccessDenied"))
    assert minio == {"product": "MinIO"}
    ceph = storage.detect(200, {"server": "Ceph Object Gateway"}, s3_list(["a.txt"]))
    assert ceph["product"] == "Ceph RGW" and ceph["root"]["keys"] == ["a.txt"]
    assert json.loads(json.dumps(ceph)) == ceph  # подсказка лежит в записи порта результата до этапа web storage
    plain = storage.detect(404, {}, s3_error("NoSuchKey", "<Resource>/x</Resource>"))
    assert plain == {"product": "S3"}
    # пустой список бакетов в корне (Timeweb, MinIO без прав) - не листинг
    empty = storage.detect(200, {"server": "MinIO"}, "<ListAllMyBucketsResult><Buckets></Buckets>"
                                                     "</ListAllMyBucketsResult>")
    assert empty == {"product": "MinIO"}


async def test_own_port_buckets(monkeypatch):
    asked = []

    async def fake_get(guard, ip, port, path, host, tls, server_name=None, limit=fingerprint.MAX_READ):
        guard.check(ip)
        asked.append((ip, port, path, host, tls, limit))
        if path.startswith("/media?"):
            return 200, {"content-type": "application/xml"}, s3_list(["2026/report.pdf"])
        return 404, {"content-type": "application/xml"}, s3_error("NoSuchBucket")

    monkeypatch.setattr(storage.fingerprint, "http_get", fake_get)
    refs = storage.Refs(own_hosts={"www.example.invalid"}, own_ports={9000})
    refs.add('<img src="https://www.example.invalid:9000/media/a.png"><img src="https://www.example.invalid:9000/'
             'gone/b.png">', PAGE)
    loc = "https://www.example.invalid:9000"
    root = storage.Answer("open", keys=["x.txt"], count=1)
    own = [storage.OwnPort("192.0.2.10", 9000, True, "www.example.invalid", "www.example.invalid", loc, "MinIO", root)]
    res = await storage.scan(refs, own, GUARD, fetch=FakeFetch({}))
    got = {f["location"]: f for f in res.findings}
    # корень - из ответа главной без запроса, бакет из ссылки - GET через Guard; бакета нет на своем сервере - не захват
    assert set(got) == {loc + "/", loc + "/media"} and res.ok
    assert sorted(a[2] for a in asked) == ["/gone?list-type=2&max-keys=100", "/media?list-type=2&max-keys=100"]
    assert all(a[5] == storage.MAX_LIST for a in asked)
    assert {f["rule_id"] for f in res.findings} == {"storage.listing"}


def test_drop_nuclei_dups():
    found = [{"rule_id": "nuclei.aws-object-listing", "location": "https://192.0.2.10:9000/"},
             {"rule_id": "nuclei.aws-object-listing", "location": "http://192.0.2.10:80/"},
             {"rule_id": "nuclei.other", "location": "https://192.0.2.10:9000/"}]
    storage.drop_nuclei_dups(found, {("https", 9000)})
    assert [f["location"] for f in found] == ["http://192.0.2.10:80/", "https://192.0.2.10:9000/"]


# ---------------------------------------------------------------- запрос к провайдеру
class FakeResolver:
    def __init__(self, answers: dict):
        self.answers = answers
        self.lifetime = 0.0

    async def resolve(self, name, rtype):
        got = self.answers.get((name, rtype), dns.resolver.NoAnswer())
        if isinstance(got, Exception):
            raise got
        return got


def a_rec(ip: str):
    return [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, ip)]


async def test_fetch_public_only_and_get(monkeypatch):
    host = "example-bucket.s3.amazonaws.com"
    sent: list[bytes] = []

    class Writer:
        def write(self, data):
            sent.append(data)

        async def drain(self):
            return None

        def close(self):
            return None

    class Reader:
        def __init__(self):
            self.data = b"HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n\r\n" + s3_list(["a.txt"]).encode()

        async def read(self, n):
            out, self.data = self.data[:n], self.data[n:]
            return out

    async def connect(ip, name):
        assert (ip, name) == ("192.0.2.20", host)
        return Reader(), Writer()

    monkeypatch.setattr(storage, "_connect", connect)
    # адрес не публичный (как у 192.0.2.0/24 без подмены) - не подключаемся
    fetch = storage.make_fetch(GUARD, FakeResolver({(host, "A"): a_rec("192.0.2.20")}))
    assert (await fetch(host, "/" + storage.LIST_QUERY, {}))[0] == "error" and not sent
    real = storage.ip_class
    monkeypatch.setattr(storage, "ip_class", lambda a: "public" if str(a).startswith("192.0.2.") else real(a))
    state, status, _h, body = await fetch(host, "/" + storage.LIST_QUERY, {})
    assert (state, status) == ("ok", 200) and "<Key>a.txt</Key>" in body
    assert sent[0].startswith(b"GET /?list-type=2&max-keys=100 HTTP/1.1\r\nHost: " + host.encode())
    # имени нет в DNS; только DNS - без соединения
    fetch = storage.make_fetch(GUARD, FakeResolver({(host, "A"): dns.resolver.NXDOMAIN()}))
    assert (await fetch(host, None, {}))[0] == "nxdomain"
    fetch = storage.make_fetch(GUARD, FakeResolver({(host, "A"): a_rec("192.0.2.20")}))
    assert (await fetch(host, None, {}))[0] == "ok" and len(sent) == 1


async def test_same_bucket_once_and_azure_account():
    """Один бакет в разных записях (path-style, другой регион) - одна проверка; контейнер в учетной записи Azure,
    которой нет в DNS, - захват: имя учетной записи может занять кто угодно."""
    refs = storage.Refs()
    refs.add('<img src="https://example-bucket.s3.amazonaws.com/a.png"><img src="https://s3.eu-west-1.amazonaws.com/'
             'example-bucket/b.png"><script src="https://exampleacc.blob.core.windows.net/media/app.js"></script>',
             PAGE)
    assert sorted(b.name for b in refs.buckets) == ["example-bucket", "exampleacc/media"]
    fetch = FakeFetch({
        ("example-bucket.s3.amazonaws.com", "/" + storage.LIST_QUERY): ok(403, s3_error("AccessDenied")),
        ("exampleacc.blob.core.windows.net", "/media" + storage.AZURE_QUERY): ("nxdomain", None, {}, ""),
    })
    res = await storage.scan(refs, [], GUARD, fetch=fetch)
    assert [(f["rule_id"], f["severity"], f["location"]) for f in res.findings] == [
        ("storage.takeover", "high", "https://exampleacc.blob.core.windows.net/media")]
    assert "storage account does not exist" in res.findings[0]["evidence"]


# ---------------------------------------------------------------- настоящий формат ответов провайдеров
# Ответы на GET листинга несуществующего бакета (проверены 09.12.2026 анонимным GET со случайным именем; здесь имя и
# идентификаторы заменены синтетикой)
_XML = '<?xml version="1.0" encoding="UTF-8"?>\n'
MISSING_ANSWERS = {
    "aws": (404, "application/xml", _XML + "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not "
            "exist</Message><BucketName>example-bucket</BucketName><RequestId>X1</RequestId><HostId>aGk=</HostId>"
            "</Error>"),
    "yandex": (404, "application/xml; charset=UTF-8", _XML + "<Error><Code>NoSuchBucket</Code><Message>The specified "
               "bucket does not exist.</Message><Resource>/?list-type=2&amp;max-keys=100</Resource><RequestId>x1"
               "</RequestId></Error>"),
    "vk": (404, "application/xml", _XML + "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not "
           "exist</Message><BucketName>example-bucket</BucketName><RequestId>X1</RequestId></Error>"),
    "selectel": (404, "text/xml; charset=utf-8", _XML + "<Error><Code>NoSuchBucket</Code><Message>The specified bucket "
                 "does not exist.</Message><Resource>/</Resource><RequestId>00000000-0000-4000-8000-000000000000"
                 "</RequestId></Error>"),
    "timeweb": (404, "application/xml", _XML.strip() + "<Error><Code>NoSuchBucket</Code><Message></Message><BucketName>"
                "example-bucket</BucketName><RequestId>tx0-ru-1</RequestId><HostId>1-ru-1-ru</HostId></Error>"),
    "gcs": (404, "application/xml; charset=UTF-8", _XML + "<Error><Code>NoSuchBucket</Code><Message>The specified "
            "bucket does not exist.</Message></Error>"),
    "digitalocean": (404, "application/xml", _XML.strip() + "<Error><Code>NoSuchBucket</Code><Message>The specified "
                     "bucket does not exist</Message><Resource>example-bucket/</Resource><RequestId>not available"
                     "</RequestId></Error>"),
}
# path-style Selectel (s3.<пул>.storage.selcloud.ru/<бакет>, srvstorage.kz|uz) на несуществующий бакет - так же,
# как на чужой закрытый
SELECTEL_PATH_DENIED = (403, "text/xml; charset=utf-8", _XML + "<Error><Code>AccessDenied</Code><Message>Access Denied"
                        "</Message><Resource>/files.example.invalid</Resource><RequestId>00000000-0000-4000-8000-"
                        "000000000000</RequestId></Error>")


@pytest.mark.parametrize("provider", sorted(MISSING_ANSWERS))
def test_real_missing_bucket_answers(provider):
    status, ctype, body = MISSING_ANSWERS[provider]
    assert (storage.parse(status, {"content-type": ctype}, body).state, provider) == ("missing", provider)


async def test_selectel_dotted_bucket_takeover():
    """Бакет Selectel с точками в имени (только path-style: сертификат *.s3.<пул>.storage.selcloud.ru к нему не
    подходит). Path-style на несуществующий бакет отвечает AccessDenied - захват не был виден; теперь запрос идет
    на / endpoint с Host <бакет>.<endpoint>, и ответ NoSuchBucket."""
    q = storage.LIST_QUERY
    endpoint = "s3.ru-1.storage.selcloud.ru"
    status, ctype, body = MISSING_ANSWERS["selectel"]
    fetch = FakeFetch({(endpoint, "/" + q): ok(status, body, {"content-type": ctype}),
                       (endpoint, "/files.example.invalid" + q): ok(*SELECTEL_PATH_DENIED[::2],
                                                                     {"content-type": SELECTEL_PATH_DENIED[1]})})
    refs = storage.Refs()
    refs.add(f'<script src="https://{endpoint}/files.example.invalid/app.js"></script>', PAGE)
    res = await storage.scan(refs, [], GUARD, fetch=fetch)
    assert fetch.asked == [(endpoint, "/" + q, {"Host": f"files.example.invalid.{endpoint}"})]
    assert [(f["rule_id"], f["severity"], f["location"]) for f in res.findings] == [
        ("storage.takeover", "high", f"https://{endpoint}/files.example.invalid")]
    # другие провайдеры с точками в имени - обычный path-style без своего Host
    b = storage.classify("storage.yandexcloud.net", "/files.example.invalid/a")
    yandex = ok(404, MISSING_ANSWERS["yandex"][2])
    fetch = FakeFetch({("storage.yandexcloud.net", "/files.example.invalid" + q): yandex})
    assert (await storage.check_one(b, fetch))[0].state == "missing" and fetch.asked[0][2] == {}


async def test_fetch_own_host_header(monkeypatch):
    """Host из extra заменяет заголовок Host; DNS, соединение и имя в сертификате - по хосту endpoint."""
    endpoint = "s3.ru-1.storage.selcloud.ru"
    sent: list[bytes] = []

    class Writer:
        def write(self, data):
            sent.append(data)

        async def drain(self):
            return None

        def close(self):
            return None

    class Reader:
        def __init__(self):
            self.data = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/xml\r\n\r\n" + s3_error("NoSuchBucket").encode()

        async def read(self, n):
            out, self.data = self.data[:n], self.data[n:]
            return out

    async def connect(ip, name):
        assert name == endpoint
        return Reader(), Writer()

    monkeypatch.setattr(storage, "_connect", connect)
    monkeypatch.setattr(storage, "ip_class", lambda a: "public")
    fetch = storage.make_fetch(GUARD, FakeResolver({(endpoint, "A"): a_rec("192.0.2.20")}))
    vhost = f"files.example.invalid.{endpoint}"
    state, status, _h, _b = await fetch(endpoint, "/" + storage.LIST_QUERY, {"Host": vhost})
    assert (state, status) == ("ok", 404)
    head = sent[0].decode()
    assert head.startswith(f"GET /?list-type=2&max-keys=100 HTTP/1.1\r\nHost: {vhost}\r\n")
    assert head.count("Host:") == 1
