"""Проверки 1С:Предприятия (onec.py): имена баз со страницы, поиск публикации с базовым ответом, только GET и
лимит запросов, список пользователей, OData и default.vrd без значений секретов, порты кластера без обмена."""

import json

import pytest

from kaskan_scanner import onec
from kaskan_scanner.guard import Guard

GUARD = Guard(["192.0.2.10"])
HOST = "erp.example.invalid"
LOC = f"https://{HOST}:443"
PLAIN = f"http://{HOST}:80"
PASSWORD = "Qw" + "7rT2" + "zKp9"  # синтетический пароль, собирается из частей
USERS = ["Администратор", "Бухгалтер", "Кладовщик"]
HTML = {"content-type": "text/html; charset=utf-8"}
XML = {"content-type": "application/atomsvc+xml;charset=utf-8"}
TEXT = {"content-type": "text/plain; charset=utf-8"}
BASIC = {"content-type": "text/html", "www-authenticate": 'Basic realm="1C:Enterprise"'}
WEBCLIENT = ('<!DOCTYPE html><html><head><title>1C:Enterprise</title>'
             '<link rel="icon" href="e1csys/mngsrv/favicon.ico?sysver=8.3.22.1709">'
             '<script>var VERSION = "8.3.22.1709"; var BASE = "/buh/ru_RU";</script>'
             '<script src="scripts/mod_main_loader.js?sysver=8.3.22.1709"></script></head><body></body></html>')
ODATA = ('<?xml version="1.0" encoding="UTF-8"?><service xmlns="http://www.w3.org/2007/app" '
         'xmlns:atom="http://www.w3.org/2005/Atom" xml:base="https://erp.example.invalid/buh/odata/standard.odata/">'
         '<workspace><atom:title>Default</atom:title>'
         '<collection href="Catalog_Номенклатура"><atom:title>Catalog_Номенклатура</atom:title></collection>'
         '<collection href="Catalog_Контрагенты"><atom:title>Catalog_Контрагенты</atom:title></collection>'
         '<collection href="Document_РеализацияТоваровУслуг"><atom:title>x</atom:title></collection>'
         '</workspace></service>')
VRD = ('<?xml version="1.0" encoding="UTF-8"?>\n<point xmlns="http://v8.1c.ru/8.2/virtual-resource-system" '
       'xmlns:xs="http://www.w3.org/2001/XMLSchema" base="/buh" '
       f'ib="Srvr=&quot;srv-1c&quot;;Ref=&quot;buh_prod&quot;;Usr=&quot;odata&quot;;Pwd=&quot;{PASSWORD}&quot;;">\n'
       '<standardOdata enable="true" reuseSessions="autouse"/>\n<ws pointEnableCommon="true"/>\n</point>')
WSDL = ('<?xml version="1.0" encoding="UTF-8"?><definitions xmlns="http://schemas.xmlsoap.org/wsdl/" '
        'name="Exchange"><service name="Exchange"/></definitions>')
SOFT404 = '<html><head><title>Компания</title></head><body>Страница {path} не найдена. Мы внедряем 1С</body></html>'
HOME = ('<html><body><a href="/buh/ru_RU/">Вход в 1С</a> <a href="https://other.example.invalid/zup/ru_RU/">чужая</a>'
        '<a href="/buh/ws/Exchange?wsdl">обмен</a></body></html>')


class Site:
    """Ответы по путям; не описанный путь - 404, страница шаблона с кодом 200 или SPA."""

    def __init__(self, files: dict[str, tuple[int, dict, str]], soft404: bool = False, spa: bool = False,
                 text200: bool = False, page404: str = SOFT404):
        self.files, self.soft404, self.spa, self.text200, self.page404 = files, soft404, spa, text200, page404
        self.calls: list[str] = []

    async def get(self, guard, ip, port, path, host, tls, server_name=None, limit=0):
        self.calls.append(path)
        if path in self.files:
            return self.files[path]
        if self.spa:
            return 200, HTML, '<html><head><script src="/assets/app.js"></script></head><body id="root"></body></html>'
        if self.soft404:
            return 200, HTML, self.page404.replace("{path}", path)
        if self.text200:
            return 200, TEXT, "ok\n"
        return 404, HTML, "<html><body><h1>404 Not Found</h1></body></html>"


async def run(monkeypatch, site: Site, found: dict | None = None, tls: bool = True, **kw) -> onec.Result:
    monkeypatch.setattr(onec.fingerprint, "http_get", site.get)
    return await onec.scan(GUARD, "192.0.2.10", 443 if tls else 80, HOST, tls, HOST if tls else None,
                           LOC if tls else PLAIN, found, **kw)


def published(**more) -> dict[str, tuple[int, dict, str]]:
    return {"/buh/ru_RU/": (200, HTML, WEBCLIENT),
            "/buh/ru_RU/e1cib/users": (200, TEXT, "\r\n".join(USERS) + "\r\n"),
            "/buh/odata/standard.odata/": (200, XML, ODATA),
            "/buh/default.vrd": (200, {"content-type": "application/octet-stream"}, VRD),
            "/buh/ws/Exchange?wsdl": (200, {"content-type": "text/xml"}, WSDL), **more}


# ---------------------------------------------------------------- подсказки с главной
def test_hints_from_links_redirect_and_root():
    got = onec.hints({}, HOME, HOST)
    # чужой хост не в счет, сервис - из ссылки
    assert got == {"names": [["buh", "ru_RU"]], "services": [["buh", "ws", "Exchange"]]}
    got = onec.hints({"location": f"https://{HOST}/trade/en_US/"}, "", HOST)
    assert got == {"names": [["trade", "en_US"]]}
    assert onec.hints({"location": "/portal/"}, "", HOST) == {"names": [["portal", "ru_RU"]]}
    assert onec.hints({"location": "https://other.example.invalid/buh/ru_RU/"}, "", HOST) is None
    root = onec.hints({}, WEBCLIENT, HOST)["root"]
    assert root["version"] == "8.3.22.1709" and "e1csys" in root["signs"]


def test_hints_ignore_articles_and_static():
    article = ('<p>Внедряем 1С:Предприятие 8.3, ссылки вида https://host/base/#e1cib/list/Справочник.Товары</p>'
               '<script src="/static/js/app.js"></script><img src="/img/ru/logo.png">')
    got = onec.hints({}, article, HOST)
    # один признак платформы (e1cib) - не веб-клиент в корне; /img/ru/ - только слабое имя
    assert got is None or "root" not in got
    assert onec.hints({}, '<a href="/kaskan-x/ru_RU/">x</a><a href="/app.js/ru/">', HOST) is None


# ---------------------------------------------------------------- проверки с подменой http_get
async def test_scan_finds_publication_and_hides_secrets(monkeypatch):
    site = Site(published())
    res = await run(monkeypatch, site, onec.hints({}, HOME, HOST))
    assert res.complete and res.bases == ["/buh"]
    assert len(site.calls) == res.requests <= onec.MAX_REQUESTS
    assert site.calls[0].startswith("/kaskan-") and site.calls[0].endswith("/ru_RU/")
    # имя со страницы - первым, после находки - проверки базы, типовые имена до лимита баз
    assert site.calls[1] == "/buh/ru_RU/"
    assert "/buh/ru_RU/e1cib/users" in site.calls and "/buh/ws/Exchange?wsdl" in site.calls
    got = {f["rule_id"]: f for f in onec.findings(res)}
    assert set(got) == {"onec.webclient", "onec.users_list", "onec.odata_open", "onec.vrd_exposed", "onec.services"}
    assert {f["source"] for f in got.values()} == {"onec"}
    web = got["onec.webclient"]
    assert web["severity"] == "low" and web["location"] == LOC + "/buh/ru_RU/" and "8.3.22.1709" in web["evidence"]
    assert "3 names (hidden)" in got["onec.users_list"]["evidence"]
    od = got["onec.odata_open"]
    assert od["severity"] == "critical" and "3 entity sets (Catalog 2, Document 1)" in od["evidence"]
    vrd = got["onec.vrd_exposed"]
    assert vrd["severity"] == "critical"
    assert "Srvr=***; Ref=***; Usr=***; Pwd=***" in vrd["evidence"]
    assert f"({len(PASSWORD)} chars, hidden)" in vrd["evidence"] and "publishes OData, web services" in vrd["evidence"]
    assert got["onec.services"]["severity"] == "medium" and "ws/Exchange: WSDL" in got["onec.services"]["evidence"]
    dump = json.dumps(list(got.values()), ensure_ascii=False)
    # ни пароля, ни строки соединения, ни имен пользователей, ни имен справочников
    for secret in (PASSWORD, PASSWORD[:4], "srv-1c", "buh_prod", "Номенклатура", *USERS):
        assert secret not in dump, secret


async def test_typical_names_without_hints(monkeypatch):
    site = Site({"/zup/ru_RU/": (200, HTML, WEBCLIENT.replace("/buh/", "/zup/"))})
    res = await run(monkeypatch, site)
    assert res.bases == ["/zup"] and res.complete
    names = [p.split("/")[1] for p in site.calls[1:] if p.endswith("/ru_RU/")]
    assert names == list(onec.NAMES)  # все типовые имена, по одному GET
    assert [f["rule_id"] for f in onec.findings(res)] == ["onec.webclient"]
    # без 1С: базовый запрос и имена - и ничего больше
    site = Site({})
    res = await run(monkeypatch, site)
    assert res.complete and res.hits == {} and res.bases == []
    assert len(site.calls) == 1 + len(onec.NAMES)


async def test_root_publication(monkeypatch):
    site = Site({"/ru_RU/e1cib/users": (200, TEXT, "Admin\r\n"), "/odata/standard.odata/": (404, HTML, "")})
    res = await run(monkeypatch, site, onec.hints({}, WEBCLIENT, HOST))
    assert res.bases[0] == "/"
    got = {f["rule_id"]: f for f in onec.findings(res)}
    assert got["onec.webclient"]["location"] == LOC + "/" and "onec.users_list" in got


@pytest.mark.parametrize("kind", ["soft404", "spa", "text200"])
async def test_no_false_findings_on_catch_all(monkeypatch, kind):
    site = Site({}, **{kind: True})
    res = await run(monkeypatch, site, onec.hints({}, HOME, HOST))
    assert res.complete and res.hits == {} and res.bases == []


async def test_soft404_with_1c_words_and_closed_paths(monkeypatch):
    # страница 404 сайта интегратора с теми же признаками на любом пути - не публикация
    monkeypatch.setattr(onec, "NAMES", ("buh",))
    res = await run(monkeypatch, Site({}, soft404=True, page404=WEBCLIENT + "{path}"))
    assert res.hits == {}
    # закрытые пути публикации: нет находок, кроме самого веб-клиента
    site = Site(published(**{"/buh/ru_RU/e1cib/users": (200, TEXT, ""),
                             "/buh/odata/standard.odata/": (404, HTML, "<html>Not found</html>"),
                             "/buh/default.vrd": (403, HTML, "<html>Forbidden</html>"),
                             "/buh/ws/Exchange?wsdl": (404, HTML, "")}))
    res = await run(monkeypatch, site, onec.hints({}, HOME, HOST))
    assert [f["rule_id"] for f in onec.findings(res)] == ["onec.webclient"]


async def test_odata_with_password_and_basic_over_http(monkeypatch):
    files = published(**{"/buh/odata/standard.odata/": (401, BASIC, ""),
                         "/buh/ws/Exchange?wsdl": (401, BASIC, ""),
                         "/buh/default.vrd": (404, HTML, ""),
                         "/buh/ru_RU/e1cib/users": (200, TEXT, "")})
    res = await run(monkeypatch, Site(files), onec.hints({}, HOME, HOST), tls=False)
    got = {f["rule_id"]: f for f in onec.findings(res)}
    assert set(got) == {"onec.webclient", "onec.odata_published", "onec.services", "onec.basic_http"}
    assert got["onec.odata_published"]["severity"] == "low"
    assert 'Basic realm="1C:Enterprise"' in got["onec.odata_published"]["evidence"]
    assert got["onec.services"]["severity"] == "low"
    assert got["onec.basic_http"]["location"] == PLAIN + "/buh/odata/standard.odata/"
    assert len(res.hits["basic_http"]) == 1
    # по https пароль по Basic - не находка basic_http
    res = await run(monkeypatch, Site(files), onec.hints({}, HOME, HOST))
    assert "basic_http" not in res.hits and "odata_auth" in res.hits


async def test_old_platform_and_empty_odata(monkeypatch):
    old = WEBCLIENT.replace("8.3.22.1709", "8.3.16.1148")
    empty = ODATA.split("<workspace>")[0] + "<workspace><atom:title>Default</atom:title></workspace></service>"
    site = Site(published(**{"/buh/ru_RU/": (200, HTML, old), "/buh/odata/standard.odata/": (200, XML, empty)}))
    got = {f["rule_id"]: f for f in onec.findings(await run(monkeypatch, site, onec.hints({}, HOME, HOST)))}
    web = got["onec.webclient"]
    assert web["severity"] == "medium" and "CVE-2021-3131" in web["evidence"]
    assert web["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2021-3131"]
    assert got["onec.odata_open"]["severity"] == "medium" and "no entity sets" in got["onec.odata_open"]["evidence"]


async def test_vrd_without_password(monkeypatch):
    vrd = VRD.replace(f";Usr=&quot;odata&quot;;Pwd=&quot;{PASSWORD}&quot;", "")
    site = Site(published(**{"/buh/default.vrd": (200, TEXT, vrd)}))
    got = {f["rule_id"]: f for f in onec.findings(await run(monkeypatch, site, onec.hints({}, HOME, HOST)))}
    assert got["onec.vrd_exposed"]["severity"] == "medium"
    assert "Srvr=***; Ref=***" in got["onec.vrd_exposed"]["evidence"] and "password" not in got[
        "onec.vrd_exposed"]["evidence"]


async def test_budget_errors_and_methods(monkeypatch):
    # много баз на странице: не больше MAX_BASES публикаций и MAX_REQUESTS запросов
    page = "".join(f'<a href="/b{n}/ru_RU/">' for n in range(10))
    files = {f"/b{n}/ru_RU/": (200, HTML, WEBCLIENT) for n in range(10)}
    site = Site(files)
    res = await run(monkeypatch, site, onec.hints({}, page, HOST))
    assert len(res.bases) == onec.MAX_BASES and res.requests <= onec.MAX_REQUESTS and res.complete
    # худший случай по числу запросов укладывается в лимит
    assert 1 + onec.MAX_HINTS + len(onec.NAMES) + 1 + onec.MAX_BASES * 3 + onec.MAX_SERVICES <= onec.MAX_REQUESTS
    monkeypatch.setattr(onec, "MAX_REQUESTS", 5)
    site = Site({})
    res = await run(monkeypatch, site)
    assert len(site.calls) == 5 and not res.complete
    monkeypatch.undo()
    site = Site({})
    res = await run(monkeypatch, site, budget_s=0)
    assert site.calls == [] and not res.complete
    # ошибка сервера на пути проверки - проход неполный (прошлые находки не закрываются)
    res = await run(monkeypatch, Site({"/bp/ru_RU/": (502, HTML, "Bad Gateway")}))
    assert not res.complete and res.hits == {}


# ---------------------------------------------------------------- порты кластера
def test_cluster_ports():
    silent = [{"port": 1540, "service": ""}, {"port": 1541, "service": "", "http": {"error": "ConnectionResetError"}},
              {"port": 22, "banner": "SSH-2.0-OpenSSH_9.6"}]
    got = onec.cluster_findings("192.0.2.10", silent, True)
    assert [(f["rule_id"], f["severity"], f["location"]) for f in got] == [
        ("onec.cluster_ports", "medium", "192.0.2.10:1541")]
    assert "1540 (ragent), 1541 (rmngr)" in got[0]["evidence"] and "not used" in got[0]["evidence"]
    assert onec.cluster_findings("192.0.2.10", silent, False) == []  # не публичный адрес
    assert onec.cluster_findings("192.0.2.10", silent[1:], True) == []  # один 1541 - мало
    # порт ответил как другая служба (HTTP, баннер, TLS) - не кластер
    for other in ({"http": {"status": 200}, "scheme": "http"}, {"banner": "220 ftp"}, {"alpn": "h2"},
                  {"svc": {"product": "nginx"}}):
        items = [{"port": 1540, **other}, {"port": 1541}]
        assert onec.cluster_findings("192.0.2.10", items, True) == [], other


async def test_external_hints_without_requests(monkeypatch):
    """inspect_port: подсказки 1С - по уже полученной главной, без запросов."""
    from kaskan_scanner import external

    calls: list[str] = []

    async def no_get(*a, **kw):
        calls.append(a[3])
        return 404, {}, ""

    async def probe(guard, ip, port, tls, host, keep_body=False):
        return {"status": 200, "headers": {"server": "nginx"}, "title": "", "body": HOME,
                "all_headers": {"content-type": "text/html"}, "cookies": []}

    async def nothing(*a, **kw):
        return None

    async def no_checks(*a, **kw):
        return []

    async def resp404(*a, **kw):
        return 404, {}, ""

    async def error_probes(*a, **kw):
        return [], [], [], ""

    monkeypatch.setattr(external.discovery, "http_probe", probe)
    monkeypatch.setattr(external.fingerprint, "http_get", no_get)
    monkeypatch.setattr(external.fingerprint, "http_request", resp404)
    monkeypatch.setattr(external.fingerprint, "tls_alpn", nothing)
    monkeypatch.setattr(external.fingerprint, "error_probes", error_probes)
    monkeypatch.setattr(external.checks, "service_checks", no_checks)
    item, _ = await external.inspect_port(GUARD, "192.0.2.10", 80, HOST, None, None)
    assert item["onec"] == {"names": [["buh", "ru_RU"]], "services": [["buh", "ws", "Exchange"]]}
    assert calls == []
    assert {1540, 1541, 1545, 1560} <= external.INFRA_PORTS
