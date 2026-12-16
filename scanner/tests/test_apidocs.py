"""Документация API и служебные эндпоинты (apidocs.py): разбор OpenAPI 2/3 в JSON и YAML без разворачивания $ref,
лимиты (размер, глубина, число путей, псевдонимы YAML), поиск спецификации через Swagger UI, интроспекция GraphQL
только GET, Spring Boot Actuator (env без значений, heapdump не запрашивается), страницы отладки Django и Rails,
только GET и лимит запросов, неполное покрытие, дубли nuclei. Адреса и данные синтетические."""

import json
from urllib.parse import unquote

import pytest

from kaskan_scanner import apidocs
from kaskan_scanner.guard import Guard

GUARD = Guard(["192.0.2.10"])
HOST = "api.example.invalid"
LOC = f"https://{HOST}:443"
HTML = {"content-type": "text/html; charset=utf-8"}
JSON = {"content-type": "application/json"}
NOT_FOUND = (404, HTML, "<html><body><h1>404 Not Found</h1></body></html>")
OWN = {HOST, "192.0.2.10"}

OPENAPI3 = {
    "openapi": "3.0.3",
    "info": {"title": "Shop API\x00<script>", "version": "1.4.0"},
    "servers": [{"url": "https://api.example.invalid/v1"}, {"url": "http://10.20.30.40:8080/v1"},
                {"url": "http://orders-backend:9000"}, {"url": "https://api-staging.example.invalid"},
                {"url": "/relative"}, {"url": "{scheme}://{host}"}],
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"},
                                       "key": {"type": "apiKey", "in": "header", "name": "X-Key"}},
                   "schemas": {"Node": {"$ref": "#/components/schemas/Node"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/products": {"get": {"security": []}, "post": {}},
        "/products/{id}": {"get": {}, "put": {}, "delete": {"security": []}, "parameters": [{"$ref": "#/x"}]},
        "/orders": {"post": {"security": [{}, {"bearer": []}]}, "patch": {"security": [{"key": []}]}},
        "/loop": {"$ref": "#/paths/~1loop"},
    },
}
SWAGGER2_YAML = """swagger: '2.0'
info:
  title: Legacy API
  version: '2'
host: api.corp
basePath: /api
schemes: [http]
securityDefinitions:
  basic:
    type: basic
paths:
  /users:
    get:
      responses: {}
    post:
      responses: {}
  /users/{id}:
    delete:
      security:
        - basic: []
      responses: {}
    put:
      $ref: '#/paths/~1users/post'
"""


class Site:
    """Ответы по путям; не описанный путь - 404 (или SPA, или ошибка)."""

    def __init__(self, files: dict, spa: bool = False, error: int = 0, base: tuple | None = None):
        self.files, self.spa, self.error, self.base = files, spa, error, base
        self.calls: list[tuple[str, str, dict]] = []

    async def request(self, guard, ip, port, method, path, host, tls, server_name=None, extra=None, limit=0):
        self.calls.append((method, path, dict(extra or {})))
        if path.startswith("/kaskan-") and self.base is not None:
            return self.base
        bare = path.split("?", 1)[0] if "?query=" in path else path
        if bare in self.files:
            return self.files[bare]
        if self.error:
            return self.error, HTML, "<html>error</html>"
        if self.spa:
            return 200, HTML, '<html><head><script src="/assets/app.js"></script></head><body id="root"></body></html>'
        return NOT_FOUND

    def paths(self) -> list[str]:
        return [p for _m, p, _e in self.calls]


async def run(monkeypatch, site: Site, found: dict | None = None, links: list[str] | None = None, **kw):
    monkeypatch.setattr(apidocs.fingerprint, "http_request", site.request)
    return await apidocs.scan(GUARD, "192.0.2.10", 443, HOST, True, HOST, LOC, found, links, own=OWN, **kw)


def by_rule(res) -> dict[str, dict]:
    return {f["rule_id"]: f for f in apidocs.findings(res)}


# ---------------------------------------------------------------- разбор спецификаций
def test_openapi3_json_analysis():
    spec = apidocs.analyze_spec(apidocs.load_doc(json.dumps(OPENAPI3)), "/openapi.json", OWN)
    assert (spec.kind, spec.version, spec.api_version) == ("openapi", "3.0.3", "1.4.0")
    assert "\x00" not in spec.title and spec.title.startswith("Shop API")
    assert spec.paths == 4 and spec.operations == 7 and spec.write == 5
    # глобальный bearer: без защиты только security: [] и альтернатива {} (вход не нужен)
    assert spec.noauth == 2 and spec.noauth_examples == ["DELETE /products/{id}", "POST /orders"]
    assert spec.schemes == ["http (bearer)", "apiKey (header)"] and spec.global_security
    assert spec.internal == ["10.20.30.40 (private address)", "orders-backend (internal name)"]
    assert spec.stages == ["api-staging.example.invalid"]
    assert "/relative" in spec.servers and len(spec.servers) == 5


def test_swagger2_yaml_analysis():
    doc = apidocs.load_doc(SWAGGER2_YAML)
    spec = apidocs.analyze_spec(doc, "/swagger.yaml", OWN)
    assert (spec.kind, spec.version, spec.title) == ("swagger", "2.0", "Legacy API")
    # $ref вместо операции не разворачивается, но операция есть
    assert spec.operations == 4 and spec.write == 3
    assert spec.noauth == 2 and spec.noauth_examples == ["POST /users", "PUT /users/{id}"]
    assert spec.schemes == ["basic"] and not spec.global_security
    assert spec.servers == ["http://api.corp/api"] and spec.internal == ["api.corp (internal domain)"]


def test_not_specs_and_broken_documents():
    assert apidocs.analyze_spec({"openapi": "3.0.0", "paths": []}, "/x", OWN) is None
    assert apidocs.analyze_spec({"paths": {}}, "/x", OWN) is None
    assert apidocs.analyze_spec(["openapi"], "/x", OWN) is None
    assert apidocs.load_doc('{"openapi": "3.0.0", "paths": {') is None
    assert apidocs.load_doc("<html>openapi: 3</html>") is None
    # глубокая вложенность и огромные числа не роняют разбор
    assert apidocs.load_doc("[" * 200000 + "]" * 200000) is None
    assert apidocs.load_doc("openapi: 3.0.0\npaths: " + "[" * 50000 + "]" * 50000) is None
    deep = "openapi: 3.0.0\npaths:\n" + "".join(" " * (n + 1) + f"a{n}:\n" for n in range(500))
    assert apidocs.load_doc(deep) is None
    flow = apidocs.load_doc("openapi: 3.0.0\npaths: {'/a': {get: {}}}\n")
    assert flow == {"openapi": "3.0.0", "paths": {"/a": {"get": {}}}}
    # теги Python в YAML безопасный загрузчик не исполняет
    assert apidocs.load_doc("openapi: 3.0.0\npaths: !!python/object/apply:os.system ['id']\n") is None


def test_yaml_aliases_and_recursion_are_bounded():
    # «миллион смешков»: псевдонимы ссылаются на один объект, разбор не разворачивает их
    lol = "openapi: 3.0.0\na: &a [x, x, x, x, x, x, x, x, x, x]\n"
    prev = "a"
    for n in range(1, 9):
        lol += f"l{n}: &l{n} [" + ", ".join([f"*{prev}"] * 10) + "]\n"
        prev = f"l{n}"
    lol += f"paths:\n  /bomb:\n    get: *{prev}\n    post: {{}}\n  /self: &s\n    get: {{}}\n    self: *s\n"
    spec = apidocs.analyze_spec(apidocs.load_doc(lol), "/openapi.yaml", OWN)
    assert spec.paths == 2 and spec.operations == 2 and spec.noauth == 1


def test_large_and_truncated_specs(monkeypatch):
    monkeypatch.setattr(apidocs, "MAX_PATH_ITEMS", 50)
    many = {"openapi": "3.1.0", "paths": {f"/p{n}": {"post": {}} for n in range(500)}}
    spec = apidocs.analyze_spec(many, "/openapi.json", OWN)
    assert spec.truncated and spec.paths == 50 and spec.noauth == 50 and len(spec.noauth_examples) == apidocs.EXAMPLES
    res = apidocs.Result(specs=[spec], web_loc=LOC)
    noauth = by_rule(res)["apidocs.openapi_noauth"]
    assert "50 of 50" in noauth["evidence"] and "and 42 more" in noauth["evidence"]
    assert "only the first 50 paths" in by_rule(res)["apidocs.openapi"]["evidence"]
    # YAML больше лимита не разбирается, но признак спецификации остается
    big = "openapi: 3.0.0\npaths:\n" + "".join(f"  /p{n}:\n    get: {{}}\n" for n in range(60000))
    assert len(big) > apidocs.YAML_MAX and apidocs.load_doc(big) is None and apidocs.looks_like_spec(big)
    # обрезанный JSON - тоже
    cut = json.dumps(many)[:3000]
    assert apidocs.load_doc(cut) is None and apidocs.looks_like_spec(cut)


def test_classify_hosts():
    assert apidocs.classify_host("192.168.1.5", OWN) == ("private address", "")
    assert apidocs.classify_host("127.0.0.1", OWN) == ("", "")
    assert apidocs.classify_host("localhost", OWN) == ("", "")
    assert apidocs.classify_host("db.cluster.local", OWN)[0] == "internal domain"
    assert apidocs.classify_host("dev.example.invalid", OWN) == ("", "dev")
    assert apidocs.classify_host("192.0.2.10", OWN) == ("", "")  # сам объект
    assert apidocs.classify_host(HOST, OWN) == ("", "")
    # публичный адрес не помечается (документационные сети ipaddress считает частными, поэтому без примера)


# ---------------------------------------------------------------- поиск спецификации
async def test_spec_on_typical_path_stops_search(monkeypatch):
    site = Site({"/v3/api-docs": (200, JSON, json.dumps(OPENAPI3))})
    res = await run(monkeypatch, site)
    assert [s.path for s in res.specs] == ["/v3/api-docs"] and res.complete
    paths = site.paths()
    assert all(m == "GET" for m, _p, _e in site.calls) and len(paths) == res.requests <= apidocs.MAX_REQUESTS
    # дальше типовых путей и страниц UI не идем
    assert "/v2/api-docs" not in paths and "/swagger-ui.html" not in paths and "/actuator" not in paths
    got = by_rule(res)
    assert set(got) == {"apidocs.openapi", "apidocs.openapi_noauth", "apidocs.openapi_internal"}
    assert {f["source"] for f in got.values()} == {"apidocs"}
    assert got["apidocs.openapi"]["location"] == LOC + "/v3/api-docs" and got["apidocs.openapi"]["severity"] == "low"
    assert "4 paths, 7 operations, 5 change data" in got["apidocs.openapi"]["evidence"]
    assert "stand names: api-staging.example.invalid" in got["apidocs.openapi"]["evidence"]
    assert got["apidocs.openapi_noauth"]["severity"] == "medium"
    assert "DELETE /products/{id}" in got["apidocs.openapi_noauth"]["evidence"]
    assert "not called" in got["apidocs.openapi_noauth"]["evidence"]
    assert "10.20.30.40" in got["apidocs.openapi_internal"]["evidence"]
    inv = apidocs.inventory(res)
    assert inv == [{"kind": "openapi", "path": "/v3/api-docs", "spec": "openapi", "version": "3.0.3", "paths": 4,
                    "operations": 7, "write": 5, "noauth": 2, "schemes": ["http (bearer)", "apiKey (header)"]}]


async def test_plain_site_budget(monkeypatch):
    site = Site({})
    res = await run(monkeypatch, site)
    assert res.complete and not apidocs.findings(res) and apidocs.inventory(res) == []
    # базовый, типовые пути, GraphQL, страницы UI; /actuator без признаков Java не спрашиваем
    assert res.requests == 1 + len(apidocs.SPEC_PATHS) + len(apidocs.GRAPHQL_PATHS) + len(apidocs.UI_PATHS) == 16
    assert "/actuator" not in site.paths()
    spa = Site({}, spa=True)
    res = await run(monkeypatch, spa)
    assert res.complete and not apidocs.findings(res) and res.requests == 16


async def test_swagger_ui_chain(monkeypatch):
    ui = ('<html><head><title>Swagger UI</title><link rel="stylesheet" href="./swagger-ui.css"></head><body>'
          '<div id="swagger-ui"></div><script src="./swagger-ui-bundle.js"></script>'
          '<script src="./swagger-initializer.js?v=1" charset="UTF-8"></script></body></html>')
    init = ("window.onload = function() { window.ui = SwaggerUIBundle({"
            ' url: "https://petstore.example.invalid/v2/swagger.json",'
            ' configUrl: "/internal/api-docs/swagger-config", dom_id: "#swagger-ui" }); };')
    config = {"configUrl": "/internal/api-docs/swagger-config", "urls": [
        {"url": "/internal/api-docs/public", "name": "public"}, {"url": "/internal/api-docs/admin", "name": "admin"},
        {"url": "https://other.example.invalid/spec.json", "name": "x"}]}
    admin = dict(OPENAPI3, paths={"/admin/users": {"delete": {}}}, info={"title": "Admin"})
    site = Site({"/swagger-ui/index.html": (200, HTML, ui), "/swagger-ui/swagger-initializer.js?v=1": (200, {}, init),
                 "/internal/api-docs/swagger-config": (200, JSON, json.dumps(config)),
                 "/internal/api-docs/public": (200, JSON, json.dumps(OPENAPI3)),
                 "/internal/api-docs/admin": (200, JSON, json.dumps(admin))})
    res = await run(monkeypatch, site)
    assert [s.path for s in res.specs] == ["/internal/api-docs/public", "/internal/api-docs/admin"]
    assert not {"/v2/swagger.json", "/spec.json"} & set(site.paths())  # чужой хост не запрашивается
    assert res.complete


async def test_fastapi_docs_and_crawl_links(monkeypatch):
    docs = ("<!DOCTYPE html><html><head><title>FastAPI - Swagger UI</title></head><body><div id=\"swagger-ui\">"
            "</div><script>const ui = SwaggerUIBundle({url: '/service/openapi.json', dom_id: '#swagger-ui'})"
            "</script></body></html>")
    site = Site({"/docs": (200, HTML, docs), "/service/openapi.json": (200, JSON, json.dumps(OPENAPI3))})
    res = await run(monkeypatch, site)
    assert [s.path for s in res.specs] == ["/service/openapi.json"]
    # ссылка из страниц обхода
    bodies = {"/": f'<a href="https://{HOST}/dev/api-docs.json">API</a><a href="/about">x</a>'
                   '<script>const api = "/v2/graphql"; const css = "/static/swagger-ui.css"</script>'
                   '<a href="https://other.example.invalid/swagger.json">ext</a><a href="/logout?swagger=1">x</a>'}
    got = apidocs.links(bodies, HOST, "192.0.2.10", 443, True)
    assert got == ["/dev/api-docs.json", "/v2/graphql"]
    site = Site({"/dev/api-docs.json": (200, JSON, json.dumps(OPENAPI3))})
    res = await run(monkeypatch, site, links=got)
    assert [s.path for s in res.specs] == ["/dev/api-docs.json"]
    assert any(p.startswith("/v2/graphql?query=") for p in site.paths())


async def test_unparsed_spec_is_still_documentation(monkeypatch):
    cut = json.dumps({"openapi": "3.0.0", "paths": {f"/p{n}": {"get": {}} for n in range(100)}})[:2000]
    site = Site({"/openapi.json": (200, JSON, cut)})
    res = await run(monkeypatch, site)
    got = by_rule(res)
    assert set(got) == {"apidocs.openapi"} and "not analyzed" in got["apidocs.openapi"]["evidence"]
    assert apidocs.inventory(res) == [{"kind": "openapi", "path": "/openapi.json", "spec": "openapi", "version": ""}]


async def test_incomplete_on_errors_and_budget(monkeypatch):
    res = await run(monkeypatch, Site({"/swagger.json": (502, HTML, "bad gateway")}))
    assert not res.complete
    # сайт, который и на несуществующий путь отвечает 500, - так отвечает на все: это не сбой
    res = await run(monkeypatch, Site({}, error=500, base=(500, HTML, "error")))
    assert res.complete
    res = await run(monkeypatch, Site({}), budget_s=0)
    assert not res.complete and res.requests == 0
    monkeypatch.setattr(apidocs, "MAX_REQUESTS", 5)
    res = await run(monkeypatch, Site({}))
    assert not res.complete and res.requests == 5


# ---------------------------------------------------------------- GraphQL
SCHEMA = {"data": {"__schema": {
    "queryType": {"name": "Query", "fields": [{"name": "me"}, {"name": "orders"}]},
    "mutationType": {"name": "Mutation", "fields": [{"name": f"m{n}"} for n in range(10)] + [{"name": "deleteUser"}]},
    "subscriptionType": {"name": "Subscription"},
    "types": [{"name": "Query", "kind": "OBJECT"}, {"name": "User", "kind": "OBJECT"},
              {"name": "__Schema", "kind": "OBJECT"}, {"name": "String", "kind": "SCALAR"}]}}}


async def test_graphql_introspection_get_only(monkeypatch):
    site = Site({"/api/graphql": (200, JSON, json.dumps(SCHEMA))})
    res = await run(monkeypatch, site)
    got = by_rule(res)["apidocs.graphql_introspection"]
    assert got["severity"] == "medium" and got["location"] == LOC + "/api/graphql"
    assert "3 types, 2 queries, 11 mutations" in got["evidence"] and "subscriptions: yes" in got["evidence"]
    assert "m0, m1" in got["evidence"] and "and 3 more" in got["evidence"] and "no mutation was run" in got["evidence"]
    calls = [(m, p, e) for m, p, e in site.calls if "?query=" in p]
    assert [p.split("?")[0] for _m, p, _e in calls] == ["/graphql", "/api/graphql"]
    for method, path, extra in calls:
        assert method == "GET" and extra == {"apollo-require-preflight": "true"}
        # только запрос схемы: операции mutation нет
        assert unquote(path.split("?query=")[1]) == apidocs.INTROSPECTION and apidocs.INTROSPECTION.startswith("query{")
    assert apidocs.inventory(res)[0] == {"kind": "graphql", "path": "/api/graphql", "introspection": True,
                                         "types": 3, "mutations": 11}


async def test_graphql_introspection_disabled_and_not_graphql(monkeypatch):
    off = {"errors": [{"message": "GraphQL introspection is not allowed by Apollo Server"}]}
    res = await run(monkeypatch, Site({"/graphql": (400, JSON, json.dumps(off))}))
    assert not apidocs.findings(res)
    assert apidocs.inventory(res) == [{"kind": "graphql", "path": "/graphql", "introspection": False, "types": 0,
                                       "mutations": 0}]
    other = {"errors": [{"message": "Not found"}]}
    res = await run(monkeypatch, Site({"/graphql": (404, JSON, json.dumps(other)), "/api/graphql": (200, JSON, "[1]")}))
    assert apidocs.inventory(res) == []


# ---------------------------------------------------------------- Spring Boot Actuator
INDEX = {"_links": {"self": {"href": "http://10.1.2.3:8080/actuator", "templated": False},
                    "health": {"href": "http://10.1.2.3:8080/actuator/health", "templated": False},
                    "health-path": {"href": "http://10.1.2.3:8080/actuator/health/{*path}", "templated": True},
                    "env": {"href": "http://10.1.2.3:8080/actuator/env", "templated": False},
                    "env-toMatch": {"href": "http://10.1.2.3:8080/actuator/env/{toMatch}", "templated": True},
                    "heapdump": {"href": "http://10.1.2.3:8080/actuator/heapdump", "templated": False},
                    "mappings": {"href": "http://10.1.2.3:8080/actuator/mappings", "templated": False}}}
ENV = {"activeProfiles": ["prod"], "propertySources": [
    {"name": "server.ports", "properties": {"local.server.port": {"value": 8080}}},
    {"name": "systemEnvironment", "properties": {
        "DB_PASS": {"value": "Synthetic-Pa55"}, "API_KEY": {"value": "******"},
        "SPRING_DATASOURCE_URL": {"value": "jdbc:postgresql://app:Synth3tic@10.1.2.4/shop"},
        "HOME": {"value": "/root"}}}]}
MAPPINGS = {"contexts": {"application": {"mappings": {"dispatcherServlets": {"dispatcherServlet": [
    {"handler": "com.example.UserController#create()", "predicate": "{POST [/api/users]}",
     "details": {"requestMappingConditions": {"methods": ["POST"], "patterns": ["/api/users"]}}},
    {"handler": "com.example.UserController#list()", "predicate": "{GET [/api/users]}",
     "details": {"requestMappingConditions": {"methods": ["GET"], "patterns": ["/api/users"]}}},
    {"handler": "com.example.UserController#remove()", "predicate": "{DELETE [/api/users/{id}]}"},
    {"handler": "Actuator web endpoint 'env'", "predicate": "{GET [/actuator/env]}"},
    {"handler": "org.springframework.boot.autoconfigure.web.servlet.error.BasicErrorController#error()",
     "predicate": "{ [/error]}"}]}}}}}


async def test_actuator_env_masked_and_heapdump_not_requested(monkeypatch):
    site = Site({"/actuator": (200, JSON, json.dumps(INDEX)), "/actuator/env": (200, JSON, json.dumps(ENV)),
                 "/actuator/mappings": (200, JSON, json.dumps(MAPPINGS))})
    res = await run(monkeypatch, site, {"java": ["cookie JSESSIONID"]})
    assert "/actuator/heapdump" not in site.paths()
    got = by_rule(res)
    act = got["apidocs.actuator"]
    assert act["severity"] == "high" and act["location"] == LOC + "/actuator"
    assert "lists 4 endpoints: health, env, heapdump, mappings" in act["evidence"]
    assert "heapdump is listed - not requested" in act["evidence"]
    assert "mappings: 3 routes, 2 change data (POST /api/users, DELETE /api/users/{id})" in act["evidence"]
    assert "10.1.2.3 (private address)" in act["evidence"]
    env = got["apidocs.actuator_env"]
    assert env["severity"] == "high" and env["location"] == LOC + "/actuator/env"
    assert "5 properties in 2 sources, values shown for 4" in env["evidence"]
    assert "DB_PASS (14 chars)" in env["evidence"] and "SPRING_DATASOURCE_URL" in env["evidence"]
    assert "profiles: prod" in env["evidence"]
    # значения не попадают никуда
    dump = json.dumps([apidocs.findings(res), apidocs.inventory(res)])
    for secret in ("Synthetic-Pa55", "Synth3tic", "/root"):
        assert secret not in dump
    assert apidocs.inventory(res)[0]["endpoints"] == ["health", "env", "heapdump", "mappings"]


async def test_actuator_boot3_masked_and_harmless(monkeypatch):
    masked = {"propertySources": [{"name": "systemEnvironment", "properties": {
        "DB_PASS": {"value": "******"}, "PATH": {"value": "******"}}}]}
    site = Site({"/actuator": (200, JSON, json.dumps(INDEX)), "/actuator/env": (200, JSON, json.dumps(masked))})
    got = by_rule(await run(monkeypatch, site, {"java": ["Server header"]}))
    assert got["apidocs.actuator_env"]["severity"] == "medium"
    assert "values shown for 0" in got["apidocs.actuator_env"]["evidence"]
    # только health и info - так по умолчанию, находки нет; признак Java - по JSON-ошибке Spring на базовый запрос
    harmless = {"_links": {"self": {"href": "/actuator"}, "health": {"href": "/actuator/health"},
                           "info": {"href": "/actuator/info"}}}
    spring404 = (404, JSON, '{"timestamp":"2026-12-09T10:00:00.000+00:00","status":404,"error":"Not Found",'
                            '"path":"/kaskan-x/"}')
    site = Site({"/actuator": (200, JSON, json.dumps(harmless))}, base=spring404)
    res = await run(monkeypatch, site)
    assert "/actuator" in site.paths() and not apidocs.findings(res)
    assert apidocs.inventory(res) == [{"kind": "actuator", "path": "/actuator", "endpoints": ["health", "info"]}]


async def test_actuator_deep_without_hints_and_boot1_mappings(monkeypatch):
    site = Site({})
    await run(monkeypatch, site, deep=True)
    assert "/actuator" in site.paths() and "/v1/graphql?query=" in "".join(site.paths())
    boot1 = {"{[/api/pay],methods=[POST]}": {"bean": "x", "method": "public void com.example.Pay.pay()"},
             "{[/api/list]}": {"bean": "x", "method": "public void com.example.Pay.list()"},
             "/webjars/**": {"bean": "resourceHandlerMapping"}}
    got = apidocs.analyze_mappings(json.dumps(boot1))
    assert got == {"routes": 2, "write": 1, "examples": ["POST /api/pay"]}
    assert apidocs.analyze_mappings("{" * 100000) is None
    assert apidocs.analyze_env("not json") is None


def test_hints():
    assert apidocs.hints({"server": "nginx"}, [{"name": "PHPSESSID"}], "<html>shop</html>", []) is None
    got = apidocs.hints({"server": "Apache-Coyote/1.1", "x-application-context": "app:8080"},
                        [{"name": "JSESSIONID"}], "", [{"product": "tomcat"}])
    assert got["java"][0] == "server tomcat" and "cookie JSESSIONID" in got["java"]


# ---------------------------------------------------------------- режим отладки
DJANGO_404 = """<!DOCTYPE html><html lang="en"><head><title>Page not found at /kaskan-x/</title></head><body>
<div id="info"><p>Using the URLconf defined in <code>shop.urls</code>,
Django tried these URL patterns, in this order:</p>
<ol>
  <li>admin/</li>
  <li>api/v1/ <span>[name='api']</span></li>
  <li>internal/&lt;int:pk&gt;/reset</li>
</ol>
<p>The current path, <code>kaskan-x/</code>, didn't match any of these.</p></div>
<div id="explanation"><p>You're seeing this error because you have <code>DEBUG = True</code> in your Django
settings file.</p></div></body></html>"""
RAILS_404 = """<html><body><header><h1>Routing Error</h1></header><div id="container">
<pre>No route matches [GET] &quot;/kaskan-x/&quot;</pre>
<p>Routes match in priority from top to bottom</p><table id='route_table' class='route_table'><tbody>
<tr class='route_row' data-helper='path'><td data-route-name='users'>users</td><td>
GET</td><td data-route-path='/users(.:format)'>/users(.:format)</td><td>users#index</td></tr>
<tr class='route_row' data-helper='path'><td data-route-name=''></td><td>
POST</td><td data-route-path='/users(.:format)'>/users(.:format)</td><td>users#create</td></tr>
<tr class='route_row' data-helper='path'><td data-route-name=''></td><td>
PATCH</td><td data-route-path='/users/:id(.:format)'>/users/:id(.:format)</td><td>users#update</td></tr>
</tbody></table></div></body></html>"""


@pytest.mark.parametrize("page, rule, text", [
    (DJANGO_404, "apidocs.debug_django", "lists 3 URL patterns: admin/, api/v1/ [name='api'], internal/<int:pk>/reset"),
    (RAILS_404, "apidocs.debug_rails",
     "lists 3 routes, 2 change data: POST /users(.:format), PATCH /users/:id(.:format)"),
])
async def test_debug_pages(monkeypatch, page, rule, text):
    res = await run(monkeypatch, Site({}, base=(404, HTML, page)))
    got = by_rule(res)
    assert set(got) == {rule} and got[rule]["severity"] == "medium" and got[rule]["location"] == LOC + "/"
    assert text in got[rule]["evidence"]
    # без режима отладки и не на 404 - ничего
    assert apidocs.analyze_debug(200, page) is None
    assert apidocs.analyze_debug(404, "<h1>Not Found</h1>") is None


# ---------------------------------------------------------------- дубли nuclei
def test_drop_nuclei_dups():
    from kaskan_scanner.findings import make

    def f(source: str, rule: str, where: str) -> dict:
        return make(source, rule, rule, "low", where)

    found = [
        f("apidocs", "apidocs.openapi", f"{LOC}/v3/api-docs"),
        f("apidocs", "apidocs.graphql_introspection", f"{LOC}/graphql"),
        make("apidocs", "apidocs.actuator", "x", "high", f"{LOC}/actuator",
             evidence="/actuator lists 3 endpoints: env, heapdump, mappings; heapdump is listed"),
        f("apidocs", "apidocs.debug_django", f"{LOC}/"),
        f("nuclei_expose", "web.api.swagger-api", "https://192.0.2.10:443/swagger-ui.html"),
        f("nuclei_expose", "web.api.openapi", "https://192.0.2.10:443/openapi.json"),
        f("nuclei_panels", "panel.fastapi-docs", "https://192.0.2.10:443/docs"),
        f("nuclei_expose", "web.graphql.graphql-get-method", "https://192.0.2.10:443/graphql?query={__typename}"),
        f("nuclei", "nuclei.springboot-env", "https://192.0.2.10:443/actuator/env"),
        f("nuclei", "nuclei.springboot-mappings:word", "https://192.0.2.10:443/actuator/mappings"),
        f("nuclei", "nuclei.springboot-heapdump", "https://192.0.2.10:443/actuator/heapdump"),
        f("nuclei", "nuclei.springboot-configprops", "https://192.0.2.10:443/actuator/configprops"),
        f("nuclei", "nuclei.django-debug-config-enabled", "https://192.0.2.10:443/NON_EXISTING_PATH/"),
        # другой порт и другой шаблон остаются
        f("nuclei_expose", "web.api.swagger-api", "http://192.0.2.10:8080/swagger-ui.html"),
        f("nuclei_expose", "web.graphql.graphiql-exposure", "https://192.0.2.10:443/graphiql"),
    ]
    apidocs.drop_nuclei_dups(found, HOST)
    left = [(x["rule_id"], x["location"]) for x in found if x["source"] != "apidocs"]
    assert left == [("nuclei.springboot-heapdump", "https://192.0.2.10:443/actuator/heapdump"),
                    ("nuclei.springboot-configprops", "https://192.0.2.10:443/actuator/configprops"),
                    ("web.api.swagger-api", "http://192.0.2.10:8080/swagger-ui.html"),
                    ("web.graphql.graphiql-exposure", "https://192.0.2.10:443/graphiql")]
    assert len([x for x in found if x["source"] == "apidocs"]) == 4
    # без своих находок ничего не убирается
    only = [f("nuclei_expose", "web.api.swagger-api", "https://192.0.2.10:443/swagger-ui.html")]
    apidocs.drop_nuclei_dups(only, HOST)
    assert len(only) == 1


async def test_external_hints_without_requests(monkeypatch):
    """inspect_port: признаки Java - по уже полученной главной, без запросов; в результат они не идут сами по себе."""
    from kaskan_scanner import external

    calls: list[str] = []

    async def no_get(*a, **kw):
        calls.append(a[3])
        return 404, {}, ""

    async def probe(guard, ip, port, tls, host, keep_body=False):
        return {"status": 200, "headers": {}, "title": "", "body": "<html>Whitelabel Error Page</html>",
                "all_headers": {"server": "Apache-Coyote/1.1"}, "cookies": [{"name": "JSESSIONID"}]}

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
    item, _ = await external.inspect_port(GUARD, "192.0.2.10", 8080, None, None, None)
    assert {"Server header", "cookie JSESSIONID", "Whitelabel Error Page"} <= set(item["apidocs"]["java"])
    assert calls == []


def test_initializer_with_variable_url():
    """swagger-initializer.js передает в url: переменную: адрес спецификации - из строки скрипта, чужие хосты - нет."""
    js = ('const defaultDefinitionUrl = "https://api.example.invalid/v2/swagger.json";\n'
          "const services = `a.example.invalid=https://a.example.invalid/api/openapi.json,b=/internal/openapi.yaml`;\n"
          "window.ui = SwaggerUIBundle({ url: defaultDefinitionUrl, dom_id: '#swagger-ui' });")
    got = [apidocs.same_origin(r, "/swagger-initializer.js", {HOST}, 443, True) for r in apidocs._js_urls(js)]
    assert [g for g in got if g] == ["/v2/swagger.json", "/internal/openapi.yaml"]


async def test_docs_ui_on_root_from_crawl(monkeypatch):
    """Swagger UI или ReDoc прямо на корне / (API-сервис): спецификация не на типовом пути, links() ее не дает
    (скрипты UI - статика, адрес без слов swagger/openapi). Находится по странице корня из обхода (ui_pages), сам
    корень повторно не запрашивается, ссылки выхода со страницы UI не запрашиваются."""
    root = ('<!DOCTYPE html><html><head><title>Swagger UI</title><link rel="stylesheet" href="./swagger-ui.css">'
            '</head><body><div id="swagger-ui"></div><script src="./swagger-ui-bundle.js"></script>'
            '<script src="./swagger-initializer.js" charset="UTF-8"></script></body></html>')
    init = ('window.onload = () => { window.ui = SwaggerUIBundle({ configUrl: "/account/logout", url: "/v1/spec",'
            ' dom_id: "#swagger-ui" }); };')
    bodies = {"/": root, "/about": "<html><body><a href='/'>home</a></body></html>"}
    assert apidocs.links(bodies, HOST, "192.0.2.10", 443, True) == []
    pages = apidocs.ui_pages(bodies)
    assert list(pages) == ["/"]
    files = {"/swagger-initializer.js": (200, {}, init), "/v1/spec": (200, JSON, json.dumps(OPENAPI3))}
    site = Site(files)
    res = await run(monkeypatch, site, pages=pages)
    assert [s.path for s in res.specs] == ["/v1/spec"] and res.complete
    paths = site.paths()
    assert "/" not in paths and "/account/logout" not in paths and not set(apidocs.UI_PATHS) & set(paths)
    assert res.requests == 1 + len(apidocs.SPEC_PATHS) + len(apidocs.GRAPHQL_PATHS) + 2
    assert by_rule(res)["apidocs.openapi"]["location"] == LOC + "/v1/spec"
    # без страницы корня спецификация не находится
    res = await run(monkeypatch, Site(files))
    assert not res.specs
    # ReDoc на корне: относительный spec-url и Redoc.init
    tag = ('<html><body><redoc spec-url="api/schema"></redoc>'
           '<script src="https://cdn.example.invalid/redoc.standalone.js"></script></body></html>')
    standalone = ("<html><body><div id='r'></div><script src='/static/redoc.standalone.js'></script>"
                  "<script>Redoc.init('/schema.yaml', {}, document.getElementById('r'))</script></body></html>")
    for page, spec_path in ((tag, "/api/schema"), (standalone, "/schema.yaml")):
        site = Site({spec_path: (200, JSON, json.dumps(OPENAPI3))})
        res = await run(monkeypatch, site, pages=apidocs.ui_pages({"/": page, "/x": "<html>plain</html>"}))
        assert [s.path for s in res.specs] == [spec_path] and "/" not in site.paths()
    # обычная главная - не страница UI
    assert apidocs.ui_pages({"/": '<html><script src="/assets/app.js"></script>url: "/api/data"</html>'}) == {}
