"""Пути API из JS-файлов сайта (jsapi.py): разбор кода без запросов (тот же хост и порт, без шаблонов, статики,
документации и действий), лимиты, оценка ответа (данные JSON, а не заглушка SPA, пустой ответ или ошибка), уровни,
доказательство без значений, базовый ответ против заглушек, бюджет, coverage и только GET с тем же Host на локальном
сервере. Данные синтетические."""

import asyncio
import json

from kaskan_scanner import fingerprint, jsapi, wayback
from kaskan_scanner.guard import Guard

HOST = "www.example.invalid"
IP = "192.0.2.10"
LOC = f"https://{HOST}:443"
JS = f"{LOC}/static/js/main.3f2a.js"
HOSTS = {HOST, IP}
JSON = {"content-type": "application/json"}
HTML = {"content-type": "text/html; charset=utf-8"}
SPA = b"<!doctype html><html><head><title>Shop</title></head><body><div id=app></div></body></html>"
NOT_FOUND = (404, JSON, b'{"error": "not found"}')

BUNDLE = """
const api = axios.create({baseURL: "/api"});
fetch("/api/v1/products?page=1").then(r => r.json());
get('/api/v1/users'); get('/api/v1/users/');  get("/api/v1/users/42");
get(`/api/v1/orders/${id}`); get("/api/v1/items/{id}"); get("/api/v1/items/:id"); get("/api/*");
post("/api/v1/logout"); get("/api/v1/sms/send"); get("/api/v1/cache/clear"); get("/rest/deleteUser");
get("https://www.example.invalid/rest/catalog"); get("https://www.example.invalid:8443/api/admin/stats");
get("http://www.example.invalid/api/plain-http"); get("https://cdn.example.invalid/api/v1/foreign");
get("//www.example.invalid/api/v1/protocol-relative");
img("/static/api/logo.png"); load("/api/v1/app.js"); doc("/v3/api-docs"); gql("/api/graphql");
wp("/wp-json/wp/v2/users"); go("/about/contacts"); go("/v2"); go("/ajax/../etc/passwd");
"""


def test_extract_same_host_api_paths_only():
    got = jsapi.extract(BUNDLE, HOSTS, 443, True)
    assert got == ["/api/v1/products", "/api/v1/users", "/api/v1/users/42", "/rest/catalog"]
    # тот же код на порту 8443: пути от корня и адрес с этим портом, адрес порта 443 - нет
    on_8443 = jsapi.extract(BUNDLE, HOSTS, 8443, True)
    assert "/api/admin/stats" in on_8443 and "/rest/catalog" not in on_8443 and "/api/v1/users" in on_8443
    # http-порт: только http-адрес того же хоста и пути от корня
    assert "/api/plain-http" in jsapi.extract(BUNDLE, HOSTS, 80, False)


def test_api_path_rules():
    ok = {"/api/users", "/v1/orders/17", "/json/catalog", "/shop/api/cart", "/rest/v2/news"}
    bad = {"/api", "/api/", "/v1", "/about/api-key", "/a/b/c/api/deep", "/api/v1/user/${id}", "/api/v1/{id}",
           "/api/v1/:id", "/api/v1/export%s", "/api/subscribe", "/api/v1/payments", "/api/v1/auth/callback",
           "/api/v1/sync", "/api/a//b", "/api/.env", "/api/swagger.json", "/api/v1/file.css"}
    assert {p for p in ok if jsapi.api_path(p, HOSTS, 443, True)} == ok
    assert {p for p in bad if jsapi.api_path(p, HOSTS, 443, True)} == set()
    assert jsapi.api_path("https://192.0.2.10/api/x", HOSTS, 443, True) == "/api/x"
    assert jsapi.api_path("https://attacker.invalid/api/x", HOSTS, 443, True) is None


def test_paths_limits_and_order():
    paths = jsapi.Paths.of(HOST, IP, 443, True, max_files=2)
    paths.add('x("/api/zeta"); x("/api/alpha")', JS)
    paths.add('x("/api/alpha"); x("/api/beta/7"); x("/api/beta/8")', f"{LOC}/static/js/b.js")
    paths.add('x("/api/never")', f"{LOC}/static/js/c.js")  # файлов больше лимита
    assert paths.files == 2
    assert paths.pick() == [("/api/alpha", JS), ("/api/beta/7", f"{LOC}/static/js/b.js"), ("/api/zeta", JS)]
    assert paths.pick(1) == [("/api/alpha", JS)]
    many = jsapi.Paths.of(HOST, IP, 443, True)
    many.add(";".join(f'x("/api/p{i}")' for i in range(jsapi.MAX_PATHS + 50)), JS)
    assert len(many.found) == jsapi.MAX_PATHS


def test_has_data():
    assert jsapi.has_data([{"id": 1}]) and jsapi.has_data({"data": [{"id": 1}]}) and jsapi.has_data({"name": "x"})
    for empty in ({}, [], [None, {}], {"status": "ok", "version": "1.2"}, {"items": [], "total": 0},
                  {"success": False, "data": {"id": 1}}, {"error": "denied", "user": None}, "text", 42, None):
        assert not jsapi.has_data(empty), empty


def test_judge_levels_and_evidence_without_values():
    users = [{"id": n, "email": f"user{n}@example.invalid", "phone": f"+7000000000{n}", "name": "A"} for n in range(3)]
    rule, _t, sev, ev = jsapi.judge(JSON, json.dumps({"data": users, "total": 3}).encode())
    assert (rule, sev) == ("jsapi.open.personal", "medium")
    assert "3 records" in ev and "fields: data, total, id, email, phone, name" in ev
    assert "email (3), phone (3)" in ev and '"email": <string 21>' in ev
    assert "example.invalid" not in ev and "+7000" not in ev and "values are not stored" in ev

    secret = [{"login": "a", "password_hash": "$2y$10$" + "x" * 20}]
    rule, _t, sev, ev = jsapi.judge(JSON, json.dumps(secret).encode())
    assert (rule, sev) == ("jsapi.open.secret", "high") and "password_hash" in ev and "$2y$" not in ev
    # маска вместо значения - не секрет
    assert jsapi.judge(JSON, b'[{"login": "a", "password": "********"}]')[0] == "jsapi.open.data"

    # один контакт - не список людей
    rule, _t, sev, _ev = jsapi.judge(JSON, b'{"company": "Shop", "email": "info@example.invalid"}')
    assert (rule, sev) == ("jsapi.open.data", "info")


def test_judge_rejects_stubs_and_errors():
    for headers, body in ((HTML, SPA), (JSON, b"{}"), (JSON, b"[]"), (JSON, b'{"error": "unauthorized"}'),
                          (JSON, b'{"status": "ok"}'), (JSON, b'{"success": false, "message": "login required"}'),
                          ({"content-type": "text/plain"}, b"hello"), (JSON, b'{"broken": ')):
        assert jsapi.judge(headers, body) is None, body
    # обрезанный по лимиту JSON: поля - по регулярному выражению
    cut = ('{"items": [' + ",".join(f'{{"id": {n}, "email": "u{n}@example.invalid"}}' for n in range(5))).encode()
    rule, _t, sev, ev = jsapi.judge(JSON, cut, cut=True)
    assert (rule, sev) == ("jsapi.open.personal", "medium") and "email (5)" in ev


class Site:
    def __init__(self, files: dict, fallback=NOT_FOUND, delay: float = 0):
        self.files, self.fallback, self.delay = files, fallback, delay
        self.asked: list[tuple[str, int]] = []

    async def get(self, path: str, limit: int):
        self.asked.append((path, limit))
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.files.get(path, self.fallback)


async def test_scan_port_findings_auth_and_soft404():
    site = Site({"/api/v1/users": (200, JSON, b'[{"id": 1, "email": "a@example.invalid"}, '
                                              b'{"id": 2, "email": "b@example.invalid"}]'),
                 "/api/v1/me": (401, JSON, b'{"error": "unauthorized"}'),
                 "/api/v1/news": (200, JSON, b'{"items": [{"title": "Hello"}]}'),
                 "/rest/catalog": (200, HTML, SPA)})
    cands = [("/api/v1/me", JS), ("/api/v1/news", JS), ("/api/v1/users", JS), ("/rest/catalog", JS)]
    res = await jsapi.scan_port(site.get, LOC, cands, seed="t0")
    assert [(f["rule_id"], f["location"], f["severity"]) for f in res.findings] == [
        ("jsapi.open.data", f"{LOC}/api/v1/news", "info"),
        ("jsapi.open.personal", f"{LOC}/api/v1/users", "medium"),
    ]
    f = res.findings[1]
    assert f["source"] == "jsapi" and f"the path is in {JS}" in f["evidence"] and "a@example" not in f["evidence"]
    assert res.checked == 4 and res.auth == 1 and res.found == 2 and res.complete
    paths = [p for p, _ in site.asked]
    assert "/api/kaskan-t0" in paths and "/rest/kaskan-t0" in paths
    assert all(limit == jsapi.READ for _, limit in site.asked) and res.requests == len(site.asked) == 6
    assert [i["state"] for i in res.items] == ["auth", "found", "found", "empty"]

    # заглушка JSON на любой адрес (как случайный путь того же каталога) - не находка
    stub = (200, JSON, b'{"app": "shop", "build": "2026.12"}')
    res = await jsapi.scan_port(Site({}, fallback=stub).get, LOC, [("/api/v1/info", JS)], seed="t1")
    assert not res.findings and res.items[0]["state"] == "empty"


async def test_scan_port_budget_and_no_connection():
    cands = [(f"/api/p{i}", JS) for i in range(5)]
    res = await jsapi.scan_port(Site({}, delay=0.05).get, LOC, cands, budget_s=0.12)
    assert not res.complete and res.checked < 5
    res = await jsapi.scan_port(Site({}, fallback=(None, {}, b"")).get, LOC, [("/api/x", JS)])
    assert not res.complete and not res.findings
    res = await jsapi.scan_port(Site({"/api/x": (429, JSON, b"{}")}).get, LOC, [("/api/x", JS)])
    assert not res.complete


def port(n: int = 443, ip: str = IP, js: str = 'x("/api/v1/news")') -> jsapi.WebPort:
    paths = jsapi.Paths.of(HOST, ip, n, n != 80)
    paths.add(js, JS)
    return jsapi.WebPort(ip, n, n != 80, f"{'https' if n != 80 else 'http'}://{HOST}:{n}", paths)


async def test_stage_once_per_location_and_coverage():
    site = Site({"/api/v1/news": (200, JSON, b'[{"title": "Hello"}]')})
    got = await jsapi.stage([port(), port(ip="192.0.2.11"), port(80, js="")], lambda wp: site.get)
    assert got.ok and [f["location"] for f in got.findings] == [f"{LOC}/api/v1/news"]
    assert got.info["ports"] == 2 and got.info["files"] == 2 and got.info["paths"] == 1
    assert got.info["found"] == 1 and got.info["requests"] == 2  # второй IP того же сайта не спрашиваем

    got = await jsapi.stage([port()], lambda wp: site.get, all_ports=False)
    assert not got.ok

    async def boom(path, limit):
        raise RuntimeError("socket")

    got = await jsapi.stage([port()], lambda wp: boom)
    assert not got.ok and not got.findings
    # путей нет - запросов нет, проверка прошла
    got = await jsapi.stage([port(js="")], lambda wp: boom)
    assert got.ok and got.info["requests"] == 0


def test_wayback_json_answer_shared():
    assert wayback.json_answer(JSON, b'{"id": 1}') and not wayback.json_answer(HTML, SPA)
    assert not wayback.json_answer(JSON, b'{"error": "x"}') and not wayback.json_answer(JSON, b"{}")


def test_wayback_drops_same_path():
    ours = {"source": "jsapi", "rule_id": "jsapi.open.data", "location": f"{LOC}/api/v1/news"}
    old = {"source": "wayback", "rule_id": "wayback.endpoint.api", "location": f"{LOC}/api/v1/news"}
    found = [ours, old]
    wayback.drop_dups(found, HOST, {IP})
    assert found == [ours]


async def test_local_server_only_get_with_own_host():
    seen: list[bytes] = []
    files = {"/api/v1/users": b'[{"id": 1, "email": "a@example.invalid"}, {"id": 2, "email": "b@example.invalid"}]'}

    async def handler(reader, writer):
        head = await reader.read(4096)
        seen.append(head)
        path = head.split(b" ", 2)[1].decode()
        if path in files:
            ctype, body = "application/json", files[path]
        else:
            ctype, body = "text/html", SPA  # SPA: 200 на любой адрес
        writer.write(f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
                     "Connection: close\r\n\r\n".encode() + body)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    n = server.sockets[0].getsockname()[1]
    guard = Guard(["127.0.0.1"], allow_loopback=True)
    paths = jsapi.Paths.of(HOST, "127.0.0.1", n, False)
    paths.add('get("/api/v1/users"); get("/api/v1/profile"); post("/api/v1/logout")', JS)

    def get_for(wp):
        async def get(path, limit):
            return await fingerprint.http_get_raw(guard, wp.ip, wp.port, path, HOST, False, None, limit)
        return get

    loc = f"http://{HOST}:{n}"
    async with server:
        got = await jsapi.stage([jsapi.WebPort("127.0.0.1", n, False, loc, paths)], get_for)
    assert [(f["rule_id"], f["location"]) for f in got.findings] == [("jsapi.open.personal", f"{loc}/api/v1/users")]
    assert got.ok and len(seen) == got.info["requests"] == 3  # база и два пути; logout не запрашивался
    assert all(h.startswith(b"GET ") and f"\r\nHost: {HOST}\r\n".encode() in h for h in seen)
    assert not any(b"logout" in h or b"Cookie" in h or b"Authorization" in h for h in seen)


def test_stage_name():
    from kaskan_scanner import external  # модуль внешнего скана - только в контейнере (resource)

    assert external.stage_of("web jsapi") == "web jsapi"
