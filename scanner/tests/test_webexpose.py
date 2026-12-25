"""Обход сайта на каждом скане: свои JS-файлы, секреты в коде, source maps (webleaks.py); проход nuclei по
открытым файлам, API и логам (tools.nuclei_expose); исключение шаблонов, которые ходят на чужие хосты.

Ключи в тестах синтетические и собираются из частей: в исходниках нет строки, похожей на настоящий ключ."""

import json
from pathlib import Path

from kaskan_scanner import crawl, fingerprint, tools, webleaks
from kaskan_scanner.guard import Guard

ORIGIN = "http://192.0.2.10:80"
GH = "gh" + "p_" + "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ0bC2dF4hJ6"  # 36 символов после префикса
AWS = "AK" + "IA" + "Q3EGRZ7TNB5WLKP4"
STRIPE = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"


def test_scripts_same_origin_only():
    page = ('<script src="/static/app.3f2a.js"></script><script src="js/x.mjs?v=2"></script>'
            '<link rel="modulepreload" href="/static/chunk.js"><script src="https://cdn.example.invalid/a.js">'
            '</script><script src="data:text/javascript,1"></script><a href="/static/app.3f2a.js">dup</a>'
            '<img src="/logo.png">')
    assert crawl.scripts(page, ORIGIN + "/blog/", ORIGIN) == ["/static/app.3f2a.js", "/blog/js/x.mjs?v=2",
                                                              "/static/chunk.js"]


async def test_crawl_collects_scripts_and_bodies(monkeypatch):
    pages = {"/": '<a href="/about">a</a><script src="/main.js"></script>',
             "/about": '<script src="/about.js"></script><script src="/main.js"></script>'}

    async def fake_get(guard, ip, port, path, host, tls, server_name=None, limit=0):
        body = pages.get(path)
        return (200, {"content-type": "text/html"}, body) if body else (404, {"content-type": "text/html"}, "")

    monkeypatch.setattr(crawl.fingerprint, "http_get", fake_get)
    bodies: dict[str, str] = {}
    _urls, stats = await crawl.crawl(Guard(["192.0.2.10"]), "192.0.2.10", 80, None, False, max_pages=10,
                                     budget_s=10, bodies=bodies)
    assert stats["scripts"] == ["/main.js", "/about.js"] and set(bodies) == {"/", "/about"}


async def test_crawl_reads_the_whole_page_up_to_max_body(monkeypatch):
    """Обход разбирает страницу до crawl.MAX_BODY (512 КБ), а не до 64 КБ по умолчанию у http_get: ссылки и
    скрипты в конце большой страницы не теряются (регрессия ревью)."""
    page = "<p>" + "x" * (200 * 1024) + '</p><a href="/late?q=1">l</a><script src="/late.js"></script>'

    async def fake_get(guard, ip, port, path, host, tls, server_name=None, limit=fingerprint.MAX_READ):
        body = page if path == "/" else ""
        return (200, {"content-type": "text/html"}, body[:limit]) if body else (404, {}, "")

    monkeypatch.setattr(crawl.fingerprint, "http_get", fake_get)
    bodies: dict[str, str] = {}
    urls, stats = await crawl.crawl(Guard(["192.0.2.10"]), "192.0.2.10", 80, None, False, max_pages=3,
                                    budget_s=10, bodies=bodies)
    assert "http://192.0.2.10:80/late?q=1" in urls and stats["scripts"] == ["/late.js"]
    assert len(bodies["/"]) == len(page)


def test_find_secrets_and_placeholders():
    text = (f'var a="{GH}"; const k = "{AWS}"; s="{STRIPE}"; '
            '-----BEGIN RSA PRIVATE KEY-----\nMIIEow' + "Ab3+" * 12 + '\n'
            'x = "AKIAIOSFODNN7EXAMPLE"; y = "sk_live_your_key_here_000000000000"; '
            'db = "postgres://app:Tr0ub4dor3x@db1.example.invalid/app"; '
            'local = "postgres://app:Tr0ub4dor3x@localhost/app"; ph = "mysql://root:password@db.example.invalid/x"')
    got = {sec.kind: value for sec, value in webleaks.find_secrets(text)}
    assert got["github-token"] == GH and got["aws-access-key"] == AWS and got["stripe-secret-key"] == STRIPE
    assert "private-key" in got
    assert got["db-password"].endswith("@db1.example.invalid")  # localhost и password - не находки
    assert "AKIAIOSFODNN7EXAMPLE" not in got.values() and len(got) == 5


def test_private_key_needs_body():
    """Голый заголовок PEM в коде библиотек (проверка формата, справка) - не ключ; ключ с телом - находка,
    в том числе в строке JS с экранированными переводами строк и в старом PEM с заголовками шифрования."""
    body = "MIIEow" + "Ab3+" * 12
    for text in ('if (pem.indexOf("-----BEGIN PRIVATE KEY-----") !== 0) throw e',
                 'key="-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"',
                 "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"):
        assert not webleaks.find_secrets(text), text
    for text in (f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n",
                 f'const k = "-----BEGIN PRIVATE KEY-----\\n{body}\\n-----END PRIVATE KEY-----";',
                 f"-----BEGIN RSA PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\nDEK-Info: AES-128-CBC,00FF\r\n\r\n"
                 f"{body}\r\n"):
        got = webleaks.find_secrets(text)
        assert [s.kind for s, _ in got] == ["private-key"], text
        assert got[0][1].startswith("-----BEGIN") and body not in got[0][1]  # показывается только заголовок


def test_shown_hides_values():
    secrets = dict((s.kind, (s, v)) for s, v in webleaks.find_secrets(
        f'"{GH}" "postgres://app:Tr0ub4dor3x@db1.example.invalid/app" "https://hooks.slack.com/services/'
        'T0AB12CD3/B0AB12CD3/' + "Zx9" * 8 + '"'))
    assert webleaks.shown(GH, secrets["github-token"][0]) == f"ghp_… ({len(GH)})"
    db = webleaks.shown(*reversed(secrets["db-password"]))
    assert "Tr0ub4dor3x" not in db and db.endswith("@db1.example.invalid")
    hook = webleaks.shown(*reversed(secrets["slack-webhook"]))
    assert hook.startswith("hooks.slack.com/…") and "Zx9" not in hook


def test_map_url():
    assert webleaks.map_url("/s/app.js?v=1", {}, "x()") == "/s/app.js.map"
    assert webleaks.map_url("/s/app.js", {}, "x()\n//# sourceMappingURL=app.js.map\n") == "/s/app.js.map"
    assert webleaks.map_url("/s/app.js", {}, "x()\n/*# sourceMappingURL=../m/a.map */") == "/m/a.map"
    assert webleaks.map_url("/s/app.js", {"sourcemap": "/maps/a.map"}, "x()") == "/maps/a.map"
    assert webleaks.map_url("/s/app.js", {}, "//# sourceMappingURL=data:application/json;base64,e30=") == ""
    assert webleaks.map_url("/s/app.js", {}, "//# sourceMappingURL=https://cdn.example.invalid/a.map") == ""


def test_parse_map():
    body = json.dumps({"version": 3, "sources": ["webpack:///./src/app/main.ts", "webpack:///node_modules/x.js",
                                                 "webpack:///./src/api/client.ts"],
                       "sourcesContent": ["secret logic"], "mappings": "AAAA"})
    assert webleaks.parse_map({"content-type": "application/json"}, body) == (
        3, ["src/app/main.ts", "src/api/client.ts"], True)
    assert webleaks.parse_map({"content-type": "text/html"}, body) is None  # SPA отдает index.html
    assert webleaks.parse_map({}, "<html>not found</html>") is None
    assert webleaks.parse_map({}, '{"error": "no"}') is None


async def test_scan_finds_secret_and_map(monkeypatch):
    files = {
        "/app.js": ({"content-type": "application/javascript"},
                    f'init({{token:"{GH}"}});\n//# sourceMappingURL=app.js.map'),
        "/app.js.map": ({"content-type": "application/json"},
                        json.dumps({"version": 3, "sources": ["./src/main.ts"], "mappings": "AA"})),
        "/vendor.js": ({"content-type": "application/javascript"}, "lib()"),
    }
    asked = []

    async def fake_get(guard, ip, port, path, host, tls, server_name=None, limit=fingerprint.MAX_READ):
        asked.append((path, limit))
        headers, body = files.get(path, ({"content-type": "text/html"}, "<html>404</html>"))
        return 200, headers, body

    monkeypatch.setattr(webleaks.fingerprint, "http_get", fake_get)
    loc = "http://www.example.invalid:80"
    leaks = await webleaks.scan(Guard(["192.0.2.10"]), "192.0.2.10", 80, "www.example.invalid", False, None, loc,
                                {"/": f'<script>var stripe="{STRIPE}"</script>'}, ["/app.js", "/vendor.js"])
    found = {f["rule_id"]: f for f in webleaks.findings(leaks, loc)}
    assert set(found) == {"web.secret.github-token", "web.secret.stripe-secret-key", "web.sourcemap"}
    gh = found["web.secret.github-token"]
    assert gh["source"] == "webcrawl" and gh["severity"] == "high" and gh["location"] == loc
    assert GH not in json.dumps(found) and STRIPE not in json.dumps(found)
    assert f"{loc}/app.js (ghp_…" in gh["evidence"]
    assert found["web.sourcemap"]["severity"] == "low" and "src/main.ts" in found["web.sourcemap"]["evidence"]
    # JS читается до MAX_JS, карта - до MAX_MAP; vendor.js.map не карта (index.html) - находки нет
    assert ("/app.js", webleaks.MAX_JS) in asked and ("/app.js.map", webleaks.MAX_MAP) in asked
    assert leaks.js_files == 2 and leaks.complete


def test_dechunk():
    assert fingerprint.dechunk(b"4\r\nWiki\r\n6;x=1\r\npedia \r\n0\r\n\r\n") == b"Wikipedia "
    assert fingerprint.dechunk(b"4\r\nWiki\r\nA\r\nped") == b"Wikiped"  # обрезанный ответ
    assert fingerprint.dechunk(b"not chunked") == b"not chunked"
    raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    assert fingerprint.parse_response(raw)[2] == "abc"


def _template(root: Path, rel: str, body: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    return path


def test_external_host_templates_excluded(tmp_path):
    bad = _template(tmp_path, "http/exposures/tokens/gh.yaml",
                    "id: gh\nhttp:\n  - raw:\n      - |\n"
                    "        @Host: https://api.example.invalid:443\n        GET /user")
    _template(tmp_path, "http/x/same-host.yaml", "id: s\nhttp:\n  - raw:\n      - |\n        @Host: {{Hostname}}\n")
    _template(tmp_path, "http/x/plain.yaml", "id: p\nhttp:\n  - method: GET\n")
    assert tools.external_host_templates(tmp_path) == [str(bad)]
    for args in (tools.nuclei_args(tmp_path / "t", tmp_path / "o", "http", None, tmp_path),
                 tools.nuclei_panels_args(tmp_path / "t", tmp_path / "o", None, tmp_path),
                 tools.nuclei_tech_args(tmp_path / "t", tmp_path / "o", None, tmp_path, wordpress=False),
                 tools.nuclei_expose_args(tmp_path / "t", tmp_path / "o", None, tmp_path),
                 tools.nuclei_dast_args(tmp_path / "t", tmp_path / "o", None, tmp_path, "http://192.0.2.10:80")):
        assert args[args.index(str(bad)) - 1] == "-et"


def test_nuclei_expose_args(tmp_path):
    (tmp_path / "http/exposures/apis").mkdir(parents=True)
    _template(tmp_path, "http/misconfiguration/database-error.yaml", "id: database-error\n")
    args = tools.nuclei_expose_args(tmp_path / "t", tmp_path / "o", "www.example.invalid", tmp_path)
    assert args[args.index("-severity") + 1] == "info" and "-ni" in args and "-dr" in args
    ts = [args[i + 1] for i, a in enumerate(args) if a == "-t"]
    assert ts == [str(tmp_path / "http/exposures/apis"),
                  str(tmp_path / "http/misconfiguration/database-error.yaml")]
    excluded = args[args.index("-eid") + 1].split(",")
    assert "keycloak-openid-config" in excluded and "graphql-alias-batching" in excluded
    assert "Host: www.example.invalid" in args


def test_parse_expose():
    def row(path, tid, **kw):
        return json.dumps({"template-id": tid, "template-path": f"/data/nuclei/templates-10.5.2/{path}",
                           "info": {"name": tid.title(), "description": "d", "remediation": "r",
                                    "reference": ["https://example.invalid/ref"]},
                           "matched-at": "http://192.0.2.10:80/x", **kw})
    lines = [
        row("http/exposures/apis/swagger-api.yaml", "swagger-api", **{"extracted-results": ["2.0"]}),
        row("http/exposures/configs/nginx-config.yaml", "nginx-config"),
        row("http/exposures/files/npmrc-authtoken.yaml", "npmrc-authtoken",
            **{"extracted-results": ["npm_" + "Q" * 36]}),
        row("http/misconfiguration/installer/magnolia-installer.yaml", "magnolia-installer"),
        row("http/misconfiguration/springboot/springboot-health.yaml", "springboot-health"),  # исключен
        row("http/technologies/tomcat.yaml", "tomcat-detect"),  # не из отобранных
        row("http/exposures/apis/swagger-api.yaml", "swagger-api"),  # дубль
        "garbage", "[]",
    ]
    got = {f["rule_id"]: f for f in tools.parse_expose(lines)}
    assert set(got) == {"web.api.swagger-api", "web.config.nginx-config", "web.config.npmrc-authtoken",
                        "web.installer.magnolia-installer"}
    assert {f["source"] for f in got.values()} == {"nuclei_expose"}
    assert got["web.api.swagger-api"]["severity"] == "low" and got["web.api.swagger-api"]["evidence"].endswith("2.0")
    assert got["web.config.nginx-config"]["severity"] == "medium"
    npmrc = got["web.config.npmrc-authtoken"]
    assert npmrc["severity"] == "high" and "Q" * 10 not in npmrc["evidence"]
    assert got["web.installer.magnolia-installer"]["severity"] == "high"


async def test_nuclei_expose_empty_targets(tmp_path):
    assert await tools.nuclei_expose([], tmp_path, None, 10) == []
