"""Открытые файлы, API и секреты сайта во внешнем скане: находки web.<группа>.<шаблон> (источник nuclei_expose),
web.secret.<тип ключа> и web.sourcemap (обход сайта, источник webcrawl).

Группировка в задачи (одна задача на группу), улики по адресам совпадений с названием находки, тексты ru/en для
всех групп (название, «почему», «как исправить» целиком, строки конфигурации), метки источников и экранирование
данных находки в HTML-отчете и «Передать ИИ». Адреса и данные синтетические.
"""

from app import guides, tasks
from app.models import Finding
from app.reports import ai_brief, html
from tests.conftest import make_asset

SITE = "https://example.invalid:443"
SECRET = "AKIA… (20 chars)"
MAPS = ("2 maps: https://example.invalid/assets/app.js.map, https://example.invalid/assets/vendor.js.map; "
        "sources: src/App.tsx")
INJECT = "<script>alert(1)</script>"


def _f(asset_id: int, n: int, *, rule: str, location: str, source: str, title: str, severity: str = "low",
       evidence: str = "") -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"we-{asset_id}-{n}", source=source, rule_id=rule,
                   title=title, severity=severity, status="open", location=location, evidence=evidence)


async def _seed(factory, asset_id: int, swagger_title: str = "Swagger API") -> None:
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, rule="web.api.swagger-api", source="nuclei_expose", title=swagger_title,
               location="https://example.invalid/swagger-ui/index.html", severity="high"),
            _f(asset_id, 2, rule="web.api.redoc-api-docs", source="nuclei_expose", title="ReDoc API Docs",
               location="http://192.0.2.40:8080/redoc"),
            _f(asset_id, 3, rule="web.secret.aws-access-key", source="webcrawl", title="AWS access key in page code",
               location="https://example.invalid/assets/app.js", severity="high", evidence=SECRET),
            _f(asset_id, 4, rule="web.sourcemap", source="webcrawl", title="Source maps are publicly available",
               location=SITE, severity="medium", evidence=MAPS),
            _f(asset_id, 5, rule="web.log.production-logs", source="nuclei_expose", title="Production Logs",
               location="https://example.invalid/log/production.log", severity="medium",
               evidence="Started GET \"/\" for 192.0.2.7"),
            # улика nuclei начинается с названия шаблона: в задаче оно не повторяется (так было на стенде)
            _f(asset_id, 6, rule="web.config.nginx-config", source="nuclei_expose", title="Nginx Config - Detect",
               location="https://example.invalid/nginx.conf", severity="medium", evidence="Nginx Config - Detect"),
            _f(asset_id, 7, rule="web.config.composer-config", source="nuclei_expose", title="Composer Config",
               location="https://example.invalid/composer.json", evidence="Composer Config; 2.1.3"),
            # два ключа на одном адресе (location у находок обхода - адрес порта): обе строки в задаче
            _f(asset_id, 8, rule="web.secret.github-token", source="webcrawl", title="GitHub token in page code",
               location=SITE, severity="high", evidence=f"{SITE}/app.js (ghp_… (40))"),
            _f(asset_id, 9, rule="web.secret.stripe-secret-key", source="webcrawl",
               title="Stripe secret key in page code", location=SITE, severity="high",
               evidence=f"{SITE}/pay.js (sk_l… (32))"),
        ])
        await db.commit()


def _ev(task: dict) -> set[tuple[str, str, str]]:
    return {(e["kind"], e["where"], e["text"]) for e in task["evidence"]}


def test_rule_key_groups():
    assert guides.rule_key("web.api.swagger-api") == "web.api"
    assert guides.rule_key("web.secret.aws-access-key") == "web.secret"
    assert guides.rule_key("web.wordpress.wp-user-enum.v2") == "web.wordpress"
    assert guides.rule_key("web.sourcemap") == "web.sourcemap"
    assert {guides.rule_key(f"{k}.x") for k in guides.WEB_KEYS if k != "web.sourcemap"} | {"web.sourcemap"} \
        == set(guides.WEB_KEYS)


def test_web_texts_complete():
    """У каждой группы есть название, «почему», полный текст «как исправить» (без обрезки до двоеточия) и строки."""
    for key in guides.WEB_KEYS:
        for lang in ("ru", "en"):
            title, fix = guides.text(key, lang)
            assert title and fix and guides.why(key, lang), (key, lang)
            assert fix == guides.RULES[key][1][0 if lang == "ru" else 1], (key, lang)  # ": " нет - не режется
            assert fix.endswith("."), (key, lang)
        assert guides.CODE[key].strip(), key
    # секрет: ключ уже публичный - отозвать, а не только удалить из кода
    assert "отзовите" in guides.text("web.secret", "ru")[1] and "недостаточно" in guides.text("web.secret", "ru")[1]
    assert "revoke" in guides.text("web.secret", "en")[1]
    assert "revoke the key" in guides.CODE["web.secret"]
    code = guides.CODE["web.config"]
    assert "location ~ /\\.(?!well-known/)" in code and "\\.(map|git|env|log|sql|bak)$" in code
    assert "location = /xmlrpc.php" in guides.CODE["web.wordpress"]
    assert "author=" in guides.CODE["web.wordpress"] and "/wp-json/wp/v2/users" in guides.CODE["web.wordpress"]
    assert "actuator" in guides.CODE["web.metrics"] and "management.endpoints.web.exposure.include=health" \
        in guides.CODE["web.metrics"]
    assert "location ~* \\.map$" in guides.CODE["web.sourcemap"]


def test_sources_labels():
    assert "nuclei_expose" in tasks.SCAN_SOURCES and "webcrawl" in tasks.SCAN_SOURCES
    assert tasks.OTHER_TOOLS["nuclei_expose"] == "nuclei" and "webcrawl" not in tasks.OTHER_TOOLS
    assert html.TEXT["ru"]["sources"]["nuclei_expose"] == "Nuclei (открытые файлы и API)"
    assert html.TEXT["en"]["sources"]["nuclei_expose"] == "Nuclei (exposed files and APIs)"
    assert html.TEXT["ru"]["sources"]["webcrawl"] == "Обход сайта (секреты и source maps)"
    assert html.TEXT["en"]["sources"]["webcrawl"] == "Site crawl (secrets and source maps)"
    for key in guides.WEB_KEYS:
        assert key in ai_brief.VERIFY, key


async def test_web_findings_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.40", "srv-40")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}
    assert not {"web.api.swagger-api", "web.secret.aws-access-key", "web.log.production-logs"} & set(by)

    # два шаблона API на разных адресах - одна задача; в улике - название шаблона и адрес совпадения
    api = by["web.api"]
    assert api["count"] == 2 and api["category"] == "network" and api["severity"] == "high"
    assert api["title"] == "Открыта документация API"
    assert _ev(api) == {("text", "https://example.invalid/swagger-ui/index.html", "Swagger API"),
                        ("text", "http://192.0.2.40:8080/redoc", "ReDoc API Docs")}
    assert "авторизации" in api["fix"] and api["why"] and "allow 203.0.113.0/24;" in api["code"]

    sec = by["web.secret"]
    assert sec["title"] == "Ключ или токен в коде страницы" and sec["severity"] == "high"
    assert _ev(sec) == {("text", "https://example.invalid/assets/app.js", f"AWS access key in page code · {SECRET}"),
                        ("text", SITE, f"GitHub token in page code · {SITE}/app.js (ghp_… (40))"),
                        ("text", SITE, f"Stripe secret key in page code · {SITE}/pay.js (sk_l… (32))")}
    assert "отзовите" in sec["fix"] and "уже опубликован" in sec["why"]

    sm = by["web.sourcemap"]
    assert sm["title"] == "Карты исходников (source maps) доступны из интернета"
    assert _ev(sm) == {("text", SITE, MAPS)}
    assert ".map" in sm["fix"] and "productionBrowserSourceMaps: false" in sm["code"]

    log = by["web.log"]
    assert _ev(log) == {("text", "https://example.invalid/log/production.log",
                         'Production Logs · Started GET "/" for 192.0.2.7')}
    assert log["category"] == "network"
    assert _ev(by["web.config"]) == {("text", "https://example.invalid/nginx.conf", "Nginx Config - Detect"),
                                     ("text", "https://example.invalid/composer.json", "Composer Config · 2.1.3")}

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["web.api"]["title"] == "API documentation is publicly available"
    assert en["web.secret"]["title"] == "Key or token in the page code" and "revoke" in en["web.secret"]["fix"]
    assert en["web.sourcemap"]["title"] == "Source maps are publicly available"
    for key in ("web.api", "web.secret", "web.sourcemap", "web.log"):
        assert en[key]["evidence"] == by[key]["evidence"]


async def test_html_report_escapes_web_evidence(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.41", "srv-41")
    await _seed(factory, a["id"], swagger_title=f"Swagger API{INJECT}")
    page = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Открыта документация API" in page and "Ключ или токен в коде страницы" in page
    assert "Swagger API&lt;script&gt;alert(1)&lt;/script&gt;" in page and INJECT not in page
    assert "Nuclei (открытые файлы и API)" in page and "Обход сайта (секреты и source maps)" in page
    en = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=en")).text
    assert "API documentation is publicly available" in en
    assert "Nuclei (exposed files and APIs)" in en and "Site crawl (secrets and source maps)" in en


async def test_ai_brief_web_evidence_as_code(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.42", "srv-42")
    await _seed(factory, a["id"], swagger_title=f"Swagger API{INJECT}")
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert "Ключ или токен в коде страницы" in md
    assert f"- `https://example.invalid/assets/app.js` - `AWS access key in page code · {SECRET}`" in md
    line = next(x for x in md.splitlines() if "alert(1)" in x)
    assert line.startswith("- `https://example.invalid/swagger-ui/index.html` - `")
    # проверка - кодом ответа по адресу совпадения
    assert "curl -sk -o /dev/null -w '%{http_code}\\n' https://example.invalid/swagger-ui/index.html" in md
