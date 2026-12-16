"""Документация API и служебные эндпоинты во внешнем скане (источник apidocs, правила apidocs.openapi*,
apidocs.graphql_introspection, apidocs.actuator*, apidocs.debug_*).

Группировка в задачи (четыре группы), категория, улики по адресам с названием находки, тексты ru/en, строки
конфигурации, метки источника, команды проверки, экранирование в HTML-отчете и закрытие пропавших находок по
coverage. Адреса и данные синтетические.
"""

from sqlalchemy import select

from app import findings, guides, tasks
from app.models import Finding, Job
from app.reports import ai_brief, html
from tests.conftest import make_asset

API = "https://api.example.invalid:443"
INJECT = "<script>alert(1)</script>"

FINDINGS = [
    ("apidocs.openapi", "low", "/v3/api-docs", "API documentation is published (OpenAPI)",
     "OpenAPI 3.0.3 \"Shop API\" 1.4.0 at /v3/api-docs: 4 paths, 7 operations, 5 change data"),
    ("apidocs.openapi_noauth", "medium", "/v3/api-docs", "API operations that change data need no authorization",
     "2 of 5 operations that change data have no security: DELETE /products/{id}, POST /orders; not called"),
    ("apidocs.openapi_internal", "low", "/v3/api-docs", "API documentation reveals internal addresses",
     "servers: 10.20.30.40 (private address), orders-backend (internal name)"),
    ("apidocs.graphql_introspection", "medium", "/graphql", "GraphQL introspection is open",
     "/graphql: 3 types, 2 queries, 11 mutations (m0, m1, deleteUser); no mutation was run"),
    ("apidocs.actuator", "high", "/actuator", "Spring Boot Actuator endpoints are reachable",
     "/actuator lists 4 endpoints: health, env, heapdump, mappings; heapdump is listed - not requested"),
    ("apidocs.actuator_env", "high", "/actuator/env", "Actuator env shows the environment",
     "6 properties in 2 sources, values shown for 5; secret-like: DB_PASS (14 chars); values are not stored"),
    ("apidocs.debug_django", "medium", "/", "Django debug mode is on",
     "404 page lists 3 URL patterns: admin/, api/v1/, internal/<int:pk>/reset"),
]


def _f(asset_id: int, n: int, rule: str, severity: str, path: str, title: str, evidence: str) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"apidocs-{asset_id}-{n}", source="apidocs", rule_id=rule,
                   title=title, severity=severity, status="open", location=API + path, evidence=evidence)


async def _seed(factory, asset_id: int, title: str = "") -> None:
    async with factory() as db:
        db.add_all([_f(asset_id, n, rule, sev, path, title if title and n == 0 else t, ev)
                    for n, (rule, sev, path, t, ev) in enumerate(FINDINGS)])
        await db.commit()


def test_rule_key_groups():
    assert {guides.rule_key(r) for r, *_ in FINDINGS} | {guides.rule_key("apidocs.debug_rails")} \
        == set(guides.APIDOCS_KEYS)
    for rule in ("apidocs.openapi", "apidocs.openapi_noauth", "apidocs.openapi_internal"):
        assert guides.rule_key(rule) == "apidocs.docs", rule
    assert guides.rule_key("apidocs.actuator_env") == "apidocs.actuator"
    assert guides.rule_key("apidocs.debug_rails") == "apidocs.debug"
    # те же места у шаблонов nuclei остаются в своих группах
    assert guides.rule_key("web.api.swagger-api") == "web.api"
    assert guides.rule_key("nuclei.springboot-env") == "nuclei.springboot-env"


def test_apidocs_texts_complete():
    """У каждой группы есть название, «почему», полный текст «как исправить», строки конфигурации и проверка."""
    for key in guides.APIDOCS_KEYS:
        for lang in ("ru", "en"):
            title, fix = guides.text(key, lang)
            assert title and fix and guides.why(key, lang), (key, lang)
            assert fix == guides.RULES[key][1][0 if lang == "ru" else 1], (key, lang)
            assert fix.endswith("."), (key, lang)
        assert guides.CODE[key].strip(), key
        assert key in ai_brief.VERIFY, key
    assert "springdoc.api-docs.enabled=false" in guides.CODE["apidocs.docs"]
    assert "introspection" in guides.CODE["apidocs.graphql"]
    assert "management.endpoints.web.exposure.include=health,info" in guides.CODE["apidocs.actuator"]
    assert "DEBUG = False" in guides.CODE["apidocs.debug"]


def test_sources_labels():
    assert "apidocs" in tasks.SCAN_SOURCES and "apidocs" not in tasks.OTHER_TOOLS
    assert html.TEXT["ru"]["sources"]["apidocs"] == "Документация API и служебные эндпоинты"
    assert html.TEXT["en"]["sources"]["apidocs"] == "API documentation and service endpoints"
    for key in guides.APIDOCS_KEYS:
        assert ai_brief.disruption(tasks.Group(asset_id=0, key=key, kind="rule", level=0)) == "restart", key


async def test_apidocs_findings_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.61", "api-61")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}
    assert {"apidocs.docs", "apidocs.graphql", "apidocs.actuator", "apidocs.debug"} <= set(by)
    # отдельных задач по правилам нет (у apidocs.actuator ключ группы совпадает с правилом)
    assert not ({r for r, *_ in FINDINGS} - set(guides.APIDOCS_KEYS)) & set(by)
    for key in ("apidocs.docs", "apidocs.graphql", "apidocs.actuator", "apidocs.debug"):
        assert by[key]["category"] == "network", key
    assert by["apidocs.docs"]["severity"] == "medium" and by["apidocs.actuator"]["severity"] == "high"

    docs = by["apidocs.docs"]
    assert docs["count"] == 3 and docs["title"] == "Документация API доступна из интернета"
    texts = [e["text"] for e in docs["evidence"]]
    assert any(t.startswith("API operations that change data need no authorization · 2 of 5") for t in texts)
    assert any("10.20.30.40 (private address)" in t for t in texts)
    assert {e["where"] for e in docs["evidence"]} == {API + "/v3/api-docs"}
    assert docs["why"] and "springdoc" in docs["code"]
    act = by["apidocs.actuator"]
    assert act["count"] == 2 and "heapdump is listed - not requested" in " ".join(e["text"] for e in act["evidence"])
    assert "DB_PASS (14 chars)" in " ".join(e["text"] for e in act["evidence"])
    assert "11 mutations" in by["apidocs.graphql"]["evidence"][0]["text"]

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["apidocs.docs"]["title"] == "API documentation is reachable from the internet"
    assert en["apidocs.graphql"]["title"] == "GraphQL introspection is open"
    assert en["apidocs.actuator"]["title"] == "Spring Boot Actuator endpoints are reachable from the internet"
    assert en["apidocs.debug"]["title"] == "Debug mode is on on a production site"
    assert en["apidocs.docs"]["evidence"] == docs["evidence"]


async def test_html_report_and_ai_brief_escape_apidocs(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.62", "api-62")
    await _seed(factory, a["id"], title=f"Shop{INJECT}")
    page = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Документация API доступна из интернета" in page and "Документация API и служебные эндпоинты" in page
    assert "Shop&lt;script&gt;alert(1)&lt;/script&gt;" in page and INJECT not in page
    en = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=en")).text
    assert "GraphQL introspection is open" in en and INJECT not in en
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert f"{API}/v3/api-docs" in md
    assert "apollo-require-preflight" in md and "DEBUG = True|Routing Error" in md


async def test_coverage_closes_only_with_apidocs(app, admin, factory):
    """Пропавшая находка apidocs закрывается, только если проверка прошла полностью (источник в coverage)."""
    a = await make_asset(admin, "host", "192.0.2.63", "api-63")
    await _seed(factory, a["id"])

    async def run(coverage: list[str]) -> set[str]:
        async with factory() as db:
            job = Job(asset_id=a["id"], kind="external", profile="standard", status="succeeded")
            db.add(job)
            await db.flush()
            await findings.ingest(db, job, [], coverage)
            await db.commit()
        async with factory() as db:
            return set((await db.scalars(select(Finding.status).where(Finding.asset_id == a["id"]))).all())

    assert await run(["http", "nuclei", "nuclei_expose"]) == {"open"}
    assert await run(["http", "apidocs"]) == {"fixed"}
