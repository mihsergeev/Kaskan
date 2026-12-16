"""Пути API из JS-файлов сайта во внешнем скане (источник jsapi, правила jsapi.open.<вид>).

Одна задача на все виды, категория «сеть», улики по адресам с названием находки, тексты ru/en, строки конфигурации,
метка источника, команда проверки, экранирование в HTML-отчете и AI-сводке, закрытие пропавших находок только по
источнику jsapi в coverage. Данные синтетические.
"""

from sqlalchemy import select

from app import findings, guides, tasks
from app.models import Finding, Job
from app.reports import ai_brief, html
from tests.conftest import make_asset

SITE = "https://www.example.invalid:443"
INJECT = "<script>alert(1)</script>"
JS = f"{SITE}/static/js/main.3f2a.js"

FINDINGS = [
    ("jsapi.open.secret", "high", "/api/v1/accounts", "Site API gives out secret-like fields without login",
     "JSON answer without login; 2 records; fields: login, password_hash; secret-like fields with values: "
     f"password_hash; values are not stored; 120 bytes read; the path is in {JS}"),
    ("jsapi.open.personal", "medium", "/api/v1/users", "Site API gives out personal data without login",
     "JSON answer without login; 25 records; fields: id, email, phone; personal data fields with values: email (25), "
     'phone (25); first record: {"id": <number>, "email": <string 21>}; values are not stored; '
     f"the path is in {JS}"),
    ("jsapi.open.data", "info", "/api/v1/news", "Site API gives out data without login",
     f"JSON answer without login; fields: title; values are not stored; the path is in {JS}"),
]


def _f(asset_id: int, n: int, rule: str, severity: str, path: str, title: str, evidence: str) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"jsapi-{asset_id}-{n}", source="jsapi", rule_id=rule,
                   title=title, severity=severity, status="open", location=SITE + path, evidence=evidence)


async def _seed(factory, asset_id: int, inject: str = "") -> None:
    async with factory() as db:
        db.add_all([_f(asset_id, n, rule, sev, path, t, (inject if n == 0 else "") + ev)
                    for n, (rule, sev, path, t, ev) in enumerate(FINDINGS)])
        await db.commit()


def test_rule_key_one_task():
    assert {guides.rule_key(r) for r, *_ in FINDINGS} == {guides.JSAPI_KEY}
    # старый API из веб-архива и документация API - свои задачи
    assert guides.rule_key("wayback.endpoint.api") == "wayback.endpoint"
    assert guides.rule_key("apidocs.openapi_noauth") == "apidocs.docs"


def test_jsapi_texts_complete():
    key = guides.JSAPI_KEY
    for lang in ("ru", "en"):
        title, fix = guides.text(key, lang)
        assert title and fix and guides.why(key, lang), lang
        assert fix == guides.RULES[key][1][0 if lang == "ru" else 1], lang
        assert fix.endswith("."), lang
    assert "IsAuthenticated" in guides.CODE[key] and "curl" in guides.CODE[key]
    assert key in ai_brief.VERIFY
    assert ai_brief.disruption(tasks.Group(asset_id=0, key=key, kind="rule", level=0)) == "restart"


def test_sources_labels():
    assert "jsapi" in tasks.SCAN_SOURCES and "jsapi" not in tasks.OTHER_TOOLS
    assert html.TEXT["ru"]["sources"]["jsapi"] == "Пути API из JS-файлов сайта"
    assert html.TEXT["en"]["sources"]["jsapi"] == "API paths from the site JavaScript"


async def test_jsapi_findings_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.171", "js-171")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}
    task = by[guides.JSAPI_KEY]
    assert not {r for r, *_ in FINDINGS} & set(by)  # отдельных задач по видам нет
    assert task["category"] == "network" and task["severity"] == "high" and task["count"] == 3
    assert task["title"] == "API сайта отдает данные без входа"
    assert {e["where"] for e in task["evidence"]} == {SITE + p for _r, _s, p, *_ in FINDINGS}
    texts = " ".join(e["text"] for e in task["evidence"])
    assert "Site API gives out personal data without login · JSON answer without login; 25 records" in texts
    assert "собирают первыми" in task["why"] and "IsAuthenticated" in task["code"]

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en[guides.JSAPI_KEY]["title"] == "The site API gives out data without login"
    assert en[guides.JSAPI_KEY]["evidence"] == task["evidence"]


async def test_html_report_and_ai_brief_escape(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.172", "js-172")
    await _seed(factory, a["id"], inject=INJECT)
    page = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "API сайта отдает данные без входа" in page and "Пути API из JS-файлов сайта" in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page and INJECT not in page
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert f"curl -sk -o /dev/null -w '%{{http_code}}\\n' {SITE}/api/v1/accounts" in md
    line = next(x for x in md.splitlines() if "alert(1)" in x)
    assert line.startswith(f"- `{SITE}/api/v1/accounts` - `")


async def test_coverage_closes_only_with_jsapi(app, admin, factory):
    """Пропавшая находка закрывается, только если проверка прошла полностью (обход и все пути)."""
    a = await make_asset(admin, "host", "192.0.2.173", "js-173")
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

    assert await run(["http", "webcrawl", "apidocs", "wayback"]) == {"open"}
    assert await run(["http", "jsapi"]) == {"fixed"}
