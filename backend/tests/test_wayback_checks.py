"""Старые адреса из веб-архива во внешнем скане (источник wayback, правила wayback.<группа>.<вид>).

Группировка в задачи (четыре группы), категория «сеть», улики по адресам с названием находки, тексты ru/en,
строки конфигурации, метки источника, команды проверки, экранирование в HTML-отчете и AI-сводке, закрытие пропавших
находок только по источнику wayback в coverage (архив не ответил - прошлые находки остаются). Данные синтетические.
"""

from sqlalchemy import select

from app import findings, guides, tasks
from app.models import Finding, Job
from app.reports import ai_brief, html
from tests.conftest import make_asset

SITE = "https://www.example.invalid:443"
INJECT = "<script>alert(1)</script>"

FINDINGS = [
    ("wayback.backup.dump", "critical", "/backup.sql", "Database dump from the web archive is still available",
     "-- MySQL dump; 16384 bytes read, size 52428800 bytes; in the archive since 2019-03-01"),
    ("wayback.backup.archive", "high", "/old/site.zip", "Backup archive from the web archive is still available",
     "zip archive, first file index.php; 16384 bytes read"),
    ("wayback.secret.env", "critical", "/.env", "Environment file (.env) from the web archive is still available",
     "12 variables, secret-like with values: DB_PASSWORD, APP_KEY; values are not stored; 512 bytes read"),
    ("wayback.secret.vcs", "high", "/.git/config", "Version control metadata from the web archive is still available",
     "git metadata; 92 bytes read"),
    ("wayback.secret.js-aws-access-key", "medium", "",
     "AWS access key ID in an old JavaScript file from the web archive",
     f"{SITE}/static/old.js (AKIA… (20))"),
    ("wayback.debug.phpinfo", "medium", "/phpinfo.php", "phpinfo() page from the web archive is still available",
     "phpinfo(); 16384 bytes read"),
    ("wayback.debug.log", "medium", "/logs/error.log", "Log file from the web archive is still available",
     "14 log lines in the first 16384 bytes; contents are not stored"),
    ("wayback.endpoint.admin", "low", "/old-admin/", "Old admin page from the web archive still answers",
     "title: Admin; login form; not linked from the site now"),
    ("wayback.endpoint.api", "info", "/api/v1/orders/17", "Old API endpoint from the web archive still answers",
     "JSON answer; not linked from the site now"),
]


def _f(asset_id: int, n: int, rule: str, severity: str, path: str, title: str, evidence: str) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"wayback-{asset_id}-{n}", source="wayback", rule_id=rule,
                   title=title, severity=severity, status="open", location=SITE + path, evidence=evidence)


async def _seed(factory, asset_id: int, inject: str = "") -> None:
    async with factory() as db:
        db.add_all([_f(asset_id, n, rule, sev, path, t, ev + (inject if n == 0 else ""))
                    for n, (rule, sev, path, t, ev) in enumerate(FINDINGS)])
        await db.commit()


def test_rule_key_groups():
    assert {guides.rule_key(r) for r, *_ in FINDINGS} == set(guides.WAYBACK_KEYS)
    assert guides.rule_key("wayback.secret.js-github-token") == "wayback.secret"
    assert guides.rule_key("wayback.debug.server-status") == "wayback.debug"
    # то же место у шаблонов nuclei и обхода сайта - в своих группах
    assert guides.rule_key("web.config.generic-env") == "web.config"
    assert guides.rule_key("web.secret.aws-access-key") == "web.secret"


def test_wayback_texts_complete():
    """У каждой группы есть название, «почему», полный текст «как исправить», строки конфигурации и проверка."""
    for key in guides.WAYBACK_KEYS:
        for lang in ("ru", "en"):
            title, fix = guides.text(key, lang)
            assert title and fix and guides.why(key, lang), (key, lang)
            assert fix == guides.RULES[key][1][0 if lang == "ru" else 1], (key, lang)
            assert fix.endswith("."), (key, lang)
        assert guides.CODE[key].strip(), key
        assert key in ai_brief.VERIFY, key
        assert ai_brief.disruption(tasks.Group(asset_id=0, key=key, kind="rule", level=0)) == "reload", key
    assert "web.archive.org/cdx/search/cdx" in guides.CODE["wayback.backup"]
    assert "deny all" in guides.CODE["wayback.secret"] and "server-status" in guides.CODE["wayback.debug"]


def test_sources_labels():
    assert "wayback" in tasks.SCAN_SOURCES and "wayback" not in tasks.OTHER_TOOLS
    assert html.TEXT["ru"]["sources"]["wayback"] == "Старые адреса из веб-архива"
    assert html.TEXT["en"]["sources"]["wayback"] == "Old addresses from the web archive"


async def test_wayback_findings_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.161", "wb-161")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}
    assert set(guides.WAYBACK_KEYS) <= set(by)
    # отдельных задач по правилам нет
    assert not {r for r, *_ in FINDINGS} & set(by)
    for key in guides.WAYBACK_KEYS:
        assert by[key]["category"] == "network", key
    assert by["wayback.backup"]["severity"] == "critical" and by["wayback.endpoint"]["severity"] == "low"

    backup = by["wayback.backup"]
    assert backup["count"] == 2 and backup["title"] == "Резервная копия или дамп базы из веб-архива доступны на сайте"
    assert {e["where"] for e in backup["evidence"]} == {SITE + "/backup.sql", SITE + "/old/site.zip"}
    texts = " ".join(e["text"] for e in backup["evidence"])
    assert "Database dump from the web archive is still available · -- MySQL dump" in texts
    assert "резервных копий" in backup["why"] and "deny all" in backup["code"]
    secret = by["wayback.secret"]
    assert secret["count"] == 3 and "DB_PASSWORD, APP_KEY" in " ".join(e["text"] for e in secret["evidence"])
    assert by["wayback.debug"]["count"] == 2 and by["wayback.endpoint"]["count"] == 2

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["wayback.backup"]["title"] == \
        "A backup or database dump from the web archive is still available on the site"
    assert en["wayback.endpoint"]["title"] == "An old admin page or API from the web archive still answers"
    assert en["wayback.backup"]["evidence"] == backup["evidence"]


async def test_html_report_and_ai_brief_escape(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.162", "wb-162")
    await _seed(factory, a["id"], inject=INJECT)
    page = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Резервная копия или дамп базы из веб-архива доступны на сайте" in page
    assert "Старые адреса из веб-архива" in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page and INJECT not in page
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert f"curl -sk -o /dev/null -w '%{{http_code}}\\n' {SITE}/backup.sql" in md
    # данные из ответа объекта - только кодом
    line = next(x for x in md.splitlines() if "alert(1)" in x)
    assert line.startswith(f"- `{SITE}/backup.sql` - `")


async def test_coverage_closes_only_with_wayback(app, admin, factory):
    """Пропавшая находка закрывается, только если проверка прошла полностью: архив ответил, порты проверены."""
    a = await make_asset(admin, "host", "192.0.2.163", "wb-163")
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

    # архив не ответил: обход сайта и nuclei прошли, но wayback нет в coverage - находки остаются
    assert await run(["http", "webcrawl", "nuclei", "nuclei_expose"]) == {"open"}
    assert await run(["http", "wayback"]) == {"fixed"}
