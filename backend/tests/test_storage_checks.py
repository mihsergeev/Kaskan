"""Облачные хранилища из ссылок сайта во внешнем скане (источник storage): открытый список файлов бакета и бакет,
который может занять кто угодно.

Вкладка «Задачи» на ru и en: названия, «почему», улики, строки конфигурации, раздел «сеть»; закрытие находок только
по источнику storage в coverage (обход сайта или запрос к провайдеру не прошли - прошлые находки остаются); AI-сводка -
команды проверки по адресу бакета; HTML-отчет экранирует улики (имена файлов из ответа провайдера). Данные
синтетические."""

from app import guides, tasks
from app.models import Finding

from .conftest import add_rule, make_asset, scanner_client

RULES = ("storage.listing", "storage.takeover")
LIST_URL = "https://example-bucket.s3.amazonaws.com/"
GONE_URL = "https://storage.googleapis.com/example-bucket-old"
LIST_EV = ("Amazon S3 example-bucket: 100 keys on the first page (more on next pages): backup/site.sql.gz, img/a.png; "
           "backups, dumps or secrets among the names: 1; linked from https://www.example.invalid:443/")
GONE_EV = ("Google Cloud Storage example-bucket-old: bucket does not exist (NoSuchBucket); linked from "
           "https://www.example.invalid:443/app.js (script or stylesheet)")


def test_rules_have_texts():
    """У каждого правила есть название, рекомендация, «почему» и пример на двух языках."""
    for rule in RULES:
        assert guides.rule_key(rule) == rule
        for lang in ("ru", "en"):
            title, fix = guides.text(rule, lang)
            assert title and fix.endswith("."), (rule, lang)
            assert guides.why(rule, lang), (rule, lang)
        assert guides.CODE[rule].strip(), rule
    assert "storage" in tasks.SCAN_SOURCES


def _f(asset_id: int, n: int, *, rule: str, location: str, severity: str, evidence: str) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"stg-{asset_id}-{n}", source="storage", rule_id=rule,
                   title=f"{rule} title", severity=severity, status="open", location=location, evidence=evidence)


async def _seed(factory, asset_id: int, list_ev: str = LIST_EV) -> None:
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, rule="storage.listing", location=LIST_URL, severity="critical", evidence=list_ev),
            _f(asset_id, 2, rule="storage.takeover", location=GONE_URL, severity="high", evidence=GONE_EV),
        ])
        await db.commit()


def _ev(task: dict) -> set[tuple[str, str, str]]:
    return {(e["kind"], e["where"], e["text"]) for e in task["evidence"]}


async def test_rules_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.141", "srv-storage-1")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}

    listing = by["storage.listing"]
    assert listing["title"] == "Облачное хранилище отдает список файлов всем" and listing["category"] == "network"
    assert _ev(listing) == {("text", LIST_URL, LIST_EV)}
    assert "ListBucket" in listing["fix"] and "s3:GetObject" in listing["code"] and "резервные копии" in listing["why"]
    gone = by["storage.takeover"]
    assert gone["title"] == "Сайт ссылается на бакет, который может занять кто угодно"
    assert gone["category"] == "network" and _ev(gone) == {("text", GONE_URL, GONE_EV)}
    assert "create-bucket" in gone["code"] and "чужой код" in gone["why"]

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["storage.listing"]["title"] == "Cloud storage bucket lists its files to anyone"
    assert en["storage.takeover"]["title"] == "Site links to a cloud storage bucket that anyone can claim"
    for key in RULES:
        assert en[key]["evidence"] == by[key]["evidence"] and en[key]["why"]


async def test_ai_brief_verify_commands(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.142", "srv-storage-2")
    await _seed(factory, a["id"], list_ev="<script>alert(1)</script> " + LIST_EV)
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert f"'{LIST_URL}?list-type=2&max-keys=5&restype=container&comp=list&maxresults=5'" in md
    assert f"curl -s -o /dev/null -w '%{{http_code}}\\n' {GONE_URL}" in md
    # имена файлов из ответа провайдера - недоверенные данные, только кодом
    line = next(x for x in md.splitlines() if "alert(1)" in x)
    assert line.startswith(f"- `{LIST_URL}` - `")


async def test_html_report_escapes_evidence(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.143", "srv-storage-3")
    await _seed(factory, a["id"], list_ev=LIST_EV + "<script>alert(1)</script>")
    html = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Облачное хранилище отдает список файлов всем" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "<script>alert(1)" not in html


async def _scan(app, admin, asset_id: int, items: list[dict], coverage: list[str]) -> None:
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 201, r.text
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", json={
            "runner": "s1", "status": "succeeded",
            "result": {"profile": "standard", "findings": items, "coverage": coverage, "hosts": []},
        })
        assert r.json() == {"accepted": True}


LIST = {"source": "storage", "rule_id": "storage.listing", "title": "Cloud storage bucket lists its files to anyone",
        "severity": "critical", "location": LIST_URL, "evidence": LIST_EV}
GONE = {"source": "storage", "rule_id": "storage.takeover", "title": "Site links to a cloud storage bucket that "
        "anyone can claim", "severity": "high", "location": GONE_URL, "evidence": GONE_EV}


async def test_coverage_by_source(app, admin):
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", "192.0.2.140", "srv-storage-4")
    await _scan(app, admin, a["id"], [LIST, GONE], ["storage", "webcrawl"])
    rows = {f["rule_id"]: f for f in (await admin.get("/api/findings")).json()}
    assert set(RULES) <= set(rows) and rows["storage.listing"]["severity"] == "critical"

    # обход сайта или провайдер не ответили: storage нет в coverage - ничего не закрывается
    await _scan(app, admin, a["id"], [], ["webcrawl", "http"])
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?status=fixed")).json()}
    assert not fixed & set(RULES)

    # полный проход без находок: ссылку убрали, листинг закрыли
    await _scan(app, admin, a["id"], [], ["storage", "webcrawl"])
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?status=fixed")).json()}
    assert set(RULES) <= fixed
