"""Проверки 1С-Битрикс во внешнем скане (источник bitrix, правила bitrix.<проверка>).

Группировка в задачи (четыре группы), категории, улики по адресам с названием находки, тексты ru/en для всех групп
(название, «почему», «как исправить» целиком, строки конфигурации), метки источника, команды проверки и
экранирование данных находки в HTML-отчете. Адреса и данные синтетические.
"""

from app import guides, tasks
from app.models import Finding
from app.reports import ai_brief, html
from tests.conftest import make_asset

SITE = "https://shop.example.invalid:443"
INJECT = "<script>alert(1)</script>"


def _f(asset_id: int, n: int, *, rule: str, path: str, title: str, severity: str, evidence: str) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"bx-{asset_id}-{n}", source="bitrix", rule_id=rule, title=title,
                   severity=severity, status="open", location=SITE + path, evidence=evidence)


async def _seed(factory, asset_id: int, restore_title: str = "1C-Bitrix restore.php is reachable") -> None:
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, rule="bitrix.restore_php", path="/restore.php", title=restore_title, severity="critical",
               evidence="/restore.php (200): restore script page (резервн, restor)"),
            _f(asset_id, 2, rule="bitrix.bitrixsetup", path="/bitrixsetup.php", severity="high",
               title="1C-Bitrix BitrixSetup installer is reachable",
               evidence="/bitrixsetup.php (200): BitrixSetup page (bitrixsetup)"),
            _f(asset_id, 3, rule="bitrix.dbconn_exposed", path="/bitrix/php_interface/dbconn.php.bak",
               title="1C-Bitrix dbconn.php source is served", severity="critical",
               evidence="/bitrix/php_interface/dbconn.php.bak (200): PHP source is served (text/plain): $DBHost, "
                        "$DBPassword, database password set (12 chars, hidden)"),
            _f(asset_id, 4, rule="bitrix.backup_listing", path="/bitrix/backup/", severity="high",
               title="1C-Bitrix backup directory listing",
               evidence="/bitrix/backup/ (200): directory listing, 2 backup archives (.tar.gz); names hidden"),
            _f(asset_id, 5, rule="bitrix.admin_exposed", path="/bitrix/admin/", severity="low",
               title="1C-Bitrix admin area is reachable from the internet",
               evidence="/bitrix/admin/ (200): admin login form"),
            _f(asset_id, 6, rule="bitrix.vote_module", path="/bitrix/tools/vote/uf.php", severity="medium",
               title="1C-Bitrix vote module script is reachable (CVE-2022-27228)",
               evidence="/bitrix/tools/vote/uf.php (200): script responds (31 bytes)"),
            _f(asset_id, 7, rule="bitrix.html_editor", path="/bitrix/tools/html_editor_action.php", severity="medium",
               title="1C-Bitrix html_editor_action.php is reachable",
               evidence="/bitrix/tools/html_editor_action.php (200): script responds (0 bytes)"),
        ])
        await db.commit()


def _ev(task: dict) -> set[tuple[str, str, str]]:
    return {(e["kind"], e["where"], e["text"]) for e in task["evidence"]}


def test_rule_key_groups():
    assert guides.rule_key("bitrix.restore_php") == guides.rule_key("bitrix.bitrixsetup") == "bitrix.scripts"
    for rule in ("bitrix.dbconn_exposed", "bitrix.settings_exposed", "bitrix.backup_listing", "bitrix.upload_listing",
                 "bitrix.log_exposed"):
        assert guides.rule_key(rule) == "bitrix.files", rule
    assert guides.rule_key("bitrix.admin_exposed") == "bitrix.admin"
    assert guides.rule_key("bitrix.vote_module") == guides.rule_key("bitrix.html_editor") == "bitrix.modules"
    assert set(guides.BITRIX_GROUPS.values()) == set(guides.BITRIX_KEYS) and len(guides.BITRIX_KEYS) <= 5


def test_bitrix_texts_complete():
    """У каждой группы есть название, «почему», полный текст «как исправить» (без обрезки до двоеточия) и строки."""
    for key in guides.BITRIX_KEYS:
        for lang in ("ru", "en"):
            title, fix = guides.text(key, lang)
            assert title and fix and guides.why(key, lang), (key, lang)
            assert fix == guides.RULES[key][1][0 if lang == "ru" else 1], (key, lang)
            assert fix.endswith("."), (key, lang)
        assert guides.CODE[key].strip(), key
        assert key in ai_brief.VERIFY, key
    assert "rm -f restore.php bitrixsetup.php" in guides.CODE["bitrix.scripts"]
    assert "/bitrix/admin/update_system.php" in guides.CODE["bitrix.modules"]
    assert "21.0.100" in guides.CODE["bitrix.modules"] and "CVE-2022-27228" in guides.why("bitrix.modules", "en")
    assert "backup|modules|php_interface" in guides.CODE["bitrix.files"]
    assert "autoindex off;" in guides.CODE["bitrix.files"]
    assert '"~^0:/bitrix/admin/" 1;' in guides.CODE["bitrix.admin"]
    assert "смените пароль базы данных" in guides.text("bitrix.files", "ru")[1]
    assert "1С-Битрикс" in guides.text("bitrix.admin", "ru")[0] and "1C-Bitrix" in guides.text("bitrix.admin", "en")[0]


def test_sources_labels():
    assert "bitrix" in tasks.SCAN_SOURCES and "bitrix" not in tasks.OTHER_TOOLS
    assert html.TEXT["ru"]["sources"]["bitrix"] == "1С-Битрикс"
    assert html.TEXT["en"]["sources"]["bitrix"] == "1C-Bitrix"
    assert ai_brief.disruption(tasks.Group(asset_id=0, key="bitrix.files", kind="rule", level=0)) == "reload"
    assert ai_brief.disruption(tasks.Group(asset_id=0, key="bitrix.modules", kind="rule", level=0)) == ""


async def test_bitrix_findings_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.43", "srv-43")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}
    assert {"bitrix.scripts", "bitrix.files", "bitrix.admin", "bitrix.modules"} <= set(by)
    assert not {"bitrix.restore_php", "bitrix.vote_module"} & set(by)

    scripts = by["bitrix.scripts"]
    assert scripts["count"] == 2 and scripts["severity"] == "critical" and scripts["category"] == "network"
    assert scripts["title"] == "Служебные скрипты 1С-Битрикс доступны из интернета (restore.php, bitrixsetup.php)"
    assert _ev(scripts) == {
        ("text", SITE + "/restore.php",
         "1C-Bitrix restore.php is reachable · /restore.php (200): restore script page (резервн, restor)"),
        ("text", SITE + "/bitrixsetup.php",
         "1C-Bitrix BitrixSetup installer is reachable · /bitrixsetup.php (200): BitrixSetup page (bitrixsetup)")}
    assert "restore.php" in scripts["fix"] and scripts["why"] and "rm -f restore.php" in scripts["code"]

    files = by["bitrix.files"]
    assert files["count"] == 2 and files["severity"] == "critical" and files["category"] == "network"
    ev = {e["where"]: e["text"] for e in files["evidence"]}
    assert "(12 chars, hidden)" in ev[SITE + "/bitrix/php_interface/dbconn.php.bak"]
    assert "2 backup archives" in ev[SITE + "/bitrix/backup/"]

    assert by["bitrix.admin"]["category"] == "network" and by["bitrix.admin"]["severity"] == "low"
    mods = by["bitrix.modules"]
    assert mods["count"] == 2 and mods["category"] == "packages" and mods["severity"] == "medium"
    assert "Обновление платформы" in mods["fix"]

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["bitrix.scripts"]["title"] == ("1C-Bitrix service scripts are reachable from the internet "
                                            "(restore.php, bitrixsetup.php)")
    assert en["bitrix.modules"]["title"] == ("1C-Bitrix module scripts with known vulnerabilities are reachable "
                                            "(needs review)")
    assert en["bitrix.files"]["evidence"] == files["evidence"]


async def test_html_report_and_ai_brief_escape_bitrix(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.44", "srv-44")
    await _seed(factory, a["id"], restore_title=f"restore.php{INJECT}")
    page = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Админка 1С-Битрикс доступна из интернета" in page and "1С-Битрикс" in page
    assert "restore.php&lt;script&gt;alert(1)&lt;/script&gt;" in page and INJECT not in page
    en = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=en")).text
    assert "1C-Bitrix admin area is reachable from the internet" in en and INJECT not in en
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    line = next(x for x in md.splitlines() if "alert(1)" in x)
    assert line.startswith(f"- `{SITE}/restore.php` - `")
    assert f"curl -sk -o /dev/null -w '%{{http_code}}\\n' {SITE}/" in md
