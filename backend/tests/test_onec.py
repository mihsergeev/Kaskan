"""Проверки 1С:Предприятия во внешнем скане (источник onec, правила onec.<проверка>).

Группировка в задачи (четыре группы), категории, улики по адресам с названием находки, тексты ru/en для всех групп
(название, «почему», «как исправить» целиком, строки конфигурации), метки источника, команды проверки и
экранирование данных находки в HTML-отчете. Адреса и данные синтетические.
"""

from app import guides, tasks
from app.models import Finding
from app.reports import ai_brief, html
from tests.conftest import make_asset

SITE = "https://erp.example.invalid:443"
INJECT = "<script>alert(1)</script>"


def _f(asset_id: int, n: int, *, rule: str, where: str, title: str, severity: str, evidence: str) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"onec-{asset_id}-{n}", source="onec", rule_id=rule, title=title,
                   severity=severity, status="open", location=where, evidence=evidence)


async def _seed(factory, asset_id: int, ip: str, web_title: str = "1C:Enterprise web client is published to the "
                                                                  "internet") -> None:
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, rule="onec.webclient", where=SITE + "/buh/ru_RU/", title=web_title, severity="low",
               evidence="/buh/ru_RU/ (200): web client page (e1csys, sysver, mod_main_loader.js), "
                        "platform 8.3.22.1709"),
            _f(asset_id, 2, rule="onec.users_list", where=SITE + "/buh/ru_RU/e1cib/users", severity="medium",
               title="1C:Enterprise discloses the infobase user list",
               evidence="/buh/ru_RU/e1cib/users (200): user list for login: 3 names (hidden)"),
            _f(asset_id, 3, rule="onec.odata_open", where=SITE + "/buh/odata/standard.odata/", severity="critical",
               title="1C:Enterprise OData interface is readable without login",
               evidence="/buh/odata/standard.odata/ (200): service document is readable without login: 3 entity sets "
                        "(Catalog 2, Document 1)"),
            _f(asset_id, 4, rule="onec.services", where=SITE + "/buh/ws/Exchange?wsdl", severity="medium",
               title="1C:Enterprise web or HTTP services are published to the internet",
               evidence="/buh/ws/Exchange?wsdl (200): ws/Exchange: WSDL is readable without login"),
            _f(asset_id, 5, rule="onec.vrd_exposed", where=SITE + "/buh/default.vrd", severity="critical",
               title="1C:Enterprise publication file default.vrd is readable",
               evidence="/buh/default.vrd (200): publication descriptor is served; connection string Srvr=***; "
                        "Ref=***; Usr=***; Pwd=***; password set (10 chars, hidden)"),
            _f(asset_id, 6, rule="onec.cluster_ports", where=f"{ip}:1541", severity="medium",
               title="1C:Enterprise server cluster ports are reachable from the internet",
               evidence="ports 1540 (ragent), 1541 (rmngr) accept connections and answer neither a greeting, TLS "
                        "nor HTTP; the cluster protocol was not used"),
        ])
        await db.commit()


def test_rule_key_groups():
    for rule in ("onec.webclient", "onec.users_list", "onec.basic_http"):
        assert guides.rule_key(rule) == "onec.publication", rule
    for rule in ("onec.odata_open", "onec.odata_published", "onec.services"):
        assert guides.rule_key(rule) == "onec.interfaces", rule
    assert guides.rule_key("onec.vrd_exposed") == "onec.vrd"
    assert guides.rule_key("onec.cluster_ports") == "onec.cluster"
    assert set(guides.ONEC_GROUPS.values()) == set(guides.ONEC_KEYS)


def test_onec_texts_complete():
    """У каждой группы есть название, «почему», полный текст «как исправить» (без обрезки до двоеточия) и строки."""
    for key in guides.ONEC_KEYS:
        for lang in ("ru", "en"):
            title, fix = guides.text(key, lang)
            assert title and fix and guides.why(key, lang), (key, lang)
            assert fix == guides.RULES[key][1][0 if lang == "ru" else 1], (key, lang)
            assert fix.endswith("."), (key, lang)
        assert guides.CODE[key].strip(), key
        assert key in ai_brief.VERIFY, key
    # строки для nginx, Apache и IIS
    for key in ("onec.publication", "onec.interfaces", "onec.vrd"):
        code = guides.CODE[key]
        assert "nginx" in code and "Apache" in code and "IIS" in code, key
    assert "Require ip 203.0.113.0/24" in guides.CODE["onec.publication"]
    assert "<standardOdata enable=\"false\"/>" in guides.CODE["onec.interfaces"]
    assert "location ~* \\.vrd$" in guides.CODE["onec.vrd"]
    assert "1540,1541,1545,1560-1591" in guides.CODE["onec.cluster"]
    assert "1С:Предприятия" in guides.text("onec.publication", "ru")[0]
    assert "1C:Enterprise" in guides.text("onec.publication", "en")[0]


def test_sources_labels():
    assert "onec" in tasks.SCAN_SOURCES and "onec" not in tasks.OTHER_TOOLS
    assert html.TEXT["ru"]["sources"]["onec"] == "1С:Предприятие"
    assert html.TEXT["en"]["sources"]["onec"] == "1C:Enterprise"
    assert ai_brief.disruption(tasks.Group(asset_id=0, key="onec.vrd", kind="rule", level=0)) == "net"


async def test_onec_findings_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.45", "srv-45")
    await _seed(factory, a["id"], "192.0.2.45")
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}
    assert set(guides.ONEC_KEYS) <= set(by)
    assert not {"onec.webclient", "onec.odata_open", "onec.cluster_ports"} & set(by)
    for key in guides.ONEC_KEYS:
        assert by[key]["category"] == "network", key

    pub = by["onec.publication"]
    assert pub["count"] == 2 and pub["severity"] == "medium"
    assert pub["title"] == "Публикация 1С:Предприятия доступна из интернета"
    ev = {e["where"]: e["text"] for e in pub["evidence"]}
    assert ev[SITE + "/buh/ru_RU/e1cib/users"] == (
        "1C:Enterprise discloses the infobase user list · /buh/ru_RU/e1cib/users (200): user list for login: "
        "3 names (hidden)")
    assert "8.3.22.1709" in ev[SITE + "/buh/ru_RU/"]
    assert "VPN" in pub["fix"] and pub["why"] and "Require ip" in pub["code"]

    inter = by["onec.interfaces"]
    assert inter["count"] == 2 and inter["severity"] == "critical"
    assert "3 entity sets" in {e["where"]: e["text"] for e in inter["evidence"]}[SITE + "/buh/odata/standard.odata/"]
    assert by["onec.vrd"]["severity"] == "critical"
    assert "(10 chars, hidden)" in by["onec.vrd"]["evidence"][0]["text"]
    assert by["onec.cluster"]["severity"] == "medium"

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["onec.publication"]["title"] == "1C:Enterprise publication is reachable from the internet"
    assert en["onec.cluster"]["title"] == "1C:Enterprise server cluster ports are reachable from the internet"
    assert en["onec.interfaces"]["evidence"] == inter["evidence"]


async def test_html_report_and_ai_brief_escape_onec(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.46", "srv-46")
    await _seed(factory, a["id"], "192.0.2.46", web_title=f"web client{INJECT}")
    page = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Публикация 1С:Предприятия доступна из интернета" in page and "1С:Предприятие" in page
    assert "web client&lt;script&gt;alert(1)&lt;/script&gt;" in page and INJECT not in page
    en = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=en")).text
    assert "1C:Enterprise OData and services are reachable from the internet" in en and INJECT not in en
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert f"curl -sk -o /dev/null -w '%{{http_code}}\\n' {SITE}/" in md
    assert "nc -zv -w 3 192.0.2.46 1541" in md
