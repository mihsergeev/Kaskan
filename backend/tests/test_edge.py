"""Пограничные устройства и почта во внешнем скане (источник edge, правила edge.admin.<продукт>, edge.eol.<продукт>,
edge.winbox, edge.os_eol).

Группировка в задачи (три группы), категория, улики по адресам с названием находки, тексты ru/en, строки конфигурации,
метки источника, команды проверки и экранирование данных находки в HTML-отчете. Адреса и данные синтетические.
"""

from app import guides, tasks
from app.models import Finding
from app.reports import ai_brief, html
from tests.conftest import make_asset

FW = "https://fw.example.invalid:10443"
MAIL = "https://mail.example.invalid:443"
INJECT = "<script>alert(1)</script>"


def _f(asset_id: int, n: int, *, rule: str, where: str, title: str, evidence: str) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"edge-{asset_id}-{n}", source="edge", rule_id=rule, title=title,
                   severity="high", status="open", location=where, evidence=evidence)


async def _seed(factory, asset_id: int, ip: str, fw_title: str = "Management interface of FortiGate is reachable "
                                                                 "from the internet") -> None:
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, rule="edge.admin.fortios", where=FW + "/login", title=fw_title,
               evidence="FortiGate: Server header xxxxxxxx-xxxxx; GET /login (200)"),
            _f(asset_id, 2, rule="edge.admin.mikrotik", where=f"http://{ip}:80/webfig/",
               title="Management interface of MikroTik RouterOS is reachable from the internet",
               evidence="MikroTik RouterOS 6.42: RouterOS page; GET /webfig/ (200)"),
            _f(asset_id, 3, rule="edge.eol.exchange", where=MAIL + "/owa/",
               title="Exchange Server 2016 is out of support",
               evidence="build 15.1.2507.39 (X-OWA-Version header) - Exchange Server 2016; supported is only Exchange "
                        "Server SE (build 15.2.2562 and newer)"),
            _f(asset_id, 4, rule="edge.winbox", where=f"{ip}:8291",
               title="MikroTik management ports (Winbox, API) are reachable from the internet",
               evidence="port 8291 (Winbox) accepts connections and is silent; 8728 (API) is silent too; the Winbox "
                        "protocol was not used"),
            _f(asset_id, 5, rule="edge.os_eol", where=f"{ip}:3389",
               title="Windows Server 2008 SP2 / Windows Vista SP2 is out of support",
               evidence="RDP on port 3389: Windows 6.0 build 6002 from the NTLM challenge of the CredSSP handshake (no "
                        "login) - Windows Server 2008 SP2 / Windows Vista SP2, out of support since 2020-01-14"),
        ])
        await db.commit()


def test_rule_key_groups():
    for rule in ("edge.admin.fortios", "edge.admin.panos", "edge.admin.cisco_asa", "edge.admin.esxi"):
        assert guides.rule_key(rule) == "edge.admin", rule
    assert guides.rule_key("edge.eol.exchange") == "edge.eol"
    assert guides.rule_key("edge.winbox") == "edge.winbox"
    assert guides.rule_key("edge.os_eol") == "edge.os_eol"
    # технологии из проверки (tech.<CVE>) остаются в общей группе обновлений
    assert guides.rule_key("tech.CVE-2018-14847") != "edge.admin"


def test_edge_texts_complete():
    """У каждой группы есть название, «почему», полный текст «как исправить» и строки конфигурации."""
    for key in guides.EDGE_KEYS:
        for lang in ("ru", "en"):
            title, fix = guides.text(key, lang)
            assert title and fix and guides.why(key, lang), (key, lang)
            assert fix == guides.RULES[key][1][0 if lang == "ru" else 1], (key, lang)
            assert fix.endswith("."), (key, lang)
        assert guides.CODE[key].strip(), key
        assert key in ai_brief.VERIFY, key
    admin = guides.CODE["edge.admin"]
    for name in ("FortiGate", "PAN-OS", "Cisco ASA", "SonicWall", "MikroTik", "ESXi"):
        assert name in admin, name
    assert "8291" in guides.CODE["edge.winbox"] and "8728" in guides.CODE["edge.winbox"]
    assert "Get-ExchangeServer" in guides.CODE["edge.eol"]
    assert "Win32_OperatingSystem" in guides.CODE["edge.os_eol"] and "3389" in ai_brief.VERIFY["edge.os_eol"][0]


def test_sources_labels():
    assert "edge" in tasks.SCAN_SOURCES and "edge" not in tasks.OTHER_TOOLS
    assert html.TEXT["ru"]["sources"]["edge"] == "Пограничные устройства и почта"
    assert html.TEXT["en"]["sources"]["edge"] == "Edge devices and mail"
    for key in guides.EDGE_KEYS:
        # Windows вне поддержки - переход на новый выпуск с перезагрузкой, остальное - доступ по сети
        want = "reboot" if key == "edge.os_eol" else "net"
        assert ai_brief.disruption(tasks.Group(asset_id=0, key=key, kind="rule", level=0)) == want, key


async def test_edge_findings_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.47", "fw-47")
    await _seed(factory, a["id"], "192.0.2.47")
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}
    assert set(guides.EDGE_KEYS) <= set(by)
    assert not {"edge.admin.fortios", "edge.eol.exchange"} & set(by)
    for key in guides.EDGE_KEYS:
        assert by[key]["category"] == "network", key
        assert by[key]["severity"] == "high", key

    adm = by["edge.admin"]
    assert adm["count"] == 2
    assert adm["title"] == "Интерфейс управления устройством доступен из интернета"
    ev = {e["where"]: e["text"] for e in adm["evidence"]}
    assert ev[FW + "/login"] == ("Management interface of FortiGate is reachable from the internet · FortiGate: "
                                 "Server header xxxxxxxx-xxxxx; GET /login (200)")
    assert "RouterOS 6.42" in ev["http://192.0.2.47:80/webfig/"]
    assert "VPN" in adm["fix"] and adm["why"] and "FortiGate" in adm["code"]
    eol = by["edge.eol"]
    assert "15.1.2507.39" in eol["evidence"][0]["text"] and "Exchange Server SE" in eol["fix"]
    assert "8728 (API)" in by["edge.winbox"]["evidence"][0]["text"]
    win = by["edge.os_eol"]
    assert win["title"] == "Windows вне поддержки производителя" and win["count"] == 1
    assert win["evidence"][0]["where"] == "192.0.2.47:3389"
    assert win["evidence"][0]["text"].startswith("Windows Server 2008 SP2 / Windows Vista SP2 is out of support · RDP")
    assert "Windows Server" in win["fix"] and "VPN" in win["fix"] and "BlueKeep" in win["why"]
    assert "Win32_OperatingSystem" in win["code"]

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["edge.admin"]["title"] == "Device management interface is reachable from the internet"
    assert en["edge.eol"]["title"] == "Mail server is out of vendor support"
    assert en["edge.os_eol"]["title"] == "Windows is out of vendor support"
    assert en["edge.admin"]["evidence"] == adm["evidence"]


async def test_html_report_and_ai_brief_escape_edge(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.48", "fw-48")
    await _seed(factory, a["id"], "192.0.2.48", fw_title=f"FortiGate{INJECT}")
    page = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Интерфейс управления устройством доступен из интернета" in page and "Пограничные устройства и почта" in page
    assert "FortiGate&lt;script&gt;alert(1)&lt;/script&gt;" in page and INJECT not in page
    en = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=en")).text
    assert "Mail server is out of vendor support" in en and INJECT not in en
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert f"{FW}/login" in md
    assert "x-owa-version" in md
    assert "nc -zv -w 3 192.0.2.48 8291" in md
    assert "nmap -Pn -p 3389 --script rdp-ntlm-info 192.0.2.48" in md
