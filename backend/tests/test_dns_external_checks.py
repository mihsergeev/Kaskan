"""Проверки DNS и security.txt снаружи: передача зоны (dns.axfr_open, источник dns_axfr), захват поддомена по
висящему CNAME (dns.takeover, источник takeover) и security.txt (http.security_txt_missing, источник security_txt).

Вкладка «Задачи» на ru и en: тексты, улики, строки конфигурации; закрытие находок только по своему источнику
в coverage (сбой DNS не закрывает прошлые находки); AI-сводка - команды проверки с местом находки.
Адреса и данные синтетические."""

from app.models import Finding

from .conftest import add_rule, make_asset, scanner_client

SITE = "https://www.example.invalid:443"
AXFR_EV = "ns1.example.invalid: 57 records; ns2.example.invalid: 2000+ records (read stopped at the limit)"
TAKE_EV = "old.example.invalid CNAME old-app.azurewebsites.net (NXDOMAIN)"


def _f(asset_id: int, n: int, *, rule: str, location: str, source: str, severity: str,
       evidence: str = "") -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"dx-{asset_id}-{n}", source=source, rule_id=rule,
                   title=f"{rule} title", severity=severity, status="open", location=location, evidence=evidence)


async def _seed(factory, asset_id: int, takeover_ev: str = TAKE_EV) -> None:
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, rule="dns.axfr_open", source="dns_axfr", location="example.invalid", severity="high",
               evidence=AXFR_EV),
            _f(asset_id, 2, rule="dns.takeover", source="takeover", location="old.example.invalid", severity="high",
               evidence=takeover_ev),
            _f(asset_id, 3, rule="dns.takeover", source="takeover", location="cdn.example.invalid", severity="high",
               evidence="cdn.example.invalid CNAME cdn-x.trafficmanager.net (NXDOMAIN)"),
            _f(asset_id, 4, rule="http.security_txt_missing", source="security_txt", location=SITE, severity="low",
               evidence="GET /.well-known/security.txt -> 404"),
        ])
        await db.commit()


def _ev(task: dict) -> set[tuple[str, str, str]]:
    return {(e["kind"], e["where"], e["text"]) for e in task["evidence"]}


async def test_dns_external_rules_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.95", "srv-95")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}

    ax = by["dns.axfr_open"]
    assert ax["title"] == "DNS-сервер отдает зону целиком (AXFR)"
    assert ax["severity"] == "high" and ax["category"] == "network"
    # улика - имена NS и число записей как есть
    assert _ev(ax) == {("text", "example.invalid", AXFR_EV)}
    assert "TSIG" in ax["fix"] and "вторичным" in ax["fix"] and ax["why"]
    assert "allow-transfer { none; };" in ax["code"] and "allow-axfr-ips=" in ax["code"]

    # два висящих CNAME - одна задача, улика у каждого имени
    tk = by["dns.takeover"]
    assert tk["count"] == 2 and tk["severity"] == "high" and tk["category"] == "network"
    assert tk["title"] == "Поддомен можно захватить (висящий CNAME)"
    assert _ev(tk) == {("text", "old.example.invalid", TAKE_EV),
                       ("text", "cdn.example.invalid", "cdn.example.invalid CNAME cdn-x.trafficmanager.net (NXDOMAIN)")}
    # текст «как исправить» целиком, без обрезки до двоеточия
    assert "Удаляйте записи DNS вместе с ресурсами" in tk["fix"] and "фишинг" in tk["why"]
    assert "dig +short CNAME old.example.invalid" in tk["code"]

    st = by["http.security_txt_missing"]
    assert st["title"] == "Нет действующего файла security.txt" and st["severity"] == "low"
    assert _ev(st) == {("text", SITE, "GET /.well-known/security.txt -> 404")}
    assert "Contact" in st["fix"] and "Expires" in st["fix"] and "RFC 9116" in st["fix"]
    assert "Contact: mailto:security@example.invalid" in st["code"]
    assert "location = /.well-known/security.txt" in st["code"]

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["dns.axfr_open"]["title"] == "DNS server allows zone transfer (AXFR)"
    assert en["dns.takeover"]["title"] == "Subdomain can be taken over (dangling CNAME)"
    assert en["http.security_txt_missing"]["title"] == "No valid security.txt file"
    assert "TSIG" in en["dns.axfr_open"]["fix"] and "own account" in en["dns.takeover"]["fix"]
    for key in ("dns.axfr_open", "dns.takeover", "http.security_txt_missing"):
        assert en[key]["evidence"] == by[key]["evidence"] and en[key]["why"]


async def test_ai_brief_verify_commands(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.96", "srv-96")
    await _seed(factory, a["id"], takeover_ev="old.example.invalid CNAME x<script>alert(1)</script>")
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert "dig +noall +answer AXFR example.invalid @" in md
    assert "dig +short CNAME " in md
    # улика из DNS - недоверенные данные, только кодом
    line = next(x for x in md.splitlines() if "alert(1)" in x)
    assert line.startswith("- `old.example.invalid` - `")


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


AXFR = {"source": "dns_axfr", "rule_id": "dns.axfr_open", "title": "DNS zone transfer (AXFR) is allowed",
        "severity": "high", "location": "example.invalid", "evidence": "ns1.example.invalid: 57 records"}
TAKEOVER = {"source": "takeover", "rule_id": "dns.takeover", "title": "Subdomain can be taken over (dangling CNAME)",
            "severity": "high", "location": "old.example.invalid", "evidence": TAKE_EV}
SECTXT = {"source": "security_txt", "rule_id": "http.security_txt_missing", "title": "security.txt is missing",
          "severity": "low", "location": SITE, "evidence": "GET /.well-known/security.txt -> 404"}


async def test_dns_failure_does_not_close_findings(app, admin):
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", "192.0.2.97", "srv-97")
    await _scan(app, admin, a["id"], [AXFR, TAKEOVER, SECTXT], ["dns", "http", "dns_axfr", "takeover", "security_txt"])
    rows = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    assert {"dns.axfr_open", "dns.takeover", "http.security_txt_missing"} <= rows

    # DNS и сайт не ответили: источников нет в coverage, находки остаются открытыми
    await _scan(app, admin, a["id"], [], ["dns", "http", "ports"])
    rows = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    assert {"dns.axfr_open", "dns.takeover", "http.security_txt_missing"} <= rows

    # проверки отработали и ничего не нашли - исправлено
    await _scan(app, admin, a["id"], [], ["dns_axfr", "takeover", "security_txt"])
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?status=fixed")).json()}
    assert {"dns.axfr_open", "dns.takeover", "http.security_txt_missing"} <= fixed
