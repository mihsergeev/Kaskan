"""Новые безопасные проверки внешнего скана (только чтение): заголовки nosniff и Referrer-Policy, флаги cookie,
CORS, TRACE, CAA, DNSSEC, слишком мягкий SPF и страницы входа в панели управления (источник nuclei_panels).

Вкладка «Задачи» (GET /api/assets/{id}/tasks) на ru и en: группировка (два заголовка - одна задача, панели - одна
задача panel.exposed), улики по местам, тексты «как исправить» целиком (без обрезки до двоеточия) и строки
конфигурации. HTML-отчет экранирует улику панели. Адреса и данные синтетические.
"""

from app.models import Finding
from tests.conftest import make_asset

SITE = "https://example.invalid:443"
COOKIES = "sid: no Secure, no HttpOnly; lang: no HttpOnly"
CORS = "Access-Control-Allow-Origin: https://probe.example.invalid; Access-Control-Allow-Credentials: true"
GRAFANA = "Grafana Login Panel; v9.1.0"
INJECT = "Jenkins Login Panel<script>alert(1)</script>"


def _f(asset_id: int, n: int, *, rule: str, location: str, source: str, severity: str = "low",
       evidence: str = "") -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"pc-{asset_id}-{n}", source=source, rule_id=rule,
                   title=f"{rule} title", severity=severity, status="open", location=location, evidence=evidence)


async def _seed(factory, asset_id: int, jenkins: str = "Jenkins Login Panel", panel_sev: str = "low") -> None:
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, rule="http.nosniff_missing", source="http", location=SITE),
            _f(asset_id, 2, rule="http.referrer_policy_missing", source="http", location=SITE),
            _f(asset_id, 3, rule="http.cookie_flags", source="http", location=SITE, severity="medium",
               evidence=COOKIES),
            _f(asset_id, 4, rule="http.cors_reflect", source="http", location=SITE, severity="high", evidence=CORS),
            _f(asset_id, 5, rule="http.trace_enabled", source="http", location="http://example.invalid:80",
               evidence="TRACE / -> 200"),
            _f(asset_id, 6, rule="dns.caa_missing", source="dns", location="www.example.invalid"),
            _f(asset_id, 7, rule="dns.dnssec_missing", source="dns", location="example.invalid"),
            _f(asset_id, 8, rule="dns.spf_permissive", source="dns", location="www.example.invalid",
               severity="medium", evidence="v=spf1 +all"),
            _f(asset_id, 9, rule="panel.grafana-panel", source="nuclei_panels",
               location="https://example.invalid:3000/login", severity=panel_sev, evidence=GRAFANA),
            _f(asset_id, 10, rule="panel.jenkins-panel", source="nuclei_panels", location="http://192.0.2.90:8080/login",
               severity=panel_sev, evidence=jenkins),
        ])
        await db.commit()


def _ev(task: dict) -> set[tuple[str, str, str, str]]:
    return {(e["kind"], e["where"], e["name"], e["text"]) for e in task["evidence"]}


async def test_passive_rules_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.90", "srv-90")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}
    assert not {"http.nosniff_missing", "http.referrer_policy_missing", "panel.grafana-panel"} & set(by)

    # два заголовка - одна задача, у каждой находки улика «нет заголовка» со своим именем
    hdr = by["http.security_headers"]
    assert hdr["count"] == 2 and hdr["category"] == "network"
    assert hdr["title"] == "Добавить заголовки X-Content-Type-Options и Referrer-Policy"
    assert _ev(hdr) == {("missing", SITE, "X-Content-Type-Options", ""), ("missing", SITE, "Referrer-Policy", "")}
    assert "nosniff" in hdr["fix"] and "strict-origin-when-cross-origin" in hdr["fix"] and hdr["why"]
    assert 'add_header X-Content-Type-Options "nosniff" always;' in hdr["code"]
    assert 'Header always set Referrer-Policy "strict-origin-when-cross-origin"' in hdr["code"]

    # флаги cookie: имена и недостающие флаги как есть
    ck = by["http.cookie_flags"]
    assert ck["severity"] == "medium" and _ev(ck) == {("text", SITE, "", COOKIES)}
    assert "SameSite=Lax" in ck["fix"] and "обратном прокси" in ck["fix"]
    assert "proxy_cookie_flags ~ secure httponly samesite=lax;" in ck["code"]
    assert "session.cookie_httponly = 1" in ck["code"] and "Header always edit Set-Cookie" in ck["code"]

    cors = by["http.cors_reflect"]
    assert cors["severity"] == "high" and _ev(cors) == {("text", SITE, "", CORS)}
    assert "свой список адресов" in cors["fix"] and "Access-Control-Allow-Credentials" in cors["why"]
    assert "map $http_origin $cors_origin" in cors["code"]

    tr = by["http.trace_enabled"]
    assert _ev(tr) == {("text", "http://example.invalid:80", "", "TRACE / -> 200")}
    assert "requestFiltering" in tr["fix"] and "405" in tr["fix"]
    assert "TraceEnable off" in tr["code"] and 'verb="TRACE"' in tr["code"]

    # DNS: без улики - место; у SPF - сама запись
    caa = by["dns.caa_missing"]
    assert caa["evidence"] == [] and caa["where"] == ["www.example.invalid"]
    assert 'CAA 0 issue "letsencrypt.org"' in caa["code"] and "удостоверяющему центру" in caa["fix"]
    dnssec = by["dns.dnssec_missing"]
    assert dnssec["where"] == ["example.invalid"] and "регистратора" in dnssec["fix"] and dnssec["why"]
    spf = by["dns.spf_permissive"]
    assert _ev(spf) == {("text", "www.example.invalid", "", "v=spf1 +all")}
    assert "-all" in spf["fix"] and "~all" in spf["fix"] and '-all"' in spf["code"]
    assert spf["category"] == "network"

    # две панели на разных адресах - одна задача, улика - название панели из шаблона
    pn = by["panel.exposed"]
    assert pn["count"] == 2 and pn["category"] == "network"
    assert pn["title"] == "Панель управления видна из интернета"
    assert _ev(pn) == {("text", "https://example.invalid:3000/login", "", GRAFANA),
                       ("text", "http://192.0.2.90:8080/login", "", "Jenkins Login Panel")}
    assert "VPN" in pn["fix"] and "выключите" in pn["fix"] and "deny all;" in pn["code"]
    assert len(pn["finding_ids"]) == 2

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["http.security_headers"]["title"] == "Add the X-Content-Type-Options and Referrer-Policy headers"
    assert en["panel.exposed"]["title"] == "Admin panel is reachable from the internet"
    assert "turn the panel off" in en["panel.exposed"]["fix"]
    assert "SameSite=Lax" in en["http.cookie_flags"]["fix"] and "reverse proxy" in en["http.cookie_flags"]["fix"]
    assert "registrar" in en["dns.dnssec_missing"]["fix"] and "-all" in en["dns.spf_permissive"]["fix"]
    for key in ("http.security_headers", "http.cookie_flags", "http.cors_reflect", "panel.exposed"):
        assert en[key]["evidence"] == by[key]["evidence"]


async def test_html_report_escapes_panel_evidence(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.91", "srv-91")
    # панели важнее обычного (high): задача попадает в план отчета с уликами
    await _seed(factory, a["id"], jenkins=INJECT, panel_sev="high")
    html = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Панель управления видна из интернета" in html
    assert GRAFANA in html
    assert "Jenkins Login Panel&lt;script&gt;alert(1)&lt;/script&gt;" in html and "<script>alert(1)" not in html
    en = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=en")).text
    assert "Admin panel is reachable from the internet" in en


async def test_ai_brief_panel_evidence_as_code(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.92", "srv-92")
    await _seed(factory, a["id"], jenkins=INJECT, panel_sev="high")
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert "Панель управления видна из интернета" in md
    assert f"- `https://example.invalid:3000/login` - `{GRAFANA}`" in md
    line = next(x for x in md.splitlines() if "alert(1)" in x)
    assert line.startswith("- `http://192.0.2.90:8080/login` - `")
    # проверка CORS (high) - командой с адресом находки
    assert "curl -sI -H 'Origin: https://other.example.invalid' https://example.invalid:443" in md
