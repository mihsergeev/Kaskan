"""Почта домена во внешнем скане: SPF глубже, DMARC sp/pct, DKIM, MTA-STS, TLS-RPT и домен без почты
(источники mail и mta_sts; прежние dns.spf_*/dns.dmarc_* остаются в источнике dns).

Вкладка «Задачи» на ru и en: названия, «почему», улики и строки конфигурации; закрытие находок только по своему
источнику в coverage (сбой DNS или пассивный профиль без запроса политики не закрывают прошлые находки);
AI-сводка - команды проверки по имени записи; HTML-отчет экранирует улики. Данные синтетические."""

from app import guides, tasks
from app.models import Finding

from .conftest import add_rule, make_asset, scanner_client

D = "example.invalid"
POLICY_URL = f"https://mta-sts.{D}/.well-known/mta-sts.txt"


def _f(asset_id: int, n: int, *, rule: str, location: str, source: str, severity: str,
       evidence: str = "") -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"ml-{asset_id}-{n}", source=source, rule_id=rule,
                   title=f"{rule} title", severity=severity, status="open", location=location, evidence=evidence)


async def _seed(factory, asset_id: int, dkim_ev: str = "RSA 1024 bit", sev: str = "") -> None:
    """sev - один уровень всем находкам: high попадает в план отчета и AI-сводки с уликами и командами."""
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, rule="dns.spf_lookups", source="mail", location=D, severity="medium",
               evidence="13 DNS lookups (include, a, mx, ptr, exists, redirect), limit 10"),
            _f(asset_id, 2, rule="dns.dkim_weak_key", source="mail", location=f"selector1._domainkey.{D}",
               severity="low", evidence=dkim_ev),
            _f(asset_id, 3, rule="dns.dkim_weak_key", source="mail", location=f"k1._domainkey.{D}",
               severity="medium", evidence="RSA 512 bit"),
            _f(asset_id, 4, rule="dns.mta_sts_mx_mismatch", source="mta_sts", location=POLICY_URL, severity="medium",
               evidence=f"MX not in the policy: backup.{D}; policy mx: mx1.{D}"),
            _f(asset_id, 5, rule="dns.nomail_spoofable", source="mail", location=f"www.{D}", severity="low",
               evidence="no MX; SPF: none; DMARC: none"),
            _f(asset_id, 6, rule="dns.dmarc_sp_none", source="mail", location=f"_dmarc.{D}", severity="low",
               evidence="v=DMARC1; p=reject; sp=none"),
        ])
        if sev:
            for f in db.new:
                f.severity = sev
        await db.commit()


def _ev(task: dict) -> set[tuple[str, str, str]]:
    return {(e["kind"], e["where"], e["text"]) for e in task["evidence"]}


def test_rules_have_texts():
    """У каждого почтового правила сканера есть название и рекомендация на двух языках."""
    rules = ("dns.spf_multiple", "dns.spf_lookups", "dns.spf_include_missing", "dns.spf_ptr", "dns.dmarc_sp_none",
             "dns.dmarc_pct", "dns.dkim_weak_key", "dns.dkim_testing", "dns.dkim_invalid", "dns.mta_sts_missing",
             "dns.mta_sts_invalid", "dns.mta_sts_unavailable", "dns.mta_sts_not_enforced", "dns.mta_sts_mx_mismatch",
             "dns.mta_sts_max_age", "dns.tlsrpt_missing", "dns.nomail_spoofable")
    for rule in rules:
        for lang in ("ru", "en"):
            title, fix = guides.text(rule, lang)
            assert title and fix.endswith("."), (rule, lang)
    assert "mail" in tasks.SCAN_SOURCES and "mta_sts" in tasks.SCAN_SOURCES


async def test_mail_rules_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.120", "srv-mail-1")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}

    spf = by["dns.spf_lookups"]
    assert spf["title"] == "SPF требует больше 10 запросов DNS (SPF не работает)"
    assert spf["severity"] == "medium" and spf["category"] == "network" and "10 запросов" in spf["why"]
    assert _ev(spf) == {("text", D, "13 DNS lookups (include, a, mx, ptr, exists, redirect), limit 10")}
    assert "ip4/ip6" in spf["fix"] and 'include:_spf.example.invalid -all"' in spf["code"]

    # два селектора - одна задача, длина ключа у каждого
    dk = by["dns.dkim_weak_key"]
    assert dk["count"] == 2 and dk["severity"] == "medium" and dk["title"] == "Короткий ключ DKIM"
    assert _ev(dk) == {("text", f"selector1._domainkey.{D}", "RSA 1024 bit"),
                       ("text", f"k1._domainkey.{D}", "RSA 512 bit")}
    assert "2048" in dk["fix"] and "opendkim-genkey -b 2048" in dk["code"] and "512" in dk["why"]

    mm = by["dns.mta_sts_mx_mismatch"]
    assert mm["title"] == "Политика MTA-STS не покрывает все MX" and mm["category"] == "network"
    assert _ev(mm) == {("text", POLICY_URL, f"MX not in the policy: backup.{D}; policy mx: mx1.{D}")}
    assert "mode: enforce" in mm["code"] and "enforce" in mm["why"]

    sp = by["dns.nomail_spoofable"]
    assert sp["title"] == "От имени домена без почты можно слать поддельные письма"
    assert "v=spf1 -all" in sp["fix"] and "MX   0 ." in sp["code"] and "фишинг" in sp["why"]
    assert "sp=none" in by["dns.dmarc_sp_none"]["fix"]

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["dns.dkim_weak_key"]["title"] == "DKIM key is too short"
    assert en["dns.mta_sts_mx_mismatch"]["title"] == "MTA-STS policy does not cover all MX servers"
    assert en["dns.nomail_spoofable"]["title"] == "Domain without mail can be used to send forged mail"
    for key in ("dns.spf_lookups", "dns.dkim_weak_key", "dns.mta_sts_mx_mismatch", "dns.nomail_spoofable"):
        assert en[key]["evidence"] == by[key]["evidence"] and en[key]["why"]


async def test_ai_brief_verify_by_record_name(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.121", "srv-mail-2")
    await _seed(factory, a["id"], dkim_ev="RSA 1024 bit<script>alert(1)</script>", sev="high")
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    # команды по имени записи (с подчеркиванием) и по адресу политики
    assert "dig +short TXT selector1._domainkey.example.invalid" in md or "dig +short TXT k1._domainkey" in md
    assert f"curl -s {POLICY_URL} | grep -i '^mx'" in md
    assert "dig +short TXT _dmarc.example.invalid" in md and "_dmarc._dmarc" not in md
    # улика из DNS - недоверенные данные, только кодом
    line = next(x for x in md.splitlines() if "alert(1)" in x)
    assert line.startswith(f"- `selector1._domainkey.{D}` - `")


async def test_html_report_escapes_mail_evidence(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.122", "srv-mail-3")
    await _seed(factory, a["id"], dkim_ev="RSA 1024 bit<script>alert(1)</script>", sev="high")
    html = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Короткий ключ DKIM" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "<script>alert(1)" not in html


async def _scan(app, admin, asset_id: int, items: list[dict], coverage: list[str], profile: str = "standard") -> None:
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "external", "profile": profile})
    assert r.status_code == 201, r.text
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", json={
            "runner": "s1", "status": "succeeded",
            "result": {"profile": profile, "findings": items, "coverage": coverage, "hosts": []},
        })
        assert r.json() == {"accepted": True}


SPF_MISSING = {"source": "dns", "rule_id": "dns.spf_missing", "title": "SPF record is missing", "severity": "low",
               "location": D}
DKIM = {"source": "mail", "rule_id": "dns.dkim_weak_key", "title": "DKIM key is too short", "severity": "low",
        "location": f"selector1._domainkey.{D}", "evidence": "RSA 1024 bit"}
STS = {"source": "mta_sts", "rule_id": "dns.mta_sts_not_enforced", "title": "MTA-STS policy is not enforced",
       "severity": "low", "location": POLICY_URL, "evidence": "mode: testing"}


async def test_mail_coverage_by_source(app, admin):
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", "192.0.2.98", "srv-98")
    await _scan(app, admin, a["id"], [SPF_MISSING, DKIM, STS], ["dns", "mail", "mta_sts"])
    rows = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    assert {"dns.spf_missing", "dns.dkim_weak_key", "dns.mta_sts_not_enforced"} <= rows

    # DNS почты не ответил (нет dns и mail), пассивный профиль без запроса политики (нет mta_sts): все остаются
    await _scan(app, admin, a["id"], [], ["takeover"], profile="passive")
    rows = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    assert {"dns.spf_missing", "dns.dkim_weak_key", "dns.mta_sts_not_enforced"} <= rows

    # DNS ответил, политику не запрашивали: закрываются только находки из DNS
    await _scan(app, admin, a["id"], [], ["dns", "mail"], profile="passive")
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?status=fixed")).json()}
    assert {"dns.spf_missing", "dns.dkim_weak_key"} <= fixed and "dns.mta_sts_not_enforced" not in fixed

    await _scan(app, admin, a["id"], [], ["dns", "mail", "mta_sts"])
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?status=fixed")).json()}
    assert "dns.mta_sts_not_enforced" in fixed
