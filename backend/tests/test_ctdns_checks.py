"""Сертификаты из журналов CT против CAA и висящие MX/NS во внешнем скане (источники ct, dns_dangling, dns_lame).

Вкладка «Задачи» на ru и en: названия, «почему», улики, строки конфигурации; закрытие находок только по своему
источнику в coverage (crt.sh или DNS не ответили - прошлые находки остаются; пассивный профиль не спрашивает NS
напрямую - находки dns_lame остаются); AI-сводка - команды проверки; HTML-отчет экранирует улики. Данные
синтетические."""

from app import guides, tasks
from app.models import Finding

from .conftest import add_rule, make_asset, scanner_client

D = "example.invalid"
RULES = ("tls.ct_caa_mismatch", "dns.mx_dangling", "dns.mx_unresolvable", "dns.ns_dangling", "dns.ns_unresolvable",
         "dns.ns_lame")
CAA_EV = (f"CAA at {D} allows letsencrypt.org. Sectigo: crt.sh id 12345 for shop.{D}, issued 2026-12-04, "
          "valid until 2027-12-04")
MX_EV = ("MX 10 mx.gone-mail.invalid: NXDOMAIN, domain gone-mail.invalid does not exist in DNS "
         "(not registered or on hold)")


def test_rules_have_texts():
    """У каждого правила есть название, рекомендация, «почему» и пример на двух языках."""
    for rule in RULES:
        for lang in ("ru", "en"):
            title, fix = guides.text(rule, lang)
            assert title and fix.endswith("."), (rule, lang)
            assert guides.why(rule, lang), (rule, lang)
        assert guides.CODE[rule].strip(), rule
    assert {"ct", "dns_dangling", "dns_lame"} <= set(tasks.SCAN_SOURCES)


def _f(asset_id: int, n: int, *, rule: str, location: str, source: str, severity: str, evidence: str) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"ctd-{asset_id}-{n}", source=source, rule_id=rule,
                   title=f"{rule} title", severity=severity, status="open", location=location, evidence=evidence)


async def _seed(factory, asset_id: int, caa_ev: str = CAA_EV) -> None:
    async with factory() as db:
        db.add_all([
            _f(asset_id, 1, rule="tls.ct_caa_mismatch", source="ct", location=D, severity="high", evidence=caa_ev),
            _f(asset_id, 2, rule="dns.mx_dangling", source="dns_dangling", location=D, severity="high", evidence=MX_EV),
            _f(asset_id, 3, rule="dns.ns_dangling", source="dns_dangling", location=D, severity="high",
               evidence="NS ns.expired-dns.invalid: NXDOMAIN, domain expired-dns.invalid does not exist in DNS"),
            _f(asset_id, 4, rule="dns.ns_lame", source="dns_lame", location=D, severity="high",
               evidence="NS ns2.example.invalid: 192.0.2.61 no answer after 3 attempts"),
        ])
        await db.commit()


def _ev(task: dict) -> set[tuple[str, str, str]]:
    return {(e["kind"], e["where"], e["text"]) for e in task["evidence"]}


async def test_rules_in_tasks(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.130", "srv-ctdns-1")
    await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    by = {t["key"]: t for t in r.json()["tasks"]}

    caa = by["tls.ct_caa_mismatch"]
    assert caa["title"] == "Сертификат выпущен УЦ, которого не разрешает CAA" and caa["category"] == "network"
    assert _ev(caa) == {("text", D, CAA_EV)}
    assert "отозвать" in caa["fix"] and "CAA 0 issue" in caa["code"] and "обход" in caa["why"]

    mx = by["dns.mx_dangling"]
    assert mx["title"] == "MX указывает на домен, который может зарегистрировать кто угодно"
    assert _ev(mx) == {("text", D, MX_EV)} and "зарегистрировать" in mx["why"] and " MX  10 " in mx["code"]
    assert by["dns.ns_dangling"]["category"] == "network" and "whois" in by["dns.ns_dangling"]["code"]
    assert by["dns.ns_lame"]["title"] == "DNS-сервер не отвечает за зону (lame delegation)"

    en = {t["key"]: t for t in (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()["tasks"]}
    assert en["tls.ct_caa_mismatch"]["title"] == "Certificate issued by a CA that the CAA record does not allow"
    assert en["dns.ns_dangling"]["title"] == "NS points to a domain that anyone can register"
    for key in ("tls.ct_caa_mismatch", "dns.mx_dangling", "dns.ns_dangling", "dns.ns_lame"):
        assert en[key]["evidence"] == by[key]["evidence"] and en[key]["why"]


async def test_ai_brief_verify_commands(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.131", "srv-ctdns-2")
    await _seed(factory, a["id"], caa_ev=CAA_EV + "<script>alert(1)</script>")
    md = (await admin.get("/api/reports/ai-brief", params={"scope": "asset", "id": a["id"]})).text
    assert f"dig +short CAA {D}" in md
    assert f"for mx in $(dig +short MX {D} | awk '{{print $2}}')" in md
    assert f"dig +norec +short SOA {D} @\"$ns\"" in md
    # улика из CT - недоверенные данные, только кодом
    line = next(x for x in md.splitlines() if "alert(1)" in x)
    assert line.startswith(f"- `{D}` - `")


async def test_html_report_escapes_evidence(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.132", "srv-ctdns-3")
    await _seed(factory, a["id"], caa_ev=CAA_EV + "<script>alert(1)</script>")
    html = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")).text
    assert "Сертификат выпущен УЦ, которого не разрешает CAA" in html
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


CAA = {"source": "ct", "rule_id": "tls.ct_caa_mismatch", "title": "Certificate issued by a CA that the CAA record "
       "does not allow", "severity": "medium", "location": D, "evidence": CAA_EV}
MX = {"source": "dns_dangling", "rule_id": "dns.mx_dangling", "title": "MX points to a domain that anyone can register",
      "severity": "high", "location": D, "evidence": MX_EV}
LAME = {"source": "dns_lame", "rule_id": "dns.ns_lame", "title": "DNS server does not answer for the zone",
        "severity": "low", "location": D, "evidence": "NS ns2.example.invalid: 192.0.2.61 REFUSED"}


async def test_coverage_by_source(app, admin):
    await add_rule(admin, "cidr", "192.0.2.0/24")
    a = await make_asset(admin, "host", "192.0.2.133", "srv-ctdns-4")
    await _scan(app, admin, a["id"], [CAA, MX, LAME], ["ct", "dns_dangling", "dns_lame"])
    rows = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    assert {"tls.ct_caa_mismatch", "dns.mx_dangling", "dns.ns_lame"} <= rows

    # crt.sh и DNS не ответили: ничего не закрывается
    await _scan(app, admin, a["id"], [], ["dns"], profile="passive")
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?status=fixed")).json()}
    assert not fixed & {"tls.ct_caa_mismatch", "dns.mx_dangling", "dns.ns_lame"}

    # пассивный профиль: CT и резолвер отработали, к NS напрямую не обращались - lame остается
    await _scan(app, admin, a["id"], [], ["ct", "dns_dangling"], profile="passive")
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?status=fixed")).json()}
    assert {"tls.ct_caa_mismatch", "dns.mx_dangling"} <= fixed and "dns.ns_lame" not in fixed

    await _scan(app, admin, a["id"], [], ["ct", "dns_dangling", "dns_lame"])
    fixed = {f["rule_id"] for f in (await admin.get("/api/findings?status=fixed")).json()}
    assert "dns.ns_lame" in fixed
