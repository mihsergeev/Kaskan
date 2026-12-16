"""Этап 9: токены API, HTML-отчет, выгрузки, проверка SBOM из CI, глубокий профиль.

Главное - отчет не исполняет подложенный HTML: строки из баннеров и находок
приходят со стенда и могут содержать что угодно.
"""

import csv
import datetime as dt
import html
import io
import json
import re

import pytest
from sqlalchemy import update

from app import jobs
from app.api.ci import parse_sbom
from app.match import ci as ci_match
from app.match.osv_engine import Match
from app.models import ApiToken, CiCheck
from app.reports.export import safe_cell
from tests.conftest import PW_VIEWER, add_rule, elevate, login, make_asset, make_client, scanner_client

XSS = '<script>window.__pwned=1</script><img src=x onerror="window.__pwned=2">'
FORMULA = '=HYPERLINK("http://198.51.100.7/x","click")'


async def _token(admin, scopes, name="ci") -> str:
    await elevate(admin)
    r = await admin.post("/api/tokens", json={"name": name, "scopes": scopes, "expires_days": 30})
    assert r.status_code == 201, r.text
    assert r.json()["token"].startswith("kat_") and r.json()["item"]["prefix"] == r.json()["token"][:8]
    return r.json()["token"]


async def _poisoned_asset(app, admin):
    """Сервер, у которого баннер, находка и HTTP-заголовок содержат HTML."""
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.121", "srv<b>2</b>")
    await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "standard"})
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        await s.post(f"/internal/jobs/{spec['id']}/finish", json={"runner": "s1", "status": "succeeded", "result": {
            "profile": "standard", "coverage": ["service"], "scanned_ports": [21, 80],
            "hosts": [{"ip": "10.20.30.121", "open_ports": [
                {"port": 21, "service": "ftp", "banner": f"220 {XSS}"},
                {"port": 80, "service": "http", "http": {"status": 200, "title": f"<title>{XSS}",
                                                         "headers": {"server": f"nginx {XSS}"}}}]}],
            "summary": {"hosts_up": 1, "open_ports": 2},
            "findings": [{"source": "service", "rule_id": "service.test", "title": f"Banner {XSS}",
                          "severity": "high", "location": f"10.20.30.121:21 {XSS}", "evidence": FORMULA,
                          "remediation": "</td></tr></table><script>alert(1)</script>"}]}})
    return a


def _no_active_content(body: str) -> None:
    low = body.lower()
    assert "<script" not in low and "onerror=" not in low.replace("onerror=&quot;", "")
    # ни одного внешнего ресурса и ни одной внешней ссылки
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", low)
    assert "<link" not in low and "@import" not in low and "url(" not in low
    assert "content-security-policy" in low and "default-src 'none'" in low


async def test_html_report_escapes_and_is_offline(app, admin):
    a = await _poisoned_asset(app, admin)
    r = await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "attachment" in r.headers["content-disposition"] and "sandbox" in r.headers["content-security-policy"]
    body = r.text
    _no_active_content(body)
    assert "&lt;script&gt;window.__pwned=1&lt;/script&gt;" in body
    assert "srv&lt;b&gt;2&lt;/b&gt;" in body and "220 &lt;script&gt;" in body
    assert "Состояние защищенности:" in body and "Приложение: все находки с доказательствами" in body
    en = (await admin.get("/api/reports/html?scope=all&lang=en")).text
    _no_active_content(en)
    assert "Security posture:" in en and "@media print" in en and "prefers-color-scheme:dark" in en
    assert (await admin.get("/api/reports/html?scope=group&id=999")).status_code == 404


async def _report_data(admin, factory):
    """Сервер с открытыми, исправленной и принятой находками и исключением проверки; строки с HTML."""
    from app.models import Finding, HardeningWaiver

    a = await make_asset(admin, "host", "192.0.2.40", "web-1")
    b = await make_asset(admin, "host", "192.0.2.41", "db-1")
    now = dt.datetime.now(dt.UTC)

    def f(asset, n, **kw):
        return Finding(asset_id=asset["id"], fingerprint=f"fp-{asset['id']}-{n}",
                       rule_id=kw.pop("rule_id", f"rule.{n}"), title=kw.pop("title", f"Finding {n}"),
                       location=kw.pop("location", f"192.0.2.40:{n}"),
                       remediation="apt-get install --only-upgrade fixme", **kw)

    async with factory() as db:
        db.add_all([
            f(a, 1, source="service", severity="critical", title="Critical <b>one</b>"),
            f(a, 2, source="service", severity="high"),
            f(b, 3, source="pkg", severity="high", priority="P1", package="openssl", package_version="3.0.1",
              fix_version="3.0.2", due_at=now - dt.timedelta(days=1), rule_id="CVE-2099-0001",
              location="deb:openssl"),
            f(b, 4, source="service", severity="medium", status="fixed", fixed_at=now - dt.timedelta(days=2),
              title="Fixed thing"),
            f(b, 5, source="service", severity="low", status="fixed", fixed_at=now - dt.timedelta(days=90),
              title="Fixed long ago"),
            f(a, 6, source="service", severity="medium", status="accepted", status_by="admin",
              status_note=f"vendor says ok {XSS}", title="Accepted thing"),
            HardeningWaiver(asset_id=b["id"], check_id="ssh.root_login", note=f"jump host {XSS}",
                            created_by="admin"),
        ])
        await db.commit()
    return a, b


async def test_report_audience_and_sections(app, admin, factory):
    from app.models import Finding

    a, _b = await _report_data(admin, factory)
    async with factory() as db:
        db.add(Finding(asset_id=a["id"], fingerprint="fp-minor", source="service", rule_id="rule.minor",
                       title="Minor thing", severity="low", location="192.0.2.40:9"))
        await db.commit()

    async def get(q):
        r = await admin.get(f"/api/reports/html?scope=all&lang=ru{q}")
        assert r.status_code == 200, r.text
        _no_active_content(r.text)
        return r.text

    ops = await get("")
    assert "Для команды эксплуатации" in ops and ops.count('class="paper page passport"') == 2
    assert 'id="tasks"' in ops and 'id="evidence"' in ops and 'id="fixed"' not in ops and 'id="accepted"' not in ops
    assert "fixme" in ops and "Critical &lt;b&gt;one&lt;/b&gt;" in ops and "Minor thing" in ops
    assert "Что сделать и до какого срока" in ops and "Главное за месяц" in ops
    # плитки - по всей области: срочно - критичная находка и P1 пакета, важно - высокая
    tiles = re.findall(r'<div class="tile"><span class="small muted">([^<]+)</span><b[^>]*>([^<]*)</b>', ops)
    assert ("Срочно (P1 и критичные)", "2") in tiles and ("Важные (P2 и высокие)", "1") in tiles
    assert ("В срок по SLA", "0%") in tiles and ("Атакуются в мире (KEV)", "0") in tiles
    # P1 просрочена - состояние «критично»
    assert "<h1>Состояние защищенности: критично</h1>" in ops

    execu = await get("&audience=exec")
    assert "Для руководства" in execu and execu.count('class="paper page passport"') == 2
    assert 'id="tasks"' not in execu and '<pre class="code">' not in execu and 'id="fixed"' not in execu
    # короткий паспорт: только срочное и важное, мелочи - числом
    assert "Minor thing" not in execu and "Еще находок средней и низкой важности: 1." in execu
    assert "Critical &lt;b&gt;one&lt;/b&gt;" in execu

    audit = await get("&audience=audit")
    assert "Принятые риски и исключения" in audit and "Accepted thing" in audit and "риск принят" in audit
    assert "vendor says ok &lt;script&gt;" in audit and "jump host &lt;script&gt;" in audit
    assert 'id="tasks"' in audit and "Исправлено за 30 дней" in audit
    assert "Fixed thing" in audit and "Fixed long ago" not in audit

    only_top = await get("&audience=exec&sections=top,fixed")
    assert "<h2>Что сделать и до какого срока</h2>" in only_top and "Срочно (P1 и критичные)" not in only_top
    assert "passport" not in only_top and "Исправлено за 30 дней" in only_top
    assert "<h1>Kaskan: отчет о защищенности</h1>" in only_top  # без сводки - без вывода
    old = await get("&sections=summary,top,details")  # старый набор разделов по-прежнему принимается
    assert 'id="tasks"' not in old and "passport" in old
    en = (await admin.get("/api/reports/html?scope=all&lang=en&audience=audit&sections=accepted")).text
    assert "For the auditor" in en and "Accepted risks and exceptions" in en and "What to do and by when" not in en

    for bad in ("&sections=", "&sections=summary,ports", "&audience=board"):
        r = await admin.get(f"/api/reports/html?scope=all{bad}")
        assert r.status_code in (400, 422), bad
    audit_log = (await admin.get("/api/audit")).json()
    assert any(e["action"] == "report_html" and "audit: summary,top,details,tasks,fixed,accepted" in e["detail"]
               for e in audit_log)


async def test_report_preview(app, admin, factory):
    a, b = await _report_data(admin, factory)
    p = (await admin.get("/api/reports/preview?scope=all")).json()
    assert p["assets"] == 2 and p["critical"] == 1 and p["p1"] == 1 and p["overdue"] == 1
    assert p["urgent"] == 2 and p["important"] == 1 and p["sla"] == 0 and p["kev"] == 0
    assert p["score"] is None and p["grade"] == "" and p["score_prev"] is None
    assert p["verdict"] == "critical" and p["verdict_text"] == "Состояние защищенности: критично"
    # объекты созданы только что: «было» не считается
    assert p["urgent_prev"] is None and p["important_prev"] is None
    # задачи к исправлению с номерами, как на вкладке «Задачи»: обновления, затем настройки; в разделе - срочное
    assert [(t["number"], t["title"]) for t in p["tasks"]] == [
        (1, "Обновить пакеты ОС"), (2, "Critical <b>one</b>"), (3, "Finding 2")]
    assert p["fix_tasks"] == 3 and p["tasks_more"] == 0
    assert p["tasks"][0]["where"] == [{"id": b["id"], "asset": "db-1", "address": "192.0.2.41"}]
    assert p["tasks"][0]["overdue"]
    assert p["tasks"][0]["label"] == "P1" and p["tasks"][1]["label"] == "критично"
    # пакеты ОС: что внутри и одна команда по менеджеру пакетов (панель ее не выполняет)
    assert p["tasks"][0]["task"] == "os" and p["tasks"][0]["items"] == ["пакеты ОС: 1"]
    assert p["tasks"][0]["code"] == "sudo apt update && sudo apt full-upgrade"
    # тип самой срочной группы - для значка строки на обзоре
    assert (p["tasks"][0]["kind"], p["tasks"][0]["category"], p["tasks"][0]["key"]) == ("os", "packages", "pkg:os")
    assert (p["tasks"][1]["kind"], p["tasks"][1]["category"], p["tasks"][1]["task"]) == ("rule", "rules", "rule")
    # «Главное»: сначала задачами, число находок - справочно
    assert p["highlights"][0] == {"strong": "3 задачи к исправлению",
                                  "text": " на 2 объектах: обновить пакеты ОС, Critical <b>one</b>, Finding 2. "
                                          "Срочных и важных находок в них: 3."}
    assert {r["asset"]: (r["id"], r["address"], r["urgent"], r["important"]) for r in p["risk"]} == {
        "web-1": (a["id"], "192.0.2.40", 1, 1), "db-1": (b["id"], "192.0.2.41", 1, 0)}
    assert p["fixed_total"] == 1 and p["accepted_total"] == 1 and p["rows"]["waivers"] == 1
    assert p["rows"]["findings"] == 2 and p["rows"]["packages"] == 1 and p["rows"]["tasks"] == 3
    assert p["history_days"] == 30
    # те же цифры и тексты - в файле
    body = (await admin.get("/api/reports/html?scope=all")).text
    assert html.escape(p["verdict_text"]) in body
    for t in p["tasks"]:
        assert f"<b>{t['number']}. {html.escape(t['title'])}</b>" in body
    for h in p["highlights"]:
        assert html.escape(h["strong"] + h["text"]) in body.replace("</b>", "").replace("<b>", "")
    en = (await admin.get("/api/reports/preview?scope=all&lang=en")).json()
    assert en["verdict_text"] == "Security posture: critical" and en["tasks"][0]["title"] == "Update OS packages"
    assert en["highlights"][0]["strong"] == "3 tasks to fix"
    one = (await admin.get(f"/api/reports/preview?scope=asset&id={a['id']}")).json()
    assert one["assets"] == 1 and one["scope_name"] == "web-1" and one["p1"] == 0 and one["fixed_total"] == 0
    assert (await admin.get("/api/reports/preview?scope=group&id=999")).status_code == 404
    assert (await admin.get("/api/reports/preview?scope=asset")).status_code == 404

    x = (await admin.get(f"/api/exports/preview?scope=asset&id={b['id']}&kind=all&status=all")).json()
    assert x["total"] == 3 and len(x["rows"]) == 3 and x["columns"][0] == "asset" and "evidence" in x["columns"]
    assert set(x["rows"][0]) <= set(x["columns"])
    assert (await admin.get("/api/exports/preview?kind=packages")).json()["total"] == 1
    big = (await admin.get("/api/exports/preview?status=all")).json()
    assert big["total"] == 6 and len(big["rows"]) == 5 and not big["limited"]


def _bypass(asset_id, name, port, n):
    from app.models import Finding

    return Finding(asset_id=asset_id, fingerprint=f"fp-bypass-{asset_id}-{n}", source="host",
                   rule_id="docker.port_bypass_firewall", title="Published container port bypasses the host firewall",
                   severity="high", location=f"container:{name}",
                   evidence=f"{name}: tcp/{port} on all interfaces; firewall: ufw (ufw active)",
                   remediation="Bind the port to 127.0.0.1 or filter it in the DOCKER-USER chain.")


async def _rich_data(admin, factory):
    """Сервер со снимком, оценкой и ее историей, контейнерами, портами снаружи, пакетами и KEV;
    второй сервер с той же находкой по контейнеру."""
    from app.hardening.catalog import VERSION as HVERSION
    from app.models import Asset, Finding, HardeningResult, HostPackage, HostSnapshot, Job, Vuln

    edge = await make_asset(admin, "host", "192.0.2.45", "edge-proxy-01", owner="ops@example.invalid",
                            tags=["prod"])
    shop = await make_asset(admin, "host", "198.51.100.12", "shop-api")
    now = dt.datetime.now(dt.UTC)
    old = now - dt.timedelta(days=40)
    report = {
        "host": {"hostname": "edge01.example.invalid", "os": {"pretty_name": "Ubuntu 24.04.3 LTS"},
                 "kernel": {"release": "6.8.0-49-generic"}},
        "docker": {"present": True, "version": "27.3.1", "containers": [{"name": "squid_proxy"}, {"name": "mtg"},
                                                                        {"name": "cadvisor"}]},
        "listening": [{"address": "0.0.0.0", "port": 22}, {"address": "127.0.0.1", "port": 9000},  # noqa: S104
                      {"address": "203.0.113.45", "port": 443}],
    }
    async with factory() as db:
        await db.execute(update(Asset).where(Asset.id == edge["id"]).values(created_at=old))
        snap = HostSnapshot(asset_id=edge["id"], mode="agent", collected_at=now - dt.timedelta(hours=1),
                            hostname="edge01.example.invalid", os_id="ubuntu", os_version="24.04",
                            package_count=1284, report=report)
        db.add(snap)
        await db.flush()
        db.add_all([
            HardeningResult(asset_id=edge["id"], snapshot_id=None, kind="host", version=HVERSION, computed_at=old,
                            collected_at=old, checks=[{"id": "ssh.root_login", "status": "fail"},
                                                      {"id": "sys.firewall", "status": "fail"},
                                                      {"id": "ssh.password_auth", "status": "pass"}]),
            HardeningResult(asset_id=edge["id"], snapshot_id=snap.id, kind="host", version=HVERSION,
                            computed_at=now, collected_at=snap.collected_at,
                            checks=[{"id": "ssh.root_login", "status": "fail"},
                                    {"id": "sys.firewall", "status": "pass"},
                                    {"id": "ssh.password_auth", "status": "pass"}]),
            HostPackage(asset_id=edge["id"], snapshot_id=snap.id, origin="os", type="deb", name="openssl",
                        version="3.0.13", source="openssl"),
            HostPackage(asset_id=edge["id"], snapshot_id=snap.id, origin="os", type="deb", name="libssl3",
                        version="3.0.13", source="openssl"),
            HostPackage(asset_id=edge["id"], snapshot_id=snap.id, origin="os", type="deb", name="libxml2",
                        version="2.9.14", source="libxml2"),
            Job(asset_id=edge["id"], kind="external", profile="standard", status="succeeded", finished_at=now,
                result={"summary": {"open_ports": 3}, "hosts": [{"ip": "192.0.2.45", "open_ports": [
                    {"port": 22, "service": "ssh"}, {"port": 3128, "service": "http-proxy"},
                    {"port": 6379, "service": "redis"}]}]}),
            _bypass(edge["id"], "squid_proxy", 3128, 1), _bypass(edge["id"], "mtg", 8443, 2),
            _bypass(edge["id"], "cadvisor", 8080, 3), _bypass(shop["id"], "web", 8081, 4),
            Finding(asset_id=edge["id"], fingerprint="fp-priv", source="host", rule_id="docker.privileged",
                    title="Privileged container", severity="critical", location="container:cadvisor",
                    evidence="cadvisor (gcr.io/cadvisor): --privileged", remediation="Drop --privileged."),
            Finding(asset_id=edge["id"], fingerprint="fp-redis", source="ports", rule_id="exposure.public_port.6379",
                    title="Redis reachable from the internet", severity="medium", location="192.0.2.45:6379"),
            Finding(asset_id=edge["id"], fingerprint="fp-old", source="service", rule_id="rule.old",
                    title="Old critical", severity="critical", location="192.0.2.45:1", status="fixed",
                    first_seen_at=old, fixed_at=now - dt.timedelta(days=10)),
            Vuln(id="CVE-2099-0101", title="test", kev=True, severity="high"),
        ])
        for n, (cve, pkg, ver, fix, prio) in enumerate((
                ("CVE-2099-0101", "openssl", "3.0.13", "3.0.15", "P2"),
                ("CVE-2099-0102", "openssl", "3.0.13", "3.0.15", "P2"),
                ("CVE-2099-0103", "libxml2", "2.9.14", "2.9.14+dfsg-1.3ubuntu3", "P3"))):
            db.add(Finding(asset_id=edge["id"], fingerprint=f"fp-pkg-{n}", source="pkg", rule_id=cve,
                           title=f"{cve} in {pkg}", severity="high", location=f"deb:{pkg}", package=pkg,
                           package_version=ver, fix_version=fix, priority=prio, cves=[cve],
                           due_at=now + dt.timedelta(days=5)))
        await db.execute(update(Asset).where(Asset.id == edge["id"]).values(last_job_at=now))
        await db.commit()
    return edge, shop


async def test_report_first_page_and_passport(app, admin, factory):
    edge, _shop = await _rich_data(admin, factory)
    body = (await admin.get("/api/reports/html?scope=all&lang=ru")).text
    _no_active_content(body)
    # срочное (привилегированный контейнер) вместе с KEV на объектах - критично
    assert "<h1>Состояние защищенности: критично</h1>" in body
    # оценка и ее изменение за месяц: было 2 из 8 по весу, стало 5 из 8
    assert "62 / 100" in body and "+37 за месяц (было 25)" in body
    first = body.split('class="paper page passport"')[0]
    # адрес объекта на первой странице: цель и имя сервера из снимка
    assert "192.0.2.45 · edge01.example.invalid" in first and "198.51.100.12" in first
    assert "Сервер · Ubuntu 24.04.3 LTS · 3 контейнера" in first
    tiles = re.findall(r'<div class="tile"><span class="small muted">([^<]+)</span><b[^>]*>([^<]*)</b>'
                       r'<span class="small muted">([^<]*)</span>', first)
    assert ("Срочно (P1 и критичные)", "1", "было 1") in tiles and ("Атакуются в мире (KEV)", "1",
                                                                    "на ваших объектах") in tiles
    main = re.search(r'<ol class="main">(.*?)</ol>', first).group(1)
    assert "<b>Привилегированный контейнер</b> - edge-proxy-01 (192.0.2.45 · edge01.example.invalid)" in main
    assert "Уязвимости из каталога KEV на объектах: 1" in main and "CVE-2099-0101" in main
    assert ("За 30 дней исправлено находок: 1, появилось новых: 8; на объектах, добавленных за период, при "
            "первой проверке найдено: 1.") in main
    # паспорт: адрес крупно, что это, оценка по разделам, порты снаружи
    pp = body.split(f'id="a{edge["id"]}"')[1].split("</article>")[0]
    assert '<span class="mono addr">192.0.2.45 · edge01.example.invalid</span>' in pp
    assert "Ubuntu 24.04.3 LTS, ядро 6.8.0-49-generic" in pp
    assert '<dt>Адреса на сервере</dt><dd><span class="mono">203.0.113.45</span></dd>' in pp
    assert "3 (Docker 27.3.1)" in pp and "1 284, из них с уязвимостями 2" in pp and "ops@example.invalid" in pp
    assert "агент," in pp and "скан снаружи" in pp and "оценка защищенности · было 25" in pp
    assert "Оценка по разделам" in pp and ">SSH</span>" in pp
    assert '<span class="dot bad"></span>6379/redis' in pp and '<span class="dot warn"></span>3128/http-proxy' in pp
    assert '<span class="dot "></span>22/ssh' in pp
    assert "Порт контейнера открыт в обход фаервола" in pp and "до " in pp


async def test_report_groups_same_findings(app, admin, factory):
    edge, shop = await _rich_data(admin, factory)
    body = (await admin.get("/api/reports/html?scope=all&lang=ru")).text
    appendix = body.split('id="tasks"')[1].split('id="evidence"')[0]
    # 9 открытых находок: 5 у edge по правилам, 3 пакета, 1 у shop -> 5 групп, из них к исправлению 4 задачи:
    # пакеты ОС, привилегированный контейнер и обход фаервола у edge, обход фаервола у shop; Redis (средняя) - потом
    assert "<h1>9 находок - это 4 задачи к исправлению и еще 1 - запланировать (P3 и средние)</h1>" in appendix
    edge_part = appendix.split("shop-api <span")[0]
    assert edge_part.count("Порт контейнера открыт в обход фаервола</strong>") == 1
    # номера - как на вкладке «Задачи»: обновления, затем настройки; ниже уровня - без номера, после
    assert "<strong>1. Обновить пакеты ОС</strong>" in edge_part
    assert "<strong>2. Привилегированный контейнер</strong>" in edge_part
    assert "<strong>3. Порт контейнера открыт в обход фаервола</strong>" in edge_part
    later = edge_part.split("<h4>Запланировать: P3 и средние, в счет не входят</h4>")[1]
    assert "<span>Redis 192.0.2.45:6379</span>" in later
    # группа пакетов - внутри своей задачи, с командой по пакетам; у задачи - общая команда
    os_task = edge_part.split("<strong>1. Обновить пакеты ОС</strong>")[1].split("<strong>2. ")[0]
    assert "sudo apt update &amp;&amp; sudo apt full-upgrade" in os_task and '<div class="sub">' in os_task
    assert "<strong>Обновить пакеты: 3 CVE в 2 пакетах</strong>" in os_task
    assert "<span>squid_proxy :3128</span><span>mtg :8443</span><span>cadvisor :8080</span>" in edge_part
    assert "3 контейнера" in edge_part and "То же на объектах: shop-api" in edge_part
    assert "<span>cadvisor: --privileged</span>" in edge_part and "<span>Redis 192.0.2.45:6379</span>" in edge_part
    # пакеты: одна задача с версиями «было -> станет» и одной командой apt по пакетам из снимка
    assert "Обновить пакеты: 3 CVE в 2 пакетах" in edge_part
    assert "openssl 3.0.13 → 3.0.15 · 2 CVE (CVE-2099-0101, CVE-2099-0102)" in edge_part
    assert "apt-get update &amp;&amp; apt-get install --only-upgrade libssl3 libxml2 openssl" in edge_part
    # первая страница: одна задача на оба объекта, а не строка на каждый контейнер
    tasks = body.split("<h2>Что сделать и до какого срока</h2>")[1].split("</section>")[0]
    assert tasks.count("Порт контейнера открыт в обход фаервола") == 1
    row = next(r for r in tasks.split("<tr>") if "Порт контейнера открыт в обход фаервола" in r)
    assert "edge-proxy-01" in row and "shop-api" in row and "198.51.100.12" in row
    # заголовок и 3 строки: пакеты ОС, privileged, обход фаервола (на двух объектах); Redis средней важности -
    # не к исправлению
    assert tasks.count("<tr>") == 1 + 3 and "Redis" not in tasks
    assert edge["id"] != shop["id"]


async def test_report_highlights_without_data(app, admin):
    p = (await admin.get("/api/reports/preview?scope=all")).json()
    assert p["verdict"] == "nodata" and p["tasks"] == [] and p["score"] is None
    assert p["highlights"] == [{"strong": "", "text": "Срочных и важных проблем нет."},
                               {"strong": "", "text": "За 30 дней исправлено находок: 0, появилось новых: 0."}]
    body = (await admin.get("/api/reports/html?scope=all")).text
    _no_active_content(body)
    assert "<h1>Состояние защищенности: нет данных</h1>" in body and "Задач к исправлению нет." in body
    assert "KEV на объектах" not in body and "<li>За 30 дней исправлено находок: 0, появилось новых: 0.</li>" in body
    # объект без единой проверки - тоже «нет данных», а не «в порядке»
    await make_asset(admin, "host", "192.0.2.70", "fresh")
    assert (await admin.get("/api/reports/preview")).json()["verdict"] == "nodata"
    en = (await admin.get("/api/reports/preview?lang=en")).json()
    assert en["highlights"][-1]["text"] == "In the last 30 days 0 findings were fixed and 0 new ones appeared."


async def test_report_escapes_names_targets_reasons_and_hides_muted(app, admin, factory):
    from app.hardening.catalog import VERSION as HVERSION
    from app.models import Asset, Finding, HardeningResult, HostSnapshot

    a = await make_asset(admin, "host", "192.0.2.60", "x-srv")
    m = await make_asset(admin, "host", "192.0.2.61", "quiet-srv")
    now = dt.datetime.now(dt.UTC)
    async with factory() as db:
        # цель, имя сервера и имя контейнера приходят из базы и со стенда - экранируются везде
        await db.execute(update(Asset).where(Asset.id == a["id"]).values(target=f"192.0.2.60{XSS}"))
        snap = HostSnapshot(asset_id=a["id"], mode="ssh", collected_at=now, hostname=f"h{XSS}", report={
            "host": {"os": {"pretty_name": f"Linux {XSS}"}}})
        db.add(snap)
        await db.flush()
        # результат проверок для снимка уже есть (иначе панель пересчитала бы его из неполного отчета)
        db.add(HardeningResult(asset_id=a["id"], snapshot_id=snap.id, kind="host", version=HVERSION, checks=[]))
        db.add(_bypass(a["id"], XSS, 9100, 1))
        db.add(Finding(asset_id=m["id"], fingerprint="fp-hidden", source="service", rule_id="rule.hidden",
                       title="Hidden secret finding", severity="critical", location="192.0.2.61:1"))
        await db.commit()
    r = await admin.put(f"/api/assets/{m['id']}/show", json={"level": "pause", "reason": f"quiet {XSS}"})
    assert r.status_code == 200, r.text
    for audience in ("exec", "ops", "audit"):
        body = (await admin.get("/api/reports/html", params={"audience": audience})).text
        _no_active_content(body)
        assert "192.0.2.60&lt;script&gt;" in body and "h&lt;script&gt;" in body
        assert "quiet &lt;script&gt;" in body and "Порог показа и пауза:</b> <b>quiet-srv</b>" in body
        assert "Hidden secret finding" not in body and "rule.hidden" not in body
        assert "<dt>Порог показа</dt>" in body  # факт в паспорте
        if audience != "exec":
            assert "onerror=&quot;window.__pwned=2&quot;&gt; :9100" in body  # имя контейнера в «где»
    p = (await admin.get("/api/reports/preview")).json()
    assert p["urgent"] == 0 and all("Hidden" not in t["title"] for t in p["tasks"])


async def test_exports(app, admin):
    a = await _poisoned_asset(app, admin)
    r = await admin.get(f"/api/exports/findings?format=csv&scope=asset&id={a['id']}")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text.lstrip("﻿"))))
    assert len(rows) == 1 and rows[0]["evidence"].startswith("'=HYPERLINK")
    assert safe_cell("-1+2") == "'-1+2" and safe_cell("ok") == "ok" and safe_cell(["a", "b"]) == "a b"
    doc = (await admin.get("/api/exports/findings?format=json&kind=findings")).json()
    assert doc["findings"][0]["rule_id"] == "service.test" and doc["kind"] == "findings"
    sarif = (await admin.get("/api/exports/findings?format=sarif")).json()
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["tool"]["driver"]["name"] == "Kaskan"
    res = sarif["runs"][0]["results"][0]
    assert res["level"] == "error" and res["ruleId"] == "service.test" and res["partialFingerprints"]
    assert res["locations"][0]["logicalLocations"][0]["name"].startswith("srv<b>2</b>")  # JSON, не HTML
    assert (await admin.get("/api/exports/findings?format=xml")).status_code == 422


async def test_tokens_scopes(app, admin, factory):
    read = await _token(admin, ["read"], "reports")
    ci = await _token(admin, ["ci"], "pipeline")
    async with make_client(app) as c:
        c.headers.pop("x-kaskan-request")  # токену CSRF-заголовок не нужен
        h = {"authorization": f"Bearer {read}"}
        assert (await c.get("/api/reports/html", headers=h)).status_code == 200
        assert (await c.get("/api/findings", headers=h)).status_code == 200
        for path in ("/api/users", "/api/audit", "/api/notify/channels", "/api/tokens", "/api/auth/me"):
            assert (await c.get(path, headers=h)).status_code == 403, path
        assert (await c.post("/api/assets", json={"name": "x", "kind": "host", "target": "192.0.2.1"},
                             headers=h)).status_code == 403
        assert (await c.post("/api/ci/sbom?project=a", content=b"{}", headers=h)).status_code == 403
        hc = {"authorization": f"Bearer {ci}"}
        assert (await c.get("/api/findings", headers=hc)).status_code == 403
        sbom = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}).encode()
        r = await c.post("/api/ci/sbom?project=shop-api&ref=abc123", content=sbom, headers=hc)
        assert r.status_code == 202 and r.json()["status"] == "queued" and "pipeline" in r.json()["requested_by"]
        assert (await c.get(f"/api/ci/checks/{r.json()['id']}", headers=hc)).status_code == 202
        # плохой токен - 401, даже если рядом действующая кука
        assert (await c.get("/api/findings", headers={"authorization": "Bearer kat_nope"})).status_code == 401
        assert (await admin.get("/api/findings", headers={"authorization": "Bearer kat_nope"})).status_code == 401
        # истекший и отозванный
        async with factory() as db:
            await db.execute(update(ApiToken).where(ApiToken.name == "reports")
                             .values(expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(minutes=1)))
            await db.commit()
        assert (await c.get("/api/findings", headers=h)).status_code == 401
    toks = (await admin.get("/api/tokens")).json()
    assert {t["name"] for t in toks} == {"reports", "pipeline"} and "token" not in json.dumps(toks).replace(
        '"token_', "")
    pipeline = next(t for t in toks if t["name"] == "pipeline")
    assert pipeline["last_used_at"] and pipeline["last_used_ip"]  # видно, откуда ходит интеграция
    pid = pipeline["id"]
    assert (await admin.delete(f"/api/tokens/{pid}")).status_code == 204
    async with make_client(app) as c:
        assert (await c.get("/api/ci/checks/1", headers={"authorization": f"Bearer {ci}"})).status_code == 401

    # зритель не получает токен для CI; токен не выпускается без подтверждения пароля
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.post("/api/tokens", json={"name": "x", "scopes": ["read"]})).status_code == 403
        await elevate(v, PW_VIEWER)
        assert (await v.post("/api/tokens", json={"name": "x", "scopes": ["ci"]})).status_code == 403
        assert (await v.post("/api/tokens", json={"name": "x", "scopes": ["read"]})).status_code == 201
        assert (await v.post("/api/ci/sbom?project=a", content=b"{}")).status_code == 403
    actions = {e["action"] for e in (await admin.get("/api/audit")).json()}
    assert {"token_create", "token_revoke", "ci_check", "report_html"} <= actions


def test_parse_sbom():
    doc, fmt, n = parse_sbom(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "a"}]}).encode())
    assert fmt == "cyclonedx" and n == 1
    _, fmt, n = parse_sbom(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{}, {}]}).encode())
    assert fmt == "spdx" and n == 2
    for bad in (b"[]", b"{}", b"not json", json.dumps({"bomFormat": "Other"}).encode()):
        with pytest.raises(ValueError):
            parse_sbom(bad)
    import gzip

    assert parse_sbom(gzip.compress(json.dumps({"bomFormat": "CycloneDX"}).encode()))[1] == "cyclonedx"


def _m(vid, name, version, fix, sev="critical"):
    return Match(engine="grype", vuln_id=vid, aliases=[], pkg_key=f"maven:{name}", name=name, version=version,
                 type="java-archive", fix=fix, severity=sev, cvss=10.0)


async def test_ci_verdict(app, admin, factory):
    from app.models import Vuln

    async with factory() as db:
        db.add(Vuln(id="CVE-2021-44228", title="Log4Shell", kev=True, severity="critical", cvss_score=10.0))
        c_stop = CiCheck(project="shop", fail_on="P2", status="running", format="cyclonedx")
        c_ok = CiCheck(project="shop", fail_on="P1", status="running", format="cyclonedx")
        db.add_all([c_stop, c_ok])
        await db.flush()
        log4j = _m("CVE-2021-44228", "log4j-core", "2.14.1", "2.15.0")
        await ci_match.evaluate(db, c_stop, {"grype": [log4j], "trivy": [dataclass_copy(log4j, "trivy")]}, {})
        assert c_stop.status == "done" and c_stop.verdict == "stop" and c_stop.result["counts"]["P1"] == 1
        assert c_stop.result["top"][0]["kev"] is True and c_stop.result["blocking"] == 1
        minor = _m("CVE-2099-0001", "commons-text", "1.9", "1.10", sev="medium")
        await ci_match.evaluate(db, c_ok, {"grype": [minor], "trivy": []}, {})
        assert c_ok.verdict == "ok" and c_ok.result["blocking"] == 0
        broken = CiCheck(project="shop", fail_on="P2", status="running")
        await ci_match.evaluate(db, broken, {}, {"grype": "no grype db", "trivy": "no trivy db"})
        assert broken.status == "failed" and "no grype db" in broken.error
        await db.commit()
        ids = (c_stop.id, c_ok.id)
    assert (await admin.get(f"/api/ci/checks/{ids[0]}")).status_code == 409
    assert (await admin.get(f"/api/ci/checks/{ids[1]}")).status_code == 200
    assert len((await admin.get("/api/ci/checks?project=shop")).json()) == 2


def dataclass_copy(m, engine):
    import dataclasses

    return dataclasses.replace(m, engine=engine)


# ---------------------------------------------------------------- глубокий профиль
def test_window():
    w = jobs.parse_window("22:00-04:00")
    assert w == (1320, 240)
    assert jobs.in_window(w, dt.datetime(2026, 11, 23, 23, 30)) and jobs.in_window(w, dt.datetime(2026, 11, 23, 3))
    assert not jobs.in_window(w, dt.datetime(2026, 11, 23, 12))
    assert jobs.parse_window("25:00-01:00") is None and jobs.parse_window("01:00-01:00") is None


async def test_deep_profile_waits_for_window(app, admin, factory):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.121")
    assert (await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "discovery", "profile": "deep"})
            ).json()["detail"] == "bad_profile"
    r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "deep"})
    assert r.status_code == 201, r.text
    now = dt.datetime.now(dt.UTC)
    closed = f"{(now.hour + 2) % 24:02d}:00-{(now.hour + 3) % 24:02d}:00"
    await elevate(admin)
    assert (await admin.put("/api/settings/deep-window", json={"window": closed})).status_code == 200
    async with scanner_client(app) as s:
        assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 204  # вне окна
        opened = f"{(now.hour + 23) % 24:02d}:00-{(now.hour + 2) % 24:02d}:00"
        assert (await admin.put("/api/settings/deep-window", json={"window": opened})).status_code == 200
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        assert spec["profile"] == "deep" and spec["max_seconds"] == jobs.DEEP_MAX_MINUTES * 60
    assert (await admin.get("/api/settings/deep-window")).json()["window"] == opened
    assert (await admin.put("/api/settings/deep-window", json={"window": "99:00-01:00"})).status_code == 400


async def test_deep_run_now_skips_window(app, admin, factory):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.122")
    job = (await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "deep"})).json()
    assert job["skip_window"] is False
    std = (await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "discovery", "profile": "standard"})).json()
    now = dt.datetime.now(dt.UTC)
    closed = f"{(now.hour + 2) % 24:02d}:00-{(now.hour + 3) % 24:02d}:00"
    assert (await admin.put("/api/settings/deep-window", json={"window": closed})).status_code == 200
    # не глубокая задача окна не ждет: запускать ее вне окна нечего
    r = await admin.post(f"/api/jobs/{std['id']}/run-now")
    assert r.status_code == 409 and r.json()["detail"] == "not_waiting"
    async with scanner_client(app) as s:
        first = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        assert first["id"] == std["id"]
        assert (await s.post("/internal/jobs/claim", json={"runner": "s2"})).status_code == 204  # глубокая ждет окна
        r = await admin.post(f"/api/jobs/{job['id']}/run-now")
        assert r.status_code == 200 and r.json()["skip_window"] is True
        # пока у объекта идет быстрая проверка, вторая задача того же объекта не выдается
        assert (await s.post("/internal/jobs/claim", json={"runner": "s2"})).status_code == 204
        await s.post(f"/internal/jobs/{std['id']}/finish", json={"runner": "s1", "status": "succeeded"})
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s2"})).json()
        assert spec["profile"] == "deep"
    assert (await admin.post(f"/api/jobs/{job['id']}/run-now")).status_code == 409  # уже выполняется
    audit = (await admin.get("/api/audit")).json()
    assert any(e["action"] == "job_run_now" for e in audit)


# ---------------------------------------------------------------- отчет: ядро, слияние задач, дубли источников
async def _fleet(admin, factory):
    """Три сервера с уязвимым ядром (разные версии исправления), пакет ОС, Redis от своего правила и от
    Nuclei, находки Nuclei без рекомендации и пакет языка, переехавший на новую версию с той же CVE."""
    from app.hardening.catalog import VERSION as HVERSION
    from app.models import Asset, Finding, HardeningResult, HostPackage, HostSnapshot

    now = dt.datetime.now(dt.UTC)
    old = now - dt.timedelta(days=40)
    servers = [await make_asset(admin, "host", f"192.0.2.{120 + i}", f"server-{i + 1}") for i in range(3)]
    soon = now + dt.timedelta(days=1)
    snaps = {}
    async with factory() as db:
        await db.execute(update(Asset).where(Asset.id == servers[0]["id"]).values(created_at=old))
        for i, a in enumerate(servers):
            snap = HostSnapshot(asset_id=a["id"], mode="agent", collected_at=now, hostname=f"Server-{i + 1}.lan",
                                os_id="ubuntu", os_version="24.04", report={})
            db.add(snap)
            await db.flush()
            snaps[i] = snap.id
            db.add(HardeningResult(asset_id=a["id"], snapshot_id=snap.id, kind="host", version=HVERSION, checks=[]))
            fixes = ("7.0.0-31.31", "7.0.0-43.43", "7.0.0-9.9")[: 3 - i]
            for n, fix in enumerate(fixes):
                db.add(Finding(asset_id=a["id"], fingerprint=f"fp-k-{i}-{n}", source="pkg",
                               rule_id=f"CVE-2099-10{n}{i}", title="kernel", severity="high", location="deb:linux",
                               package="linux", package_version="7.0.0-28.28", fix_version=fix,
                               priority="P1" if n == 0 else "P3", due_at=soon))
        s1 = servers[0]["id"]
        db.add_all([
            HostPackage(asset_id=s1, snapshot_id=snaps[0], origin="os", type="deb", name="linux-image-generic",
                        version="7.0.0.28.28", source="linux-meta"),
            HostPackage(asset_id=s1, snapshot_id=snaps[0], origin="os", type="deb",
                        name="linux-image-7.0.0-28-generic", version="7.0.0-28.28", source="linux-signed"),
            Finding(asset_id=s1, fingerprint="fp-ssl", source="pkg", rule_id="CVE-2099-0200", title="openssl",
                    severity="high", location="deb:openssl", package="openssl", package_version="3.0.13",
                    fix_version="3.0.15", priority="P2", due_at=soon),
            Finding(asset_id=s1, fingerprint="fp-redis", source="service", rule_id="service.redis_noauth",
                    title="Redis without a password", severity="critical", location="192.0.2.120:6379"),
            Finding(asset_id=s1, fingerprint="fp-redis-n", source="nuclei_network",
                    rule_id="nuclei.redis-default-logins", title="Redis Server - Unauthenticated Access",
                    severity="high", location="192.0.2.120:6379"),
            Finding(asset_id=s1, fingerprint="fp-panel", source="nuclei", rule_id="nuclei.grafana-panel",
                    title="Grafana panel exposed", severity="high", location="https://192.0.2.120:3000/login",
                    description="The Grafana login page is reachable."),
            Finding(asset_id=s1, fingerprint="fp-bare", source="nuclei", rule_id="nuclei.weird-thing",
                    title="Weird thing", severity="high", location="https://192.0.2.120/x"),
            # пакет языка обновили на еще уязвимую версию: старая находка закрыта, новая открыта - это не
            # исправление и не новая проблема
            Finding(asset_id=s1, fingerprint="fp-npm-old", source="pkg", rule_id="CVE-2099-0300", title="npm",
                    severity="medium", location="npm:left-pad@1.0.0", package="left-pad", package_version="1.0.0",
                    fix_version="1.3.0", priority="P3", status="fixed", first_seen_at=old,
                    fixed_at=now - dt.timedelta(days=5)),
            Finding(asset_id=s1, fingerprint="fp-npm-new", source="pkg", rule_id="CVE-2099-0300", title="npm",
                    severity="medium", location="npm:left-pad@1.1.0", package="left-pad", package_version="1.1.0",
                    fix_version="1.3.0", priority="P3"),
        ])
        await db.commit()
    return servers, soon


async def test_report_kernel_merge_and_short_dates(app, admin, factory):
    servers, soon = await _fleet(admin, factory)
    body = (await admin.get("/api/reports/html?scope=all&lang=ru")).text
    _no_active_content(body)
    appendix = body.split('id="tasks"')[1].split('id="evidence"')[0]
    s1 = appendix.split("server-1 <span")[1].split("server-2 <span")[0]
    # ядро - отдельной задачей, остальные пакеты ОС - своей
    assert "<strong>Обновить ядро Linux и перезагрузить: 3 CVE</strong>" in s1
    assert "<strong>Обновить пакеты: 1 CVE в 1 пакете</strong>" in s1
    # одна строка на пакет: целевая версия - наибольшая (43.43 > 31.31 > 9.9), CVE - всего
    assert s1.count("linux 7.0.0-28.28 →") == 1 and "<span>linux 7.0.0-28.28 → 7.0.0-43.43 · 3 CVE (" in s1
    # новое ядро ставит метапакет, после - перезагрузка
    assert "apt-get install --only-upgrade linux-image-generic\nsystemctl reboot" in s1
    assert "linux-image-7.0.0-28-generic" not in s1 and "То же на объектах: server-2, server-3" in s1
    # задача к исправлению «пакеты ОС и перезагрузка» - ядро и пакеты ОС внутри нее
    assert "<strong>1. Обновить пакеты ОС и перезагрузить</strong>" in s1
    assert "<span>ядро Linux</span><span>пакеты ОС: 1</span>" in s1
    # первая страница: ядро на трех серверах - одна задача со списком объектов и адресов
    tasks = body.split("<h2>Что сделать и до какого срока</h2>")[1].split("</section>")[0]
    assert tasks.count("Обновить пакеты ОС и перезагрузить") == 1 and "Обновить ядро Linux" not in tasks
    row = next(r for r in tasks.split("<tr>") if "Обновить пакеты ОС и перезагрузить" in r)
    assert "<b>1. Обновить пакеты ОС и перезагрузить</b>" in row and ">P1<" in row
    assert "sudo apt update &amp;&amp; sudo apt full-upgrade\nsudo reboot" in row
    assert all(f"server-{i}" in row and f"192.0.2.12{i - 1}" in row for i in (1, 2, 3))
    # срок - коротко и без переноса
    assert f'<span class="nw">{soon.strftime("%d.%m.%y")}</span>' in row
    main = re.search(r'<ol class="main">(.*?)</ol>', body).group(1)
    assert main.count("Обновить ядро Linux") == 1 and "server-1, server-2, server-3 (192.0.2.120-122)" in main
    # имя сервера из снимка совпадает с именем объекта (регистр и домен не важны) - не дописывается
    first = body.split('class="paper page passport"')[0]
    assert "<td><span class=\"mono nw\">192.0.2.122</span></td>" in first and "Server-3.lan" not in body
    # реально новые: замена пакета языка - не новая и не исправленная; второй и третий серверы добавлены
    # за период - их находки отдельно, как первая проверка
    assert ("За 30 дней исправлено находок: 0, появилось новых: 8; на объектах, добавленных за период, при "
            "первой проверке найдено: 3.") in main
    p = (await admin.get("/api/reports/preview")).json()
    assert p["fixed_total"] == 0 and p["new_total"] == 8 and p["first_total"] == 3
    assert [t["title"] for t in p["tasks"]].count("Обновить пакеты ОС и перезагрузить") == 1
    k = next(t for t in p["tasks"] if t["task"] == "os")
    assert [w["asset"] for w in k["where"]] == ["server-1", "server-2", "server-3"] and k["label"] == "P1"
    assert k["items"] == ["ядро Linux", "пакеты ОС: 1"] and k["code"].endswith("\nsudo reboot")
    # на server-1 4 задачи (пакеты ОС, Redis, Grafana, Weird), на остальных - по одной
    assert p["fix_tasks"] == 6 and p["highlights"][0]["strong"] == "6 задач к исправлению"


async def test_report_same_issue_from_two_sources_and_empty_fix(app, admin, factory):
    await _fleet(admin, factory)
    body = (await admin.get("/api/reports/html?scope=all&lang=ru")).text
    pp = body.split('id="a')[1].split("</article>")[0]  # паспорт server-1 (больше всего срочного)
    assert "server-1" in pp
    # Redis: свое правило и шаблон Nuclei на одном месте - одна задача, второй источник строкой
    assert pp.count("Redis без пароля</strong>") == 1 and "Подтверждено также: nuclei" in pp
    # паспорт - задачами к исправлению с номерами; ядро и openssl - внутри «пакетов ОС»
    assert ('<h3>Что сделать <span class="small muted">· 4 задачи к исправлению · 6 уязвимостей P1/P2</span></h3>'
            in pp)
    assert "<strong>1. Обновить пакеты ОС и перезагрузить</strong>" in pp
    assert "<strong>Обновить ядро Linux и перезагрузить: 3 CVE</strong>" in pp.split('<div class="sub">')[1]
    redis = pp.split("<strong>2. Redis без пароля</strong>")[1].split('<div class="prob">')[0]
    assert "находк" not in redis.split("</div>")[0]  # подтверждение - не еще одна находка
    assert "<strong>Redis Server - Unauthenticated Access</strong>" not in body
    # у Nuclei нет рекомендации: с описанием - ссылка на него, без описания - подписи нет вовсе
    grafana = pp.split("<strong>3. Grafana panel exposed</strong>")[1].split('<div class="prob">')[0]
    assert "<b>Как исправить:</b> см. описание находки." in grafana
    weird = pp.split("<strong>4. Weird thing</strong>")[1].split('<div class="prob">')[0]
    assert "Как исправить" not in weird
    assert "<b>Как исправить:</b> </span>" not in body and '<span class="lbl">Как исправить</span><br></p>' not in body


async def test_report_splits_tasks_outside_the_count_by_tier(app, admin, factory):
    """Задачи вне счета - двумя разделами, как в карточке объекта: «запланировать» (P3 и средние), затем «низкий
    приоритет» (P4 и ниже). В паспорте - общий предел строк на оба раздела, остаток - с разбивкой; в приложении -
    все задачи, каждая под своим заголовком. Пустой раздел не выводится."""
    from app.models import Finding

    plan_h, low_h = ("<h4>Запланировать: P3 и средние, в счет не входят</h4>",
                     "<h4>Низкий приоритет: P4 и ниже, в счет не входят</h4>")
    both = await make_asset(admin, "host", "192.0.2.81", "tiers-all")
    only = await make_asset(admin, "host", "192.0.2.82", "tiers-plan")

    def f(aid: int, key: str, severity: str, title: str) -> Finding:
        return Finding(asset_id=aid, fingerprint=f"fp-{aid}-{key}", source="nuclei", rule_id=f"nuclei.{key}",
                       title=title, severity=severity, location=f"https://192.0.2.{aid % 200}/{key}")

    async with factory() as db:
        db.add_all([
            f(both["id"], "fix", "high", "Fix check"),
            *[f(both["id"], f"plan-{i}", "medium", f"Plan check {i}") for i in range(1, 7)],
            *[f(both["id"], f"low-{i}", "low", f"Low check {i}") for i in range(1, 3)],
            # данные сканов - недоверенный ввод и в новых разделах
            f(both["id"], "low-3", "low", f"Low check 3 {XSS}"),
            *[f(only["id"], f"plan-{i:02}", "medium", f"Only plan {i:02}") for i in range(1, 11)],
        ])
        await db.commit()

    body = (await admin.get(f"/api/reports/html?scope=asset&id={both['id']}&lang=ru")).text
    _no_active_content(body)
    # паспорт: 8 строк на оба раздела - 6 «запланировать», затем 2 из 3 «низкого приоритета»
    pp = body.split(f'id="a{both["id"]}"')[1].split("</article>")[0]
    assert "<strong>1. Fix check</strong>" in pp
    assert pp.count(plan_h) == 1 and pp.count(low_h) == 1 and pp.index(plan_h) < pp.index(low_h)
    fix_part, rest = pp.split(plan_h)
    plan_part, low_part = rest.split(low_h)
    assert "Plan check" not in fix_part and "Low check" not in fix_part
    assert all(f"Plan check {i}" in plan_part for i in range(1, 7)) and "Low check" not in plan_part
    assert "Low check 1" in low_part and "Low check 2" in low_part and "Plan check" not in low_part
    assert "Low check 3" not in pp and "Еще с низким приоритетом: 1." in pp
    # приложение: заголовок объекта, затем оба раздела по порядку, ни одна задача не потеряна
    appendix = body.split('id="tasks"')[1].split('id="evidence"')[0]
    assert re.search(r"<h1>\d+ наход\w+ - это 1 задача к исправлению и еще 9 вне счета: запланировать 6, "
                     r"низкий приоритет 3</h1>", appendix)
    assert appendix.count(plan_h) == 1 and appendix.count(low_h) == 1
    fix_part, rest = appendix.split(plan_h)
    plan_part, low_part = rest.split(low_h)
    assert "<strong>1. Fix check</strong>" in fix_part and "Plan check" not in fix_part
    assert all(f"Plan check {i}" in plan_part for i in range(1, 7)) and "Low check" not in plan_part
    assert all(f"Low check {i}" in low_part for i in range(1, 4)) and "Plan check" not in low_part
    assert html.escape(f"Low check 3 {XSS}") in low_part

    en = (await admin.get(f"/api/reports/html?scope=asset&id={both['id']}&lang=en")).text
    _no_active_content(en)
    assert "<h4>Plan: P3 and medium, not counted</h4>" in en
    assert "<h4>Low priority: P4 and lower, not counted</h4>" in en
    assert "and 9 more not counted: 6 to plan, 3 of low priority</h1>" in en and "More of low priority: 1." in en

    # только «запланировать»: заголовка «низкого приоритета» нет, остаток паспорта - одной ступенью
    body = (await admin.get(f"/api/reports/html?scope=asset&id={only['id']}&lang=ru")).text
    assert plan_h in body and "Низкий приоритет" not in body
    pp = body.split(f'id="a{only["id"]}"')[1].split("</article>")[0]
    assert "Only plan 08" in pp and "Only plan 09" not in pp and "Еще запланировать: 2." in pp
    assert "и еще 10 - запланировать (P3 и средние)</h1>" in body
    assert all(f"Only plan {i:02}" in body.split('id="tasks"')[1] for i in range(1, 11))
