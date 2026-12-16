"""Вкладка «Задачи» карточки объекта: те же группы, что в отчете, риск по задаче, что видно снаружи.

Адреса и CVE синтетические (192.0.2.0/24, CVE-2099-*).
"""

import datetime as dt

from sqlalchemy import select

from app import reports
from app import tasks as tk
from app.models import Asset, Finding, Job
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client

PW_OPERATOR = "Operator-pass-0001"


def _f(asset_id: int, n: int, *, rule: str, location: str, source: str = "host", severity: str = "high",
       priority: str = "", evidence: str = "", package: str = "", version: str = "", fix: str = "",
       due: dt.datetime | None = None, status: str = "open") -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"fp-{asset_id}-{n}", source=source, rule_id=rule,
                   title=f"{rule} title", severity=severity, priority=priority, status=status, location=location,
                   evidence=evidence, package=package, package_version=version, fix_version=fix, due_at=due,
                   cves=[rule] if rule.startswith("CVE-") else [])


async def _users(admin) -> None:
    await elevate(admin)
    for name, role, pw in (("view", "viewer", PW_VIEWER), ("oper", "operator", PW_OPERATOR)):
        r = await admin.post("/api/users", json={"username": name, "role": role, "password": pw})
        assert r.status_code == 201, r.text


async def _seed(factory, asset_id: int) -> dict[str, dt.datetime]:
    now = utcnow()
    soon, later = now + dt.timedelta(days=2), now + dt.timedelta(days=7)
    rows = [
        # одинаковое правило на четырех контейнерах - одна задача
        *[_f(asset_id, i, rule="docker.port_bypass_firewall", location=f"container:app{i}",
             evidence=f"app{i}: tcp/{8000 + i} on all interfaces; firewall: ufw") for i in range(4)],
        # важность группы - лучшая из находок группы
        _f(asset_id, 10, rule="docker.sensitive_mount", location="container:cadvisor", severity="medium",
           evidence="cadvisor: / -> /rootfs (ro)"),
        _f(asset_id, 11, rule="docker.sensitive_mount", location="container:agent", severity="high",
           evidence="agent: /etc -> /host/etc (rw)"),
        # пакеты ОС с исправлением, в том числе ядро; срок группы - самый ранний
        _f(asset_id, 20, rule="CVE-2099-0001", location="deb:linux", source="pkg", severity="high", priority="P1",
           package="linux", version="6.8.0-49.49", fix="6.8.0-51.52", due=soon),
        _f(asset_id, 21, rule="CVE-2099-0002", location="deb:openssl", source="pkg", severity="high",
           priority="P2", package="openssl", version="3.0.13-0ubuntu3", fix="3.0.13-0ubuntu3.4", due=later),
        _f(asset_id, 22, rule="CVE-2099-0003", location="deb:openssl", source="pkg", severity="medium",
           priority="P3", package="openssl", version="3.0.13-0ubuntu3", fix="3.0.13-0ubuntu3.5",
           due=now + dt.timedelta(days=30)),
        # без исправления - не задача, а блок «Ждем исправления»
        _f(asset_id, 23, rule="CVE-2099-0004", location="deb:libxml2", source="pkg", severity="low",
           priority="P4", package="libxml2", version="2.9.14"),
    ]
    async with factory() as db:
        db.add_all(rows)
        await db.commit()
    return {"soon": soon, "later": later}


async def test_tasks_group_like_report(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.61", "srv-61")
    when = await _seed(factory, a["id"])
    r = await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "ru"})
    assert r.status_code == 200, r.text
    body = r.json()
    by_key = {t["key"]: t for t in body["tasks"]}

    bypass = by_key["docker.port_bypass_firewall"]
    assert bypass["count"] == 4 and bypass["containers"] == 4 and len(bypass["finding_ids"]) == 4
    assert bypass["where"] == [f"app{i} :{8000 + i}" for i in range(4)]
    assert bypass["category"] == "network" and bypass["why"] and bypass["title"] != "docker.port_bypass_firewall title"

    mount = by_key["docker.sensitive_mount"]
    assert mount["count"] == 2 and mount["severity"] == "high" and mount["level"] == 1
    assert mount["category"] == "containers"

    # ядро - отдельная задача с перезагрузкой, остальные пакеты ОС - одна задача, строка на пакет
    kernel = by_key["pkg:kernel"]
    assert kernel["kernel"] is True and kernel["priority"] == "P1" and kernel["level"] == 0
    assert dt.datetime.fromisoformat(kernel["due_at"]) == when["soon"]
    assert [(i["package"], i["version"], i["fix"]) for i in kernel["items"]] == [
        ("linux", "6.8.0-49.49", "6.8.0-51.52")]
    assert "reboot" in kernel["code"] and kernel["category"] == "packages"
    os_task = by_key["pkg:os"]
    assert os_task["priority"] == "P2" and os_task["count"] == 2 and os_task["packages"] == 1
    assert dt.datetime.fromisoformat(os_task["due_at"]) == when["later"]
    assert [(i["package"], i["version"], i["fix"], i["total"]) for i in os_task["items"]] == [
        ("openssl", "3.0.13-0ubuntu3", "3.0.13-0ubuntu3.5", 2)]
    assert "--only-upgrade openssl" in os_task["code"] and "reboot" not in os_task["code"]
    assert "pkg:nofix" not in by_key
    wait = body["waiting"]
    assert wait["count"] == 1 and wait["packages"] == 1 and len(wait["finding_ids"]) == 1
    assert wait["title"] == "Ждем исправления от вендора · 1 CVE в 1 пакете"
    assert [(i["package"], i["section"], i["state"]) for i in wait["items"]] == [("libxml2", "waiting", "affected")]

    # срочные первыми; группы и их порядок - те же, что в отчете по этому объекту
    assert body["tasks"][0]["key"] == "pkg:kernel"
    async with factory() as db:
        asset = await db.get(Asset, a["id"])
        groups, _ = tk.split_waiting(await reports.asset_task_groups(db, asset, utcnow()))
    assert [g.key for g in groups] == [t["key"] for t in body["tasks"]]

    s = body["stats"]
    assert s["urgent"] == 1 and s["important"] == 6  # P1; 4 high + 1 high mount + P2
    assert dt.datetime.fromisoformat(s["urgent_due"]) == when["soon"]
    assert s["packages"] == 2 and s["packages_p1"] == 1 and s["packages_p2"] == 1
    assert s["findings"] == 10 and body["muted"] == 0

    en = (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "en"})).json()
    assert {t["key"] for t in en["tasks"]} == set(by_key)
    assert next(t for t in en["tasks"] if t["key"] == "pkg:os")["title"].startswith("Update packages")
    assert next(t for t in en["tasks"] if t["key"] == "pkg:kernel")["title"].startswith("Update the Linux kernel")
    assert (await admin.get(f"/api/assets/{a['id']}/tasks", params={"lang": "de"})).status_code == 422
    assert (await admin.get("/api/assets/999999/tasks")).status_code == 404


async def test_tasks_hide_below_threshold(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.62", "srv-62")
    await _seed(factory, a["id"])
    r = await admin.put(f"/api/assets/{a['id']}/show", json={"level": "critical",
                                                              "reason": "decommission in progress"})
    assert r.status_code == 200, r.text
    body = (await admin.get(f"/api/assets/{a['id']}/tasks")).json()
    # видно только P1 (ядро) - остальное скрыто порогом показа и в задачи не входит
    assert [t["key"] for t in body["tasks"]] == ["pkg:kernel"]
    assert body["tasks"][0]["count"] == 1 and body["muted"] == 9
    await admin.put(f"/api/assets/{a['id']}/show", json={"level": "pause", "reason": "decommission in progress"})
    body = (await admin.get(f"/api/assets/{a['id']}/tasks")).json()
    assert body["tasks"] == [] and body["muted"] == 10 and body["stats"]["urgent"] == 0


async def test_tasks_rights_and_accept_group(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.63", "srv-63")
    await _seed(factory, a["id"])
    await _users(admin)
    url = f"/api/assets/{a['id']}/tasks"
    async with make_client(app) as anon:
        assert (await anon.get(url)).status_code == 401
        assert (await anon.get(f"/api/assets/{a['id']}/exposure")).status_code == 401
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        r = await v.get(url)
        assert r.status_code == 200
        ids = next(t for t in r.json()["tasks"] if t["key"] == "docker.port_bypass_firewall")["finding_ids"]
        body = {"key": "docker.port_bypass_firewall", "finding_ids": ids, "status": "accepted", "note": "lab only"}
        assert (await v.post(f"{url}/status", json=body)).status_code == 403
    async with make_client(app) as op:
        await login(op, "oper", PW_OPERATOR)
        r = await op.post(f"{url}/status", json={**body, "status": "false_positive", "note": "  "})
        assert r.status_code == 400 and r.json()["detail"] == "note_required"
        past = (utcnow() - dt.timedelta(days=1)).isoformat()
        assert (await op.post(f"{url}/status", json={**body, "accepted_until": past})).status_code == 400
        # чужие находки (другой группы) не меняются
        r = await op.post(f"{url}/status", json={**body, "key": "docker.sensitive_mount"})
        assert r.status_code == 404
        until = (utcnow() + dt.timedelta(days=30)).isoformat()
        r = await op.post(f"{url}/status", json={**body, "finding_ids": ids[:3], "accepted_until": until})
        assert r.status_code == 200 and r.json() == {"changed": 3}
        left = next(t for t in (await op.get(url)).json()["tasks"] if t["key"] == "docker.port_bypass_firewall")
        assert left["count"] == 1 and left["finding_ids"] == ids[3:]
    async with factory() as db:
        st = dict((await db.execute(select(Finding.id, Finding.status).where(Finding.id.in_(ids)))).all())
    assert sorted(st.values()) == ["accepted", "accepted", "accepted", "open"]


async def test_exposure_marks_ports(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.64", "srv-64")
    r = await admin.get(f"/api/assets/{a['id']}/exposure")
    assert r.status_code == 200 and r.json()["source"] == "" and r.json()["ports"] == []
    now = utcnow()
    async with factory() as db:
        db.add(Job(asset_id=a["id"], kind="external", profile="standard", status="succeeded", finished_at=now,
                   result={"hosts": [{"ip": "192.0.2.64", "open_ports": [
                       {"port": 22, "service": "ssh", "banner": "SSH-2.0-OpenSSH_9.6"},
                       {"port": 443, "service": "https", "http": {"server": "nginx"}},
                       {"port": 6379, "service": "redis"}, {"port": 5432, "service": "postgresql"},
                       {"port": 8443, "service": ""}]}],
                       "summary": {"hosts_up": 1, "open_ports": 5}}))
        db.add_all([
            _f(a["id"], 1, rule="exposure.public_port.6379", location="192.0.2.64:6379", source="ports",
               severity="medium"),
            _f(a["id"], 2, rule="exposure.public_port.5432", location="192.0.2.64:5432", source="ports",
               severity="medium", status="accepted"),
            _f(a["id"], 3, rule="http.hsts_missing", location="https://192.0.2.64/", source="http", severity="low"),
        ])
        await db.commit()
    body = (await admin.get(f"/api/assets/{a['id']}/exposure")).json()
    assert body["source"] == "scan" and body["extra"] == 1
    verdicts = {p["port"]: p["verdict"] for p in body["ports"]}
    # 8443 - веб на своем порту (справочник служб), все порты скана открыты снаружи
    assert verdicts == {22: "expected", 443: "issues", 5432: "accepted", 6379: "extra", 8443: "expected"}
    assert {p["outside"] for p in body["ports"]} == {"open"} and body["host"] is False
    assert next(p for p in body["ports"] if p["port"] == 443)["product"] == "nginx"
