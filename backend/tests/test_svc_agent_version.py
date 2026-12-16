"""Версия службы от агента сервера (сайт на рабочей панели, 15.12.2026).

nginx 1.24.0 (пакет Ubuntu) заменили пакетом nginx.org 1.30.9 и спрятали версию (server_tokens off). Агент прислал
снимок с новым пакетом, а 32 находки svc по 1.24.0 из старого баннера висели, P1 «обновите до 1.30.9».
1. Скрытая версия + агент знает процесс на порту и пакет: версия от агента, старые находки закрываются с
   пояснением (снимок агента). Старая копия бинарника в резервном каталоге не мешает.
2. Пакет дистрибутива с переносом исправлений (1.24.0-2ubuntu7.21): CVE ведут находки пакета ОС, svc по версии
   апстрима не выдается - нет «обновите nginx» рядом с «ждем исправления» для того же пакета.
3. Без агента: последняя известная версия - не подтвержденная P1 (не выше P2, не critical), в задаче пометка.
"""

from datetime import timedelta

from sqlalchemy import select

from app import tasks as tk
from app.match import services
from app.match.osv_engine import Match
from app.models import Finding, FindingEvent, HostPackage, HostSnapshot, Job, Vuln
from app.sessions import utcnow

from .conftest import make_asset, scanner_client

IP = "192.0.2.110"
KEV_CVE = "CVE-2099-8001"  # nginx < 1.25.3, KEV: P1 и critical у подтвержденной версии
NEW_CVE = "CVE-2099-8002"  # nginx 1.24.0 .. <1.30.1
SEEN: list[list[str]] = []


def _svc(version: str, distro: str = "") -> dict:
    banner = f"server: nginx/{version}" + (f" ({distro.title()})" if distro else "") if version else "server: nginx"
    return {"port": 80, "service": "http", "scheme": "http",
            "svc": {"product": "nginx", "name": "nginx", "version": version, "confidence": "high", "distro": distro,
                    "how": "header:server", "evidence": banner}}


async def _grype(doc: bytes):
    """Grype по CPE: nginx 1.24.0 затронут обеими CVE, 1.30.9 - ничем."""
    import json
    comps = json.loads(doc)["components"]
    SEEN.append(sorted({c["version"] for c in comps if c["name"] == "nginx"}))
    out = []
    for c in comps:
        if c["name"] == "nginx" and c["version"] == "1.24.0":
            out += [Match(engine="grype", vuln_id=KEV_CVE, pkg_key="", name="nginx", version="1.24.0",
                          type="UnknownPackage", fix="1.25.3", severity="high", cvss=7.5),
                    Match(engine="grype", vuln_id=NEW_CVE, pkg_key="", name="nginx", version="1.24.0",
                          type="UnknownPackage", fix="1.30.1", severity="critical", cvss=9.8)]
    return out[:2]


async def _setup(app, admin, factory, monkeypatch, name: str):
    monkeypatch.setattr(services, "run_grype", _grype)
    async with factory() as db:
        for cve, sev, kev in ((KEV_CVE, "high", True), (NEW_CVE, "critical", False)):
            if await db.get(Vuln, cve) is None:
                db.add(Vuln(id=cve, title=f"nginx {cve}", severity=sev, cvss_score=7.5 if kev else 9.8, kev=kev,
                            published=utcnow() - timedelta(days=400), state="PUBLISHED", affected=[]))
        await db.commit()
    return await make_asset(admin, "host", IP, name)


async def _scan(app, factory, asset_id: int, ports: list[dict]) -> int:
    async with factory() as db:
        job = Job(asset_id=asset_id, kind="external", profile="standard", status="running", runner="s1",
                  started_at=utcnow(), heartbeat_at=utcnow())
        db.add(job)
        await db.commit()
        job_id = job.id
    async with scanner_client(app) as s:
        r = await s.post(f"/internal/jobs/{job_id}/finish", json={
            "runner": "s1", "status": "succeeded",
            "result": {"profile": "standard", "findings": [], "coverage": ["ports", "service", "http"],
                       "scanned_ports": [[1, 1024]], "summary": {}, "hosts": [{"ip": IP, "open_ports": ports}]}})
        assert r.json() == {"accepted": True}
    return job_id


async def _snapshot(factory, asset_id: int, packages: list[tuple[str, str, str, str]],
                    listening: list[dict] | None = None, containers: list[dict] | None = None) -> int:
    """Снимок агента: (origin, type, name, version[, location]) и кто слушает порт."""
    if listening is None:
        listening = [{"proto": "tcp", "address": "0.0.0.0", "port": 80, "pid": 11752, "process": "nginx"},  # noqa: S104
                     {"proto": "tcp", "address": "127.0.0.1", "port": 8080, "pid": 7, "process": "php-fpm8.2"}]
    async with factory() as db:
        snap = HostSnapshot(asset_id=asset_id, mode="agent", collected_at=utcnow(),
                            report={"listening": listening, "docker": {"containers": containers or []}})
        db.add(snap)
        await db.flush()
        for origin, typ, name, version, *loc in packages:
            db.add(HostPackage(asset_id=asset_id, snapshot_id=snap.id, origin=origin, type=typ, name=name,
                               version=version, location=loc[0] if loc else ""))
        await db.commit()
        return snap.id


async def _rows(factory, asset_id: int) -> dict[str, Finding]:
    async with factory() as db:
        return {f.rule_id: f for f in (await db.scalars(
            select(Finding).where(Finding.asset_id == asset_id, Finding.source == "svc"))).all()}


async def _events(factory, finding_id: int) -> list[tuple[str, str]]:
    async with factory() as db:
        return [(e.kind, e.note) for e in (await db.scalars(
            select(FindingEvent).where(FindingEvent.finding_id == finding_id).order_by(FindingEvent.id))).all()]


async def test_hidden_version_from_agent_closes_old_findings(app, admin, factory, monkeypatch):
    """1.24.0 видна -> nginx.org 1.30.9 + server_tokens off: находки по 1.24.0 закрываются по снимку агента."""
    a = await _setup(app, admin, factory, monkeypatch, "site-like")
    await _scan(app, factory, a["id"], [_svc("1.24.0")])
    assert await services.tick(factory) == 1
    rows = await _rows(factory, a["id"])
    assert set(rows) == {f"svc.{KEV_CVE}", f"svc.{NEW_CVE}"}
    assert rows[f"svc.{KEV_CVE}"].priority == "P1" and rows[f"svc.{KEV_CVE}"].severity == "critical"

    # заменили пакет, старая копия бинарника осталась в резервном каталоге (не та программа, что слушает порт)
    snap = await _snapshot(factory, a["id"], [
        ("os", "deb", "nginx", "1.30.9-1~noble"),
        ("sbom", "binary", "nginx", "1.24.0", "var/backups/fleet-work/x/staged/nginx-new/usr/sbin/nginx")])
    job = await _scan(app, factory, a["id"], [_svc("")])
    assert await services.tick(factory) == 1
    assert SEEN[-1] == ["1.30.9"]
    rows = await _rows(factory, a["id"])
    assert {k: f.status for k, f in rows.items()} == {f"svc.{KEV_CVE}": "fixed", f"svc.{NEW_CVE}": "fixed"}
    kind, note = (await _events(factory, rows[f"svc.{KEV_CVE}"].id))[-1]
    assert kind == "fixed"
    assert note.startswith("not affected by nginx 1.30.9: the version is hidden outside, taken from the server agent")
    assert f"package nginx 1.30.9-1~noble on site-like, nginx listens on port 80 (server agent snapshot #{snap}" \
        in note
    async with factory() as db:
        res = (await db.get(Job, job)).result["svc_match"]
        assert res["agent"][0]["version"] == "1.30.9" and res["agent"][0]["build"] == "package nginx 1.30.9-1~noble"
        assert res["agent_wanted"] == 1
        assert [(k["version"], k["agent"]) for k in res["known"]] == [("1.30.9", snap)]

    # следующий скан со скрытой версией, а агента уже нет: последняя известная - 1.30.9 от агента, находок нет
    async with factory() as db:
        await db.execute(HostSnapshot.__table__.delete().where(HostSnapshot.asset_id == a["id"]))
        await db.commit()
    await _scan(app, factory, a["id"], [_svc("")])
    assert await services.tick(factory) == 1
    assert SEEN[-1] == ["1.30.9"]
    assert {f.status for f in (await _rows(factory, a["id"])).values()} == {"fixed"}


async def test_new_snapshot_requeues_hidden_service(app, admin, factory, monkeypatch):
    """Версия уже скрыта, агента не было; пришел снимок агента - скан пересопоставляется без нового скана."""
    a = await _setup(app, admin, factory, monkeypatch, "requeue-host")
    await _scan(app, factory, a["id"], [_svc("1.24.0")])
    await services.tick(factory)
    job = await _scan(app, factory, a["id"], [_svc("")])
    await services.tick(factory)
    assert {f.status for f in (await _rows(factory, a["id"])).values()} == {"open"}
    await _snapshot(factory, a["id"], [("os", "deb", "nginx", "1.30.9-1~noble")])
    async with factory() as db:
        from app.models import Asset
        assert await services.requeue_for_snapshot(db, await db.get(Asset, a["id"])) == 1
        await db.commit()
        assert (await db.get(Job, job)).svc_match == "queued"
    assert await services.tick(factory) == 1
    assert {f.status for f in (await _rows(factory, a["id"])).values()} == {"fixed"}


async def test_distro_package_defers_to_os_package_findings(app, admin, factory, monkeypatch):
    """nginx/1.24.0 (Ubuntu), агент: пакет Ubuntu 1.24.0-2ubuntu7.21 слушает порт - CVE ведут находки пакета ОС
    (решение Ubuntu), svc «обновите до 1.30.1» не выдается и прежние закрываются с пояснением."""
    a = await _setup(app, admin, factory, monkeypatch, "ubuntu-nginx")
    await _scan(app, factory, a["id"], [_svc("1.24.0", "ubuntu")])
    assert await services.tick(factory) == 1
    rows = await _rows(factory, a["id"])
    # сборка дистрибутива без агента: не подтверждена - не P1 и не critical
    assert {(f.priority, f.severity, f.needs_review) for f in rows.values()} == {("P2", "high", True)}

    await _snapshot(factory, a["id"], [("os", "deb", "nginx", "1.24.0-2ubuntu7.21"),
                                       ("os", "deb", "nginx-core", "1.24.0-2ubuntu7.21")])
    await _scan(app, factory, a["id"], [_svc("1.24.0", "ubuntu")])
    assert await services.tick(factory) == 1
    rows = await _rows(factory, a["id"])
    assert {f.status for f in rows.values()} == {"fixed"}
    _kind, note = (await _events(factory, rows[f"svc.{NEW_CVE}"].id))[-1]
    assert note.startswith("the service is the Ubuntu package (package nginx 1.24.0-2ubuntu7.21 on ubuntu-nginx")
    assert "tracked by the OS package findings with the Ubuntu fix decisions" in note

    # версию спрятали: та же правда - пакет дистрибутива, находок svc нет
    await _scan(app, factory, a["id"], [_svc("")])
    assert await services.tick(factory) == 1
    assert {f.status for f in (await _rows(factory, a["id"])).values()} == {"fixed"}


async def test_hidden_without_agent_is_not_confirmed_p1(app, admin, factory, monkeypatch):
    """Агента нет: находки по последней известной версии открыты, но не P1 и не critical, задача говорит
    «версия скрыта, последняя известная от ..., не подтверждена» и советует проверить версию на сервере."""
    a = await _setup(app, admin, factory, monkeypatch, "no-agent")
    await _scan(app, factory, a["id"], [_svc("1.24.0")])
    await services.tick(factory)
    await _scan(app, factory, a["id"], [_svc("")])
    assert await services.tick(factory) == 1
    rows = await _rows(factory, a["id"])
    kev = rows[f"svc.{KEV_CVE}"]
    assert kev.status == "open" and kev.priority == "P2" and kev.severity == "high" and kev.needs_review
    assert kev.title == f"{KEV_CVE} in nginx 1.24.0 (version hidden)"
    assert "not confirmed" in kev.evidence
    assert rows[f"svc.{NEW_CVE}"].severity == "high"

    ev = tk.evidence_of("svc.update", kev)
    day = utcnow().date().isoformat()
    assert ev.seen == day and ev.value == "1.24.0"
    what, act = tk.evidence_parts(ev, "ru")
    assert what.startswith(f"nginx 1.24.0 (версия скрыта, последняя известная от {day}, не подтверждена)")
    assert act.startswith("проверьте установленную версию nginx на сервере")
    what_en, _ = tk.evidence_parts(ev, "en")
    assert what_en.startswith(f"nginx 1.24.0 (version hidden, last known on {day}, not confirmed)")


async def test_ambiguous_agent_keeps_mark(app, admin, factory, monkeypatch):
    """На порту другой процесс или две версии nginx: версию от агента не берем, в находке сказано почему."""
    a = await _setup(app, admin, factory, monkeypatch, "ambiguous")
    await _scan(app, factory, a["id"], [_svc("1.24.0")])
    await services.tick(factory)
    await _snapshot(factory, a["id"], [("os", "deb", "nginx", "1.30.9-1~noble"),
                                       ("sbom", "binary", "nginx", "1.22.0", "opt/nginx/sbin/nginx")])
    await _scan(app, factory, a["id"], [_svc("")])
    assert await services.tick(factory) == 1
    kev = (await _rows(factory, a["id"]))[f"svc.{KEV_CVE}"]
    assert kev.status == "open" and kev.package_version == "1.24.0" and kev.priority == "P2"
    assert ("the server agent does not confirm the version: the server has several copies of nginx: "
            "package nginx 1.30.9-1~noble; binary /opt/nginx/sbin/nginx 1.22.0") in kev.evidence

    await _snapshot(factory, a["id"], [("os", "deb", "nginx", "1.30.9-1~noble")],
                    listening=[{"proto": "tcp", "address": "::", "port": 80, "pid": 9, "process": "haproxy"}])
    await _scan(app, factory, a["id"], [_svc("")])
    assert await services.tick(factory) == 1
    kev = (await _rows(factory, a["id"]))[f"svc.{KEV_CVE}"]
    assert kev.status == "open"
    assert "the server agent does not confirm the version: on ambiguous the port is served by haproxy" in kev.evidence


def test_distro_build():
    assert services.distro_build("1.24.0-2ubuntu7.21") == "Ubuntu"
    assert services.distro_build("1:9.6p1-3ubuntu13.20") == "Ubuntu"
    assert services.distro_build("1.22.1-9+deb12u3") == "Debian"
    assert services.distro_build("1.20.1-14.el9_2.1") == "RHEL"
    assert services.distro_build("1.26.2-1.el9.ngx") == ""
    assert services.distro_build("1.30.9-1~noble") == ""
    assert services.distro_build("8.2.36-2+ubuntu24.04.1+deb.sury.org+1") == ""  # sury.org - сторонняя сборка
    assert services.distro_build("2.4.58-1ubuntu8.5") == "Ubuntu"
    assert services.distro_build("1.30.9") == ""
