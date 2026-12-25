"""matcher без холостых прогонов: отпечаток входа, повтор после сбоя, запись только изменений.

Данные синтетические, адреса документационные.
"""

import gzip
import json
from datetime import timedelta

from sqlalchemy import event, select, text, update

from app.feeds import store
from app.match import engines, service
from app.models import Finding, HostMatch, HostSnapshot, Vuln
from app.sessions import utcnow
from tests.conftest import make_asset
from tests.test_collector import make_report
from tests.test_match import GRYPE, TRIVY, _load_osv, _osv_doc


def _gz(doc: dict) -> bytes:
    return gzip.compress(json.dumps(doc, separators=(",", ":")).encode(), mtime=0)


# ---------------------------------------------------------------- отпечаток SBOM
def test_sbom_digest_ignores_timestamp_and_serial():
    base = make_report()["sbom"]
    a = {**base, "serialNumber": "urn:uuid:1", "metadata": {"timestamp": "2026-11-01T00:00:00Z", "tools": []}}
    b = {**base, "serialNumber": "urn:uuid:2", "metadata": {"timestamp": "2026-11-27T10:00:00Z", "tools": []}}
    assert service.sbom_digest(_gz(a)) == service.sbom_digest(_gz(b))
    c = json.loads(json.dumps(a))
    c["components"][0]["version"] = "2.31.0"
    assert service.sbom_digest(_gz(c)) != service.sbom_digest(_gz(a))
    assert service.sbom_digest(None) == ""
    # большой SBOM распаковывается кусками: граница куска не меняет отпечаток
    big = {**a, "components": a["components"] * 40000}
    big2 = {**big, "serialNumber": "urn:uuid:3"}
    assert service.sbom_digest(_gz(big)) == service.sbom_digest(_gz(big2))
    assert service.sbom_digest(b"not gzip").startswith("raw:")


async def test_trivy_template_lines(monkeypatch):
    """Trivy пишет строку JSON на уязвимость (trivy.tpl): разбор дает то же, что полный JSON."""
    lines = []
    for res in TRIVY["Results"]:
        for v in res["Vulnerabilities"]:
            lines.append(json.dumps({"Class": res["Class"], "Type": res["Type"], "VendorIDs": None, "CVSS": None,
                                     **v, "Status": v.get("Status") or "unknown"}))
    seen = {}

    async def fake_run(argv, env, limit_s=engines.TIMEOUT):
        seen["argv"] = argv
        return ("\n".join(lines) + "\n").encode()

    monkeypatch.setattr(engines, "_run", fake_run)
    monkeypatch.setattr(engines, "db_version", lambda e: "v1")
    b2s = {"openssh-server": "openssh", "libc6": "glibc"}
    got = await engines.run_trivy("/tmp/x.json", b2s)  # noqa: S108
    assert "--format" in seen["argv"] and seen["argv"][seen["argv"].index("--format") + 1] == "template"
    # Trivy принимает файл шаблона только с расширением .tpl
    assert seen["argv"][seen["argv"].index("--template") + 1] == f"@{engines.TRIVY_TEMPLATE}"
    assert engines.TRIVY_TEMPLATE.suffix == ".tpl" and engines.TRIVY_TEMPLATE.is_file()
    assert [vars(m) for m in got] == [vars(m) for m in engines.parse_trivy(TRIVY, b2s)]


# ---------------------------------------------------------------- сервис
class _Writes:
    """Сколько строк находок matcher переписал и заблокировал."""

    def __init__(self, factory):
        self.engine = factory.kw["bind"].sync_engine
        self.update_rows = 0
        self.locked = 0
        self.statements: list[str] = []

    def __call__(self, conn, cursor, statement, params, context, executemany):
        s = statement.lstrip().upper()
        n = len(params) if executemany else 1
        if s.startswith("UPDATE FINDINGS") or s.startswith("INSERT INTO FINDINGS"):
            self.update_rows += n
            self.statements.append(statement.split("\n")[0][:80])
        if s.startswith("SELECT") and "FROM FINDINGS" in s and "FOR UPDATE" in s:
            self.locked += 1

    def __enter__(self):
        event.listen(self.engine, "before_cursor_execute", self)
        return self

    def __exit__(self, *exc):
        event.remove(self.engine, "before_cursor_execute", self)


async def _setup(admin, factory, monkeypatch, report=None):
    calls: list[int] = []

    async def fake_external(sbom, binary_to_source):
        calls.append(1)
        if sbom is None:
            return {}, {"grype": service.NO_SBOM, "trivy": service.NO_SBOM}
        return {"grype": engines.parse_grype(GRYPE), "trivy": engines.parse_trivy(TRIVY, binary_to_source)}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(engines, "db_version", lambda e: "v1")
    await _load_osv(factory, [
        _osv_doc("DEBIAN-CVE-2099-1001", "CVE-2099-1001", "Debian:11", "openssh", fixed="1:8.4p1-5+deb11u2"),
        _osv_doc("PYSEC-2099-2", "CVE-2099-2002", "PyPI", "requests", fixed="2.31.0", introduced="2.0"),
    ])
    a = await make_asset(admin)
    await _post(admin, a["id"], report or make_report())
    assert await service.tick(factory) == 1 and len(calls) == 1
    return a, calls


async def _post(admin, asset_id, report):
    r = await admin.post(f"/api/assets/{asset_id}/report", content=gzip.compress(json.dumps(report).encode()))
    assert r.status_code == 200, r.text


async def _hm(factory) -> HostMatch:
    async with factory() as db:
        return (await db.scalars(select(HostMatch))).one()


async def _age(factory, **delta) -> None:
    """Сдвинуть время последнего сопоставления (и наблюдения находок) в прошлое."""
    async with factory() as db:
        await db.execute(update(HostMatch).values(matched_at=HostMatch.matched_at - timedelta(**delta)))
        await db.execute(update(Finding).values(last_seen_at=Finding.last_seen_at - timedelta(**delta)))
        await db.commit()


async def test_same_input_new_snapshot_is_skipped(app, admin, factory, monkeypatch):
    """Агент прислал снимок, а на сервере ничего не поменялось: ни движков, ни записи находок."""
    first = make_report()
    first["sbom"] = {**first["sbom"], "serialNumber": "urn:uuid:first",
                     "metadata": {"timestamp": "2026-11-27T01:00:00Z"}}
    a, calls = await _setup(admin, factory, monkeypatch, report=first)
    before = await _hm(factory)
    rows_before = (await admin.get("/api/findings?source=pkg")).json()
    # тот же сервер через час: другие время сбора, pid, uptime, метки SBOM
    again = make_report()
    again["listening"][0]["pid"] = 4242
    again["duration_ms"] = 999
    again["sbom"] = {**again["sbom"], "serialNumber": "urn:uuid:other",
                     "metadata": {"timestamp": utcnow().isoformat()}}
    await _post(admin, a["id"], again)
    with _Writes(factory) as w:
        assert await service.tick(factory) == 0
    assert len(calls) == 1 and w.update_rows == 0 and w.locked == 0
    hm = await _hm(factory)
    async with factory() as db:
        latest = await db.scalar(select(HostSnapshot.id).where(HostSnapshot.asset_id == a["id"])
                                 .order_by(HostSnapshot.id.desc()).limit(1))
    assert hm.snapshot_id == latest != before.snapshot_id
    assert hm.matched_at == before.matched_at and hm.checked_at > before.checked_at and hm.stats == before.stats
    assert (await admin.get("/api/findings?source=pkg")).json() == rows_before
    assert not (await admin.get(f"/api/assets/{a['id']}/updates")).json()["match"]["pending"]
    # и следующий проход тоже ничего не делает
    assert await service.tick(factory) == 0 and len(calls) == 1


async def test_changed_input_runs(app, admin, factory, monkeypatch):
    a, calls = await _setup(admin, factory, monkeypatch)
    # открылся наружу другой порт: вход другой, но Grype и Trivy видят тот же SBOM - из кэша
    rep = make_report()
    rep["listening"].append({"proto": "tcp", "address": "0.0.0.0", "port": 8080, "process": "nginx"})  # noqa: S104
    await _post(admin, a["id"], rep)
    assert await service.tick(factory) == 1 and len(calls) == 1
    # пакет обновили: движки перезапускаются
    rep = make_report()
    rep["packages"][0]["version"] = rep["packages"][0]["source_version"] = "1:8.4p1-5+deb11u2"
    await _post(admin, a["id"], rep)
    assert await service.tick(factory) == 1 and len(calls) == 2
    # новая CVE в OSV: прогон без движков
    await _load_osv(factory, [_osv_doc("DEBIAN-CVE-2099-4004", "CVE-2099-4004", "Debian:11", "glibc")])
    assert await service.tick(factory) == 1 and len(calls) == 2
    # базы Grype и Trivy обновились: движки перезапускаются на том же снимке
    monkeypatch.setattr(engines, "db_version", lambda e: "v2")
    assert await service.tick(factory) == 1 and len(calls) == 3
    # изменились правила сопоставления (новая версия кода): прогон без движков
    monkeypatch.setattr(service, "RULES", "test-next")
    assert await service.tick(factory) == 1 and len(calls) == 3
    assert await service.tick(factory) == 0
    # критичность объекта влияет на приоритет: новый снимок с той же начинкой после ее смены - прогон
    r = await admin.patch(f"/api/assets/{a['id']}", json={"criticality": "critical"})
    assert r.status_code == 200, r.text
    await _post(admin, a["id"], rep)
    assert await service.tick(factory) == 1 and len(calls) == 3


async def test_no_sbom_is_not_retried(app, admin, factory, monkeypatch):
    """«no sbom» - не сбой движка: раньше такой сервер пересопоставлялся каждые 30 минут."""
    rep = make_report()
    rep.pop("sbom")
    a, calls = await _setup(admin, factory, monkeypatch, report=rep)
    hm = await _hm(factory)
    assert "no sbom" in hm.error and hm.stats["retry"] is False
    await _age(factory, hours=2)
    assert await service.tick(factory) == 0 and len(calls) == 1
    # раз в сутки - пересопоставление без движков (KEV, EPSS)
    await _age(factory, hours=23)
    assert await service.tick(factory) == 1


async def test_engine_failure_retry_backs_off(app, admin, factory, monkeypatch):
    a, calls = await _setup(admin, factory, monkeypatch)

    async def broken(sbom, b2s):
        calls.append(1)
        return {}, {"grype": "timeout", "trivy": "exit 1: boom"}

    monkeypatch.setattr(service, "_run_external", broken)
    monkeypatch.setattr(engines, "db_version", lambda e: "v2")
    assert await service.tick(factory) == 1 and len(calls) == 2
    hm = await _hm(factory)
    assert "timeout" in hm.error and hm.stats["retry"] is True and hm.stats["retries"] == 0
    assert await service.tick(factory) == 0  # 30 минут не прошло
    await _age(factory, minutes=31)
    assert await service.tick(factory) == 1 and len(calls) == 3
    assert (await _hm(factory)).stats["retries"] == 1
    await _age(factory, minutes=31)
    assert await service.tick(factory) == 0  # второй повтор - через час
    await _age(factory, minutes=31)
    assert await service.tick(factory) == 1 and len(calls) == 4
    # движки ожили: ошибки нет, повторов больше нет
    async def ok(sbom, b2s):
        calls.append(1)
        return {"grype": engines.parse_grype(GRYPE), "trivy": engines.parse_trivy(TRIVY, b2s)}, {}

    monkeypatch.setattr(service, "_run_external", ok)
    await _age(factory, hours=3)
    assert await service.tick(factory) == 1
    hm = await _hm(factory)
    assert hm.error == "" and hm.stats["retry"] is False and hm.stats["retries"] == 0
    await _age(factory, hours=3)
    assert await service.tick(factory) == 0


async def test_only_changed_findings_are_written(app, admin, factory, monkeypatch):
    """Регрессия на число UPDATE: пересопоставление без изменений не трогает строки находок."""
    a, calls = await _setup(admin, factory, monkeypatch)
    rows = (await admin.get("/api/findings?source=pkg&status=all")).json()
    assert len(rows) == 3

    async def bump() -> None:
        async with factory() as db:
            await store.bump_generation(db, store.OSV_GENERATION)
            await db.commit()

    # новое поколение OSV без новых бюллетеней для сервера: ничего не переписано и не заблокировано
    await bump()
    with _Writes(factory) as w:
        assert await service.tick(factory) == 1
    assert w.update_rows == 0 and w.locked == 0
    hm = await _hm(factory)
    assert hm.stats["findings"]["updated"] == 3 and hm.stats["findings"]["changed"] == 0

    # CVE попала в KEV: переписана одна строка
    async with factory() as db:
        db.add(Vuln(id="CVE-2099-2002", severity="medium", kev=True, title="Synthetic requests flaw",
                    sources=["test"]))
        await db.commit()
    await bump()
    with _Writes(factory) as w:
        assert await service.tick(factory) == 1
    assert w.update_rows == 1 and w.locked == 1
    req = next(f for f in (await admin.get("/api/findings?source=pkg")).json() if f["rule_id"] == "CVE-2099-2002")
    assert req["priority"] == "P1" and (await _hm(factory)).stats["findings"]["changed"] == 1

    # новый снимок с другим портом: last_seen_at двигается не чаще раза в сутки
    rep = make_report()
    rep["listening"].append({"proto": "tcp", "address": "0.0.0.0", "port": 8080, "process": "nginx"})  # noqa: S104
    await _post(admin, a["id"], rep)
    with _Writes(factory) as w:
        assert await service.tick(factory) == 1
    assert w.update_rows == 0
    # через сутки - одна запись на находку (время последнего наблюдения), дальше снова ничего
    await _age(factory, hours=25)
    with _Writes(factory) as w:
        assert await service.tick(factory) == 1
    assert w.update_rows == 3
    seen = {f["last_seen_at"] for f in (await admin.get("/api/findings?source=pkg")).json()}
    assert len(seen) == 1
    await bump()
    with _Writes(factory) as w:
        assert await service.tick(factory) == 1
    assert w.update_rows == 0

    # пакет обновили: находка закрывается, остальные не переписываются
    async def fixed_external(sbom, b2s):
        calls.append(1)
        g = {"matches": [m for m in GRYPE["matches"] if m["artifact"]["type"] != "deb"]}
        t = {"Results": [{**res, "Vulnerabilities": [v for v in res["Vulnerabilities"]
                                                     if v["PkgName"] != "openssh-server"]} for res in TRIVY["Results"]]}
        return {"grype": engines.parse_grype(g), "trivy": engines.parse_trivy(t, b2s)}, {}

    monkeypatch.setattr(service, "_run_external", fixed_external)
    rep = make_report()
    rep["packages"][0]["version"] = rep["packages"][0]["source_version"] = "1:8.4p1-5+deb11u2"
    await _post(admin, a["id"], rep)
    with _Writes(factory) as w:
        assert await service.tick(factory) == 1
    assert w.update_rows == 1
    st = (await _hm(factory)).stats["findings"]
    assert st["fixed"] == 1 and st["changed"] == 1 and st["new"] == 0
    closed = (await admin.get("/api/findings?status=fixed&source=pkg")).json()
    assert [f["rule_id"] for f in closed] == ["CVE-2099-1001"]


async def test_migration_0051_roundtrip(app, admin, factory):
    """0051 добавляет отпечаток входа, откат его убирает; строки без отпечатка сопоставляются заново."""
    import asyncio

    from tests.test_retention import _alembic, _head

    await asyncio.to_thread(_alembic, "downgrade", "0050")
    try:
        async with factory() as db:
            cols = set((await db.scalars(text(
                "SELECT column_name FROM information_schema.columns WHERE table_name = 'host_match'"))).all())
            await db.rollback()
    finally:
        await asyncio.to_thread(_alembic, "upgrade", "head")
        await factory.kw["bind"].dispose()
    assert "inputs" not in cols and "checked_at" not in cols
    async with factory() as db:
        assert await db.scalar(text("SELECT version_num FROM alembic_version")) == _head()


async def test_new_kev_reprioritizes_in_one_tick(app, admin, factory, monkeypatch):
    """CVE открытой находки попала в KEV: за один проход matcher находка P1, без Grype и Trivy, и
    оповещение «добавлена в KEV» считает объект, как и раньше. Тот же каталог еще раз - прогона нет."""
    from app.models import Alert
    from app.notify import watch

    a, calls = await _setup(admin, factory, monkeypatch)
    req = next(f for f in (await admin.get("/api/findings?source=pkg")).json() if f["rule_id"] == "CVE-2099-2002")
    assert req["priority"] != "P1" and req["status"] == "open"
    now = utcnow()
    async with factory() as db:
        assert await watch.radar(db, now) == 0  # первый запуск радара - только курсор
        db.add(Vuln(id="CVE-2099-9999", severity="high", sources=["test"]))  # чужая CVE уже в KEV
        await db.commit()
    kev_row = {"id": "CVE-2099-9999", "kev_added": now - timedelta(days=30), "kev_due": None,
               "kev_ransomware": False, "kev_name": "Other"}
    async with factory() as db:
        await store.set_kev(db, [kev_row])
        # в каталоге давно: панель увидела запись раньше прошлого прохода радара
        await db.execute(update(Vuln).where(Vuln.id == "CVE-2099-9999")
                         .values(kev_seen_at=now - timedelta(days=2)))
        await db.commit()
    assert await service.tick(factory) == 1  # каталог KEV изменился: прогон без движков
    async with factory() as db:
        before = await service.generation(db, store.VULNS_GENERATION)

    # новая запись каталога про CVE находки
    new = {"id": "CVE-2099-2002", "kev_added": now, "kev_due": None, "kev_ransomware": False,
           "kev_name": "Synthetic requests flaw"}
    async with factory() as db:
        await store.set_kev(db, [kev_row, new])
        await db.commit()
        assert await service.generation(db, store.VULNS_GENERATION) != before
    with _Writes(factory) as w:
        assert await service.tick(factory) == 1
    assert len(calls) == 1 and w.update_rows == 1
    req = next(f for f in (await admin.get("/api/findings?source=pkg")).json() if f["rule_id"] == "CVE-2099-2002")
    assert req["priority"] == "P1" and req["due_at"]
    async with factory() as db:
        # другие тесты в той же базе могли оставить свежие записи KEV: считаются только свои
        await watch.radar(db, now + timedelta(minutes=10))
        assert not await db.scalar(select(Alert.id).where(Alert.dedup_key == "kev:CVE-2099-9999"))
        alert = (await db.scalars(select(Alert).where(Alert.kind == "kev_added",
                                                      Alert.dedup_key == "kev:CVE-2099-2002"))).one()
        assert alert.details["cve"] == "CVE-2099-2002" and alert.details["assets"] == 1
        assert alert.severity == "critical"
        await db.commit()

    # тот же каталог при следующем обновлении источника: метка не меняется, прогона нет
    async with factory() as db:
        gen = await service.generation(db, store.VULNS_GENERATION)
        await store.set_kev(db, [kev_row, new])
        await db.commit()
        assert await service.generation(db, store.VULNS_GENERATION) == gen
    assert await service.tick(factory) == 0 and len(calls) == 1


async def test_epss_threshold_crossing_reprioritizes(app, admin, factory, monkeypatch):
    """EPSS пересек порог 0.1 - прогон без движков (P2); мелкое изменение EPSS - метка та же."""
    a, calls = await _setup(admin, factory, monkeypatch)
    async with factory() as db:
        db.add(Vuln(id="CVE-2099-2002", severity="medium", epss=0.01, epss_percentile=0.5, sources=["test"]))
        await db.commit()
        gen = await service.generation(db, store.VULNS_GENERATION)
        await store.set_epss(db, [("CVE-2099-2002", 0.05, 0.6)])  # ниже порога
        await db.commit()
        assert await service.generation(db, store.VULNS_GENERATION) == gen
    assert await service.tick(factory) == 0
    async with factory() as db:
        await store.set_epss(db, [("CVE-2099-2002", 0.2, 0.9)])
        await db.commit()
        assert await service.generation(db, store.VULNS_GENERATION) != gen
    assert await service.tick(factory) == 1 and len(calls) == 1
    req = next(f for f in (await admin.get("/api/findings?source=pkg")).json() if f["rule_id"] == "CVE-2099-2002")
    assert req["priority"] == "P2"


async def test_ubuntu_feed_and_switch_rematch_without_engines(app, admin, factory, monkeypatch):
    """Новые заявления Canonical (ubuntu_generation) и переключатель решений Ubuntu - в отпечатке
    входа: без них решение не пересчиталось бы. Пересчет идет без Grype и Trivy."""
    from app.match import ubuntu
    from app.models import AppSetting

    a, calls = await _setup(admin, factory, monkeypatch)
    assert (await _hm(factory)).inputs["ubuntu"] == "off"
    # правило выключено: новые заявления VEX прогона не вызывают
    async with factory() as db:
        await store.bump_generation(db, store.UBUNTU_GENERATION)
        await db.commit()
    assert await service.tick(factory) == 0
    async with factory() as db:
        db.add(AppSetting(key=ubuntu.RULE_KEY, value="on"))
        await db.commit()
    assert await service.tick(factory) == 1 and len(calls) == 1
    first = (await _hm(factory)).inputs["ubuntu"]
    assert first.startswith("on:")
    async with factory() as db:
        await store.bump_generation(db, store.UBUNTU_GENERATION)
        await db.commit()
    async with factory() as db:
        due = await service.due_assets(db, await service.generation(db), await service.generation(
            db, store.VULNS_GENERATION), await ubuntu.state(db, await service.generation(db, store.UBUNTU_GENERATION)))
    assert [(d.asset_id, d.reason, d.force) for d in due] == [(a["id"], "ubuntu", False)]
    assert await service.tick(factory) == 1 and len(calls) == 1
    assert (await _hm(factory)).inputs["ubuntu"] != first
    assert await service.tick(factory) == 0
