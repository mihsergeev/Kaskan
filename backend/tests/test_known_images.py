"""Агент не пересобирает SBOM известных образов: known_images в ответе на опрос и sbom_cached в отчете.

Данные синтетические.
"""

import copy
import gzip
import json
from datetime import timedelta

from sqlalchemy import select, update

from app.collector import report as report_mod
from app.match import engines, service
from app.models import EolProduct, FindingEvent, HostConnection, HostMatch, HostSnapshot, ImageSbom
from app.sessions import utcnow
from tests.conftest import make_asset, make_client
from tests.test_collector import _agent
from tests.test_docker import GRYPE_IMG, IMAGE_SBOM, docker_report, gz

IMG = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64


def _sbom_debian10() -> dict:
    sbom = copy.deepcopy(IMAGE_SBOM)
    sbom["components"].append({"type": "operating-system", "name": "debian", "version": "10"})
    return sbom


def _report(*, cached: bool, image_id: str = IMG) -> dict:
    rep = docker_report()
    img = rep["docker"]["images"][0]
    img["image_id"] = image_id
    rep["docker"]["containers"][2]["image_id"] = image_id
    if cached:
        del img["sbom"], img["stats"]
        img["sbom_cached"] = True
    else:
        img["sbom"] = _sbom_debian10()
    return rep


async def _due(factory) -> None:
    async with factory() as db:
        await db.execute(update(HostConnection).values(collect_requested_at=utcnow()))
        await db.commit()


async def _poll(app, hdr) -> dict:
    async with make_client(app) as c:
        r = await c.post("/api/collector/agent/poll", json={"version": "0.11.0"}, headers=hdr)
        assert r.status_code == 200, r.text
        return r.json()


async def _send(app, hdr, rep) -> None:
    async with make_client(app) as c:
        r = await c.post("/api/collector/report", content=gz(rep), headers=hdr)
        assert r.status_code == 200, r.text


async def test_cached_image_keeps_sbom_and_findings(app, admin, factory, monkeypatch):
    async def fake_external(sbom, binary_to_source):
        doc = json.loads(gzip.decompress(sbom))
        if doc["components"][0]["name"] == "libssl3":
            return {"grype": engines.parse_grype(GRYPE_IMG), "trivy": []}, {}
        return {"grype": [], "trivy": []}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(service, "_images_external", service.images_one_by_one)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    async with factory() as db:
        db.add(EolProduct(name="debian", label="Debian", releases=[{"name": "10", "eolFrom": "2024-06-30"}]))
        await db.commit()
    a = await make_asset(admin)
    hdr = {"authorization": f"Bearer {await _agent(app, admin, a['id'])}"}

    # первый сбор: SBOM у панели нет - список пуст, агент строит SBOM
    assert (await _poll(app, hdr))["known_images"] == []
    await _send(app, hdr, _report(cached=False))
    assert await service.tick(factory) == 1
    async with factory() as db:
        first = (await db.scalars(select(ImageSbom))).one()
        first_sbom, first_at = first.sbom, first.sbom_at
    assert first_at is not None and first.components == 1

    def image_findings() -> set[str]:
        return {f["location"] for f in rows if f["source"] == "image"}

    rows = (await admin.get("/api/findings?source=image")).json()
    assert image_findings() == {"image:nginx:1.18|deb:openssl"}
    eol = [f for f in (await admin.get("/api/findings")).json() if f["rule_id"] == "docker.image_os_eol"]
    assert len(eol) == 1

    # второй сбор: панель называет образ, агент присылает его без SBOM
    await _due(factory)
    poll = await _poll(app, hdr)
    assert poll["collect"] is True and poll["known_images"] == [IMG]
    await _send(app, hdr, _report(cached=True))
    async with factory() as db:
        row = (await db.scalars(select(ImageSbom))).one()
        assert row.sbom == first_sbom and row.sbom_at == first_at and row.components == 1
        assert row.containers == ["web"]
        snaps = (await db.scalars(select(HostSnapshot.id).order_by(HostSnapshot.id))).all()
        assert row.snapshot_id == snaps[-1]
    # в отчете снимка - статистика и время прежнего SBOM
    state = (await admin.get(f"/api/assets/{a['id']}/host")).json()
    img = state["report"]["docker"]["images"][0]
    assert img["sbom_cached"] is True and img["stats"]["components"] == 1 and img["sbom_at"]
    assert "sbom" not in img
    # находки образа на месте: и ОС без поддержки, и уязвимость пакета
    eol = [f for f in (await admin.get("/api/findings")).json() if f["rule_id"] == "docker.image_os_eol"]
    assert len(eol) == 1 and eol[0]["status"] == "open"
    hard = (await admin.get(f"/api/assets/{a['id']}/hardening")).json()
    assert next(c for c in hard["checks"] if c["id"] == "docker.image_os")["status"] == "fail"
    # тот же вход (образ и его SBOM прежние): matcher пересопоставление пропускает, находки остаются
    assert await service.tick(factory) == 0
    rows = (await admin.get("/api/findings?source=image")).json()
    assert image_findings() == {"image:nginx:1.18|deb:openssl"}

    # третий сбор тоже из кэша: статистика переходит дальше, время SBOM не обновляется
    await _due(factory)
    await _poll(app, hdr)
    await _send(app, hdr, _report(cached=True))
    async with factory() as db:
        assert (await db.scalars(select(ImageSbom.sbom_at))).one() == first_at
    img = (await admin.get(f"/api/assets/{a['id']}/host")).json()["report"]["docker"]["images"][0]
    assert img["stats"]["components"] == 1 and img["stats"]["format"] == "CycloneDX"

    # SBOM старше недели (и он среди трех самых старых): панель его не называет, агент пересоберет
    async with factory() as db:
        await db.execute(update(ImageSbom).values(sbom_at=utcnow() - timedelta(days=8)))
        await db.commit()
    await _due(factory)
    assert (await _poll(app, hdr))["known_images"] == []


async def test_cached_image_without_previous_sbom(app, admin, factory):
    a = await make_asset(admin)
    b = await make_asset(admin, target="192.0.2.21")
    hdr_a = {"authorization": f"Bearer {await _agent(app, admin, a['id'])}"}
    hdr_b = {"authorization": f"Bearer {await _agent(app, admin, b['id'])}"}
    # SBOM образа есть у другого объекта - этому не годится
    await _poll(app, hdr_b)
    await _send(app, hdr_b, _report(cached=False))
    await _poll(app, hdr_a)
    await _send(app, hdr_a, _report(cached=True))
    async with factory() as db:
        row = (await db.scalars(select(ImageSbom).where(ImageSbom.asset_id == a["id"]))).one()
        assert row.sbom is None and row.sbom_at is None and row.image_id == IMG
    img = (await admin.get(f"/api/assets/{a['id']}/host")).json()["report"]["docker"]["images"][0]
    assert img["sbom_cached"] is True and img.get("stats") is None
    # следующий опрос образ не называет: агент соберет SBOM
    await _due(factory)
    poll = await _poll(app, hdr_a)
    assert poll["collect"] is True and poll["known_images"] == []
    # у объекта b образ остается в списке
    await _due(factory)
    assert (await _poll(app, hdr_b))["known_images"] == [IMG]


async def test_known_images_limits(app, admin, factory):
    a = await make_asset(admin)
    hdr = {"authorization": f"Bearer {await _agent(app, admin, a['id'])}"}
    await _poll(app, hdr)
    await _send(app, hdr, _report(cached=False))
    # опрос без сбора - списка нет
    async with make_client(app) as c:
        r = await c.post("/api/collector/agent/poll", json={}, headers=hdr)
        assert r.json()["collect"] is False and "known_images" not in r.json()

    now = utcnow()
    async with factory() as db:
        snap_id = (await db.scalars(select(HostSnapshot.id).where(HostSnapshot.asset_id == a["id"]))).one()
        gz_sbom = (await db.scalars(select(ImageSbom.sbom))).one()
        for i in range(60):
            db.add(ImageSbom(asset_id=a["id"], snapshot_id=snap_id, image_id=f"sha256:{i:064x}", image=f"app:{i}",
                             sbom=gz_sbom, sbom_at=now - timedelta(minutes=i)))
        for bad in ("sha256:3", "sha256:" + "A" * 64, "sha512:" + "c" * 64, "sha256:" + "d" * 64 + "x"):
            db.add(ImageSbom(asset_id=a["id"], snapshot_id=snap_id, image_id=bad, image="bad", sbom=gz_sbom,
                             sbom_at=now))
        # без SBOM и устаревший - не в списке
        db.add(ImageSbom(asset_id=a["id"], snapshot_id=snap_id, image_id=OTHER, image="x", sbom=None, sbom_at=now))
        db.add(ImageSbom(asset_id=a["id"], snapshot_id=snap_id, image_id="sha256:" + "e" * 64, image="old",
                         sbom=gz_sbom, sbom_at=now - report_mod.IMAGE_SBOM_MAX_AGE - timedelta(minutes=1)))
        await db.commit()
    await _due(factory)
    async with make_client(app) as c:
        r = await c.post("/api/collector/agent/poll", json={}, headers=hdr)
    known = r.json()["known_images"]
    assert len(known) == report_mod.MAX_KNOWN_IMAGES == 40
    assert all(report_mod.IMAGE_ID_RE.fullmatch(x) for x in known) and len(set(known)) == len(known)
    assert OTHER not in known and "sha256:" + "e" * 64 not in known
    assert known[0] in (IMG, f"sha256:{0:064x}")  # самые свежие первыми
    # старый агент не читает ответ больше 4 КБ (maxPollAnswer до known_images)
    assert len(r.content) < 4096 and "max_images" not in r.json()

    # агент сказал max_images: предел образов в ответе, known_images до него же (61 подходящий ID)
    for asked, limit in ((100, 100), (5000, report_mod.MAX_IMAGES), (15, None), (-1, None), (0, None)):
        await _due(factory)
        async with make_client(app) as c:
            r = await c.post("/api/collector/agent/poll", json={"version": "0.11.0", "max_images": asked}, headers=hdr)
        assert r.status_code == 200, r.text
        ans = r.json()
        assert ans.get("max_images") == limit, asked
        assert len(ans["known_images"]) == (61 if limit else 40), asked
        assert OTHER not in ans["known_images"] and "sha256:" + "e" * 64 not in ans["known_images"]


async def test_weekly_rebuild_is_spread(app, admin, factory):
    """Образы одного сбора стареют разом: за сбор пересобираются не больше трех самых старых."""
    a = await make_asset(admin)
    hdr = {"authorization": f"Bearer {await _agent(app, admin, a['id'])}"}
    await _poll(app, hdr)
    await _send(app, hdr, _report(cached=False))
    now = utcnow()
    async with factory() as db:
        snap_id = (await db.scalars(select(HostSnapshot.id).where(HostSnapshot.asset_id == a["id"]))).one()
        gz_sbom = (await db.scalars(select(ImageSbom.sbom))).one()
        await db.execute(update(ImageSbom).values(sbom_at=now - timedelta(days=1)))
        for i in range(5):  # устарели на 8 дней и несколько минут
            db.add(ImageSbom(asset_id=a["id"], snapshot_id=snap_id, image_id=f"sha256:{i:064x}", image=f"app:{i}",
                             sbom=gz_sbom, sbom_at=now - timedelta(days=8, minutes=i)))
        db.add(ImageSbom(asset_id=a["id"], snapshot_id=snap_id, image_id="sha256:" + "e" * 64, image="old",
                         sbom=gz_sbom, sbom_at=now - report_mod.IMAGE_SBOM_MAX_AGE - timedelta(minutes=1)))
        await db.commit()
    await _due(factory)
    # свежий + два «моложе» из устаревших; три самых старых и старше 14 дней - пересобрать
    assert (await _poll(app, hdr))["known_images"] == [IMG, f"sha256:{0:064x}", f"sha256:{1:064x}"]


async def test_report_cached_flag_limits(app, admin, factory):
    """Пометка sbom_cached - не способ протащить больше образов: прежние пределы отчета в силе."""
    a = await make_asset(admin)
    hdr = {"authorization": f"Bearer {await _agent(app, admin, a['id'])}"}
    await _poll(app, hdr)
    rep = _report(cached=True)
    rep["docker"]["images"] = [dict(rep["docker"]["images"][0], image_id=f"sha256:{i:064x}")
                               for i in range(report_mod.MAX_IMAGES + 1)]
    async with make_client(app) as c:
        r = await c.post("/api/collector/report", content=gz(rep), headers=hdr)
    assert r.status_code == 400 and r.json()["detail"]["reason"].startswith("bad_report:docker.images")
    async with factory() as db:
        assert (await db.scalars(select(ImageSbom))).all() == []


async def test_k8s_images_without_docker(app, admin, factory):
    """Сервер Kubernetes на containerd без Docker: образы (runtime=containerd) принимаются тем же путем,
    больше 15 за отчет; в очереди - без SBOM, следующий опрос их не называет, ОС образа проверяется."""
    async with factory() as db:
        db.add(EolProduct(name="debian", label="Debian", releases=[{"name": "10", "eolFrom": "2024-06-30"}]))
        await db.commit()
    a = await make_asset(admin)
    hdr = {"authorization": f"Bearer {await _agent(app, admin, a['id'])}"}
    await _poll(app, hdr)
    rep = docker_report()
    queued = {"format": "CycloneDX", "components": 0, "by_type": {},
              "error": "queued: up to 15 image SBOMs per collection, this one comes later"}
    images = [{"image_id": IMG, "image": "registry.example.invalid/app/web@sha256:" + "a" * 64, "runtime": "containerd",
               "containers": ["shop/web-1/php-fpm", "shop/web-2/php-fpm"],
               "stats": {"format": "CycloneDX", "components": 1}, "sbom": _sbom_debian10()}]
    images += [{"image_id": f"sha256:{i:064x}", "image": f"example.invalid/svc{i}:1.0", "runtime": "containerd",
                "containers": [f"apps/svc{i}-0/main"], "stats": queued} for i in range(24)]
    rep["docker"] = {"present": False, "version": "", "containers": [], "images": images}
    await _send(app, hdr, rep)
    async with factory() as db:
        rows = (await db.scalars(select(ImageSbom).order_by(ImageSbom.id))).all()
    assert len(rows) == 25 and rows[0].sbom is not None
    assert rows[0].containers == ["shop/web-1/php-fpm", "shop/web-2/php-fpm"]
    assert all(r.sbom is None and r.error.startswith("queued") for r in rows[1:])
    state = (await admin.get(f"/api/assets/{a['id']}/host")).json()
    assert state["report"]["docker"]["images"][0]["runtime"] == "containerd"
    assert "sbom" not in state["report"]["docker"]["images"][0]
    # ОС образа проверяется и без Docker
    hard = (await admin.get(f"/api/assets/{a['id']}/hardening")).json()
    assert next(c for c in hard["checks"] if c["id"] == "docker.image_os")["status"] == "fail"
    eol = [f for f in (await admin.get("/api/findings")).json() if f["rule_id"] == "docker.image_os_eol"]
    assert len(eol) == 1
    # следующий опрос называет только образ со SBOM: остальные агент построит
    await _due(factory)
    async with make_client(app) as c:
        r = await c.post("/api/collector/agent/poll", json={"version": "0.11.0", "max_images": 100}, headers=hdr)
    assert r.json()["known_images"] == [IMG] and r.json()["max_images"] == 100


async def test_queued_image_sbom_is_not_an_error(app, admin, factory):
    """Образ сверх предела SBOM за сбор - в API со stats.queued, ошибка SBOM образа - без него.

    Старый агент шлет только текст «queued: ...», новый - еще и queued; снимки до поля тоже размечаются."""
    a = await make_asset(admin)
    hdr = {"authorization": f"Bearer {await _agent(app, admin, a['id'])}"}
    rep = _report(cached=False)
    base = rep["docker"]["images"][0]
    late = "queued: up to 15 image SBOMs per collection, this one comes later"
    stats = {"format": "CycloneDX", "components": 0, "by_type": {}}
    rep["docker"]["images"] += [
        {"image_id": OTHER, "image": "old-agent:1", "containers": [], "stats": {**stats, "error": late}},
        {"image_id": "sha256:" + "c" * 64, "image": "new-agent:1", "containers": [],
         "stats": {**stats, "error": late, "queued": True}},
        {"image_id": "sha256:" + "d" * 64, "image": "broken:1", "containers": [],
         "stats": {**stats, "error": "syft: no rootfs"}},
        # «queued» не в начале - обычная ошибка
        {"image_id": "sha256:" + "e" * 64, "image": "other:1", "containers": [],
         "stats": {**stats, "error": "syft: queued job failed"}},
    ]
    await _poll(app, hdr)
    await _send(app, hdr, rep)

    def queued(images: list[dict]) -> dict[str, bool]:
        return {i["image"]: i["stats"]["queued"] for i in images}

    want = {base["image"]: False, "old-agent:1": True, "new-agent:1": True, "broken:1": False, "other:1": False}
    images = (await admin.get(f"/api/assets/{a['id']}/host")).json()["report"]["docker"]["images"]
    assert queued(images) == want
    assert next(i for i in images if i["image"] == "old-agent:1")["stats"]["error"] == late
    async with factory() as db:
        rows = {r.image: r for r in (await db.scalars(select(ImageSbom).where(ImageSbom.asset_id == a["id"])))}
        assert rows["old-agent:1"].sbom is None and rows["old-agent:1"].error == late

    # снимок, принятый до поля queued: API размечает его при выдаче, а в БД ничего не пишет
    async with factory() as db:
        snap = (await db.scalars(select(HostSnapshot).where(HostSnapshot.asset_id == a["id"]))).one()
        old = copy.deepcopy(snap.report)
        for img in old["docker"]["images"]:
            img["stats"].pop("queued")
        await db.execute(update(HostSnapshot).where(HostSnapshot.id == snap.id).values(report=old))
        await db.commit()
    images = (await admin.get(f"/api/assets/{a['id']}/host")).json()["report"]["docker"]["images"]
    assert queued_or_absent(images) == {**want, base["image"]: None, "broken:1": None, "other:1": None}
    async with factory() as db:
        stored = await db.scalar(select(HostSnapshot.report).where(HostSnapshot.asset_id == a["id"]))
        assert all("queued" not in i["stats"] for i in stored["docker"]["images"])


def queued_or_absent(images: list[dict]) -> dict[str, bool | None]:
    return {i["image"]: i["stats"].get("queued") for i in images}


def test_mark_sbom_queued_tolerates_odd_reports():
    for doc in (None, {}, {"docker": None}, {"docker": {"images": None}},
                {"docker": {"images": [None, "x", {"stats": None}, {"stats": {"error": 5}}]}}):
        assert report_mod.mark_sbom_queued(doc) is doc


async def test_image_without_sbom_keeps_findings(app, admin, factory, monkeypatch):
    """Регрессия 11.12 (рабочая панель): образ, SBOM которого в этом снимке нет (в очереди, таймаут), движки не
    проверяли - его находки не закрываются. Раньше они становились «исправлено» и снова открывались со следующим
    SBOM. Образ, которого больше нет на сервере, по-прежнему закрывает свои находки."""
    async def fake_external(sbom, binary_to_source):
        doc = json.loads(gzip.decompress(sbom))
        if doc["components"][0]["name"] == "libssl3":
            return {"grype": engines.parse_grype(GRYPE_IMG), "trivy": []}, {}
        return {"grype": [], "trivy": []}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(service, "_images_external", service.images_one_by_one)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    a = await make_asset(admin)

    async def collect(rep: dict) -> dict:
        r = await admin.post(f"/api/assets/{a['id']}/report", content=gz(rep))
        assert r.status_code == 200, r.text
        assert await service.tick(factory) == 1
        rows = [f for f in (await admin.get("/api/findings?source=image&status=all")).json()
                if f["location"] == "image:nginx:1.18|deb:openssl"]
        assert len(rows) == 1
        return rows[0]

    async def events(fid: int) -> list[str]:
        async with factory() as db:
            return list((await db.scalars(select(FindingEvent.kind).where(FindingEvent.finding_id == fid)
                                          .order_by(FindingEvent.id))).all())

    first = await collect(_report(cached=False))
    assert first["status"] == "open"

    # SBOM образа отложен агентом: образ работает, но не проверен
    rep = _report(cached=False)
    img = rep["docker"]["images"][0]
    del img["sbom"]
    img["stats"] = {"format": "CycloneDX", "components": 0, "queued": True,
                    "error": "queued: up to 15 image SBOMs per collection, this one comes later"}
    assert (await collect(rep))["status"] == "open"
    async with factory() as db:
        stats = await db.scalar(select(HostMatch.stats).where(HostMatch.asset_id == a["id"]))
    assert stats["image_stats"]["unchecked"] == 1 and stats["image_stats"]["findings"]["fixed"] == 0

    # SBOM пришел: находка та же, без «исправлено» и повторного открытия
    assert (await collect(_report(cached=False)))["status"] == "open"
    assert await events(first["id"]) == ["opened"]

    # образа больше нет на сервере: находка закрывается
    rep = _report(cached=False)
    rep["docker"]["images"] = []
    rep["docker"]["containers"] = rep["docker"]["containers"][:2]
    assert (await collect(rep))["status"] == "fixed"
    assert await events(first["id"]) == ["opened", "fixed"]
