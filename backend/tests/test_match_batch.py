"""Grype по образам пачками и перезапуск только движка, чья база сменилась (регрессия рабочей панели, 12.12.2026).

Grype 0.121 на каждом запуске дважды хэширует всю базу (3.8 ГБ): на сервере кластера со 100 образами
matcher запускал его на каждый образ, каждые 7.5 ГБ чтения шли через кэш страниц контейнера с лимитом
3 ГБ, и matcher часами упирался в лимит (PSI full, major faults). Теперь образы идут в Grype пачками,
ограниченными числом компонентов (память Grype растет с ними), а новая база Trivy не перезапускает Grype.
Движки здесь подменены (engines._run): проверяется, сколько раз и на чем они запускаются и как
результат пачки раскладывается по образам. Что Grype на объединенном SBOM находит то же, что по
отдельности, - замер на настоящем Grype 0.121.3 (Debian 10 и 13, Alpine, SBOM Syft и Trivy).

Данные синтетические: CVE-2099-*, образы registry.example.invalid.
"""

import gzip
import json
import tracemalloc

import pytest

from app.match import engines, service, vendor
from tests.conftest import make_asset
from tests.test_docker import docker_report, gz


def _image_doc(i: int, n: int, *, nested: bool = False) -> dict:
    comps = [{"bom-ref": f"pkg:deb/debian/img{i}-p{j}@1.0?distro=debian-12", "type": "library",
              "name": f"img{i}-p{j}", "version": "1.0"} for j in range(n)]
    comps.append({"type": "operating-system", "name": "debian", "version": "12", "bom-ref": f"os-{i}"})
    if nested:
        comps[0]["components"] = [{"bom-ref": "inner", "type": "library", "name": f"img{i}-inner", "version": "2"}]
    deps = [{"ref": comps[0]["bom-ref"], "dependsOn": [comps[1]["bom-ref"]] if n > 1 else []}]
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": "rootfs"}},
            "components": comps, "dependencies": deps}


def _walk(comps):
    for c in comps or []:
        yield c
        yield from _walk(c.get("components"))


def _read_sbom(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except ValueError:
        raise engines.EngineError("exit 1: bad sbom") from None


class FakeEngines:
    """Grype и Trivy по SBOM в файле: совпадение на каждый пакет img*-p0 и img*-inner, id - bom-ref."""

    def __init__(self, fail_batch: bool = False):
        self.grype: list[int] = []  # число компонентов на запуск
        self.trivy = 0
        self.fail_batch = fail_batch

    async def __call__(self, argv, env, limit_s=engines.TIMEOUT):
        if argv[0] == "grype":
            path = argv[1].removeprefix("sbom:")
            if self.fail_batch and path.endswith("batch.cdx.json"):
                raise engines.EngineError("exit 1: batch broke")
            doc = _read_sbom(path)
            comps = list(_walk(doc.get("components")))
            self.grype.append(len(comps))
            lines = [json.dumps({
                "vulnerability": {"id": f"CVE-2099-{abs(hash(c['name'])) % 10000}", "severity": "High",
                                  "fix": {"versions": ["1.1"], "state": "fixed"}, "cvss": []},
                "relatedVulnerabilities": [],
                "artifact": {"id": c["bom-ref"], "name": c["name"], "version": c["version"], "type": "deb",
                             "upstreams": []}})
                for c in comps if c["name"].endswith(("-p0", "-inner"))]
            return "\n".join(lines).encode()
        assert argv[0] == "trivy"
        self.trivy += 1
        doc = _read_sbom(argv[2])
        return "\n".join(json.dumps({"Class": "os-pkgs", "Type": "debian", "PkgName": c["name"],
                                     "InstalledVersion": c["version"], "VulnerabilityID": "CVE-2099-1"})
                         for c in _walk(doc.get("components")) if c["name"].endswith("-p0")).encode()


def _images(n: int, comps: int, reuse=frozenset()) -> list[service._Image]:
    return [service._Image(f"sha256:{i:064x}", f"registry.example.invalid/app{i}:1", [f"app{i}"], True,
                           gzip.compress(json.dumps(_image_doc(i, comps)).encode()), frozenset(reuse))
            for i in range(n)]


async def _collect(imgs) -> dict[str, tuple[dict, dict]]:
    return {img.image: (res, errs) async for img, res, errs in service._images_batched(imgs)}


@pytest.fixture
def fake(monkeypatch):
    f = FakeEngines()
    monkeypatch.setattr(engines, "_run", f)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    monkeypatch.setattr(engines, "BATCH_COMPONENTS", 100)
    return f


def test_batch_sbom_prefixes_every_ref(tmp_path):
    batch = engines.GrypeBatch(str(tmp_path))
    batch.add(0, {"components": []})  # пустой SBOM первым: в файле нет висячей запятой
    doc = _image_doc(1, 3, nested=True)
    doc["components"].append({"type": "library", "name": "noref", "version": "1"})
    batch.add(1, doc)
    batch.add(2, _image_doc(2, 2))
    batch.close()
    merged = json.loads(open(batch.path, encoding="utf-8").read())
    refs = [c["bom-ref"] for c in _walk(merged["components"])]
    assert len(refs) == len(set(refs)) == batch.components == 6 + 3
    assert all(r.startswith(("kimg1-", "kimg2-")) for r in refs)
    assert "kimg1-inner" in refs and "kimg1-noref1" in refs
    assert merged["dependencies"][0] == {"ref": "kimg1-pkg:deb/debian/img1-p0@1.0?distro=debian-12",
                                         "dependsOn": ["kimg1-pkg:deb/debian/img1-p1@1.0?distro=debian-12"]}
    assert batch.keys == [0, 1, 2]


async def test_batches_bounded_by_components_and_split_by_image(fake):
    """40 компонентов на образ (41 с ОС), пачка до 100: по 2 образа, 15 запусков Grype вместо 30, у каждого
    образа - только его совпадения. Trivy - по образу."""
    got = await _collect(_images(30, 40))
    assert len(fake.grype) == 15 and max(fake.grype) <= 100
    assert fake.trivy == 30
    for i in range(30):
        res, errs = got[f"registry.example.invalid/app{i}:1"]
        assert errs == {}
        assert [m.name for m in res["grype"]] == [f"img{i}-p0"]
        assert [m.name for m in res["trivy"]] == [f"img{i}-p0"]


async def test_image_larger_than_batch_runs_alone(fake):
    got = await _collect(_images(3, 250))
    assert fake.grype == [251, 251, 251]
    assert all(not errs and len(res["grype"]) == 1 for res, errs in got.values())


async def test_bad_sbom_fails_only_its_image(fake):
    imgs = _images(6, 10)
    imgs[2].sbom = gzip.compress(b"not json")
    imgs[4].sbom = b"not gzip"
    got = await _collect(imgs)
    bad, broken = got["registry.example.invalid/app2:1"], got["registry.example.invalid/app4:1"]
    assert set(bad[1]) == {"grype", "trivy"} and bad[0] == {}
    assert set(broken[1]) == {"grype", "trivy"} and broken[0] == {}
    ok = [v for k, v in got.items() if k[-6:] not in ("app2:1", "app4:1")]
    assert len(ok) == 4 and all(not errs and len(res["grype"]) == 1 for res, errs in ok)
    # четыре годных образа (по 11 компонентов) - одна пачка, плохой SBOM - свой запуск Grype
    assert sorted(fake.grype) == [44]


async def test_failed_batch_falls_back_to_one_by_one(fake):
    fake.fail_batch = True
    got = await _collect(_images(4, 10))
    assert fake.grype == [11, 11, 11, 11]
    assert all(not errs and [m.name for m in res["grype"]] == [f"{k[-6:-2].replace('app', 'img')}-p0"]
               for k, (res, errs) in got.items())


async def test_batch_match_without_image_key_is_an_error(fake, tmp_path, monkeypatch):
    batch = engines.GrypeBatch(str(tmp_path))
    batch.add(0, _image_doc(0, 2))

    async def foreign(argv, env, limit_s=engines.TIMEOUT):
        artifact = {"id": "abc", "name": "x", "version": "1", "type": "deb"}
        return json.dumps({"vulnerability": {"id": "CVE-2099-1"}, "artifact": artifact}).encode()

    monkeypatch.setattr(engines, "_run", foreign)
    with pytest.raises(engines.EngineError, match="without image key"):
        await engines.run_grype_batch(batch)


async def test_only_engines_without_reusable_results_run(fake):
    got = await _collect(_images(4, 10, reuse={"grype"}))
    assert fake.grype == [] and fake.trivy == 4
    assert all(set(res) == {"trivy"} for res, _ in got.values())
    got = await _collect(_images(4, 10, reuse={"trivy"}))
    assert fake.grype == [44] and fake.trivy == 4
    assert all(set(res) == {"grype"} for res, _ in got.values())


async def test_python_peak_does_not_grow_with_images(fake):
    """Пик памяти Python при обходе образов: в памяти SBOM одного образа и результаты одной пачки,
    а не всех образов. 160 образов против 40 - пик почти тот же (раньше рос бы вчетверо)."""
    async def peak(n: int) -> int:
        imgs = _images(n, 200)
        tracemalloc.start()
        try:
            async for img, _res, _errs in service._images_batched(imgs):
                img.sbom = None  # так делает _compute
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    small, big = await peak(40), await peak(160)
    assert big < small * 1.5, (small, big)


async def test_new_trivy_db_does_not_rerun_grype(app, admin, factory, monkeypatch):
    """Обновилась только база Trivy: Trivy перезапускается по серверу и образам, Grype - нет (его
    результат из кэша); потом наоборот. Раньше любая новая база перезапускала оба движка."""
    calls: list[tuple[str, frozenset]] = []

    async def fake_external(sbom, binary_to_source, only=service.EXTERNAL):
        doc = json.loads(gzip.decompress(sbom)) if sbom else None
        calls.append(("image" if doc and doc["components"][0]["name"] == "libssl3" else "host", frozenset(only)))
        if sbom is None:
            return {}, {e: service.NO_SBOM for e in only}
        return {e: [] for e in only}, {}

    dbs = {"grype": "g1", "trivy": "t1"}
    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(service, "_images_external", service.images_one_by_one)
    monkeypatch.setattr(engines, "db_version", lambda engine: dbs[engine])
    a = await make_asset(admin)
    await admin.post(f"/api/assets/{a['id']}/report", content=gz(docker_report()))
    assert await service.tick(factory) == 1
    assert ("image", service.EXTERNAL) in calls

    calls.clear()
    dbs["trivy"] = "t2"
    assert await service.tick(factory) == 1
    assert calls and all(only == {"trivy"} for _, only in calls) and {w for w, _ in calls} >= {"image"}

    calls.clear()
    dbs["grype"] = "g2"
    assert await service.tick(factory) == 1
    assert calls and all(only == {"grype"} for _, only in calls)

    calls.clear()
    assert await service.tick(factory) == 0 and calls == []


# ---------------------------------------------------------------- службы и пакеты поставщика
# Ретро-сопоставление служб после новой базы Grype запускало его на каждую задачу (~15 на рабочей панели), пакеты
# поставщика (nginx из nginx.org) - на каждый такой образ. Теперь - один запуск на проход или пачку образов.

class FakeJsonGrype:
    """Grype с полным JSON (как у служб): совпадение на каждый компонент nginx версии ниже 1.20.1 и на
    nginx апстрима 1.31.9 (пакет поставщика), id - bom-ref."""

    def __init__(self, fail_batch: bool = False):
        self.calls: list[int] = []
        self.fail_batch = fail_batch

    async def __call__(self, argv, env, limit_s=engines.TIMEOUT):
        assert argv[0] == "grype" and argv[2:4] == ["-o", "json"], argv
        path = argv[1].removeprefix("sbom:")
        comps = list(_walk(_read_sbom(path).get("components")))
        self.calls.append(len(comps))
        if self.fail_batch and path.endswith("batch.cdx.json"):
            raise engines.EngineError("exit 1: batch broke")
        matches = []
        for c in comps:
            if c.get("name") != "nginx" or c.get("version") not in ("1.18.0", "1.31.9"):
                continue
            old = c["version"] == "1.18.0"
            matches.append({
                "vulnerability": {"id": "CVE-2099-3001" if old else "CVE-2099-3002", "severity": "High",
                                  "fix": {"versions": ["1.20.1" if old else "1.31.10"], "state": "fixed"},
                                  "urls": []},
                "relatedVulnerabilities": [],
                "artifact": {"id": c["bom-ref"], "name": "nginx", "version": c["version"], "type": "UnknownPackage"},
                "matchDetails": [{"type": "cpe-match",
                                  "found": {"versionConstraint": "< 1.20.1 (unknown)" if old else "< 1.31.10"}}]})
        return json.dumps({"matches": matches}).encode()


def _svc_doc(*pairs: tuple[str, str]) -> bytes:
    from app.match import services

    return services.sbom([services.Service(ip="192.0.2.1", product=p, version=v, name=p) for p, v in pairs])


def _hits(found) -> set:
    return {(m.vuln_id, m.name, m.version, m.fix) for m in found}


@pytest.fixture
def json_grype(monkeypatch):
    f = FakeJsonGrype()
    monkeypatch.setattr(engines, "_run", f)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    return f


async def test_service_sboms_one_grype_run_same_hits(json_grype):
    from app.match import services

    docs = {1: _svc_doc(("nginx", "1.18.0")), 2: _svc_doc(("nginx", "1.30.7")),
            3: _svc_doc(("nginx", "1.18.0"), ("openssh", "8.2p1")), 4: b"not json"}
    got = await services.run_grype_many(docs)
    # одна пачка из трех SBOM; битый SBOM - свой запуск, Grype его не разобрал (ошибка только у него)
    assert len(json_grype.calls) == 1
    assert isinstance(got[4], engines.EngineError)
    alone = {k: await services.run_grype(d) for k, d in docs.items() if k != 4}
    assert {k: _hits(v) for k, v in got.items() if k != 4} == {k: _hits(v) for k, v in alone.items()}
    assert _hits(got[1]) == {("CVE-2099-3001", "nginx", "1.18.0", "1.20.1")} and got[2] == []


async def test_service_batch_failure_and_component_limit(json_grype, monkeypatch):
    from app.match import services

    docs = {k: _svc_doc(("nginx", "1.18.0")) for k in range(4)}
    json_grype.fail_batch = True
    got = await services.run_grype_many(docs)
    assert all(_hits(v) == {("CVE-2099-3001", "nginx", "1.18.0", "1.20.1")} for v in got.values())
    assert len(json_grype.calls) == 1 + 4  # пачка упала - по одному
    per_doc = json_grype.calls[0] // 4  # компонентов в SBOM одного nginx (по CPE каталога)
    json_grype.fail_batch, json_grype.calls[:] = False, []
    monkeypatch.setattr(engines, "BATCH_COMPONENTS", per_doc * 2)  # пачки по два SBOM
    got = await services.run_grype_many(docs)
    assert json_grype.calls == [per_doc * 2] * 2 and len(got) == 4


async def test_retro_services_pass_runs_grype_once(app, admin, factory, json_grype):
    """Три объекта со старым nginx: проход сопоставления служб - один запуск Grype на все задачи."""
    from datetime import timedelta

    from sqlalchemy import select

    from app.match import services
    from app.models import Finding, Vuln
    from app.sessions import utcnow
    from tests.conftest import add_rule
    from tests.test_service_match import _external, _port

    async with factory() as db:
        db.add(Vuln(id="CVE-2099-3001", title="nginx bug", severity="high", cvss_score=7.5,
                    published=utcnow() - timedelta(days=400), affected=[]))
        await db.commit()
    await add_rule(admin, "cidr", "192.0.2.0/24")
    ips = ["192.0.2.31", "192.0.2.32", "192.0.2.33"]
    for n, ip in enumerate(ips):
        a = await make_asset(admin, "host", ip, f"svc-{n}")
        await _external(app, admin, a["id"], [_port(8080, "nginx", "1.18.0")], ip=ip)
    assert await services.tick(factory) == 3
    assert len(json_grype.calls) == 1
    async with factory() as db:
        rows = {(f.rule_id, f.location) for f in (await db.scalars(select(Finding).where(Finding.source == "svc")))}
    assert {("svc.CVE-2099-3001", f"{ip}:8080") for ip in ips} <= rows


async def test_vendor_packages_of_images_one_grype_run(json_grype, tmp_path):
    from tests.test_vendor_match import SBOM

    plain = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [SBOM["components"][2]]}
    paths = {}
    for key, doc in enumerate((SBOM, plain, SBOM)):
        paths[key] = str(tmp_path / f"{key}.json")
        (tmp_path / f"{key}.json").write_text(json.dumps(doc), encoding="utf-8")
    got = await vendor.match_many(paths)
    assert len(json_grype.calls) == 1  # nginx 1.31.9 двух образов - одна пачка, образ без пакетов поставщика - мимо
    assert got[1] == []
    for key in (0, 2):
        assert {(m.vuln_id, m.pkg_key, m.version, m.fix) for m in got[key]} == {
            ("CVE-2099-3002", "deb:nginx", "1.31.9-1~trixie", "1.31.10")}


# ---------------------------------------------------------------- Grype заранее на несколько объектов
# После новой базы Grype проход шел по объектам: SBOM сервера, пакеты поставщика в нем, программы Windows и пачки
# образов - свои запуски у каждого объекта (рабочая панель: десятки запусков, объект со 100 образами - ~22 минуты).
# Теперь перед проходом все это идет общими пачками: шаблонный вывод по SBOM серверов и образов и один запуск
# с полным JSON по SBOM поставщика и программ (service.prefetch).

class FakeGrypeBoth:
    """Grype с шаблоном (SBOM серверов и образов: совпадение на libc6, libssl3, requests) и с полным JSON
    (nginx апстрима 1.31.9 и Chrome 120 в SBOM поставщика и программ). Trivy - пусто."""

    def __init__(self):
        self.runs: list[tuple[str, int]] = []  # (вывод, компонентов)
        self.fail_prefetch = False

    async def __call__(self, argv, env, limit_s=engines.TIMEOUT):
        if argv[0] == "trivy":
            return b""
        path = argv[1].removeprefix("sbom:")
        comps = list(_walk(_read_sbom(path).get("components")))
        if "-t" in argv:
            self.runs.append(("template", len(comps)))
            if self.fail_prefetch and "kaskan-prefetch-" in path:
                raise engines.EngineError("exit 1: batch broke")
            return "\n".join(json.dumps({
                "vulnerability": {"id": f"CVE-2099-{4000 + len(c['name'])}", "severity": "High",
                                  "fix": {"versions": ["9.9"], "state": "fixed"}, "cvss": []},
                "relatedVulnerabilities": [],
                "artifact": {"id": c.get("bom-ref", ""), "name": c["name"], "version": c["version"],
                             "type": "python" if c["name"] == "requests" else "deb", "upstreams": []}})
                for c in comps if c.get("name") in ("libc6", "libssl3", "requests")).encode()
        assert argv[2:4] == ["-o", "json"], argv
        self.runs.append(("json", len(comps)))
        hits = {("nginx", "1.31.9"): ("CVE-2099-3002", "< 1.31.10", "1.31.10"),
                ("winapp:chrome", "120.0.6099.110"): ("CVE-2099-5005", "< 120.0.6099.200", "120.0.6099.200")}
        matches = []
        for c in comps:
            hit = hits.get((c.get("name"), c.get("version")))
            if hit is None:
                continue
            cve, cons, fix = hit
            matches.append({
                "vulnerability": {"id": cve, "severity": "High", "fix": {"versions": [fix], "state": "fixed"},
                                  "urls": []},
                "relatedVulnerabilities": [],
                "artifact": {"id": c["bom-ref"], "name": c["name"], "version": c["version"], "type": "UnknownPackage"},
                "matchDetails": [{"type": "cpe-match", "found": {"versionConstraint": cons}}]})
        return json.dumps({"matches": matches}).encode()


def _linux_report(n: int) -> dict:
    from tests.test_vendor_match import SBOM

    rep = docker_report()
    rep["host"]["hostname"] = f"web-{n}"
    rep["sbom"]["components"].append(SBOM["components"][0])  # nginx из nginx.org - пакет поставщика
    return rep


async def _open_findings(admin) -> set:
    rows = (await admin.get("/api/findings?limit=1000")).json()
    return {(f["asset_id"], f["location"], f["rule_id"], f.get("fix_version")) for f in rows}


async def test_prefetch_one_pass_same_findings(app, admin, factory, monkeypatch):
    """Три объекта Linux (SBOM сервера с nginx.org, образ) и Windows: после новой базы Grype - четыре запуска на
    весь проход вместо десяти (по пачке на SBOM сервера, образы - в них же, и один запуск с JSON по пакетам
    поставщика и программам), находки те же, ничего не закрылось. Сбой пачки - объекты считают сами."""
    from tests.test_windows import win_report

    fake = FakeGrypeBoth()
    dbs = {"grype": "g1", "trivy": "t1"}
    monkeypatch.setattr(engines, "_run", fake)
    monkeypatch.setattr(engines, "db_version", lambda engine: dbs[engine])
    for n in range(3):
        a = await make_asset(admin, target=f"192.0.2.{60 + n}")
        assert (await admin.post(f"/api/assets/{a['id']}/report", content=gz(_linux_report(n)))).status_code == 200
    w = await make_asset(admin, target="192.0.2.70")
    assert (await admin.post(f"/api/assets/{w['id']}/report", content=gz(win_report()))).status_code == 200

    # как раньше: каждый объект сам
    real = service.prefetch

    async def off(factory_, todo, versions):
        return service.Prefetch(""), len(todo)

    monkeypatch.setattr(service, "prefetch", off)
    assert await service.tick(factory) == 4
    before = await _open_findings(admin)
    assert len(fake.runs) == 3 * 3 + 1  # сервер, поставщик сервера, образ (+ поставщик образа - нет) и программы
    rules = {r for _a, _loc, r, _f in before}
    assert {"CVE-2099-4005", "CVE-2099-4007", "CVE-2099-4008", "CVE-2099-3002", "CVE-2099-5005"} <= rules
    assert ("windows-program:chrome", "CVE-2099-5005") in {(loc, r) for _a, loc, r, _f in before}

    # новая база Grype: общий проход - пачка на каждый SBOM сервера (в пачке не больше одного: у сервера с ядром
    # десятки тысяч совпадений), образ - в пачке своего сервера, пакеты поставщика и программы - один запуск
    monkeypatch.setattr(service, "prefetch", real)
    fake.runs.clear()
    dbs["grype"] = "g2"
    assert await service.tick(factory) == 4
    host_comps = len(_linux_report(0)["sbom"]["components"])
    assert fake.runs == [("template", host_comps + 1)] * 3 + [("json", fake.runs[-1][1])]
    assert await _open_findings(admin) == before
    assert (await admin.get("/api/findings?status=fixed")).json() == []

    # порции по числу готовых совпадений: проход тот же, только запусков с JSON больше
    monkeypatch.setattr(service, "PREFETCH_MATCHES", 1)
    fake.runs.clear()
    dbs["grype"] = "g2b"
    assert await service.tick(factory) == 4
    assert [k for k, _n in fake.runs].count("template") == 3 and 1 < [k for k, _n in fake.runs].count("json") <= 3
    assert await _open_findings(admin) == before
    monkeypatch.setattr(service, "PREFETCH_MATCHES", 60000)

    # пачка заранее упала: каждый объект считает Grype сам, находки те же
    fake.runs.clear()
    fake.fail_prefetch = True
    dbs["grype"] = "g3"
    assert await service.tick(factory) == 4
    assert fake.runs[0] == ("template", fake.runs[0][1]) and len(fake.runs) > 2
    assert await _open_findings(admin) == before

    # та же база - Grype не запускается вовсе (кэш объектов)
    fake.runs.clear()
    assert await service.tick(factory) == 0 and fake.runs == []


async def test_prefetched_image_skips_grype_but_runs_trivy(fake):
    """Готовый Grype по образу (prefetch) и новая база Trivy: Grype по образу не запускается, Trivy - да."""
    imgs = _images(3, 10)
    ready = [engines._grype_match({"vulnerability": {"id": "CVE-2099-7"}, "artifact": {
        "id": "x", "name": "img0-p0", "version": "1.0", "type": "deb"}})]
    imgs[0].pre = list(ready)
    got = await _collect(imgs)
    assert fake.grype == [22] and fake.trivy == 3  # пачка - только два образа без готового Grype
    res, errs = got["registry.example.invalid/app0:1"]
    assert not errs and [m.vuln_id for m in res["grype"]] == ["CVE-2099-7"] and "trivy" in res
    assert imgs[0].pre is None
