"""Замер matcher на объекте масштаба рабочей панели (не входит в обычный прогон).

Файл не подходит под шаблон test_*.py: pytest берет его только явно,
KASKAN_PYTEST="tests/bench_matcher.py -s" lab.py test

Объект как asset 20 рабочей панели: 20 000 пакетов ОС (200 исходных пакетов), без SBOM сервера,
15 образов. В OSV по 100 бюллетеней на исходный пакет (20 000 совпадений, у каждой CVE описание
~600 символов), Grype и Trivy по образам подменены синтетикой (по 134 совпадения на образ):
их подпроцессы меряются отдельно, здесь - только Python и база.

Сценарии по порядку: первый прогон; новое поколение OSV без новых бюллетеней для объекта;
новый снимок с тем же содержимым (агент по расписанию); 31 минута спустя (раньше «no sbom»
считался сбоем движка и повторялся каждые 30 минут).

Печатает по сценарию: сопоставлено объектов, время, пик tracemalloc (только с trace) и прирост
ru_maxrss, сколько строк находок переписано (UPDATE), запросов INSERT находок, сколько запросов
блокировали находки (SELECT ... FOR UPDATE). Без trace время честное, с trace - память
(tracemalloc замедляет Python в разы).

Данные синтетические: адрес 192.0.2.0/24, CVE-2097-*.
"""

import gc
import gzip
import json
import os
import resource
import time
import tracemalloc
from datetime import timedelta

import pytest
from sqlalchemy import event, insert, update

from app.feeds import parse, store
from app.match import engines, osv_engine, service
from app.models import HostMatch, Vuln
from tests.conftest import make_asset
from tests.test_collector import make_report

SOURCES = 200
BINARIES = 100  # бинарных пакетов на исходный
ADVISORIES = 100  # бюллетеней на исходный пакет
# KASKAN_BENCH_IMAGES=100 KASKAN_BENCH_IMAGE_MATCHES=224 - как объект рабочей панели (22 400 совпадений образов)
IMAGES = int(os.environ.get("KASKAN_BENCH_IMAGES", "15"))
IMAGE_MATCHES = int(os.environ.get("KASKAN_BENCH_IMAGE_MATCHES", "134"))
DESCRIPTION = ("Synthetic vulnerability description for the matcher benchmark. " * 10)[:600]


def _report() -> dict:
    rep = make_report()
    rep.pop("sbom")
    rep["sbom_stats"] = None
    rep["host"]["os"] = {"id": "debian", "version_id": "12", "pretty_name": "Debian GNU/Linux 12"}
    rep["packages"] = [
        {"name": f"synth{s}-bin{b}", "version": "1.0-1", "arch": "amd64", "type": "deb",
         "source": f"synth{s}", "source_version": "1.0-1"}
        for s in range(SOURCES) for b in range(BINARIES)]
    images, containers = [], []
    for i in range(IMAGES):
        iid = f"sha256:{i:064x}"
        images.append({"image_id": iid, "image": f"registry.example.invalid/app{i}:1.0", "containers": [f"app{i}"],
                       "sbom": {"bomFormat": "CycloneDX", "specVersion": "1.6",
                                "components": [{"type": "library", "name": f"imglib{i}", "version": "1.0"}]}})
        containers.append({"id": f"{i:012x}", "name": f"app{i}", "image": f"registry.example.invalid/app{i}:1.0",
                           "image_id": iid, "state": "running",
                           "ports": [{"host_ip": "127.0.0.1", "host_port": 8000 + i, "container_port": 80,
                                      "proto": "tcp"}]})
    rep["docker"] = {"present": True, "version": "29.0", "containers": containers, "images": images}
    return rep


def _cve(s: int, k: int) -> str:
    return f"CVE-2097-{s * ADVISORIES + k + 10000}"


async def _seed(admin, factory) -> int:
    docs = []
    for s in range(SOURCES):
        for k in range(ADVISORIES):
            docs.append({"id": f"DEBIAN-{_cve(s, k)}", "aliases": [_cve(s, k)], "modified": "2099-01-01T00:00:00Z",
                         "affected": [{"package": {"name": f"synth{s}", "ecosystem": "Debian:12"},
                                       "ranges": [{"type": "ECOSYSTEM",
                                                   "events": [{"introduced": "0"}, {"fixed": "1.0-2"}]}]}]})
    async with factory() as db:
        for i in range(0, len(docs), 2000):
            await store.upsert_osv(db, [parse.parse_osv(d, "Debian") for d in docs[i:i + 2000]])
        rows = [{"id": _cve(s, k), "severity": "high", "cvss_score": 7.5, "title": f"Synthetic flaw {s}/{k}",
                 "description": DESCRIPTION, "sources": ["bench"]} for s in range(SOURCES) for k in range(ADVISORIES)]
        rows += [{"id": f"CVE-2096-{i * 1000 + j}", "severity": "medium", "cvss_score": 5.0, "title": "Image flaw",
                  "description": DESCRIPTION, "sources": ["bench"]}
                 for i in range(IMAGES) for j in range(IMAGE_MATCHES)]
        for i in range(0, len(rows), 5000):
            await db.execute(insert(Vuln), rows[i:i + 5000])
        await db.commit()
    a = await make_asset(admin, target="192.0.2.20", name="bench-20")
    await _post(admin, a["id"])
    return a["id"]


async def _post(admin, asset_id: int) -> None:
    r = await admin.post(f"/api/assets/{asset_id}/report", content=gzip.compress(json.dumps(_report()).encode()))
    assert r.status_code == 200, r.text


async def fake_external(sbom, binary_to_source):
    if sbom is None:
        return {}, {"grype": "no sbom", "trivy": "no sbom"}
    i = int(json.loads(gzip.decompress(sbom))["components"][0]["name"].removeprefix("imglib"))
    found = [osv_engine.Match(engine="grype", vuln_id=f"CVE-2096-{i * 1000 + j}", pkg_key=f"deb:imglib{i}-{j}",
                              name=f"imglib{i}-{j}", version="1.0", type="deb", fix="1.1", fix_state="fixed",
                              severity="medium") for j in range(IMAGE_MATCHES)]
    return {"grype": found, "trivy": [osv_engine.Match(**{**vars(m), "engine": "trivy"}) for m in found]}, {}


class _Writes:
    def __init__(self, factory):
        self.engine = factory.kw["bind"].sync_engine
        self.rows = 0
        self.inserts = 0
        self.locks = 0

    def __call__(self, conn, cursor, statement, params, context, executemany):
        s = statement.lstrip().upper()
        if s.startswith("UPDATE FINDINGS "):
            self.rows += len(params) if executemany else 1
        if s.startswith("INSERT INTO FINDINGS "):
            self.inserts += 1
        if s.startswith("SELECT") and "FROM FINDINGS" in s and "FOR UPDATE" in s:
            self.locks += 1

    def __enter__(self):
        event.listen(self.engine, "before_cursor_execute", self)
        return self

    def __exit__(self, *exc):
        event.remove(self.engine, "before_cursor_execute", self)


async def _measure(name: str, factory, trace: bool) -> dict:
    gc.collect()
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if trace:
        tracemalloc.start()
    with _Writes(factory) as w:
        t0 = time.perf_counter()
        n = await service.tick(factory)
        dt = time.perf_counter() - t0
    peak = tracemalloc.get_traced_memory()[1] if trace else 0
    if trace:
        tracemalloc.stop()
    row = {"scenario": name, "matched": n, "seconds": round(dt, 2),
           "tracemalloc_peak_mb": round(peak / 2**20, 1) if trace else None,
           "maxrss_growth_mb": round((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - rss0) / 1024, 1),
           "findings_rows_updated": w.rows, "findings_insert_queries": w.inserts,
           "findings_lock_queries": w.locks}
    print("BENCH", json.dumps(row, ensure_ascii=False))
    return row


@pytest.mark.parametrize("trace", [False, True], ids=["time", "memory"])
async def test_bench_matcher(app, admin, factory, monkeypatch, trace):
    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(service, "_images_external", service.images_one_by_one)
    monkeypatch.setattr(engines, "db_version", lambda e: "bench-1")
    asset_id = await _seed(admin, factory)
    first = await _measure("first", factory, trace)
    assert first["matched"] == 1
    async with factory() as db:
        hm = await db.get(HostMatch, asset_id)
        print("BENCH stats", json.dumps({k: hm.stats[k] for k in ("engines", "matched", "findings")}))
        await store.bump_generation(db, store.OSV_GENERATION)
        await db.commit()
    await _measure("osv_generation", factory, trace)
    await _post(admin, asset_id)
    await _measure("same_snapshot", factory, trace)
    async with factory() as db:
        await db.execute(update(HostMatch).values(matched_at=HostMatch.matched_at - timedelta(minutes=31)))
        await db.commit()
    await _measure("after_31_min", factory, trace)
