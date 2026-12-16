"""Замер эндпоинтов главной страницы на синтетике масштаба рабочей панели (не входит в обычный прогон).

Файл не подходит под шаблон test_*.py: pytest берет его только явно,
KASKAN_PYTEST="tests/bench_overview.py -s -k 7-small" lab.py test (7 объектов, как на рабочей панели;
-k 7-big - порог показа у самого большого объекта, -k 100 - запас).
Печатает время каждого эндпоинта, самые долгие запросы SQL и cProfile предпросмотра отчета.

Данные синтетические: адреса 192.0.2.0/24 и 198.51.100.0/24, CVE-2098-*.
"""

import asyncio
import cProfile
import importlib.util
import io
import pstats
import re
import statistics
import time
from pathlib import Path

import pytest
from sqlalchemy import event
from sqlalchemy import text as _text

from app import threshold

try:
    from app import datacache
except ImportError:  # замер ветки до кэша сводок (для таблицы «до»)
    class datacache:  # noqa: N801
        @staticmethod
        def reset() -> None:
            pass
from app.hardening.catalog import CHECKS, VERSION
from tests.conftest import make_asset

URLS = [
    "/api/reports/preview?scope=all&lang=ru",
    "/api/assets",
    "/api/findings?kind=packages&status=open&sort=priority&limit=6",
    "/api/vulns/stats",
    "/api/findings/summary",
    "/api/overview/trends?days=14",
    "/api/hardening/summary",
    "/api/system/status",
    "/api/jobs/state",
    "/api/alerts/unseen-count",
]

VULNS = 250_000


def text(sql: str):
    return _text(sql)


async def _run(db, sql: str, params: dict):
    """Целые подставляются в SQL сами (asyncpg не выводит тип параметра, стоящего в разных местах)."""
    ints = {k: int(v) for k, v in params.items() if isinstance(v, int)}
    sql = re.sub(r"(?<!:):([a-z]+)\b", lambda m: str(ints[m.group(1)]) if m.group(1) in ints else m.group(0), sql)
    return await db.execute(_text(sql), {k: v for k, v in params.items() if k not in ints})


def _migration(name: str):
    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# короткие факты задач (0047); в ветке до них - нет
JOB_FACTS = (_migration("0047_data_version").BACKFILL
             if (Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0047_data_version.py").exists()
             else None)


def _target(i: int) -> str:
    return f"192.0.2.{i + 1}" if i < 250 else f"198.51.100.{i - 249}"


async def _seed(admin, factory, assets: int, limited: str = "small") -> list[int]:
    ids = [(await make_asset(admin, "host", _target(i), f"srv-{i:03d}"))["id"] for i in range(assets)]
    checks = sorted(CHECKS)[:70]
    async with factory() as db:
        # каталог CVE: столько строк, сколько на рабочей панели, описания - для ширины строки
        await _run(db, """
            INSERT INTO vulns (id, state, published, modified, title, description, cvss_score, cvss_version,
                               cvss_vector, cvss_source, severity, cwes, "references", affected, assigner,
                               nvd_status, kev, kev_ransomware, kev_name, epss, exploits, sources)
            SELECT 'CVE-2098-' || lpad(g::text, 6, '0'), CASE WHEN g % 97 = 0 THEN 'REJECTED' ELSE 'PUBLISHED' END,
                   now() - (g % 1500) * interval '1 day' - (g % 24) * interval '1 hour', now(), 'synthetic ' || g,
                   repeat('synthetic description ', 25), (g % 100) / 10.0, '3.1', '', 'nvd',
                   (ARRAY['critical','high','medium','low'])[g % 4 + 1], ARRAY['CWE-79'], ARRAY['https://example.invalid/'],
                   '[]'::jsonb, 'example', 'Analyzed', g % 150 = 0, false, '', (g % 1000) / 1000.0,
                   CASE WHEN g % 40 = 0 THEN '[{"id": "edb-1", "source": "exploitdb"}]'::jsonb ELSE '[]'::jsonb END,
                   ARRAY['cvelist']
            FROM generate_series(1, :n) g
        """, {"n": VULNS})
        for k, aid in enumerate(ids):
            big = k == 0
            npkg, nscan, nhp = (8000, 330, 3200) if big else (600, 25, 900)
            await _run(db, """
                INSERT INTO findings (asset_id, fingerprint, source, rule_id, title, severity, status, location,
                    evidence, description, remediation, cves, "references", first_seen_at, last_seen_at, fixed_at,
                    status_note, status_by, priority, due_at, package, package_version, fix_version, engines,
                    needs_review, exposed, fix_state)
                SELECT :aid, 'p-' || :aid || '-' || g, CASE WHEN g % 10 = 0 THEN 'image' ELSE 'pkg' END,
                    'CVE-2098-' || lpad((g * 37 % :nv + 1)::text, 6, '0'), 'synthetic package vuln ' || g,
                    (ARRAY['critical','high','medium','low'])[g % 4 + 1],
                    CASE WHEN g % 20 = 0 THEN 'fixed' WHEN g % 33 = 0 THEN 'accepted' ELSE 'open' END,
                    CASE WHEN g % 10 = 0 THEN 'image:reg.example.invalid/app' || (g % 6) || chr(58) || '1.' || (g % 3)
                                              || '|deb:lib' || (g % 120)
                         WHEN g % 50 = 1 THEN 'deb:linux-image-6.8.0-' || (g % 3 + 40) || '-generic'
                         WHEN g % 7 = 0 THEN 'pypi:pkg' || (g % 40) || '@1.0.' || (g % 5)
                         ELSE 'deb:pkg' || (g % 400) END,
                    '', repeat('package description ', 10), '',
                    ARRAY['CVE-2098-' || lpad((g * 37 % :nv + 1)::text, 6, '0')],
                    ARRAY[]::varchar[], now() - (g % 90) * interval '1 day', now(),
                    CASE WHEN g % 20 = 0 THEN now() - (g % 40) * interval '1 day' END, '', '',
                    (ARRAY['P1','P2','P3','P3','P4','P4','P4','P4','P4','P4','P4','P2','P3','P4','P4','P4',
                           'P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4',
                           'P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4','P4',
                           'P4','P1'])[g % 50 + 1],
                    CASE WHEN g % 3 <> 0 THEN now() + ((g % 40) - 10) * interval '1 day' END,
                    CASE WHEN g % 50 = 1 THEN 'linux-image-6.8.0-' || (g % 3 + 40) || '-generic'
                         WHEN g % 7 = 0 THEN 'pkg' || (g % 40) ELSE CASE WHEN g % 10 = 0 THEN 'lib' || (g % 120)
                         ELSE 'pkg' || (g % 400) END END,
                    '1.0-' || (g % 9), CASE WHEN g % 3 = 0 THEN '' ELSE '1.1-' || (g % 9) END, ARRAY['osv'],
                    false, g % 31 = 0, CASE WHEN g % 3 = 0 THEN 'affected' ELSE '' END
                FROM generate_series(1, :n) g
            """, {"aid": aid, "n": npkg, "nv": VULNS})
            await _run(db, """
                INSERT INTO findings (asset_id, fingerprint, source, rule_id, title, severity, status, location,
                    evidence, description, remediation, cves, "references", first_seen_at, last_seen_at, fixed_at,
                    status_note, status_by, priority, due_at, package, package_version, fix_version, engines,
                    needs_review, exposed, fix_state)
                SELECT :aid, 's-' || :aid || '-' || g, (ARRAY['service','tls','nuclei','http','hardening'])[g % 5 + 1],
                    (ARRAY['service.redis_noauth','tls.weak_cipher','nuclei.exposed-panel','http.missing_hsts',
                           'hardening.ssh_root'])[g % 5 + 1] || CASE WHEN g % 5 = 2 THEN '-' || (g % 30) ELSE '' END,
                    'synthetic scan finding ' || g,
                    (ARRAY['critical','high','medium','medium','low','low','info','info'])[g % 8 + 1],
                    CASE WHEN g % 25 = 0 THEN 'fixed' ELSE 'open' END, '192.0.2.10:' || (1000 + g % 60) || '/tcp',
                    repeat('evidence ', 200), repeat('description ', 80), repeat('remediation ', 30),
                    CASE WHEN g % 9 = 0 THEN ARRAY['CVE-2098-' || lpad((g * 11 % :nv + 1)::text, 6, '0')]
                         ELSE ARRAY[]::varchar[] END,
                    ARRAY['https://example.invalid/'], now() - (g % 60) * interval '1 day', now(),
                    CASE WHEN g % 25 = 0 THEN now() - (g % 20) * interval '1 day' END, '', '', '',
                    NULL, '', '', '', ARRAY[]::varchar[], false, false, ''
                FROM generate_series(1, :n) g
            """, {"aid": aid, "n": nscan, "nv": VULNS})
            if big:
                # закрытые за год: сводки читают только открытые, история не должна их тормозить
                await _run(db, """
                    INSERT INTO findings (asset_id, fingerprint, source, rule_id, title, severity, status, location,
                        evidence, description, remediation, cves, "references", first_seen_at, last_seen_at, fixed_at,
                        status_note, status_by, priority, due_at, package, package_version, fix_version, engines,
                        needs_review, exposed, fix_state)
                    SELECT :aid, 'h-' || :aid || '-' || g, 'pkg', 'CVE-2098-' || lpad((g * 13 % :nv + 1)::text, 6, '0'),
                        'old package vuln ' || g, 'medium', 'fixed', 'deb:old' || (g % 700), '',
                        repeat('package description ', 10), '',
                        ARRAY['CVE-2098-' || lpad((g * 13 % :nv + 1)::text, 6, '0')], ARRAY[]::varchar[],
                        now() - (40 + g % 330) * interval '1 day', now() - (35 + g % 300) * interval '1 day',
                        now() - (35 + g % 300) * interval '1 day', '', '', 'P3', NULL, 'old' || (g % 700), '1.0', '1.1',
                        ARRAY['osv'], false, false, ''
                    FROM generate_series(1, 40000) g
                """, {"aid": aid, "nv": VULNS})
            snap = (await _run(db, """
                INSERT INTO host_snapshots (asset_id, mode, collected_at, agent_version, hostname, os_id, os_version,
                    package_count, sbom_components, size_bytes, report, summary)
                VALUES (:aid, 'agent', now() - interval '1 hour', '1.0', 'host-' || :aid || '.example.invalid',
                        'ubuntu', '24.04', :nhp, 0, 1000,
                        jsonb_build_object('host', jsonb_build_object('hostname', 'h'), 'filler',
                                           repeat('x', 200000)),
                        '{"os_name": "Ubuntu 24.04", "kernel": "6.8.0-49-generic"}'::jsonb)
                RETURNING id
            """, {"aid": aid, "nhp": nhp})).scalar()
            await _run(db, """
                INSERT INTO host_packages (asset_id, snapshot_id, origin, type, name, version, arch, source,
                                           source_version, purl, location)
                SELECT :aid, :snap, 'os', 'deb', 'pkg' || g, '1.0-' || (g % 9), 'amd64', 'pkg' || (g % 400),
                       '1.0', '', '' FROM generate_series(1, :n) g
            """, {"aid": aid, "snap": snap, "n": nhp})
            # история оценки: 60 результатов за 120 дней, последний - для последнего снимка
            await _run(db, """
                INSERT INTO hardening_results (asset_id, snapshot_id, kind, version, computed_at, collected_at, checks)
                SELECT :aid, CASE WHEN g = 60 THEN :snap END, 'host', :ver, now() - (60 - g) * interval '2 day',
                       now() - (60 - g) * interval '2 day',
                       (SELECT jsonb_agg(jsonb_build_object('id', c, 'status',
                                CASE WHEN (hashtext(c) + g) % 4 = 0 THEN 'fail' ELSE 'pass' END,
                                'evidence', repeat('e', 120)))
                        FROM unnest(CAST(:checks AS text[])) c)
                FROM generate_series(1, 60) g
            """, {"aid": aid, "snap": snap, "ver": VERSION, "checks": checks})
            # задачи: история сканов с результатом
            await _run(db, """
                INSERT INTO jobs (asset_id, kind, profile, status, priority, requested_by, runner, cancel_requested,
                                  skip_window, progress, message, result, error, created_at, finished_at)
                SELECT :aid, (ARRAY['discovery','external','collect'])[g % 3 + 1], 'standard', 'succeeded', 100,
                       'schedule', 'scanner-1', false, false, 100, '',
                       jsonb_build_object('hosts', jsonb_build_array(jsonb_build_object('ip', '192.0.2.10',
                           'open_ports', (SELECT jsonb_agg(jsonb_build_object('port', 1000 + p, 'service', 'http',
                                                 'banner', repeat('b', 80))) FROM generate_series(1, 12) p))),
                           'raw', CASE WHEN g > 390 THEN (SELECT string_agg(md5(i::text || g), '')
                                                          FROM generate_series(1, 2000) i) ELSE '' END),
                       '', now() - (400 - g) * interval '3 hour', now() - (400 - g) * interval '3 hour'
                FROM generate_series(1, 400) g
            """, {"aid": aid})
        # короткие факты последних задач, как после миграции 0047
        if JOB_FACTS is not None:
            await db.execute(text(JOB_FACTS))
        await db.execute(text("UPDATE assets SET last_job_at = now() - interval '2 hour', "
                              "created_at = now() - interval '200 day'"))
        await db.commit()
    # порог показа у одного объекта: small - у маленького (обычный случай), big - у самого большого
    # (худший: условие видимости проверяет KEV по каждой его находке ниже порога)
    async with factory() as db:
        await db.execute(text("UPDATE assets SET show_level = 'medium' WHERE id = :id"),
                         {"id": ids[0] if limited == "big" else ids[-1]})
        await threshold.recompute(db)
        await db.commit()
    return ids


async def _once(admin, url: str, cold: bool = False) -> float:
    if cold:
        datacache.reset()
    t = time.perf_counter()
    r = await admin.get(url)
    assert r.status_code == 200, (url, r.text[:300])
    return (time.perf_counter() - t) * 1000


async def _table(app, admin, label: str, runs: int = 8, top_sql: bool = False, cold: bool = False) -> None:
    """Каждый эндпоинт runs раз подряд: первый запрос, медиана и максимум остальных (после пяти выполнений
    PostgreSQL может перейти на общий план подготовленного запроса), затем все вместе параллельно."""
    print(f"\n== {label}")
    print(f"{'endpoint':64} {'first':>8} {'median':>8} {'max':>8}")
    engine = app.state.engine.sync_engine
    sql: dict[str, list[float]] = {}

    def before(conn, cursor, statement, params, context, executemany):
        context._bench_t = time.perf_counter()

    def after(conn, cursor, statement, params, context, executemany):
        sql.setdefault(statement, []).append((time.perf_counter() - context._bench_t) * 1000)

    for url in URLS:
        times = [await _once(admin, url, cold) for _ in range(runs - 1)]
        sql.clear()
        event.listen(engine, "before_cursor_execute", before)
        event.listen(engine, "after_cursor_execute", after)
        try:
            times.append(await _once(admin, url, cold))
        finally:
            event.remove(engine, "before_cursor_execute", before)
            event.remove(engine, "after_cursor_execute", after)
        rest = times[1:]
        print(f"{url:64} {times[0]:8.1f} {statistics.median(rest):8.1f} {max(rest):8.1f}")
        if top_sql:
            for stmt, ts in sorted(sql.items(), key=lambda kv: -sum(kv[1]))[:5]:
                print(f"    {sum(ts):7.1f} ms x{len(ts):<3} {' '.join(stmt.split())[:200]}")
    for _ in range(3):
        if cold:
            datacache.reset()
        t = time.perf_counter()
        res = await asyncio.gather(*(admin.get(u) for u in URLS))
        assert all(r.status_code == 200 for r in res)
        print(f"all {len(URLS)} in parallel: {(time.perf_counter() - t) * 1000:.1f} ms")


async def _database(app, factory, setting: str) -> None:
    async with factory() as db:
        await db.execute(text(f"ALTER DATABASE kaskan_test SET {setting}"))
        await db.commit()
    await app.state.engine.dispose()


@pytest.mark.parametrize(("assets", "limited"), [(7, "small"), (7, "big"), (100, "small")],
                         ids=["7-small", "7-big", "100-small"])
async def test_bench_overview(app, admin, factory, assets, limited):
    t0 = time.perf_counter()
    await _seed(admin, factory, assets, limited)
    # как на рабочей базе после автоочистки: карта видимости есть, счет по индексу без чтения строк
    async with app.state.engine.connect() as conn:
        conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
        await conn.exec_driver_sql("VACUUM ANALYZE")
    print(f"\nseed: {assets} assets, threshold on {limited}, {VULNS} vulns, {time.perf_counter() - t0:.1f}s")
    # зависший запрос не должен держать прогон: потолок на время запроса для новых соединений
    await _database(app, factory, "statement_timeout = '60s'")
    await _table(app, admin, "cold: кэш сводок сбрасывается перед каждым запросом", top_sql=True, cold=True)
    await _table(app, admin, "warm: повторный обзор (кэш сводок)")

    prof = cProfile.Profile()
    datacache.reset()
    prof.enable()
    await admin.get(URLS[0])
    prof.disable()
    out = io.StringIO()
    pstats.Stats(prof, stream=out).sort_stats("tottime").print_stats(25)
    print(out.getvalue())
