"""Роли PostgreSQL сервисов (app/dbroles.py): список прав покрывает каждую таблицу, права в базе
совпадают со списком, чужие таблицы закрыты, а каждый сервис проходит свой рабочий цикл под
своей ролью - часть существующих тестов feeds и matcher прогоняется здесь второй раз, только
сам сервис работает ролью.

Пароли ролей синтетические и живут до конца прогона, адреса документационные.
"""

import datetime as dt
import importlib
import inspect
import json
import logging
import secrets
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import delete, func, make_url, select, text
from sqlalchemy.exc import DBAPIError

from app import datacache, dbroles, panel_errors
from app.collector.service import SSH_KEY_SETTING
from app.config import get_settings
from app.db import OWNER_ROLE, Base, create_engine_and_factory
from app.feeds import runner, sources
from app.match import ci, service, services
from app.models import (
    Alert,
    AppSetting,
    DomainStatus,
    EolProduct,
    FeedState,
    Finding,
    NotifyChannel,
    NotifyDelivery,
    SurfaceName,
    WatchTerm,
)
from app.notify import watch
from app.sessions import utcnow
from tests import test_feeds, test_match, test_service_match
from tests.conftest import SUPER_DB_URL, TEST_DB_URL, make_asset
from tests.test_alerts import TOKEN, FakeTelegram, _channel
from tests.test_hot import EXPLOIT, _vuln

PASSWORDS = {s: secrets.token_hex(20) for s in dbroles.SERVICES}
PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")


def role_url(service_name: str) -> str:
    url = make_url(TEST_DB_URL).set(username=dbroles.ROLES[service_name], password=PASSWORDS[service_name])
    return url.render_as_string(hide_password=False)


@pytest.fixture(scope="module")
async def roles(app):
    """Роли с паролями и фабрики сессий под ними. В конце роли снова без входа, как у бэкенда
    тестов без паролей."""
    async with app.state.engine.begin() as conn:
        await dbroles.ensure(conn, PASSWORDS)
    made = {s: create_engine_and_factory(role_url(s), s) for s in dbroles.SERVICES}
    yield {s: f for s, (_, f) in made.items()}
    for engine, _ in made.values():
        await engine.dispose()
    await dbroles.apply(app.state.engine, get_settings())


@pytest.fixture(scope="module")
async def superuser():
    """Учетка суперпользователя тестовой базы: видит состояние чужих сессий и хэши паролей."""
    engine, factory = create_engine_and_factory(SUPER_DB_URL)
    yield factory
    await engine.dispose()


async def denied(factory, sql: str, params: dict | None = None) -> str:
    async with factory() as db:
        with pytest.raises(DBAPIError) as err:
            await db.execute(text(sql), params or {})
        await db.rollback()
    msg = str(err.value.orig)
    assert "permission denied" in msg or "row-level security" in msg, msg
    return msg


# ---------------------------------------------------------------- список прав

def test_every_model_table_has_a_decision():
    """Новая таблица без решения в dbroles.TABLES - тест падает: права не выдаются по умолчанию."""
    model = set(Base.metadata.tables)
    assert set(dbroles.TABLES) == model, (sorted(model - set(dbroles.TABLES)), sorted(set(dbroles.TABLES) - model))
    for table, by_service in dbroles.TABLES.items():
        for svc, privs in by_service.items():
            assert svc in dbroles.SERVICES, (table, svc)
            assert privs and len(set(privs)) == len(privs), (table, svc)
            for p in privs:
                assert p.split(" (")[0] in ("SELECT", "INSERT", "UPDATE", "DELETE"), (table, svc, p)
                if " (" in p:  # колонки - только существующие
                    cols = {c.strip() for c in p.split(" (", 1)[1].rstrip(")").split(",")}
                    assert cols <= set(Base.metadata.tables[table].c.keys()), (table, cols)
    # у общей таблицы с фильтром строк фильтр есть у каждой роли с правами, и наоборот
    for table, filters in dbroles.ROW_FILTERS.items():
        assert set(filters) == set(dbroles.TABLES[table]), table


async def test_database_tables_have_a_decision(app):
    """То же по базе после миграций: таблица, созданная миграцией мимо модели, тоже не пройдет."""
    async with app.state.session_factory() as db:
        tables = set((await db.scalars(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))).all())
    assert tables == set(dbroles.TABLES) | set(dbroles.EXTRA_TABLES)


async def test_grants_in_database_match_the_list(app, roles):
    async with app.state.session_factory() as db:
        for table, by_service in dbroles.TABLES.items():
            for svc, role in dbroles.ROLES.items():
                want = {p for p in by_service.get(svc, ()) if " (" not in p}
                for priv in PRIVS:
                    has = await db.scalar(text("SELECT has_table_privilege(:r, :t, :p)"),
                                          {"r": role, "t": f"public.{table}", "p": priv})
                    assert has == (priv in want), (role, table, priv)
        # колонки снимков: feeds видит выпуск ОС, но не отчет и не SBOM
        for col in ("id", "asset_id", "mode", "os_id", "os_version"):
            assert await db.scalar(text("SELECT has_column_privilege('kaskan_feeds', 'public.host_snapshots', :c, "
                                        "'SELECT')"), {"c": col})
        for col in ("report", "sbom"):
            assert not await db.scalar(text("SELECT has_column_privilege('kaskan_feeds', 'public.host_snapshots', "
                                            ":c, 'SELECT')"), {"c": col})
        # последовательности - только тем, кто вставляет строки
        seqs = (await db.execute(text(
            "SELECT s.relname, t.relname FROM pg_depend d JOIN pg_class s ON s.oid = d.objid AND s.relkind = 'S' "
            "JOIN pg_class t ON t.oid = d.refobjid WHERE d.classid = 'pg_class'::regclass "
            "AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')"))).all()
        assert seqs
        for seq, table in seqs:
            for svc, role in dbroles.ROLES.items():
                has = await db.scalar(text("SELECT has_sequence_privilege(:r, :s, 'USAGE')"), {"r": role, "s": seq})
                assert has == ("INSERT" in dbroles.TABLES[table].get(svc, ())), (role, seq)
        for role in dbroles.ROLES.values():
            r = (await db.execute(text(
                "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolinherit, rolcanlogin, rolconnlimit "
                "FROM pg_roles WHERE rolname = :r"), {"r": role})).one()
            assert tuple(r) == (False, False, False, False, False, True, dbroles.CONNECTION_LIMIT), role
            assert not await db.scalar(text("SELECT has_schema_privilege(:r, 'public', 'CREATE')"), {"r": role})


async def _authid() -> list:
    # хэши паролей видит только суперпользователь (pg_authid), бэкенд тестов - роль kaskan_app
    engine, factory = create_engine_and_factory(SUPER_DB_URL)
    try:
        async with factory() as db:
            return (await db.execute(text(
                "SELECT rolname, rolpassword FROM pg_authid WHERE rolname = ANY(:r) ORDER BY rolname"),
                {"r": list(dbroles.ROLES.values())})).all()
    finally:
        await engine.dispose()


async def test_ensure_is_idempotent(app, roles):
    """Повтор с теми же паролями не пересоздает политики строк. Суперпользователь к тому же не переписывает хэш
    пароля; роль kaskan_app хэша не видит и ставит тот же пароль заново (новая соль)."""
    pol = text("SELECT tablename, policyname FROM pg_policies WHERE policyname LIKE 'kaskan_services%' ORDER BY 1")
    async with app.state.session_factory() as db:
        before = ((await _authid()), (await db.execute(pol)).all())
    for _ in range(2):
        async with app.state.engine.begin() as conn:
            await dbroles.ensure(conn, PASSWORDS)
    async with app.state.session_factory() as db:
        after = ((await _authid()), (await db.execute(pol)).all())
    assert before[1] == after[1] and len(before[1]) == len(dbroles.ROW_FILTERS)
    # открытый пароль в базе не хранится, хэш - от того же пароля
    for name, pw in after[0]:
        svc = name.split("_", 1)[1]
        assert pw.startswith("SCRAM-SHA-256$") and PASSWORDS[svc] not in pw
        assert dbroles.scram_matches(pw, PASSWORDS[svc]), name
    # под суперпользователем хэш не переписывается
    engine, _ = create_engine_and_factory(SUPER_DB_URL)
    try:
        for _ in range(2):
            async with engine.begin() as conn:
                await dbroles.ensure(conn, PASSWORDS)
        once = await _authid()
        async with engine.begin() as conn:
            await dbroles.ensure(conn, PASSWORDS)
        assert await _authid() == once
    finally:
        await engine.dispose()


# ---------------------------------------------------------------- чего роли не могут

async def _ssh_key_row(factory) -> None:
    async with factory() as db:
        db.add(AppSetting(key=SSH_KEY_SETTING, value="sealed-synthetic-key"))
        await db.commit()


async def test_feeds_cannot_read_accounts_sessions_or_channels(app, factory, roles):
    feeds = roles["feeds"]
    for table in ("users", "sessions", "notify_channels", "api_tokens", "host_connections", "cluster_access",
                  "audit_log", "findings", "alerts", "jobs", "assets"):
        await denied(feeds, f"SELECT count(*) FROM {table}")  # noqa: S608 - имя таблицы из списка выше
    # из снимка сервера - только выпуск ОС
    await denied(feeds, "SELECT report FROM host_snapshots")
    async with feeds() as db:
        await db.execute(text("SELECT id, asset_id, mode, os_id, os_version FROM host_snapshots"))
    # SSH-ключ панели в app_settings feeds не видит и чужие ключи не пишет
    await _ssh_key_row(factory)
    async with feeds() as db:
        assert await db.scalar(select(func.count()).select_from(AppSetting)) == 0
    await denied(feeds, "INSERT INTO app_settings (key, value) VALUES ('scanner_seen_at', 'x')")
    await denied(feeds, "DELETE FROM vulns")
    await denied(feeds, "CREATE TABLE evil (id int)")


async def test_matcher_cannot_read_users(app, factory, roles):
    matcher = roles["matcher"]
    for table in ("users", "sessions", "api_tokens", "notify_channels", "notify_deliveries",
                  "cluster_access", "audit_log", "scope_rules"):
        await denied(matcher, f"SELECT count(*) FROM {table}")  # noqa: S608 - имя таблицы из списка выше
    # host_connections: только адрес агента для связи сайт-сервер, без хэшей токенов и доступа SSH
    for column in ("enroll_token_hash", "agent_token_hash", "ssh_user", "ssh_from", "host_keys", "hostname"):
        await denied(matcher, f"SELECT {column} FROM host_connections")  # noqa: S608 - имя колонки из списка выше
    await denied(matcher, "UPDATE host_connections SET status = 'active'")
    await _ssh_key_row(factory)
    async with matcher() as db:
        assert (await db.get(AppSetting, SSH_KEY_SETTING)) is None
    await denied(matcher, "INSERT INTO app_settings (key, value) VALUES ('osv_generation', 'x')")
    await denied(matcher, "INSERT INTO vulns (id) VALUES ('CVE-2099-0001')")
    await denied(matcher, "DELETE FROM findings")


async def test_matcher_takes_service_match_jobs_only(app, roles):
    """Сопоставление служб внешнего скана (app/match/services.py): matcher берет задачу FOR UPDATE и пишет ее
    svc_match и result, но остальное в задаче (статус, цели, кто запросил) не меняет. Без UPDATE хотя бы на
    столбец PostgreSQL отказывает уже в SELECT ... FOR UPDATE - так matcher на стенде вставал целиком."""
    matcher = roles["matcher"]
    async with matcher() as db:
        await db.execute(text("SELECT id FROM jobs WHERE svc_match = 'queued' ORDER BY id LIMIT 1 "
                              "FOR UPDATE SKIP LOCKED"))
        await db.execute(text("UPDATE jobs SET svc_match = 'done', result = result WHERE false"))
        # ретро-сопоставление и повтор зависших (0061): поиск последнего скана объекта, метка, кэш, попытки
        await db.execute(text(
            "SELECT j.id FROM jobs j WHERE j.svc_match IN ('done', 'failed') AND j.svc_inputs <> 'x' "
            "AND NOT EXISTS (SELECT 1 FROM jobs n WHERE n.asset_id = j.asset_id AND n.id > j.id "
            "AND (n.svc_match <> '' OR n.status IN ('queued', 'running'))) "
            "ORDER BY j.id LIMIT 1 FOR UPDATE OF j SKIP LOCKED"))
        await db.execute(text("SELECT id FROM jobs WHERE svc_match = 'running' FOR UPDATE SKIP LOCKED"))
        await db.execute(text("UPDATE jobs SET svc_inputs = '', svc_cache = NULL, svc_at = now(), "
                              "svc_attempts = 0 WHERE false"))
    await denied(matcher, "UPDATE jobs SET status = 'done' WHERE false")
    await denied(matcher, "UPDATE jobs SET targets = targets WHERE false")
    await denied(matcher, "DELETE FROM jobs")
    # метку свежих CVE пишет feeds, matcher читает
    async with roles["feeds"]() as db:
        await sources.store.bump_generation(db, sources.store.CVE_GENERATION)
        await db.commit()
    async with matcher() as db:
        assert (await db.get(AppSetting, sources.store.CVE_GENERATION)) is not None
    await denied(matcher, "UPDATE app_settings SET value = 'x' WHERE key = 'cve_generation'")


async def test_notifier_cannot_write_findings(app, admin, factory, roles):
    notifier = roles["notifier"]
    a = await make_asset(admin, "host", "192.0.2.61", "srv-61")
    await denied(notifier, "INSERT INTO findings (asset_id, fingerprint, source, rule_id, title, severity, status, "
                           "location) VALUES (:a, 'f', 'pkg', 'CVE-2099-0001', 't', 'low', 'open', 'x')",
                 {"a": a["id"]})
    await denied(notifier, "UPDATE findings SET status = 'fixed'")
    await denied(notifier, "DELETE FROM findings")
    for table in ("users", "sessions", "api_tokens", "host_connections", "cluster_access", "host_snapshots",
                  "host_packages", "image_sboms", "ci_checks"):
        await denied(notifier, f"SELECT count(*) FROM {table}")  # noqa: S608 - имя таблицы из списка выше
    await _ssh_key_row(factory)
    async with notifier() as db:
        assert (await db.get(AppSetting, SSH_KEY_SETTING)) is None
    await denied(notifier, "INSERT INTO app_settings (key, value) VALUES ('collector_ssh_key', 'x')")


async def test_matcher_write_bumps_data_version(app, admin, factory, roles):
    """Находки от matcher сбрасывают кэш сводок: счетчик поднимает триггер (SECURITY DEFINER, 0047),
    а сама роль счетчик не видит и не пишет."""
    a = await make_asset(admin, "host", "192.0.2.64", "srv-64")
    async with factory() as db:
        before = await datacache.version(db)
    async with roles["matcher"]() as db:
        db.add(Finding(asset_id=a["id"], fingerprint="dv-1", source="pkg", rule_id="CVE-2099-0064", title="t",
                       severity="high", priority="P2", location="deb:openssl", package="openssl"))
        await db.commit()
    async with factory() as db:
        assert await datacache.version(db) == before + 1
    await denied(roles["matcher"], "SELECT version FROM data_versions")
    await denied(roles["matcher"], "UPDATE data_versions SET version = 0")


async def test_panel_errors_only_own_rows(app, factory, roles):
    """Журнал ошибок: сервис пишет и видит только свои строки (маршруты API, учетки - нет)."""
    assert await panel_errors.record(factory, source="api", action="GET /api/x", message="boom", username="admin")
    for svc in dbroles.SERVICES:
        panel_errors.reset()
        assert await panel_errors.record(roles[svc], source=svc, action="loop", message=f"{svc} failed")
        # повтор той же ошибки - счетчик у своей строки
        panel_errors.reset()
        assert await panel_errors.record(roles[svc], source=svc, action="loop", message=f"{svc} failed")
        async with roles[svc]() as db:
            assert set((await db.scalars(text("SELECT source FROM panel_errors"))).all()) == {svc}
        # чужим источником не подписаться
        panel_errors.reset()
        other = next(s for s in dbroles.SERVICES if s != svc)
        assert await panel_errors.record(roles[svc], source=other, action="x", message="forged") is None
    async with factory() as db:
        rows = {r[0]: r[1] for r in (await db.execute(text("SELECT source, count FROM panel_errors"))).all()}
    assert rows == {"api": 1, "feeds": 2, "matcher": 2, "notifier": 2}


async def test_role_without_password_cannot_log_in(app, roles):
    async with app.state.engine.begin() as conn:
        await dbroles.ensure(conn, {**PASSWORDS, "feeds": ""})
    engine, factory = create_engine_and_factory(role_url("feeds"), "feeds")
    try:
        # роль без пароля (PASSWORD NULL, NOLOGIN): вход не проходит ни с каким паролем
        with pytest.raises(Exception, match="password authentication failed|not permitted to log in"):  # noqa: B017
            async with factory() as db:
                await db.execute(text("SELECT 1"))
    finally:
        await engine.dispose()
        async with app.state.engine.begin() as conn:
            await dbroles.ensure(conn, PASSWORDS)


# ---------------------------------------------------------------- пароли и совместимость

def test_validate_passwords():
    ok = {s: secrets.token_hex(16) for s in dbroles.SERVICES}
    dbroles.validate(ok, "owner-password-0123456789")
    dbroles.validate({}, "x")  # не заданы - режим как раньше
    for bad in ("short", "has space in it 0123", "with@at-sign-0123456", "percent%20-0123456789", "q'uote-0123456789"):
        with pytest.raises(ValueError, match="KASKAN_DB_PASSWORD_FEEDS"):
            dbroles.validate({"feeds": bad}, "owner")
    with pytest.raises(ValueError, match="differ from KASKAN_DB_PASSWORD"):
        dbroles.validate({"matcher": "same-as-owner-0123456"}, "same-as-owner-0123456")
    with pytest.raises(ValueError, match="KASKAN_DB_PASSWORD_NOTIFIER must differ from KASKAN_DB_PASSWORD_FEEDS"):
        dbroles.validate({"feeds": "shared-password-012345", "notifier": "shared-password-012345"}, "owner")


def test_scram_verifier():
    v = dbroles.scram_verifier("synthetic-password-0001")
    assert v.startswith("SCRAM-SHA-256$4096:") and "synthetic" not in v
    assert dbroles.scram_matches(v, "synthetic-password-0001")
    assert not dbroles.scram_matches(v, "synthetic-password-0002")
    assert not dbroles.scram_matches(None, "x") and not dbroles.scram_matches("md5abc", "x")


def test_empty_user_falls_back_to_owner(caplog, monkeypatch):
    """compose без пароля роли оставляет пользователя пустым: сервис ходит учеткой kaskan, как раньше,
    и громко предупреждает."""
    # fileConfig из alembic.ini в тестах выключает уже созданные логгеры
    monkeypatch.setattr(logging.getLogger("kaskan.db"), "disabled", False)
    with caplog.at_level(logging.WARNING, logger="kaskan.db"):
        engine, _ = create_engine_and_factory("postgresql+asyncpg://:owner-pw@db.example.invalid:5432/kaskan",
                                              "matcher")
    assert engine.url.username == OWNER_ROLE and engine.url.password == "owner-pw"
    assert "KASKAN_DB_PASSWORD_MATCHER" in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="kaskan.db"):
        engine, _ = create_engine_and_factory("postgresql+asyncpg://kaskan_matcher:pw@db.example.invalid/kaskan",
                                              "matcher")
    assert engine.url.username == "kaskan_matcher" and not caplog.text


async def test_status_shows_roles(app, admin, roles):
    settings = SimpleNamespace(db_url=TEST_DB_URL, **{f"db_password_{s}": PASSWORDS[s] for s in dbroles.SERVICES})
    try:
        st = await dbroles.apply(app.state.engine, settings)
        assert st.applied and st.configured == dbroles.SERVICES and not st.missing
        async with roles["feeds"]() as db:  # соединение остается в пуле и видно в pg_stat_activity
            await db.execute(text("SELECT 1"))
        got = (await admin.get("/api/system/status")).json()["db_roles"]
        by = {s["service"]: s for s in got["services"]}
        assert got["applied"] and not got["error"] and all(s["configured"] for s in by.values())
        assert by["feeds"]["connected_as"] == ["kaskan_feeds"] and by["feeds"]["env"] == "KASKAN_DB_PASSWORD_FEEDS"
        # бэкенд - ролью kaskan_app, не суперпользователем
        assert got["backend"] == {"role": "kaskan_app", "env": "KASKAN_DB_PASSWORD_APP", "connected_as": "kaskan_app",
                                  "superuser": False}
    finally:
        # бэкенд тестов - без паролей: роли без входа, «Система» предупреждает
        st = await dbroles.apply(app.state.engine, get_settings())
        async with app.state.engine.begin() as conn:
            await dbroles.ensure(conn, PASSWORDS)
    assert st.missing == dbroles.SERVICES
    got = (await admin.get("/api/system/status")).json()["db_roles"]
    assert not any(s["configured"] for s in got["services"])


# ---------------------------------------------------------------- рабочие циклы под ролями

def _call(fn, **available):
    return fn(**{name: available[name] for name in inspect.signature(fn).parameters})


FEEDS_TESTS = [
    "test_cvelist_baseline_then_delta_and_nvd_priority",
    "test_kev_epss_exploits",
    "test_osv_full_then_incremental",
    "test_osv_keeps_only_needed_releases_and_loads_new_one",
    "test_osv_incremental_respects_needed_releases",
    "test_runner_isolates_failures",
    "test_vulns_writers_take_turns",
    "test_epss_rewrites_only_noticeable_changes",
    "test_upserts_skip_unchanged_rows",
    "test_feed_loop_wakes_osv_before_its_turn",
    "test_recent_cve_changes_bump_cve_generation",
    # чистка OSV ролью feeds: удаленный из бакета бюллетень уходит, сбой бюллетеня не двигает курсор
    "test_osv_incremental_drops_removed_advisory",
    "test_osv_incremental_keeps_cursor_on_advisory_error",
]


@pytest.mark.parametrize("name", FEEDS_TESTS)
async def test_feeds_tests_under_feeds_role(name, app, factory, roles, tmp_path, monkeypatch):
    """Тесты источников, где вся работа с базой - работа самого feeds: под ролью kaskan_feeds.
    Подготовка серверов (add_server) - учеткой бэкенда, как в жизни снимки пишет бэкенд."""
    real_add_server = test_feeds.add_server
    monkeypatch.setattr(test_feeds, "add_server", lambda _f, *a, **k: real_add_server(factory, *a, **k))
    as_feeds = SimpleNamespace(state=SimpleNamespace(session_factory=roles["feeds"]))
    await _call(getattr(test_feeds, name), app=as_feeds, factory=roles["feeds"], tmp_path=tmp_path,
                monkeypatch=monkeypatch)


async def test_feeds_service_cycle(app, roles, tmp_path, monkeypatch):
    """Что runner делает при старте и на каждом прогоне, плюс версии баз Grype и Trivy."""
    feeds = roles["feeds"]
    await runner.ensure_rows(feeds)
    async with feeds() as db:
        await db.execute(text("UPDATE feed_state SET status='idle' WHERE status='running'"))
        await db.commit()
    for engine in ("trivy", "grype"):
        await sources._publish_version(SimpleNamespace(factory=feeds), engine, "20991231000000")
    async with feeds() as db:
        keys = set((await db.scalars(select(AppSetting.key))).all())
        assert {"vulndb_trivy", "vulndb_grype"} <= keys
        assert await db.scalar(select(func.count()).select_from(FeedState)) == len(sources.FEEDS)


MATCH_TESTS = [
    "test_matcher_end_to_end",
    "test_failed_engine_does_not_close",
    "test_osv_release_still_loading_is_reported",
    "test_engines_run_without_open_transaction",
    "test_ci_engines_run_without_open_transaction",
    "test_new_snapshot_during_match_is_not_overwritten",
    "test_match_written_meanwhile_is_not_overwritten",
]


@pytest.mark.parametrize("name", MATCH_TESTS)
async def test_match_tests_under_matcher_role(name, app, admin, factory, roles, superuser, monkeypatch):
    """Тесты matcher как есть: подготовка и проверки - учеткой бэкенда, а проход сопоставления
    (service.tick, ci.tick) - ролью kaskan_matcher."""
    matcher = roles["matcher"]
    calls = []
    for mod in (service, ci):
        real = mod.tick
        monkeypatch.setattr(mod, "tick", lambda _f, _real=real: calls.append(_f) or _real(matcher))
    # чужие сессии (роль kaskan_matcher) в pg_stat_activity без состояния и транзакции видит только
    # суперпользователь: роль бэкенда kaskan_app прочитала бы NULL, и проверка «нет открытой транзакции» прошла бы
    # впустую
    real_state = test_match._db_state
    monkeypatch.setattr(test_match, "_db_state", lambda _f, asset_id=None: real_state(superuser, asset_id))
    await _call(getattr(test_match, name), app=app, admin=admin, factory=factory, monkeypatch=monkeypatch)
    assert calls, "the test never ran the matcher"


async def test_ci_stale_checks_under_matcher_role(app, factory, roles, monkeypatch):
    """Зависшие проверки CI matcher завершает своей ролью: started_at и состояние проверки (ci_checks)."""
    from tests import test_ci_gate

    calls = []
    real = ci.tick
    monkeypatch.setattr(ci, "tick", lambda _f: calls.append(_f) or real(roles["matcher"]))
    await test_ci_gate.test_stuck_running_check_fails(app, factory, monkeypatch)
    assert calls, "the test never ran the matcher"


# сквозные тесты Windows: MSRC читает курсор фида (feed_state) - под владельцем нехватка прав не видна
# (рабочая панель, 15.12: «permission denied for table feed_state» у продуктов Microsoft)
WINDOWS_MATCH_TESTS = [
    ("tests.test_windows", "test_windows_matcher_end_to_end"),
    ("tests.test_windows_legacy", "test_legacy_matcher_end_to_end"),
    ("tests.test_windows_msproducts", "test_msproducts_end_to_end"),
    # сторонняя сборка пакета ОС: записи CNA апстрима (vulns.affected) читает matcher
    ("tests.test_thirdparty_build", "test_nginx_org_build"),
]


@pytest.mark.parametrize(("module", "name"), WINDOWS_MATCH_TESTS)
async def test_windows_match_tests_under_matcher_role(module, name, app, admin, factory, roles, monkeypatch):
    matcher = roles["matcher"]
    calls = []
    real = service.tick
    monkeypatch.setattr(service, "tick", lambda _f, _real=real: calls.append(_f) or _real(matcher))
    await _call(getattr(importlib.import_module(module), name), app=app, admin=admin, factory=factory,
                monkeypatch=monkeypatch)
    assert calls, "the test never ran the matcher"


def test_engine_error_hides_sql():
    """Сбой движка на карточке - без запроса SQL и параметров (рабочая панель, 15.12)."""
    raw = ("(sqlalchemy.dialects.postgresql.asyncpg.ProgrammingError) permission denied for table feed_state\n"
           "[SQL: SELECT feed_state.cursor FROM feed_state WHERE feed_state.name = $1::VARCHAR]\n"
           "[parameters: ('msrc',)]\n(Background on this error at: https://sqlalche.me/e/21/f405)")
    assert service.engine_error(RuntimeError(raw)) == "permission denied for table feed_state"
    assert service.engine_error(RuntimeError("")) == "RuntimeError"
    assert service.engine_error(RuntimeError("grype: db not found")) == "grype: db not found"


SERVICE_MATCH_TESTS = [
    "test_service_cves_end_to_end",
    "test_retro_match_after_kev_and_cna_without_new_scan",
    "test_retro_skips_asset_with_scan_in_queue",
    "test_stuck_service_match_is_retried_then_failed",
]


# версия скрытой службы от агента сервера (site_links: host_connections.remote_ip, снимки, задачи) -
# под владельцем нехватка прав не видна (15.12: matcher services tick failed на всех панелях)
SVC_AGENT_TESTS = [
    "test_hidden_version_from_agent_closes_old_findings",
    "test_distro_package_defers_to_os_package_findings",
    "test_hidden_without_agent_is_not_confirmed_p1",
    "test_ambiguous_agent_keeps_mark",
]


async def test_site_links_under_matcher_role(app, admin, factory, roles):
    """Связь сайт-сервер под matcher (адрес агента из host_connections, снимки, задачи) - как под владельцем."""
    from app import site_links
    from tests import test_site_links

    await test_site_links._setup(admin, factory)
    async with factory() as db:
        want = await site_links.load(db)
    async with roles["matcher"]() as db:
        got = await site_links.load(db)
    assert got.names and got.__dict__ == want.__dict__


@pytest.mark.parametrize("name", SVC_AGENT_TESTS)
async def test_svc_agent_tests_under_matcher_role(name, app, admin, factory, roles, monkeypatch):
    matcher = roles["matcher"]
    calls = []
    real = services.tick
    monkeypatch.setattr(services, "tick", lambda _f, state=None: calls.append(_f) or real(matcher, state))
    module = importlib.import_module("tests.test_svc_agent_version")
    await _call(getattr(module, name), app=app, admin=admin, factory=factory, monkeypatch=monkeypatch)
    assert calls, "the test never ran the matcher"


@pytest.mark.parametrize("name", SERVICE_MATCH_TESTS)
async def test_service_match_tests_under_matcher_role(name, app, admin, factory, roles, monkeypatch):
    """Сопоставление служб внешнего скана (services.tick: повтор зависших, очередь, ретро-сопоставление)
    ролью kaskan_matcher. Тесты под владельцем нехватку прав не ловят: matcher на стенде так вставал."""
    matcher = roles["matcher"]
    calls = []
    real = services.tick
    monkeypatch.setattr(services, "tick", lambda _f, state=None: calls.append(_f) or real(matcher, state))
    await _call(getattr(test_service_match, name), app=app, admin=admin, factory=factory, monkeypatch=monkeypatch)
    assert calls, "the test never ran the matcher"


# ревью сопоставления 15.12: отпечатки сверх предела (over_limit), задача failed при сбое взятия, свежесть
# и режим снимка агента (host_snapshots.collected_at, mode) - записи и чтения matcher
REVIEW_SVC_TESTS = [
    "test_service_cap_keeps_dropped_findings_open",
    "test_failed_take_marks_job_failed_and_queue_moves",
    "test_stale_or_k8s_agent_snapshot_is_not_used",
]


@pytest.mark.parametrize("name", REVIEW_SVC_TESTS)
async def test_review_svc_tests_under_matcher_role(name, app, admin, factory, roles, monkeypatch):
    matcher = roles["matcher"]
    calls = []
    real = services.tick
    monkeypatch.setattr(services, "tick", lambda _f, state=None: calls.append(_f) or real(matcher, state))
    module = importlib.import_module("tests.test_match_review")
    await _call(getattr(module, name), app=app, admin=admin, factory=factory, monkeypatch=monkeypatch)
    assert calls, "the test never ran the matcher"


async def test_notifier_service_cycle(app, admin, factory, roles):
    """Проход notifier целиком (app.notify.__main__.tick) ролью kaskan_notifier: доставка в канал,
    радар, горячее, чистка старого и поверхность атаки сайта."""
    notify_main = importlib.import_module("app.notify.__main__")
    host = await make_asset(admin, "host", "192.0.2.71", "srv-71")
    site = await make_asset(admin, "site", "https://shop.example.com", "shop")
    now = utcnow()
    async with factory() as db:
        await db.execute(delete(WatchTerm))
        db.add(WatchTerm(term="acme"))
        db.add(_vuln("CVE-2099-0711", exploits=EXPLOIT, kev_days=1, title="acme RCE", now=now))
        db.add(Finding(asset_id=host["id"], fingerprint="dbroles-1", source="pkg", rule_id="CVE-2099-0711",
                       title="t", severity="critical", cves=["CVE-2099-0711"], location="deb:acme|1"))
        db.add(AppSetting(key=watch.RADAR_KEY, value=(now - dt.timedelta(days=2)).isoformat()))
        db.add(AppSetting(key=watch.HOT_KEY, value="[]"))
        ready = Alert(kind="finding_new", severity="critical", asset_id=host["id"], text_ru="ru", text_en="en",
                      created_at=now - dt.timedelta(minutes=10))
        old = Alert(kind="port_closed", severity="info", text_ru="old", text_en="old",
                    created_at=now - dt.timedelta(days=200))
        db.add_all([ready, old])
        ch = _channel(id=None, name="dbroles", mode="instant", min_severity="medium")
        db.add(ch)
        await db.commit()
        ready_id, old_id, ch_id = ready.id, old.id, ch.id

    tg = FakeTelegram()

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "crt.sh":
            return httpx.Response(200, json=[{"name_value": "shop.example.com"}])
        if "rdap" in req.url.host:
            return httpx.Response(200, json={"events": [{"eventAction": "expiration",
                                                         "eventDate": (now + dt.timedelta(days=5)).isoformat()}]})
        assert req.url.path.startswith(f"/bot{TOKEN}/")
        return tg.handler(req)

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            # отметка времени в прошлом: радар и горячее идут в этом же проходе
            state = {"radar": -1e9}
            await notify_main.tick(roles["notifier"], http, "https://kaskan.example.invalid", state)
            # поверхность атаки - своей задачей notifier (surface_loop), той же ролью
            assert await watch.surface(roles["notifier"], http) >= 1
        assert tg.sent, "the channel got nothing"
        async with factory() as db:
            ch = await db.get(NotifyChannel, ch_id)
            assert ch.last_alert_id >= ready_id and ch.fail_count == 0
            assert await db.scalar(select(func.count()).select_from(NotifyDelivery)
                                   .where(NotifyDelivery.channel_id == ch_id, NotifyDelivery.status == "ok"))
            kinds = set((await db.scalars(select(Alert.kind).where(Alert.id > ready_id))).all())
            assert {"cve_radar", "hot_cve", "domain_expiring"} <= kinds, kinds
            # старые события чистит retention бэкенда по сроку из настроек, а не notifier
            assert await db.get(Alert, old_id) is not None
            assert await db.get(DomainStatus, "example.com") is not None
            assert await db.scalar(select(func.count()).select_from(SurfaceName)
                                   .where(SurfaceName.asset_id == site["id"])) == 1
            keys = set((await db.scalars(select(AppSetting.key))).all())
            assert {watch.RADAR_KEY, watch.HOT_KEY, f"{watch.SURFACE_KEY}{site['id']}"} <= keys
    finally:
        async with factory() as db:
            await db.execute(delete(NotifyChannel).where(NotifyChannel.id == ch_id))
            await db.execute(delete(Alert).where(Alert.id == old_id))
            await db.execute(delete(DomainStatus))
            await db.execute(delete(WatchTerm))
            await db.commit()


async def test_matcher_reads_osv_generation(app, factory, roles):
    """Метку базы OSV и состояние загрузки выпусков matcher читает, писать их может только feeds."""
    async with roles["feeds"]() as db:
        await sources.store.bump_generation(db, sources.store.OSV_GENERATION)
        await db.commit()
    async with roles["matcher"]() as db:
        assert await service.generation(db)
        assert await sources.osv_scope.pending(db, "debian", "12") == []
    async with roles["notifier"]() as db:
        assert (await db.get(AppSetting, sources.store.OSV_GENERATION)) is None


async def test_service_roles_cannot_create_temp_tables(app, roles):
    # временная таблица с именем настоящей подменяла бы ее в поиске имен (pg_temp ищется первым)
    for svc in dbroles.SERVICES:
        await denied(roles[svc], "CREATE TEMP TABLE data_versions (name text, version bigint)")


# ---------------------------------------------------------------- ревью 26.12 (второй круг)
async def test_matcher_result_write_recomputes_facts(app, admin, factory, roles):
    """matcher пишет result задачи через ORM, слушатель Job пересчитывает facts. У задачи со старым facts (после смены
    job_facts.summarize) UPDATE включает и facts: без права на столбец matcher падал на каждой такой задаче."""
    from app.models import Job

    a = await make_asset(admin, "host", "192.0.2.66", "srv-66")
    async with factory() as db:
        job = Job(asset_id=a["id"], kind="external", profile="standard", status="succeeded", svc_match="queued",
                  result={"hosts": []})
        db.add(job)
        await db.commit()
        jid = job.id
        await db.execute(text("UPDATE jobs SET facts = NULL WHERE id = :i"), {"i": jid})
        await db.commit()
    async with roles["matcher"]() as db:
        job = await db.get(Job, jid, with_for_update=True)
        job.result = {"hosts": [], "services": "done"}
        job.svc_match = "done"
        await db.commit()
    async with factory() as db:
        assert (await db.get(Job, jid)).facts is not None
        await db.execute(delete(Job).where(Job.id == jid))
        await db.commit()


async def test_notifier_writes_only_delivery_state(app, factory, roles):
    """notifier меняет у канала только состояние доставки: адрес и секреты (config), включение и фильтры задает
    админ, и взломанный notifier их не перепишет. События он не удаляет (чистит бэкенд)."""
    async with factory() as db:
        db.add(_channel(id=9001, name="roles"))
        await db.commit()
    notifier = roles["notifier"]
    async with notifier() as db:
        await db.execute(text(
            "UPDATE notify_channels SET last_error = '', fail_count = 0, next_try_at = NULL, pending_action = '', "
            "discovered = '[]', sent_ids = '[]', last_alert_id = 0, digest_alert_id = 0, last_digest_at = NULL, "
            "last_ok_at = now() WHERE id = 9001"))
        await db.execute(text("SELECT id FROM notify_channels FOR UPDATE"))
        await db.commit()
    await denied(notifier, "UPDATE notify_channels SET config = '{}'::jsonb WHERE id = 9001")
    await denied(notifier, "UPDATE notify_channels SET enabled = false, kinds = '{}' WHERE id = 9001")
    await denied(notifier, "DELETE FROM alerts")
    async with factory() as db:
        await db.execute(delete(NotifyChannel).where(NotifyChannel.id == 9001))
        await db.commit()


# --------------------------------------------------------------- ревью 27.12: пути сервисов, которых не было под ролями
# feeds: Canonical OpenVEX (ubuntu_vex), исправления MSRC (msrc_fixes), конец поддержки ОС (eol_products), чистка
# ненужного выпуска OSV; matcher: решения Ubuntu; notifier: сводка, режим smart и действия канала

FEEDS_EXTRA_TESTS = [
    ("tests.test_ubuntu_decisions", "test_vex_feed_guards_against_truncated_archive"),
    ("tests.test_windows", "test_msrc_feed"),
]


@pytest.mark.parametrize(("module", "name"), FEEDS_EXTRA_TESTS)
async def test_feeds_sources_under_feeds_role(module, name, app, admin, roles, tmp_path, monkeypatch):
    """Источник целиком ролью kaskan_feeds (factory теста - сессии роли), подготовка объектов - учеткой бэкенда
    через API."""
    as_feeds = SimpleNamespace(state=SimpleNamespace(session_factory=roles["feeds"]))
    await _call(getattr(importlib.import_module(module), name), app=as_feeds, admin=admin, factory=roles["feeds"],
                tmp_path=tmp_path, monkeypatch=monkeypatch)


async def test_eol_feed_under_feeds_role(app, roles, tmp_path):
    """endoflife.date: вставка и обновление eol_products ролью feeds; matcher читает."""
    products = [{"name": f"product-{i}", "label": f"Product {i}", "category": "os",
                 "releases": [{"name": "1", "isEol": False, "eolFrom": "2031-01-01"}]} for i in range(60)]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"result": products})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        run = sources.Ctx(factory=roles["feeds"], http=http, workdir=tmp_path, cursor="", settings=None)
        assert (await sources.eol(run))[0] == 60
        products[0]["releases"][0]["eolFrom"] = "2030-01-01"
        assert (await sources.eol(run))[0] == 60
    async with roles["matcher"]() as db:
        row = await db.get(EolProduct, "product-0")
        assert row.releases[0]["eolFrom"] == "2030-01-01"
        assert await db.scalar(select(func.count()).select_from(EolProduct)) == 60


async def test_osv_release_cleanup_under_feeds_role(app, factory, roles, tmp_path):
    """Выпуск OSV, не нужный дольше срока, вычищается (DELETE из osv_affected и osv_advisories) ролью feeds."""
    from app.feeds import osv_scope, parse, store
    from tests.test_feeds import add_server, osv_doc, osv_handler, osv_state
    from tests.test_feeds import ctx as feeds_ctx

    feeds = roles["feeds"]
    as_feeds = SimpleNamespace(state=SimpleNamespace(session_factory=feeds))
    d11 = osv_doc("DEBIAN-CVE-2099-0711", "Debian:11")
    d12 = osv_doc("DEBIAN-CVE-2099-0712", "Debian:12")
    async with feeds() as db:  # база, загруженная прежней версией целиком
        await store.upsert_osv(db, [parse.parse_osv(d, "Debian") for d in (d11, d12)])
        await db.commit()
    await add_server(factory, "debian", "12", n=71)  # снимки серверов пишет бэкенд
    cursor = json.dumps({"Debian": "2026-11-20T00:00:00+00:00"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(osv_handler({}))) as http:
        run = feeds_ctx(as_feeds, http, tmp_path, cursor=cursor, feeds_osv_ecosystems="Debian")
        await sources.osv(run)
        by_eco, _, state = await osv_state(feeds)
        assert set(by_eco) == {"Debian:11", "Debian:12"}
        async with feeds() as db:
            scope = osv_scope.Scope(bases=state["bases"], loaded=state["loaded"],
                                    needed={**state["needed"],
                                            "Debian:11": (utcnow() - dt.timedelta(days=8)).isoformat()})
            await scope.save(db)
            await db.commit()
        await sources.osv(run)
    by_eco, advisories, state = await osv_state(feeds)
    assert by_eco == {"Debian:12": {d12["id"]}} and advisories == {d12["id"]}
    assert "Debian:11" not in state["loaded"]


UBUNTU_MATCH_TESTS = [
    "test_coreutils_switch_metapackage",
    "test_jaraco_system_copy_fixed_vendored_copy_stays",
    "test_setuptools_vulnerable_stays_open",
    "test_fix_rescan_rollback_and_revoked_basis",
    "test_no_closing_without_proof",
    "test_rule_off_by_default_and_preview",
    "test_ghsa_only_with_confirmed_alias",
]


@pytest.mark.parametrize("name", UBUNTU_MATCH_TESTS)
async def test_ubuntu_decisions_under_matcher_role(name, app, admin, factory, roles, monkeypatch):
    """Решения Ubuntu (заявления Canonical VEX, правило ubuntu_rule, владельцы файлов): проход сопоставления -
    ролью kaskan_matcher, подготовка и проверки - учеткой бэкенда."""
    matcher = roles["matcher"]
    calls = []
    real = service.tick
    monkeypatch.setattr(service, "tick", lambda _f, _real=real: calls.append(_f) or _real(matcher))
    await _call(getattr(importlib.import_module("tests.test_ubuntu_decisions"), name), app=app, admin=admin,
                factory=factory, monkeypatch=monkeypatch)
    assert calls, "the test never ran the matcher"


async def _process_as_notifier(notifier, http, ch_id: int, now) -> int:
    from app.notify import deliver

    async with notifier() as db:
        ch = await db.get(NotifyChannel, ch_id)
        n = await deliver.process_channel(db, http, ch, "", now)
        await db.commit()
    return n


async def test_notifier_digest_smart_and_actions_under_role(app, factory, roles):
    """Сводка (digest), режим smart и действия канала (поиск чатов, тест) ролью kaskan_notifier: роль пишет только
    состояние доставки (last_digest_at, digest_alert_id, sent_ids, discovered, pending_action) и журнал доставок."""
    from app.notify import deliver
    from tests.test_alerts import _add_alerts

    notifier = roles["notifier"]
    tg = FakeTelegram()
    async with factory() as db:
        await _add_alerts(db, ("port_opened", "medium"), ("finding_new", "critical"), ("port_closed", "low"))
        await db.commit()
        now = utcnow() + deliver.HOLD + dt.timedelta(seconds=1)  # окно сведения событий прошло
        dg = _channel(id=None, name="digest", mode="digest", digest_hour=now.hour, min_severity="low")
        sm = _channel(id=None, name="smart", mode="smart", digest_hour=(now + dt.timedelta(hours=3)).hour,
                      min_severity="low")
        act = _channel(id=None, name="actions", enabled=False, pending_action="discover")
        db.add_all([dg, sm, act])
        await db.commit()
        ids = {c.name: c.id for c in (dg, sm, act)}
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(tg.handler),
                                     base_url="https://api.telegram.org") as http:
            assert await _process_as_notifier(notifier, http, ids["digest"], now) >= 3
            assert "сводка" in tg.sent[-1]["text"]
            assert await _process_as_notifier(notifier, http, ids["digest"], now) == 0  # второй раз за день - нет
            # smart: срочное (critical) сразу, остальное ждет сводки в свой час
            assert await _process_as_notifier(notifier, http, ids["smart"], now) == 1
            assert "critical" in tg.sent[-1]["text"]
            # действия канала ставит админ (бэкенд), выполняет notifier
            await _process_as_notifier(notifier, http, ids["actions"], now)
            async with factory() as db:
                await db.execute(text("UPDATE notify_channels SET pending_action = 'test' WHERE id = :i"),
                                 {"i": ids["actions"]})
                await db.commit()
            before = len(tg.sent)
            await _process_as_notifier(notifier, http, ids["actions"], now)
            assert len(tg.sent) == before + 1
        async with factory() as db:
            dg = await db.get(NotifyChannel, ids["digest"])
            sm = await db.get(NotifyChannel, ids["smart"])
            act = await db.get(NotifyChannel, ids["actions"])
            assert dg.last_digest_at is not None and dg.fail_count == 0 and not dg.last_error
            assert sm.last_alert_id > 0 and sm.fail_count == 0
            assert {c["id"] for c in act.discovered} == {"-100500", "42"} and act.pending_action == ""
            assert await db.scalar(select(func.count()).select_from(NotifyDelivery)
                                   .where(NotifyDelivery.channel_id == ids["actions"])) >= 2
    finally:
        async with factory() as db:
            await db.execute(delete(NotifyDelivery).where(NotifyDelivery.channel_id.in_(ids.values())))
            await db.execute(delete(NotifyChannel).where(NotifyChannel.id.in_(ids.values())))
            await db.commit()
