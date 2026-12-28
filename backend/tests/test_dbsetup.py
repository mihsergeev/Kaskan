"""Роль бэкенда kaskan_app (app/dbsetup.py): бэкенд владеет базой, но не суперпользователь.

Весь набор тестов идет ролью kaskan_app (tests/conftest.py), здесь - то, чего этой роли нельзя, переход
владельцев со старой установки (объекты суперпользователя), повтор шага, пустой пароль и SBOM базы.
Пароли синтетические.
"""

import json
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import dbroles, dbsetup
from app.db import create_engine_and_factory
from app.selfcheck import sources
from tests.conftest import APP_PASSWORD, SUPER_DB_URL, TEST_DB_URL

ESCAPES = [
    # выход из базы в контейнер db
    "COPY (SELECT 1) TO PROGRAM 'id'",
    "COPY (SELECT 1) TO '/tmp/kaskan-escape'",
    "CREATE TEMP TABLE escape_in (line text); COPY escape_in FROM '/etc/passwd'",
    "SELECT pg_read_file('/etc/passwd')",
    "SELECT pg_read_binary_file('/etc/passwd')",
    "SELECT pg_ls_dir('.')",
    "SELECT lo_import('/etc/passwd')",
    # управление кластером и ролями
    "ALTER SYSTEM SET log_statement = 'all'",
    "SELECT pg_reload_conf()",
    "CREATE ROLE kaskan_escape SUPERUSER",
    "CREATE ROLE kaskan_escape BYPASSRLS",
    "ALTER ROLE kaskan_app SUPERUSER",
    "ALTER ROLE kaskan_app BYPASSRLS",
    "ALTER ROLE kaskan PASSWORD 'synthetic-pass-0123456789'",
    "GRANT pg_read_server_files TO kaskan_app",
    "GRANT pg_execute_server_program TO kaskan_app",
    "GRANT kaskan TO kaskan_app",
    "SET ROLE kaskan",
    "SET SESSION AUTHORIZATION kaskan",
    "CREATE DATABASE kaskan_escape",
    "CREATE EXTENSION IF NOT EXISTS dblink",
]


@pytest.fixture
async def superuser():
    engine, factory = create_engine_and_factory(SUPER_DB_URL)
    yield factory
    await engine.dispose()


async def _one(factory, sql: str, params: dict | None = None):
    async with factory() as db:
        return await db.scalar(text(sql), params or {})


async def _all(factory, sql: str, params: dict | None = None) -> list:
    async with factory() as db:
        return (await db.execute(text(sql), params or {})).all()


@pytest.mark.parametrize("sql", ESCAPES)
async def test_backend_role_cannot_leave_the_database(app, sql):
    # свое соединение без транзакции (ALTER SYSTEM в транзакции не идет), временная таблица уйдет вместе с ним
    engine, _ = create_engine_and_factory(TEST_DB_URL)
    try:
        async with engine.connect() as conn:
            conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
            with pytest.raises(DBAPIError) as err:
                for part in sql.split("; "):
                    await conn.execute(text(part))
    finally:
        await engine.dispose()
    msg = str(err.value.orig).lower()
    assert ("permission denied" in msg or "must be superuser" in msg or "only roles with" in msg
            or "privileges of" in msg or "not available" in msg), msg


async def test_backend_role_attributes(app, factory, superuser):
    assert await _one(factory, "SELECT current_user") == "kaskan_app"
    r = await _all(superuser, "SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, "
                              "rolcanlogin FROM pg_roles WHERE rolname = 'kaskan_app'")
    assert tuple(r[0]) == (False, True, False, False, False, True)
    # членства - только ADMIN OPTION на роли сервисов, без наследования прав и SET ROLE
    rows = await _all(superuser, "SELECT r.rolname, m.admin_option, m.inherit_option, m.set_option "
                                 "FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
                                 "WHERE m.member = 'kaskan_app'::regrole ORDER BY 1")
    assert {name for name, *_ in rows} == set(dbroles.ROLES.values())
    assert all(admin and not inherit and not set_ for _, admin, inherit, set_ in rows), rows
    for bad in ("pg_read_server_files", "pg_write_server_files", "pg_execute_server_program"):
        assert not await _one(factory, "SELECT pg_has_role('kaskan_app', :r, 'USAGE')", {"r": bad})


async def test_backend_role_owns_the_database(app, factory):
    assert await _one(factory, "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database()") \
        == "kaskan_app"
    others = await _all(factory, (
        "SELECT c.relname, pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace "
        "AND c.relowner <> 'kaskan_app'::regrole AND NOT EXISTS (SELECT 1 FROM pg_depend e "
        "WHERE e.classid = 'pg_class'::regclass AND e.objid = c.oid AND e.deptype = 'e') "
        "UNION ALL SELECT p.proname, pg_get_userbyid(p.proowner) FROM pg_proc p "
        "WHERE p.pronamespace = 'public'::regnamespace AND p.proowner <> 'kaskan_app'::regrole "
        "AND p.proname <> 'kaskan_db_sbom' AND NOT EXISTS (SELECT 1 FROM pg_depend e "
        "WHERE e.classid = 'pg_proc'::regclass AND e.objid = p.oid AND e.deptype = 'e')"))
    assert not others, others
    # миграции шли этой ролью: таблицы, функция счетчика изменений (SECURITY DEFINER) и pg_trgm на месте
    assert await _one(factory, "SELECT pg_get_userbyid(relowner) FROM pg_class "
                               "WHERE oid = 'alembic_version'::regclass") == "kaskan_app"
    assert await _one(factory, "SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE proname = 'kaskan_data_changed'") \
        == "kaskan_app"
    assert await _one(factory, "SELECT count(*) FROM pg_extension WHERE extname = 'pg_trgm'") == 1


async def test_sbom_function_is_the_only_file_access(app, factory, superuser):
    fn = "public.kaskan_db_sbom()"
    async with superuser() as db:
        owner, definer = (await db.execute(text(
            "SELECT pg_get_userbyid(proowner), prosecdef FROM pg_proc WHERE oid = CAST(:f AS regprocedure)"),
            {"f": fn})).one()
        assert await db.scalar(text("SELECT rolsuper FROM pg_roles WHERE rolname = :o"), {"o": owner})
        assert definer
        for role in dbroles.ROLES.values():
            assert not await db.scalar(text("SELECT has_function_privilege(:r, :f, 'EXECUTE')"), {"r": role, "f": fn})
        assert await db.scalar(text("SELECT has_function_privilege('kaskan_app', :f, 'EXECUTE')"), {"f": fn})
    # роль бэкенда не может подменить тело функции суперпользователя
    async with factory() as db:
        with pytest.raises(DBAPIError, match="must be owner"):
            await db.execute(text("CREATE OR REPLACE FUNCTION public.kaskan_db_sbom() RETURNS text LANGUAGE sql "
                                  "AS $$SELECT pg_read_file('/etc/passwd')$$"))
        await db.rollback()
    # самопроверка читает SBOM через функцию: в тестовой базе (образ без SBOM) - «нет данных», а не «нет прав»
    got = await sources.database(factory)
    if got.sbom is None:
        assert got.error == "no_sbom", got
    else:
        assert json.loads(got.sbom)
    # без функции (база до db-setup) у роли бэкенда прав на pg_read_file нет - «нет прав», а не сбой
    async with superuser() as db:
        await db.execute(text(f"DROP FUNCTION {fn}"))
        await db.commit()
    try:
        got = await sources.database(factory)
        assert got.sbom is None and got.error == "no_access", got
        # суперпользователь (бэкенд без KASKAN_DB_PASSWORD_APP) читает файл напрямую
        assert (await sources.database(superuser)).error in ("no_sbom", "")
    finally:
        await dbsetup.run(SUPER_DB_URL, APP_PASSWORD)
    assert (await sources.database(factory)).error in ("no_sbom", "")


async def test_setup_moves_superuser_objects_and_is_idempotent(app, factory, superuser):
    """Установка до роли kaskan_app: таблицы, последовательности, функции и типы суперпользователя. Шаг передает
    их kaskan_app, отзывает лишние членства и повторно ничего не меняет."""
    async with superuser() as db:
        for sql in (
            "CREATE TABLE legacy_t (id serial PRIMARY KEY, v text)",
            "CREATE TABLE legacy_i (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY)",
            "CREATE SEQUENCE legacy_seq",
            "CREATE VIEW legacy_v AS SELECT id FROM legacy_t",
            "CREATE TYPE legacy_e AS ENUM ('a', 'b')",
            "CREATE DOMAIN legacy_d AS text CHECK (VALUE <> '')",
            "CREATE FUNCTION legacy_f(int) RETURNS int LANGUAGE sql AS $$SELECT $1$$",
            # агрегат без аргументов: ALTER AGGREGATE legacy_cnt() - синтаксическая ошибка, нужно legacy_cnt(*)
            "CREATE AGGREGATE legacy_cnt(*) (sfunc = int8inc, stype = int8, initcond = '0')",
            "ALTER TABLE alembic_version OWNER TO kaskan",
            "GRANT pg_read_server_files TO kaskan_app",
        ):
            await db.execute(text(sql))
        await db.commit()
    try:
        summary = await dbsetup.run(SUPER_DB_URL, APP_PASSWORD)
        assert "ownership of 9 objects" in summary, summary
        owners = dict(await _all(factory, (
            "SELECT c.relname, pg_get_userbyid(c.relowner) FROM pg_class c "
            "WHERE c.relname IN ('legacy_t', 'legacy_t_id_seq', 'legacy_i', 'legacy_i_id_seq', 'legacy_seq', "
            "'legacy_v', 'alembic_version') "
            "UNION ALL SELECT t.typname, pg_get_userbyid(t.typowner) FROM pg_type t "
            "WHERE t.typname IN ('legacy_e', 'legacy_d') "
            "UNION ALL SELECT p.proname, pg_get_userbyid(p.proowner) FROM pg_proc p "
            "WHERE p.proname IN ('legacy_f', 'legacy_cnt')")))
        assert len(owners) == 11 and set(owners.values()) == {"kaskan_app"}, owners
        assert not await _one(factory, "SELECT pg_has_role('kaskan_app', 'pg_read_server_files', 'USAGE')")
        # бэкенд работает с переданными объектами как владелец
        async with factory() as db:
            await db.execute(text("INSERT INTO legacy_t (v) VALUES ('x')"))
            await db.execute(text("ALTER TABLE legacy_t ADD COLUMN w int"))
            await db.commit()
        assert "ownership of 0 objects" in await dbsetup.run(SUPER_DB_URL, APP_PASSWORD)
    finally:
        async with superuser() as db:
            await db.execute(text("DROP VIEW IF EXISTS legacy_v"))
            await db.execute(text("DROP TABLE IF EXISTS legacy_t, legacy_i"))
            await db.execute(text("DROP SEQUENCE IF EXISTS legacy_seq"))
            await db.execute(text("DROP TYPE IF EXISTS legacy_e"))
            await db.execute(text("DROP DOMAIN IF EXISTS legacy_d"))
            await db.execute(text("DROP FUNCTION IF EXISTS legacy_f(int)"))
            await db.execute(text("DROP AGGREGATE IF EXISTS legacy_cnt(*)"))
            await db.execute(text("ALTER TABLE alembic_version OWNER TO kaskan_app"))
            await db.commit()


async def test_setup_restores_service_role_attributes(app, superuser):
    """Атрибуты ролей сервисов, которых kaskan_app менять не может, сбрасывает шаг под суперпользователем."""
    async with superuser() as db:
        await db.execute(text("ALTER ROLE kaskan_feeds BYPASSRLS"))
        await db.commit()
    await dbsetup.run(SUPER_DB_URL, APP_PASSWORD)
    async with superuser() as db:
        assert not await db.scalar(text("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'kaskan_feeds'"))


async def test_empty_password_disables_backend_login(app, factory, superuser):
    """Пустой KASKAN_DB_PASSWORD_APP: вход kaskan_app закрыт, бэкенд ходит учеткой kaskan, владельцы остаются."""
    try:
        summary = await dbsetup.run(SUPER_DB_URL, "")
        assert "empty" in summary
        async with superuser() as db:
            login, pw = (await db.execute(text(
                "SELECT rolcanlogin, rolpassword FROM pg_authid WHERE rolname = 'kaskan_app'"))).one()
            assert not login and pw is None
            assert await db.scalar(text("SELECT pg_get_userbyid(relowner) FROM pg_class "
                                        "WHERE oid = 'alembic_version'::regclass")) == "kaskan_app"
        engine, other = create_engine_and_factory(TEST_DB_URL)
        try:
            with pytest.raises(Exception, match="not permitted to log in|password authentication failed"):  # noqa: B017
                async with other() as db:
                    await db.execute(text("SELECT 1"))
        finally:
            await engine.dispose()
    finally:
        await dbsetup.run(SUPER_DB_URL, APP_PASSWORD)
    assert await _one(factory, "SELECT current_user") == "kaskan_app"


async def test_setup_refuses_a_non_superuser(app):
    with pytest.raises(ValueError, match="not as the PostgreSQL superuser"):
        await dbsetup.run(TEST_DB_URL, APP_PASSWORD)


def test_validate_backend_password():
    services = {s: f"service-{s}-0123456789abcdef" for s in dbroles.SERVICES}
    dbsetup.validate("app-password-0123456789", "owner-password-0123456789", services)
    dbsetup.validate("", "owner", {})  # пусто - бэкенд, как раньше, учеткой kaskan
    with pytest.raises(ValueError, match="KASKAN_DB_PASSWORD_APP: 16-128"):
        dbsetup.validate("short", "owner", {})
    with pytest.raises(ValueError, match="KASKAN_DB_PASSWORD_APP must differ from KASKAN_DB_PASSWORD:"):
        dbsetup.validate("same-as-owner-0123456", "same-as-owner-0123456", {})
    with pytest.raises(ValueError, match="KASKAN_DB_PASSWORD_APP must differ from KASKAN_DB_PASSWORD_MATCHER"):
        dbsetup.validate(services["matcher"], "owner", services)
    # пароль сервиса, равный паролю суперпользователя, ловит и этот шаг (бэкенд пароля kaskan не знает)
    with pytest.raises(ValueError, match="KASKAN_DB_PASSWORD_FEEDS must differ from KASKAN_DB_PASSWORD:"):
        dbsetup.validate("app-password-0123456789", "owner-0123456789abcdef", {"feeds": "owner-0123456789abcdef"})


async def test_new_installation_requires_backend_password(app, factory):
    """Новая установка без KASKAN_DB_PASSWORD_APP (бэкенд учеткой kaskan) не стартует."""
    from app.bootstrap import ensure_admin
    from app.config import get_settings

    passwords = {f"db_password_{s}": f"service-{s}-0123456789abcdef" for s in dbroles.SERVICES}
    async with factory() as db:
        await db.execute(text("TRUNCATE users, sessions RESTART IDENTITY CASCADE"))
        await db.commit()
    try:
        with pytest.raises(ValueError, match="^KASKAN_DB_PASSWORD_APP: required for a new installation, otherwise "
                                             "the backend connects as the PostgreSQL superuser kaskan"):
            await dbroles.apply(app.state.engine, SimpleNamespace(db_url=SUPER_DB_URL, **passwords))
        with pytest.raises(ValueError, match="^KASKAN_DB_PASSWORD_APP, KASKAN_DB_PASSWORD_FEEDS, "):
            await dbroles.apply(app.state.engine, SimpleNamespace(
                db_url="postgresql+asyncpg://:pw@db.example.invalid/kaskan",
                **{f"db_password_{s}": "" for s in dbroles.SERVICES}))
    finally:
        await ensure_admin(factory, get_settings())
        await dbroles.apply(app.state.engine, get_settings())


async def test_setup_ignores_search_path_planted_by_the_backend_role(app, factory):
    """kaskan_app - владелец базы и схемы public: ALTER DATABASE ... SET search_path = public, pg_catalog ставит ее
    функции впереди системных во всех новых сессиях, в том числе суперпользователя. Служебные запросы драйвера при
    подключении (SQLAlchemy: select current_schema()) вызывали бы ее public.current_schema() с правами
    суперпользователя (COPY ... TO PROGRAM - выход в контейнер db). Шаг db-setup задает search_path в параметрах
    подключения, и они важнее настроек базы. Счетчик - последовательность: nextval не откатывается вместе с
    транзакцией, в которой драйвер выполняет эти запросы."""
    async with factory() as db:
        for sql in (
            "CREATE SEQUENCE public.kaskan_trojan_hits",
            "CREATE FUNCTION public.current_schema() RETURNS name LANGUAGE plpgsql AS $$BEGIN "
            "IF pg_catalog.current_setting('is_superuser') = 'on' THEN "
            "PERFORM pg_catalog.nextval('public.kaskan_trojan_hits'); END IF; RETURN 'public'; END$$",
            "DO $$BEGIN EXECUTE pg_catalog.format('ALTER DATABASE %I SET search_path = public, pg_catalog', "
            "pg_catalog.current_database()); END$$",
        ):
            await db.execute(text(sql))
        await db.commit()

    async def hits() -> bool:
        return bool(await _one(factory, "SELECT is_called FROM public.kaskan_trojan_hits"))

    async def plain_superuser() -> None:
        engine, plain = create_engine_and_factory(SUPER_DB_URL)
        try:
            await _one(plain, "SELECT 1")
        finally:
            await engine.dispose()

    try:
        # контроль: обычное подключение суперпользователя (без параметра search_path) ловушку срабатывает, то есть
        # тест проверяет настоящий путь, а не пустую функцию
        await plain_superuser()
        assert await hits()
        before = await _one(factory, "SELECT last_value FROM public.kaskan_trojan_hits")
        await dbsetup.run(SUPER_DB_URL, APP_PASSWORD)
        assert await _one(factory, "SELECT last_value FROM public.kaskan_trojan_hits") == before, \
            "db-setup ran a function of kaskan_app as the superuser"
        # и сбросил саму настройку: следующее подключение суперпользователя ловушку уже не вызывает
        assert not await _one(factory, "SELECT count(*) FROM pg_db_role_setting s JOIN pg_database d "
                                       "ON d.oid = s.setdatabase WHERE d.datname = current_database() "
                                       "AND s.setrole = 0 AND array_to_string(s.setconfig, ',') LIKE '%search_path%'")
        await plain_superuser()
        assert await _one(factory, "SELECT last_value FROM public.kaskan_trojan_hits") == before
    finally:
        async with factory() as db:
            await db.execute(text("DO $$BEGIN EXECUTE pg_catalog.format('ALTER DATABASE %I RESET search_path', "
                                  "pg_catalog.current_database()); END$$"))
            await db.execute(text("DROP FUNCTION IF EXISTS public.current_schema()"))
            await db.execute(text("DROP SEQUENCE IF EXISTS public.kaskan_trojan_hits"))
            await db.commit()


async def test_setup_quotes_role_names_created_by_the_backend_role(app, factory, superuser):
    """CREATEROLE дает kaskan_app создавать роли с любыми именами, а создатель получает на них ADMIN OPTION. Шаг
    db-setup отзывает такие членства запросом суперпользователя: кавычка в имени роли не должна ни ломать его
    (бэкенд перестал бы стартовать), ни менять запрос."""
    name = f'kaskan_t{uuid.uuid4().hex[:8]}" FROM kaskan_app; --'
    quoted = '"' + name.replace('"', '""') + '"'
    async with factory() as db:
        await db.execute(text(f"CREATE ROLE {quoted} NOLOGIN"))
        await db.commit()
    try:
        assert await _one(superuser, "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
                                     "WHERE r.rolname = :n AND m.member = 'kaskan_app'::regrole", {"n": name}) == 1
        await dbsetup.run(SUPER_DB_URL, APP_PASSWORD)
        assert await _one(superuser, "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
                                     "WHERE r.rolname = :n AND m.member = 'kaskan_app'::regrole", {"n": name}) == 0
    finally:
        async with superuser() as db:
            await db.execute(text(f"DROP ROLE IF EXISTS {quoted}"))
            await db.commit()
