"""Роль бэкенда kaskan_app: панель работает в PostgreSQL не суперпользователем.

Учетка kaskan из POSTGRES_USER - суперпользователь кластера: COPY ... TO PROGRAM, pg_read_file и lo_import
выводят из базы в контейнер db, ALTER SYSTEM и роли - управление кластером. Бэкенд разбирает недоверенный ввод
(отчеты сканера, снимки серверов), поэтому с KASKAN_DB_PASSWORD_APP он ходит в базу ролью kaskan_app:
NOSUPERUSER, без BYPASSRLS и чужих прав. CREATEROLE ей нужен только для ролей сервисов: в PostgreSQL 16+ он
управляет лишь ролями, на которые у нее ADMIN OPTION, и не выдает прав, которых нет у нее самой (например,
pg_read_server_files).

Этот модуль - разовый шаг перед бэкендом (служба db-setup в compose.yml, python -m app.dbsetup). Пароль
суперпользователя знает только он и сама база, бэкенд его не видит. Шаг идемпотентен и идет одной транзакцией:
- роль kaskan_app: создать, атрибуты, пароль хэшем SCRAM (совпал с текущим - не переписывать);
- kaskan_app - владелец базы, схемы public и всех объектов в ней (таблицы с последовательностями и индексами,
  функции, типы). Миграции бэкенд выполняет той же ролью, так что новые объекты сразу ее. Объекты расширений
  (pg_trgm) остаются за тем, кто их создал;
- ADMIN OPTION (без INHERIT и SET) на роли сервисов kaskan_feeds/matcher/notifier: бэкенд по-прежнему создает
  их, ставит пароли и выдает права (app/dbroles.py). Атрибуты, которые kaskan_app менять не может (SUPERUSER,
  REPLICATION, BYPASSRLS, CREATEDB), здесь сбрасываются у ролей сервисов. Прочие членства kaskan_app (кем-то
  выданные pg_read_server_files, роль суперпользователя) отзываются;
- SBOM образа базы для самопроверки - функция kaskan_db_sbom(): SECURITY DEFINER от суперпользователя, читает
  один файл образа. Права читать файлы сервера kaskan_app не получает.

Пустой KASKAN_DB_PASSWORD_APP - как раньше: роль без входа, бэкенд ходит учеткой kaskan (предупреждение в
«Системе»). Владельцы объектов при этом не возвращаются: суперпользователю они не мешают.

Будущей миграции, которой нужен суперпользователь (недоверенное расширение, ALTER EXTENSION ... UPDATE), место
здесь, а не в alembic: бэкенд мигрирует ролью kaskan_app.
"""

import asyncio
import hmac
import logging
import sys
from collections.abc import Mapping

from sqlalchemy import make_url, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from app import dbmigrate, dbroles
from app.config import get_settings
from app.db import APP_PASSWORD_ENV, APP_ROLE, connect_url, password_env

log = logging.getLogger("kaskan.dbsetup")

SBOM_FUNCTION = "kaskan_db_sbom"
DB_SBOM = "/usr/share/kaskan/sbom/db.cdx.json"  # путь в образе deploy/postgres
LOCK_TIMEOUT = "5s"

_REL_KINDS = {"r": "TABLE", "p": "TABLE", "f": "FOREIGN TABLE", "v": "VIEW", "m": "MATERIALIZED VIEW",
              "S": "SEQUENCE"}
_PROC_KINDS = {"f": "FUNCTION", "w": "FUNCTION", "p": "PROCEDURE", "a": "AGGREGATE"}
_TYPE_KINDS = {"d": "DOMAIN", "e": "TYPE", "r": "TYPE", "c": "TYPE"}

# Члены расширений (pg_depend deptype 'e') пропускаются: ими владеет тот, кто создал расширение, и менять их по
# одному PostgreSQL не дает.
_RELATIONS = text(
    "SELECT c.relkind::text, format('%I.%I', n.nspname, c.relname) FROM pg_class c "
    "JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'f', 'v', 'm', 'S') AND c.relowner <> :app "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = 'pg_class'::regclass AND e.objid = c.oid "
    "AND e.deptype = 'e') "
    # последовательность столбца (serial, identity) переходит вместе с таблицей, отдельно ее менять нельзя
    "AND NOT (c.relkind = 'S' AND EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass "
    "AND d.objid = c.oid AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i'))) "
    "ORDER BY c.relkind DESC, 2")
_ROUTINES = text(
    "SELECT p.prokind::text, p.oid::regprocedure::text, p.pronargs FROM pg_proc p "
    "WHERE p.pronamespace = 'public'::regnamespace AND p.proowner <> :app AND p.proname <> :sbom "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = 'pg_proc'::regclass AND e.objid = p.oid "
    "AND e.deptype = 'e') ORDER BY 2")
_TYPES = text(
    "SELECT t.typtype::text, format('%I.%I', n.nspname, t.typname) FROM pg_type t "
    "JOIN pg_namespace n ON n.oid = t.typnamespace "
    "WHERE n.nspname = 'public' AND t.typowner <> :app AND t.typtype IN ('d', 'e', 'r', 'c') "
    # тип строки таблицы переходит вместе с таблицей
    "AND (t.typtype <> 'c' OR (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c') "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = 'pg_type'::regclass AND e.objid = t.oid "
    "AND e.deptype = 'e') ORDER BY 2")


def validate(app_password: str, owner_password: str, services: Mapping[str, str]) -> None:
    """Пароль kaskan_app попадает в адрес подключения бэкенда: те же правила, что у ролей сервисов. Совпадение с
    паролем суперпользователя или сервиса дало бы бэкенду чужую роль (или сервису роль бэкенда)."""
    dbroles.validate(services, owner_password)
    if not app_password:
        return
    if not dbroles.PASSWORD_RE.fullmatch(app_password):
        raise ValueError(f"{APP_PASSWORD_ENV}: 16-128 characters from A-Z a-z 0-9 . _ ~ + / = - "
                         "(openssl rand -hex 32)")
    if owner_password and hmac.compare_digest(app_password, owner_password):
        raise ValueError(f"{APP_PASSWORD_ENV} must differ from KASKAN_DB_PASSWORD: the backend would keep the "
                         "superuser password")
    for svc in dbroles.SERVICES:
        pw = services.get(svc) or ""
        if pw and hmac.compare_digest(app_password, pw):
            raise ValueError(f"{APP_PASSWORD_ENV} must differ from {password_env(svc)}: each role gets its own "
                             "password")


async def _exec(conn: AsyncConnection, sql: str) -> None:
    await conn.exec_driver_sql(sql)


def _ident(name: str) -> str:
    """Имя роли из каталога в SQL. Роли с любыми именами может создать сама kaskan_app (CREATEROLE): кавычка в
    имени не должна ломать запрос суперпользователя."""
    return '"' + name.replace('"', '""') + '"'


async def _app_role(conn: AsyncConnection, password: str) -> int:
    """Роль kaskan_app с атрибутами и паролем; возвращает ее oid."""
    q = f'"{APP_ROLE}"'
    if not await conn.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": APP_ROLE}):
        await _exec(conn, f"CREATE ROLE {q} NOLOGIN")
    login = "LOGIN"
    current = await conn.scalar(text("SELECT rolpassword FROM pg_authid WHERE rolname = :r"), {"r": APP_ROLE})
    if not dbroles.scram_matches(current, password):
        login += f" PASSWORD '{dbroles.scram_verifier(password)}'"
    await _exec(conn, f"ALTER ROLE {q} NOSUPERUSER NOCREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS INHERIT "
                      f"CONNECTION LIMIT -1 {login}")
    return int(await conn.scalar(text("SELECT oid FROM pg_roles WHERE rolname = :r"), {"r": APP_ROLE}))


async def _owners(conn: AsyncConnection, app: int) -> int:
    """kaskan_app - владелец базы, схемы public и объектов в ней. Возвращает число переданных объектов."""
    q = f'"{APP_ROLE}"'
    moved = 0
    database = await conn.scalar(text("SELECT current_database()"))
    if await conn.scalar(text("SELECT datdba FROM pg_database WHERE datname = current_database()")) != app:
        await _exec(conn, f'ALTER DATABASE "{database}" OWNER TO {q}')
        moved += 1
    # в PostgreSQL 15+ схемой public владеет pg_database_owner, то есть владелец базы: менять не нужно
    owner = await conn.scalar(text("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public'"))
    if owner not in ("pg_database_owner", APP_ROLE):
        await _exec(conn, f"ALTER SCHEMA public OWNER TO {q}")
        moved += 1
    for kind, name in (await conn.execute(_RELATIONS, {"app": app})).all():
        await _exec(conn, f"ALTER {_REL_KINDS[kind]} {name} OWNER TO {q}")
        moved += 1
    for kind, name, nargs in (await conn.execute(_ROUTINES, {"app": app, "sbom": SBOM_FUNCTION})).all():
        if kind == "a" and nargs == 0 and name.endswith("()"):
            # агрегат без аргументов (как count(*)): ALTER AGGREGATE f() - синтаксическая ошибка
            name = name[:-2] + "(*)"
        await _exec(conn, f"ALTER {_PROC_KINDS[kind]} {name} OWNER TO {q}")
        moved += 1
    for kind, name in (await conn.execute(_TYPES, {"app": app})).all():
        await _exec(conn, f"ALTER {_TYPE_KINDS[kind]} {name} OWNER TO {q}")
        moved += 1
    return moved


async def _memberships(conn: AsyncConnection, app: int) -> None:
    """ADMIN OPTION на роли сервисов; другие членства kaskan_app отзываются."""
    q = f'"{APP_ROLE}"'
    services = list(dbroles.ROLES.values())
    for role, grantor in (await conn.execute(text(
        "SELECT r.rolname, pg_get_userbyid(m.grantor) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
        "WHERE m.member = :app AND NOT (r.rolname = ANY(:services))"), {"app": app, "services": services})).all():
        log.warning("revoking membership of %s in %s (granted by %s): the backend role needs no other rights",
                    APP_ROLE, role, grantor)
        await _exec(conn, f"REVOKE {_ident(role)} FROM {q} GRANTED BY {_ident(grantor)} CASCADE")
    for role in services:
        oid = await conn.scalar(text("SELECT oid FROM pg_roles WHERE rolname = :r"), {"r": role})
        if oid is None:
            continue  # новая установка: роль создаст бэкенд, и ADMIN OPTION у него будет сам
        await _exec(conn, f'ALTER ROLE "{role}" NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS')
        if not await conn.scalar(text(
                "SELECT EXISTS (SELECT 1 FROM pg_auth_members WHERE roleid = :r AND member = :app AND admin_option)"),
                {"r": oid, "app": app}):
            await _exec(conn, f'GRANT "{role}" TO {q} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE')


async def _sbom_function(conn: AsyncConnection, grant_to_app: bool) -> None:
    """SBOM образа базы для самопроверки: функция от суперпользователя читает только этот файл. Нет файла
    (база не из образа выпуска) - NULL, самопроверка покажет «нет данных»."""
    fn = f"public.{SBOM_FUNCTION}()"
    await _exec(conn, f"CREATE OR REPLACE FUNCTION {fn} RETURNS text LANGUAGE sql STABLE SECURITY DEFINER "
                      f"SET search_path = pg_catalog, pg_temp "
                      f"AS $$SELECT pg_catalog.pg_read_file('{DB_SBOM}', true)$$")
    # CREATE OR REPLACE сохраняет прежнего владельца: функция должна быть суперпользователя
    await _exec(conn, f"ALTER FUNCTION {fn} OWNER TO CURRENT_USER")
    await _exec(conn, f"REVOKE ALL ON FUNCTION {fn} FROM PUBLIC")
    if grant_to_app:
        await _exec(conn, f'GRANT EXECUTE ON FUNCTION {fn} TO "{APP_ROLE}"')
    await _exec(conn, f"COMMENT ON FUNCTION {fn} IS 'Kaskan self-check: SBOM of the database image "
                      f"(app/dbsetup.py)'")


async def _database_settings(conn: AsyncConnection) -> None:
    """search_path из настроек базы для всех ролей (ALTER DATABASE ... SET) сбрасывается. Их может менять владелец
    базы kaskan_app, и public впереди pg_catalog подставлял бы ее функции в сессии суперпользователя (psql
    администратора, скрипты ops). Самому шагу это уже не опасно (search_path в параметрах подключения, SAFE_SETTINGS),
    панели такая настройка не нужна: ее объекты в public, и запросы находят их и без нее."""
    rows = (await conn.execute(text(
        "SELECT unnest(s.setconfig) FROM pg_db_role_setting s JOIN pg_database d ON d.oid = s.setdatabase "
        "WHERE d.datname = current_database() AND s.setrole = 0"))).scalars().all()
    for item in rows:
        if item.partition("=")[0].strip().lower() == "search_path":
            database = await conn.scalar(text("SELECT current_database()"))
            log.warning("resetting database setting %s: the database owner %s could put its functions before the "
                        "system ones in superuser sessions", item[:200], APP_ROLE)
            await _exec(conn, f"ALTER DATABASE {_ident(database)} RESET search_path")


async def setup(conn: AsyncConnection, app_password: str) -> str:
    """Все шаги одной транзакцией вызывающего (без commit). Возвращает строку для журнала."""
    # superuser в схеме, которой владеет kaskan_app: искать имена только в pg_catalog, иначе ее функции и
    # операторы в public могли бы подменить вызовы этого шага
    await _exec(conn, "SET LOCAL search_path = pg_catalog, pg_temp")
    await conn.execute(text("SELECT set_config('lock_timeout', :t, true)"), {"t": LOCK_TIMEOUT})
    await conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": dbroles.LOCK_ID})
    if not await conn.scalar(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")):
        user = await conn.scalar(text("SELECT current_user"))
        raise ValueError(f"db-setup connects as {user}, not as the PostgreSQL superuser: KASKAN_DB_URL must use "
                         "the account from POSTGRES_USER (kaskan) and KASKAN_DB_PASSWORD")
    await _database_settings(conn)
    if not app_password:
        exists = bool(await conn.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": APP_ROLE}))
        if exists:
            await _exec(conn, f'ALTER ROLE "{APP_ROLE}" NOLOGIN PASSWORD NULL')
        await _sbom_function(conn, grant_to_app=exists)
        return f"{APP_PASSWORD_ENV} is empty: the backend connects as the PostgreSQL superuser"
    app = await _app_role(conn, app_password)
    moved = await _owners(conn, app)
    await _memberships(conn, app)
    await _sbom_function(conn, grant_to_app=True)
    return f"backend role {APP_ROLE} ready, ownership of {moved} objects moved to it"


# search_path - в параметрах подключения, а не только SET LOCAL в setup(): владелец базы kaskan_app может задать
# ALTER DATABASE ... SET search_path = public, pg_catalog, и тогда служебные запросы драйвера при подключении
# (SQLAlchemy: select current_schema()) вызывали бы его функции из public с правами суперпользователя. Параметр
# подключения важнее настроек базы и роли.
SAFE_SETTINGS = {"application_name": "kaskan-db-setup", "search_path": "pg_catalog, pg_temp"}


async def run(db_url: str, app_password: str) -> str:
    engine = create_async_engine(connect_url(db_url), connect_args={"server_settings": dict(SAFE_SETTINGS)})
    out: list[str] = []

    async def attempt() -> None:
        async with engine.begin() as conn:
            out.append(await setup(conn, app_password))

    try:
        # ALTER TABLE ... OWNER ждет таблицы, занятые сервисами прежней версии: не дождался - повтор
        await dbmigrate.with_lock_retry(attempt)
    finally:
        await engine.dispose()
    return out[-1]


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = get_settings()
    try:
        validate(settings.db_password_app, make_url(settings.db_url).password or "", dbroles.passwords_from(settings))
        summary = asyncio.run(run(settings.db_url, settings.db_password_app))
    except ValueError as exc:
        log.error("%s", exc)
        return 1
    except SQLAlchemyError as exc:
        log.error("database setup failed: %s", str(getattr(exc, "orig", None) or exc).splitlines()[0][:300])
        return 1
    if settings.db_password_app:
        log.info("%s", summary)
    else:
        log.warning("%s; set %s (README, database roles)", summary, APP_PASSWORD_ENV)
    return 0


if __name__ == "__main__":
    sys.exit(main())
