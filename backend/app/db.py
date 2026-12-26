import logging
from collections.abc import AsyncIterator

from fastapi import Request
from sqlalchemy import URL, MetaData, make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

# Явные имена ограничений: без них Alembic не может надежно удалить или
# переименовать ограничение в будущей миграции.
NAMING = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)


log = logging.getLogger("kaskan.db")

# Учетка из POSTGRES_USER: суперпользователь кластера. С KASKAN_DB_PASSWORD_APP бэкенд и миграции работают
# ролью APP_ROLE (владелец схемы и объектов, без прав суперпользователя, app/dbsetup.py), а kaskan нужна только
# разовому шагу db-setup и бэкапам. Без пароля бэкенд, как раньше, ходит учеткой kaskan. У feeds, matcher и
# notifier свои роли с узкими правами (app/dbroles.py), пока их пароли заданы.
OWNER_ROLE = "kaskan"
APP_ROLE = "kaskan_app"
APP_PASSWORD_ENV = "KASKAN_DB_PASSWORD_APP"  # noqa: S105 - имя переменной, не пароль


# Пул соединений (постоянные, сверх них на время). Бэкенд: запросы панели, фоновые циклы и отчеты - каждый
# отчет берет до reports.PARALLEL соединений, одновременно считается reports.REPORTS_PARALLEL. Остальным
# сервисам хватает пула по умолчанию SQLAlchemy. В сумме (25 + 3 x 15) - с запасом до max_connections=100
# PostgreSQL по умолчанию; у ролей сервисов к тому же свой потолок (dbroles.CONNECTION_LIMIT).
POOLS: dict[str, tuple[int, int]] = {"backend": (10, 15), "": (5, 10)}


def role_name(service: str) -> str:
    return f"kaskan_{service}"


def password_env(service: str) -> str:
    return f"KASKAN_DB_PASSWORD_{service.upper()}"


def connect_url(db_url: str) -> URL:
    """Адрес подключения. compose оставляет пользователя пустым, когда пароль роли (сервиса или бэкенда) не
    задан: тогда подключение идет, как раньше, учеткой kaskan."""
    url = make_url(db_url)
    return url if url.username else url.set(username=OWNER_ROLE)


def create_engine_and_factory(
    db_url: str, service: str | None = None,
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """service - кто подключается: имя видно в pg_stat_activity (application_name kaskan-<service>),
    по нему раздел «Система» показывает, какой ролью ходит каждый сервис."""
    url = connect_url(db_url)
    if service == "backend" and url.username == OWNER_ROLE:
        log.warning("the backend connects to the database as the PostgreSQL superuser %s; set %s to use the "
                    "role %s without superuser rights (README, database roles)", OWNER_ROLE, APP_PASSWORD_ENV,
                    APP_ROLE)
    if service and service != "backend" and url.username == OWNER_ROLE:
        log.warning("%s connects to the database as the owner role %s with full access; set %s to use the "
                    "restricted role %s (README, database roles)", service, OWNER_ROLE, password_env(service),
                    role_name(service))
    server: dict[str, str] = {"application_name": f"kaskan-{service}"} if service else {}
    if service == "backend":
        # asyncpg готовит запросы и держит их в кэше соединения, а PostgreSQL после пяти выполнений
        # может перейти на общий план без значений параметров. Для сводок по находкам (списки id
        # объектов, время «сейчас», порог показа) общий план бывает в разы медленнее: обзор то
        # отвечал за 0,3 с, то за 1,5 с. Планирование на каждый запрос - доли миллисекунды.
        server["plan_cache_mode"] = "force_custom_plan"
    connect_args = {"server_settings": server} if server else {}
    pool_size, max_overflow = POOLS.get(service or "", POOLS[""])
    engine = create_async_engine(url, pool_pre_ping=True, connect_args=connect_args, pool_size=pool_size,
                                 max_overflow=max_overflow)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    return engine, factory


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.session_factory() as session:
        yield session
