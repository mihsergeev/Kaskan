"""Тесты идут на настоящем PostgreSQL: KASKAN_TEST_DB_URL указывает на пустую
тестовую базу, схема в ней пересоздается миграциями при каждом запуске.

KASKAN_TEST_DB_URL - учетка суперпользователя (как POSTGRES_USER в compose). Ею идет только подготовка:
схема и шаг db-setup (app/dbsetup.py). Миграции, бэкенд и все тесты работают ролью kaskan_app, как
рабочая панель с KASKAN_DB_PASSWORD_APP: запрос, которому нужен суперпользователь, падает в тестах, а не
на проде. SUPER_DB_URL - для тестов, которым суперпользователь нужен сам по себе."""

import os
import time

import pytest

TEST_DB_URL = os.environ.get("KASKAN_TEST_DB_URL")
if not TEST_DB_URL:
    raise pytest.UsageError("задайте KASKAN_TEST_DB_URL=postgresql+asyncpg://... (отдельная тестовая база)")
# pytest-xdist (-n N): у каждого процесса свой сервер PostgreSQL. Отдельной базы в общем кластере
# мало: роли сервисов (app/dbroles.py) общие на кластер, и тесты ролей одного процесса ломали бы
# вход другим. В адресе {worker} заменяется на имя процесса (gw0, gw1, ...).
XDIST_WORKER = os.environ.get("PYTEST_XDIST_WORKER", "")
if XDIST_WORKER:
    if "{worker}" not in TEST_DB_URL:
        raise pytest.UsageError("параллельный прогон: в KASKAN_TEST_DB_URL нужен {worker} - свой сервер на процесс")
    TEST_DB_URL = TEST_DB_URL.replace("{worker}", XDIST_WORKER)

from sqlalchemy import make_url  # noqa: E402

SUPER_DB_URL = TEST_DB_URL
APP_PASSWORD = "test-app-role-pass-" + "y" * 24  # синтетический
TEST_DB_URL = make_url(SUPER_DB_URL).set(username="kaskan_app", password=APP_PASSWORD).render_as_string(
    hide_password=False)

ADMIN_USER = "admin"
ADMIN_PASSWORD = "Test-admin-pass-0001"

os.environ["KASKAN_DB_URL"] = TEST_DB_URL
os.environ["KASKAN_ADMIN_USER"] = ADMIN_USER
os.environ["KASKAN_ADMIN_PASSWORD"] = ADMIN_PASSWORD
os.environ["KASKAN_TRUSTED_PROXY_HOPS"] = "0"
# планировщик в тестах дергается вручную, фоновый цикл не нужен
os.environ["KASKAN_MAINTENANCE_INTERVAL"] = "0"
# самопроверку (объект панели и фоновый сбор SBOM) тесты включают сами (test_selfcheck.py)
os.environ["KASKAN_SELFCHECK"] = "0"
SCANNER_TOKEN = "test-scanner-token-" + "x" * 24
os.environ["KASKAN_SCANNER_TOKEN"] = SCANNER_TOKEN
os.environ["KASKAN_SECRET_KEY"] = "test-secret-key-for-kaskan-0123456789abcdef"  # синтетический
os.environ.pop("KASKAN_ADMIN_PASSWORD_RESET", None)

import httpx  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402

from app import datacache, ratelimit, totp  # noqa: E402
from app.bootstrap import ensure_admin  # noqa: E402
from app.config import get_settings  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="session")
def migrated() -> None:
    import asyncio

    async def reset() -> None:
        from app import dbsetup

        engine = create_async_engine(SUPER_DB_URL)
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            # как в новом кластере PostgreSQL 15+: схемой владеет владелец базы
            await conn.execute(text("CREATE SCHEMA public AUTHORIZATION pg_database_owner"))
        await engine.dispose()
        # роль бэкенда и владелец базы, как служба db-setup перед бэкендом
        await dbsetup.run(SUPER_DB_URL, APP_PASSWORD)

    asyncio.run(reset())
    cfg = Config(os.path.join(HERE, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(HERE, "alembic"))
    cfg.attributes["db_url"] = TEST_DB_URL
    # миграция проверяется в обе стороны, итог - актуальная схема
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


@pytest.fixture(scope="session")
async def app(migrated):
    from app import panel_errors
    from app.main import create_app

    application = create_app()
    # установка уже работает (есть администратор): новая без паролей ролей сервисов не стартует
    # (app/dbroles.py), а тесты идут без них, как установка до 0.11
    await ensure_admin(application.state.session_factory, get_settings())
    async with application.router.lifespan_context(application):
        # журнал ошибок из лога тесты подключают сами (test_panel_errors.py): иначе каждый
        # намеренный log.exception в тестах писал бы в базу в фоне
        panel_errors.uninstall()
        yield application


@pytest.fixture(autouse=True)
async def clean(request):
    if "app" not in request.fixturenames:
        yield
        return
    application = request.getfixturevalue("app")
    factory = application.state.session_factory
    from app import panel_errors
    from app.api import internal as internal_api
    from app.api import panel_errors as panel_errors_api
    from app.api import selfcheck as selfcheck_api

    await panel_errors.drain()
    async with factory() as db:
        await db.execute(text(
            "TRUNCATE users, sessions, audit_log, finding_events, findings, jobs, schedules, assets, asset_groups, "
            "vulns, osv_advisories, osv_affected, ubuntu_vex, msrc_fixes, eol_products, feed_state, go_revisions, "
            "scope_rules, app_settings, panel_errors, alerts, probe_nodes, wayback_cache, domain_status "
            "RESTART IDENTITY CASCADE"
        ))
        await db.commit()
    ratelimit.reset_all()
    datacache.reset()
    panel_errors.reset()
    panel_errors_api.reset_limits()
    internal_api.reset_limits()
    selfcheck_api.reset_limits()
    await ensure_admin(factory, get_settings())
    yield


@pytest.fixture
def factory(app):
    return app.state.session_factory


def make_client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
        headers={"x-kaskan-request": "1"},
    )


@pytest.fixture
async def client(app):
    async with make_client(app) as c:
        yield c


async def login(c: httpx.AsyncClient, username: str = ADMIN_USER, password: str = ADMIN_PASSWORD,
                otp: str | None = None) -> httpx.Response:
    return await c.post("/api/auth/login", json={"username": username, "password": password, "otp": otp})


@pytest.fixture
async def admin(app):
    async with make_client(app) as c:
        r = await login(c)
        assert r.status_code == 200, r.text
        yield c


async def elevate(c: httpx.AsyncClient, password: str = ADMIN_PASSWORD, otp: str | None = None) -> None:
    r = await c.post("/api/auth/elevate", json={"password": password, "otp": otp})
    assert r.status_code == 200, r.text


def next_code(secret: str, after: float = 0) -> str:
    """Код для следующего 30-секундного окна: текущий уже мог быть потрачен."""
    return totp.code_at(secret, max(time.time(), after))


# ---------------------------------------------------------------- этап 1
FAKE_DNS: dict[str, list[str]] = {}


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    """Тесты не ходят в настоящий DNS: имя резолвится по таблице FAKE_DNS."""
    import ipaddress

    from app import verify

    FAKE_DNS.clear()

    async def resolve(host):
        try:
            return [ipaddress.ip_address(host)]
        except ValueError:
            return [ipaddress.ip_address(x) for x in FAKE_DNS.get(host, [])]

    async def lookup(host):
        # имена поверхности атаки (app/surface.py): нет в таблице - имя не резолвится
        return verify.Lookup(addresses=await resolve(host))

    monkeypatch.setattr(verify, "resolve", resolve)
    monkeypatch.setattr(verify, "lookup", lookup)
    yield FAKE_DNS


def scanner_client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
        headers={"authorization": f"Bearer {SCANNER_TOKEN}"},
    )


async def make_asset(c, kind="host", target="192.0.2.10", name=None, **extra):
    body = {"name": name or target, "kind": kind, "target": target, **extra}
    r = await c.post("/api/assets", json=body)
    if r.status_code == 403 and r.json().get("detail") == "elevation_required":
        # объект админа одобряется сразу, а одобрение - с подтверждением пароля (как в интерфейсе)
        await elevate(c)
        r = await c.post("/api/assets", json=body)
    assert r.status_code == 201, r.text
    return r.json()


async def add_rule(c, kind, value):
    await elevate(c)
    r = await c.post("/api/scope-rules", json={"kind": kind, "value": value})
    assert r.status_code == 201, r.text
    return r.json()


PW_VIEWER = "Viewer-pass-0001"
