import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError

from app import dbroles, errors, jobs, panel_errors, retention, scan_approval, secretbox, sessions
from app.api import alerts as alerts_api
from app.api import asset_tasks as asset_tasks_api
from app.api import assets, auth, collector, findings, health, internal, k8s, match, scope_rules, users, vulns
from app.api import audit as audit_api
from app.api import branding as branding_api
from app.api import ci as ci_api
from app.api import hardening as hardening_api
from app.api import jobs as jobs_api
from app.api import notify as notify_api
from app.api import overview as overview_api
from app.api import panel_errors as panel_errors_api
from app.api import probe as probe_api
from app.api import reports as reports_api
from app.api import retention as retention_api
from app.api import search as search_api
from app.api import selfcheck as selfcheck_api
from app.api import system as system_api
from app.api import threshold as threshold_api
from app.api import tokens as tokens_api
from app.bootstrap import ensure_admin
from app.buildinfo import build_id
from app.collector import report as report_limit
from app.collector import service as collector_service
from app.config import get_settings
from app.db import create_engine_and_factory
from app.selfcheck import service as selfcheck
from app.selfcheck.sources import MAX_SBOM

log = logging.getLogger("kaskan.main")

MAX_BODY = 1024 * 1024  # байт; у отчетов коллектора свой предел (app/collector/report.py)
CSRF_HEADER = "x-kaskan-request"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _body_limit(path: str) -> int:
    # отчеты коллектора (до 64 МБ gzip); эндпоинты сами читают тело с пределом
    if path == "/api/collector/report" or (
        path.endswith(("/report", "/k8s")) and path.startswith(("/api/assets/", "/internal/jobs/"))
    ):
        return report_limit.MAX_COMPRESSED
    if path == "/api/ci/sbom":
        return 20 * 1024 * 1024
    if path == "/internal/selfcheck/sbom":
        return MAX_SBOM  # SBOM образа сканера (app/selfcheck)
    if path == "/api/branding":
        return 2 * 1024 * 1024  # два логотипа по 512 КБ в base64 (app/api/branding.py)
    return MAX_BODY


async def _purge_loop(factory) -> None:
    while True:
        try:
            async with factory() as db:
                await sessions.purge_expired(db)
            async with factory() as db:
                await panel_errors.prune(db)
                await db.commit()
        except Exception:  # noqa: BLE001
            log.exception("session purge failed")
        try:
            # сроки хранения истории: раз в сутки ночью (app/retention.py)
            await retention.maybe_run(factory)
        except Exception:  # noqa: BLE001
            log.exception("retention purge failed")
        await asyncio.sleep(600)


async def _maintenance_loop(factory, interval: int) -> None:
    """Планировщик расписаний и сторож зависших задач."""
    while True:
        try:
            async with factory() as db:
                done = await jobs.maintenance(db)
            if done and (done["reaped"] or done["queued"]):
                log.info("maintenance: %s", done)
        except Exception:  # noqa: BLE001
            log.exception("maintenance failed")
        await asyncio.sleep(interval)


SELFCHECK_DELAY = 30  # секунд после старта: фронтенд и сканер успевают подняться


async def _selfcheck_loop(factory) -> None:
    """Самопроверка (app/selfcheck): SBOM компонентов при старте и раз в сутки; пока какого-то
    источника нет - раз в час. Пересопоставление после обновления баз делает matcher сам."""
    await asyncio.sleep(SELFCHECK_DELAY)
    while True:
        complete = False
        try:
            complete = await selfcheck.run(factory)
        except Exception:  # noqa: BLE001
            log.exception("selfcheck failed")
        await asyncio.sleep(86400 if complete else 3600)


def create_app() -> FastAPI:
    settings = get_settings()
    logging.basicConfig(level=logging.DEBUG if settings.debug else logging.INFO)
    engine, factory = create_engine_and_factory(settings.db_url, "backend")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if not secretbox.configured():
            raise RuntimeError("KASKAN_SECRET_KEY is missing or shorter than 32 characters (openssl rand -hex 32)")
        # роли сервисов и их права - сразу после миграций, до того как feeds, matcher и notifier
        # дождутся здорового бэкенда (app/dbroles.py)
        await dbroles.apply(engine, settings)
        await ensure_admin(factory, settings)
        async with factory() as db:
            await secretbox.migrate(db)
            await db.commit()
        async with factory() as db:
            # однократно: разрешения из правил области переходят в объекты (app/scan_approval.py)
            await scan_approval.migrate(db)
            await db.commit()
        async with factory() as db:
            # ключ SSH панели создается заранее, а не посреди выдачи задачи
            await collector_service.ssh_keypair(db)
            await db.commit()
        # номер сборки - хэш кода образа: считаем один раз до первого запроса, не в обработчике
        await asyncio.to_thread(build_id)
        # ошибки фоновых циклов бэкенда - в журнал ошибок панели
        panel_errors.install(factory, "backend")
        tasks = [asyncio.create_task(_purge_loop(factory))]
        if settings.maintenance_interval > 0:
            tasks.append(asyncio.create_task(_maintenance_loop(factory, settings.maintenance_interval)))
        if settings.selfcheck:
            # объект «эта панель» виден сразу после старта, SBOM подтянутся следом
            async with factory() as db:
                await selfcheck.ensure_asset(db)
                await db.commit()
            tasks.append(asyncio.create_task(_selfcheck_loop(factory)))
        yield
        for task in tasks:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await engine.dispose()

    app = FastAPI(
        title=settings.app_name,
        version=settings.version,
        # схему API показываем только в отладке: в рабочей панели это лишняя карта поверхности
        docs_url="/api/docs" if settings.debug else None,
        openapi_url="/api/openapi.json" if settings.debug else None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.engine = engine
    app.state.session_factory = factory
    app.add_middleware(panel_errors.PanelErrorMiddleware)
    app.add_exception_handler(DBAPIError, errors.db_value_error)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Потолок тела: запрос читается раньше, чем проверяется сессия.
        raw = request.headers.get("content-length")
        if raw and raw.isdigit() and int(raw) > _body_limit(request.url.path):
            return JSONResponse({"detail": "too_large"}, status.HTTP_413_CONTENT_TOO_LARGE)
        # Защита от CSRF. Кука сессии SameSite=Strict, и вдобавок каждый
        # изменяющий запрос обязан нести свой заголовок: чужая страница не
        # может его поставить без CORS-разрешения, а мы его не выдаем.
        if (
            request.method not in _SAFE_METHODS
            and request.url.path.startswith("/api/")
            and request.headers.get(CSRF_HEADER) != "1"
            # токен API идет в заголовке: браузер сам его не подставит, CSRF не грозит
            and not request.headers.get("authorization", "").lower().startswith("bearer kat_")
        ):
            return JSONResponse({"detail": "csrf"}, status.HTTP_403_FORBIDDEN)
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
            # сборка бэкенда: по ней видно, с каким образом говорила вкладка (app/buildinfo.py)
            response.headers["X-Kaskan-Build"] = build_id()
        return response

    app.include_router(health.router, prefix="/api")
    app.include_router(auth.router, prefix="/api")
    app.include_router(users.router, prefix="/api")
    app.include_router(users.settings_router, prefix="/api")
    app.include_router(audit_api.router, prefix="/api")
    app.include_router(assets.router, prefix="/api")
    app.include_router(asset_tasks_api.router, prefix="/api")
    app.include_router(jobs_api.router, prefix="/api")
    app.include_router(scope_rules.router, prefix="/api")
    app.include_router(findings.router, prefix="/api")
    app.include_router(vulns.router, prefix="/api")
    app.include_router(collector.router, prefix="/api")
    app.include_router(probe_api.router, prefix="/api")
    app.include_router(match.router, prefix="/api")
    app.include_router(k8s.router, prefix="/api")
    app.include_router(hardening_api.router, prefix="/api")
    app.include_router(notify_api.router, prefix="/api")
    app.include_router(alerts_api.router, prefix="/api")
    app.include_router(reports_api.router, prefix="/api")
    app.include_router(tokens_api.router, prefix="/api")
    app.include_router(overview_api.router, prefix="/api")
    app.include_router(search_api.router, prefix="/api")
    app.include_router(ci_api.router, prefix="/api")
    app.include_router(system_api.router, prefix="/api")
    app.include_router(panel_errors_api.router, prefix="/api")
    app.include_router(retention_api.router, prefix="/api")
    app.include_router(branding_api.router, prefix="/api")
    app.include_router(threshold_api.router, prefix="/api")
    app.include_router(selfcheck_api.router, prefix="/api")
    app.include_router(internal.router)
    return app


app = create_app()
