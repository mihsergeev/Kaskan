from fastapi import APIRouter, Response, status
from sqlalchemy import text

from app.buildinfo import build_id
from app.config import get_settings
from app.deps import DbDep
from app.schemas import HealthOut

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthOut)
async def health(response: Response, db: DbDep) -> HealthOut:
    try:
        await db.execute(text("SELECT 1"))
        db_state = "ok"
    except Exception:  # noqa: BLE001
        db_state = "down"
        # 503: healthcheck контейнера перезапустит бэкенд с мертвым пулом
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthOut(
        status="ok" if db_state == "ok" else "degraded",
        version=get_settings().version,
        build=build_id(),
        db=db_state,
    )
