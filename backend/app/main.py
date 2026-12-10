from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.app.api.v1 import alerts, analyze, statistics
from backend.app.api.v1.router import api_router
from backend.app.core.config import get_settings
from backend.app.core.database import Base, engine
from backend.app.core.phase_three_migration import migrate_phase_three_schema
from backend.app.core.schema_migrations import migrate_phase_two_schema
from backend.app.models import alert, capture, capture_session, connection, packet  # noqa: F401
from backend.app.services.sniffer import capture_manager


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    migrate_phase_two_schema(engine)
    migrate_phase_three_schema(engine)
    capture_manager.recover_stale_sessions()
    try:
        yield
    finally:
        capture_manager.stop_all()


settings = get_settings()
app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)
app.include_router(api_router, prefix=settings.api_v1_prefix)
app.include_router(alerts.router, prefix="/api/alerts", tags=["alerts"])
app.include_router(analyze.router, prefix="/api/analyze", tags=["analysis"])
app.include_router(statistics.router, prefix="/api/statistics", tags=["statistics"])


@app.get("/health", tags=["health"])
def health_check() -> dict[str, str]:
    return {"status": "ok"}
