from fastapi import APIRouter

from backend.app.api.v1 import alerts, analyze, capture, connections, packets, statistics

api_router = APIRouter()
api_router.include_router(packets.router, prefix="/packets", tags=["packets"])
api_router.include_router(connections.router, prefix="/connections", tags=["connections"])
api_router.include_router(capture.router, prefix="/captures", tags=["captures"])
api_router.include_router(capture.live_router, prefix="/capture", tags=["live capture"])
api_router.include_router(statistics.router, prefix="/statistics", tags=["statistics"])
api_router.include_router(analyze.router, prefix="/analyze", tags=["analysis"])
api_router.include_router(alerts.router, prefix="/alerts", tags=["alerts"])
