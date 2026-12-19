from fastapi import APIRouter

from app.api.v1 import alerts, capture, health, inventory, packets, reports, sessions, settings, traffic

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router)
api_router.include_router(capture.router)
api_router.include_router(sessions.router)
api_router.include_router(packets.router)
api_router.include_router(traffic.router)
api_router.include_router(inventory.router)
api_router.include_router(alerts.router)
api_router.include_router(reports.router)
api_router.include_router(settings.router)
