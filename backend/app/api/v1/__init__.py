"""API v1 routers package."""

from fastapi import APIRouter

from app.api.v1.logs import router as logs_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(logs_router)

__all__ = ["api_v1_router"]
