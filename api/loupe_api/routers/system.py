from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from loupe_api.config import Settings
from loupe_api.schemas import CapabilitiesResponse, HealthResponse
from loupe_api.security import get_app_settings, get_db

router = APIRouter(tags=["system"])


@router.get("/healthz", response_model=HealthResponse)
def healthz(db: Session = Depends(get_db)) -> HealthResponse:
    db.execute(text("SELECT 1"))
    return HealthResponse(status="ok", db="ok")


@router.get("/api/v1/capabilities", response_model=CapabilitiesResponse)
def capabilities(
    settings: Settings = Depends(get_app_settings),
) -> CapabilitiesResponse:
    return CapabilitiesResponse(
        server_version=settings.server_version,
        loupe_core_version=settings.loupe_core_version,
        storage_mode=settings.storage_driver,
        ai_feedback_enabled=settings.ai_feedback_enabled,
        registration_open=settings.registration_open,
        ops_enabled=settings.enable_ops_module,
    )
