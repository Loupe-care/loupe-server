from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from loupe_api.config import Settings
from loupe_api.crypto import (
    CryptoVerificationError,
    load_factory_ca_public_key,
    verify_loupe_archive,
)
from loupe_api.db import AnalysisResult, BodySite, Capture, Device, Job, User
from loupe_api.schemas import (
    AnalysisResultResponse,
    BodySiteCreateRequest,
    BodySiteResponse,
    CaptureResponse,
    CaptureResultsResponse,
    CaptureUploadResponse,
)
from loupe_api.security import get_app_settings, get_current_user, get_db
from loupe_api.storage import StorageBackend

router = APIRouter(prefix="/api/v1", tags=["captures"])


def _get_storage(request: Request) -> StorageBackend:
    return request.app.state.storage


def _get_factory_ca_pubkey(request: Request, settings: Settings):
    cached = getattr(request.app.state, "factory_ca_pubkey", None)
    if cached is not None:
        return cached
    try:
        return load_factory_ca_public_key(
            pubkey_b64=settings.factory_ca_pubkey_b64,
            pubkey_pem=settings.factory_ca_pubkey_pem,
        )
    except CryptoVerificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


def _parse_iso_utc(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid captured_at_utc timestamp: {value}",
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@router.post(
    "/body-sites",
    response_model=BodySiteResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_body_site(
    body: BodySiteCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> BodySiteResponse:
    site = BodySite(user_id=current_user.id, label=body.label, notes=body.notes)
    db.add(site)
    db.commit()
    db.refresh(site)
    return BodySiteResponse.model_validate(site)


@router.get("/body-sites", response_model=list[BodySiteResponse])
def list_body_sites(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[BodySiteResponse]:
    sites = db.scalars(
        select(BodySite)
        .where(BodySite.user_id == current_user.id)
        .order_by(BodySite.created_at.desc())
    ).all()
    return [BodySiteResponse.model_validate(s) for s in sites]


@router.post(
    "/captures",
    response_model=CaptureUploadResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_capture(
    request: Request,
    file: UploadFile = File(...),
    body_site_id: uuid.UUID | None = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> CaptureUploadResponse:
    max_bytes = settings.max_upload_bytes
    chunks: list[bytes] = []
    total_read = 0
    chunk_size = 1024 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Upload exceeds maximum allowed size of {max_bytes} bytes",
            )
        chunks.append(chunk)
    archive_bytes = b"".join(chunks)
    factory_ca_pubkey = _get_factory_ca_pubkey(request, settings)

    try:
        verified = verify_loupe_archive(archive_bytes, factory_ca_pubkey)
    except CryptoVerificationError as exc:
        raise HTTPException(
            status_code=422,
            detail=f".loupe archive verification failed: {exc}",
        ) from exc

    serial = str(verified.device_cert["serial"])
    device = db.scalar(select(Device).where(Device.serial_number == serial))
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device {serial} is not registered or claimed",
        )
    if device.owner_user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Device is not owned by the authenticated user",
        )

    if body_site_id is not None:
        site = db.get(BodySite, body_site_id)
        if site is None or site.user_id != current_user.id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Body site not found",
            )

    capture_counter = int(verified.manifest["capture_counter"])
    existing = db.scalar(
        select(Capture).where(
            Capture.device_id == device.id,
            Capture.capture_counter == capture_counter,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Capture counter {capture_counter} already exists for device {serial}"
            ),
        )

    captured_at = _parse_iso_utc(str(verified.manifest["captured_at_utc"]))
    capture_id = uuid.uuid4()
    storage_key = f"captures/{current_user.id}/{serial}/{capture_id}.loupe"

    storage = _get_storage(request)
    stored_key = storage.put(
        storage_key, archive_bytes, content_type="application/x-loupe"
    )

    capture = Capture(
        id=capture_id,
        user_id=current_user.id,
        device_id=device.id,
        body_site_id=body_site_id,
        capture_counter=capture_counter,
        captured_at_utc=captured_at,
        archive_storage_key=stored_key,
        archive_size_bytes=verified.archive_size_bytes,
        archive_sha256=verified.archive_sha256,
        signature_verified=True,
        telemetry_json=verified.manifest.get("telemetry", {}),
    )
    db.add(capture)

    analysis = AnalysisResult(
        capture_id=capture_id,
        pipeline_kind="loupe_core_server",
        pipeline_version=settings.loupe_core_version,
        status="queued",
    )
    db.add(analysis)
    db.flush()

    job = Job(
        job_type="process_capture",
        payload_json={
            "capture_id": str(capture_id),
            "archive_storage_key": stored_key,
            "analysis_result_id": str(analysis.id),
        },
        status="queued",
    )
    db.add(job)

    if verified.manifest.get("firmware_version"):
        device.firmware_version = str(verified.manifest["firmware_version"])

    db.commit()
    db.refresh(capture)
    db.refresh(job)

    return CaptureUploadResponse(
        capture=CaptureResponse.model_validate(capture),
        job_id=job.id,
        analysis_result_id=analysis.id,
    )


@router.get("/captures", response_model=list[CaptureResponse])
def list_captures(
    device_id: uuid.UUID | None = Query(default=None),
    body_site_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[CaptureResponse]:
    stmt = select(Capture).where(Capture.user_id == current_user.id)
    if device_id is not None:
        stmt = stmt.where(Capture.device_id == device_id)
    if body_site_id is not None:
        stmt = stmt.where(Capture.body_site_id == body_site_id)
    stmt = stmt.order_by(Capture.captured_at_utc.desc()).offset(offset).limit(limit)
    captures = db.scalars(stmt).all()
    return [CaptureResponse.model_validate(c) for c in captures]


@router.get("/captures/{capture_id}/results", response_model=CaptureResultsResponse)
def get_capture_results(
    capture_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> CaptureResultsResponse:
    capture = db.get(Capture, capture_id)
    if capture is None or capture.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Capture not found",
        )

    results = db.scalars(
        select(AnalysisResult)
        .where(AnalysisResult.capture_id == capture.id)
        .order_by(AnalysisResult.created_at.desc())
    ).all()
    return CaptureResultsResponse(
        capture=CaptureResponse.model_validate(capture),
        results=[AnalysisResultResponse.model_validate(r) for r in results],
    )


@router.get("/captures/{capture_id}/results/{result_id}/artifacts/{artifact_name}")
def get_result_artifact(
    capture_id: uuid.UUID,
    result_id: uuid.UUID,
    artifact_name: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    capture = db.get(Capture, capture_id)
    if capture is None or capture.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Capture not found",
        )

    result = db.get(AnalysisResult, result_id)
    if result is None or result.capture_id != capture.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis result not found",
        )

    artifacts = result.artifacts_json or {}
    storage_key = artifacts.get(artifact_name)
    if not storage_key or not isinstance(storage_key, str):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found",
        )

    storage = _get_storage(request)
    try:
        data = storage.get(storage_key)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found",
        ) from exc

    return Response(
        content=data,
        media_type="image/png",
        headers={"Cache-Control": "private, max-age=3600"},
    )
