from __future__ import annotations

import base64
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from loupe_api.config import Settings
from loupe_api.crypto import (
    CryptoVerificationError,
    load_factory_ca_public_key,
    verify_challenge_signature,
    verify_device_certificate,
)
from loupe_api.db import Device, DeviceChallenge, User, utcnow
from loupe_api.schemas import (
    ChallengeRequest,
    ChallengeResponse,
    DeviceClaimRequest,
    DeviceResponse,
    DeviceUnlinkRequest,
)
from loupe_api.security import (
    get_app_settings,
    get_current_user,
    get_db,
    verify_password,
)

router = APIRouter(prefix="/api/v1/devices", tags=["devices"])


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


def _as_aware_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@router.post(
    "/challenge", response_model=ChallengeResponse, status_code=status.HTTP_201_CREATED
)
def create_challenge(
    body: ChallengeRequest | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> ChallengeResponse:
    req = body or ChallengeRequest()
    nonce_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    expires_at = utcnow() + timedelta(seconds=settings.challenge_ttl_seconds)

    challenge = DeviceChallenge(
        user_id=current_user.id,
        nonce_b64=nonce_b64,
        purpose=req.purpose,
        expires_at=expires_at,
    )
    db.add(challenge)
    db.commit()
    db.refresh(challenge)

    return ChallengeResponse(
        challenge_id=challenge.id,
        nonce_b64=challenge.nonce_b64,
        purpose=challenge.purpose,
        expires_at=_as_aware_utc(challenge.expires_at),
    )


@router.post("/claim", response_model=DeviceResponse)
def claim_device(
    body: DeviceClaimRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> DeviceResponse:
    challenge = db.get(DeviceChallenge, body.challenge_id)
    if challenge is None or challenge.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Challenge not found",
        )
    if challenge.purpose != "claim":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Challenge purpose must be 'claim'",
        )
    if challenge.used_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge has already been used",
        )
    if _as_aware_utc(challenge.expires_at) < utcnow():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Challenge has expired",
        )

    factory_ca_pubkey = _get_factory_ca_pubkey(request, settings)
    try:
        device_pubkey = verify_device_certificate(body.device_cert, factory_ca_pubkey)
        verify_challenge_signature(
            device_pubkey=device_pubkey,
            nonce_b64=challenge.nonce_b64,
            counter=body.counter,
            sig_b64=body.sig_b64,
        )
    except CryptoVerificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    serial = str(body.device_cert["serial"])
    device = db.scalar(select(Device).where(Device.serial_number == serial))
    now = utcnow()

    if device is not None:
        cert_pubkey = str(body.device_cert["pubkey_b64"])
        cert_mcu_uid = str(body.device_cert["mcu_uid_sha256"])
        if device.pubkey_b64 != cert_pubkey or device.mcu_uid_sha256 != cert_mcu_uid:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Device certificate identity does not match registered hardware record",
            )
        if device.owner_user_id is not None and device.owner_user_id != current_user.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Device is already claimed by another user",
            )
        if body.counter <= device.last_counter:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Monotonic counter replay detected: received {body.counter}, "
                    f"last seen {device.last_counter}"
                ),
            )
        if device.lifecycle_status == "retired":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Retired devices cannot be claimed",
            )

        device.owner_user_id = current_user.id
        device.last_counter = body.counter
        device.claimed_at = now
        device.lifecycle_status = "active"
        if body.nickname is not None:
            device.nickname = body.nickname
        if body.firmware_version is not None:
            device.firmware_version = body.firmware_version
    else:
        device = Device(
            serial_number=serial,
            hw_rev=str(body.device_cert["hw_rev"]),
            mcu_uid_sha256=str(body.device_cert["mcu_uid_sha256"]),
            pubkey_b64=str(body.device_cert["pubkey_b64"]),
            device_cert_json=body.device_cert,
            lcal_version=int(body.device_cert.get("lcal_version", 1)),
            lcal_sha256=str(body.device_cert["lcal_sha256"]),
            last_counter=body.counter,
            firmware_version=body.firmware_version,
            nickname=body.nickname,
            owner_user_id=current_user.id,
            claimed_at=now,
            lifecycle_status="active",
            qc_passed=True,
        )
        db.add(device)

    challenge.used_at = now
    db.commit()
    db.refresh(device)
    return DeviceResponse.model_validate(device)


@router.get("", response_model=list[DeviceResponse])
def list_devices(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DeviceResponse]:
    devices = db.scalars(
        select(Device)
        .where(Device.owner_user_id == current_user.id)
        .order_by(Device.created_at.desc())
    ).all()
    return [DeviceResponse.model_validate(d) for d in devices]


@router.post("/{device_id}/unlink", response_model=DeviceResponse)
def unlink_device(
    device_id: uuid.UUID,
    body: DeviceUnlinkRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DeviceResponse:
    if not verify_password(body.password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Password confirmation failed",
        )

    device = db.get(Device, device_id)
    if device is None or device.owner_user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Device not found",
        )

    device.owner_user_id = None
    device.claimed_at = None
    device.nickname = None
    if device.lifecycle_status == "active":
        device.lifecycle_status = "in_stock"
    db.commit()
    db.refresh(device)
    return DeviceResponse.model_validate(device)
