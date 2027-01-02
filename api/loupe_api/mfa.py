from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import pyotp
from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from loupe_api.config import Settings
from loupe_api.db import User, UserPasskey, WebAuthnChallenge


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _normalize_code(code: str) -> str:
    return "".join(ch for ch in code.strip().upper() if ch.isalnum())


def _hash_backup_code(code: str) -> str:
    return hashlib.sha256(_normalize_code(code).encode("utf-8")).hexdigest()


def generate_totp_setup(user: User, issuer: str = "Loupe") -> tuple[str, str]:
    """Generate a pending Base32 TOTP secret (not enabled until confirmed)."""
    secret = pyotp.random_base32()
    user.totp_secret = secret
    user.totp_enabled = False
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=user.email, issuer_name=issuer)
    return secret, uri


def confirm_totp_setup(user: User, code: str) -> list[str]:
    """Verify initial TOTP code, enable TOTP, and generate 8 single-use backup codes."""
    if not user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TOTP setup has not been initiated",
        )
    totp = pyotp.TOTP(user.totp_secret)
    if not totp.verify(_normalize_code(code), valid_window=1):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid authenticator code",
        )
    backup_codes = [
        f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
        for _ in range(8)
    ]
    user.totp_enabled = True
    user.totp_backup_codes_json = [_hash_backup_code(c) for c in backup_codes]
    return backup_codes


def verify_totp_or_backup(user: User, code: str) -> bool:
    """Verify a 6-digit TOTP code or consume a single-use backup code."""
    if not user.totp_enabled or not user.totp_secret:
        return True
    cleaned = _normalize_code(code)
    if not cleaned:
        return False
    totp = pyotp.TOTP(user.totp_secret)
    if totp.verify(cleaned, valid_window=1):
        return True

    hashed = _hash_backup_code(cleaned)
    stored = list(user.totp_backup_codes_json or [])
    if hashed in stored:
        stored.remove(hashed)
        user.totp_backup_codes_json = stored
        return True
    return False


def disable_totp(user: User) -> None:
    user.totp_secret = None
    user.totp_enabled = False
    user.totp_backup_codes_json = []


def resolve_webauthn_rp(request: Request, settings: Settings) -> tuple[str, str, str]:
    """Resolve (rp_id, rp_name, expected_origin) strictly from server configuration.

    Never trusts caller-supplied Origin/Host headers when WEBAUTHN_ORIGIN or
    WEBAUTHN_RP_ID are unset; derives from settings.app_base_url instead.
    """
    if settings.webauthn_origin.strip():
        expected_origin = settings.webauthn_origin.strip().rstrip("/")
    else:
        parsed_base = urlparse(settings.app_base_url.strip())
        if parsed_base.scheme and parsed_base.netloc:
            expected_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
        else:
            expected_origin = "http://localhost:8080"

    parsed_origin = urlparse(expected_origin)
    if settings.webauthn_rp_id.strip():
        rp_id = settings.webauthn_rp_id.strip()
    elif parsed_origin.hostname:
        rp_id = parsed_origin.hostname
    else:
        rp_id = "localhost"

    rp_name = settings.webauthn_rp_name.strip() or "Loupe"
    return rp_id, rp_name, expected_origin


def begin_passkey_registration(
    db: Session,
    user: User,
    *,
    rp_id: str,
    rp_name: str,
    ttl_seconds: int = 300,
) -> tuple[uuid.UUID, dict[str, Any]]:
    existing = db.scalars(
        select(UserPasskey).where(UserPasskey.user_id == user.id)
    ).all()
    exclude = [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(pk.credential_id))
        for pk in existing
    ]
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name=rp_name,
        user_id=user.id.bytes,
        user_name=user.email,
        user_display_name=user.display_name or user.email,
        exclude_credentials=exclude,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    challenge = WebAuthnChallenge(
        user_id=user.id,
        challenge_b64=bytes_to_base64url(options.challenge),
        purpose="register",
        expires_at=_utcnow() + timedelta(seconds=ttl_seconds),
    )
    db.add(challenge)
    db.commit()
    db.refresh(challenge)
    return challenge.id, json.loads(options_to_json(options))


def finish_passkey_registration(
    db: Session,
    user: User,
    *,
    challenge_id: uuid.UUID,
    credential: dict[str, Any],
    label: str | None,
    rp_id: str,
    expected_origin: str,
) -> UserPasskey:
    challenge = db.get(WebAuthnChallenge, challenge_id)
    now = _utcnow()
    if (
        challenge is None
        or challenge.purpose != "register"
        or challenge.user_id != user.id
        or challenge.used_at is not None
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or already-used passkey registration challenge",
        )
    expires = challenge.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires < now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passkey registration challenge has expired",
        )

    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(challenge.challenge_b64),
            expected_rp_id=rp_id,
            expected_origin=expected_origin,
            require_user_verification=False,
        )
    except (InvalidRegistrationResponse, ValueError, KeyError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Passkey registration verification failed: {exc}",
        ) from exc

    cred_id_b64 = bytes_to_base64url(verified.credential_id)
    dup = db.scalar(
        select(UserPasskey).where(UserPasskey.credential_id == cred_id_b64)
    )
    if dup is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This passkey is already registered",
        )

    challenge.used_at = now
    transports = []
    if isinstance(credential.get("response"), dict):
        raw_t = credential["response"].get("transports")
        if isinstance(raw_t, list):
            transports = [str(t) for t in raw_t if isinstance(t, str)]

    clean_label = (label or "").strip()[:80] or "Passkey"
    passkey = UserPasskey(
        user_id=user.id,
        credential_id=cred_id_b64,
        public_key_b64=bytes_to_base64url(verified.credential_public_key),
        sign_count=int(verified.sign_count),
        label=clean_label,
        transports_json=transports,
    )
    db.add(passkey)
    db.commit()
    db.refresh(passkey)
    return passkey


def begin_passkey_authentication(
    db: Session,
    *,
    email: str | None,
    rp_id: str,
    ttl_seconds: int = 300,
) -> tuple[uuid.UUID, dict[str, Any]]:
    user: User | None = None
    allow: list[PublicKeyCredentialDescriptor] | None = None
    if email and email.strip():
        user = db.scalar(select(User).where(User.email == email.strip().lower()))
        if user is not None:
            pks = db.scalars(
                select(UserPasskey).where(UserPasskey.user_id == user.id)
            ).all()
            if pks:
                allow = [
                    PublicKeyCredentialDescriptor(
                        id=base64url_to_bytes(pk.credential_id)
                    )
                    for pk in pks
                ]

    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=allow,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    challenge = WebAuthnChallenge(
        user_id=user.id if user is not None else None,
        challenge_b64=bytes_to_base64url(options.challenge),
        purpose="authenticate",
        expires_at=_utcnow() + timedelta(seconds=ttl_seconds),
    )
    db.add(challenge)
    db.commit()
    db.refresh(challenge)
    return challenge.id, json.loads(options_to_json(options))


def finish_passkey_authentication(
    db: Session,
    *,
    challenge_id: uuid.UUID,
    credential: dict[str, Any],
    rp_id: str,
    expected_origin: str,
) -> tuple[User, UserPasskey]:
    challenge = db.get(WebAuthnChallenge, challenge_id)
    now = _utcnow()
    if (
        challenge is None
        or challenge.purpose != "authenticate"
        or challenge.used_at is not None
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or already-used passkey authentication challenge",
        )
    expires = challenge.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires < now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey authentication challenge has expired",
        )

    raw_id = str(credential.get("id") or credential.get("rawId") or "").strip()
    if not raw_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing credential id",
        )

    passkey = db.scalar(
        select(UserPasskey).where(UserPasskey.credential_id == raw_id)
    )
    if passkey is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey not recognized",
        )
    if challenge.user_id is not None and passkey.user_id != challenge.user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Passkey does not match requested account",
        )

    user = db.get(User, passkey.user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account not found",
        )

    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(challenge.challenge_b64),
            expected_rp_id=rp_id,
            expected_origin=expected_origin,
            credential_public_key=base64url_to_bytes(passkey.public_key_b64),
            credential_current_sign_count=int(passkey.sign_count),
            require_user_verification=False,
        )
    except (InvalidAuthenticationResponse, ValueError, KeyError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Passkey verification failed: {exc}",
        ) from exc

    challenge.used_at = now
    passkey.sign_count = int(verified.new_sign_count)
    passkey.last_used_at = now
    db.commit()
    db.refresh(user)
    db.refresh(passkey)
    return user, passkey
