from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import logging
import uuid
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from loupe_api.config import Settings
from loupe_api.db import (
    BodySite,
    Capture,
    Device,
    DeviceChallenge,
    Order,
    RMA,
    User,
    UserPasskey,
    WebAuthnChallenge,
)
from loupe_api.mailer import send_password_reset_email, send_welcome_email
from loupe_api.mfa import (
    begin_passkey_authentication,
    begin_passkey_registration,
    confirm_totp_setup,
    disable_totp,
    finish_passkey_authentication,
    finish_passkey_registration,
    generate_totp_setup,
    resolve_webauthn_rp,
    verify_totp_or_backup,
)
from loupe_api.schemas import (
    AuthResponse,
    DeleteAccountRequest,
    ForgotPasswordRequest,
    LoginRequest,
    MfaStatusResponse,
    PasskeyLoginOptionsRequest,
    PasskeyLoginVerifyRequest,
    PasskeyOptionsResponse,
    PasskeyRegisterVerifyRequest,
    PasskeySummary,
    RefreshRequest,
    RegisterRequest,
    ResetPasswordRequest,
    StatusMessageResponse,
    TokenPairResponse,
    TotpConfirmRequest,
    TotpConfirmResponse,
    TotpDisableRequest,
    TotpSetupResponse,
    UserResponse,
)

logger = logging.getLogger(__name__)
from loupe_api.security import (
    create_password_reset_token,
    create_token_pair,
    decode_password_reset_token,
    decode_token,
    get_app_settings,
    get_current_user,
    get_db,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
web_router = APIRouter(tags=["auth-web"])


@web_router.get("/reset-password", response_class=HTMLResponse)
def reset_password_page() -> HTMLResponse:
    return HTMLResponse(
        content="""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Loupe — Reset Your Password</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 20px;
      background: #F5F4F0;
      color: #191918;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .card {
      width: 100%;
      max-width: 400px;
      background: #FFFFFF;
      border: 1px solid #DEDCD5;
      border-radius: 12px;
      padding: 28px;
      box-shadow: 0 2px 12px rgba(25, 25, 24, 0.05);
    }
    h1 { margin: 0 0 6px; font-size: 1.35rem; font-weight: 600; }
    p { margin: 0 0 20px; color: #5E5D58; font-size: 0.92rem; line-height: 1.45; }
    label { display: block; font-size: 0.82rem; font-weight: 500; margin-bottom: 6px; color: #3A3936; }
    input {
      width: 100%;
      padding: 10px 12px;
      border: 1px solid #C9C7BF;
      border-radius: 8px;
      margin-bottom: 14px;
      font-size: 0.95rem;
      background: #FAFAF8;
      color: #191918;
    }
    button {
      width: 100%;
      padding: 11px;
      border: none;
      border-radius: 8px;
      background: #191918;
      color: #F5F4F0;
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
    }
    button:disabled { opacity: 0.55; cursor: not-allowed; }
    .msg {
      margin-top: 14px;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 0.88rem;
      display: none;
    }
    .msg.ok { display: block; background: #ECF7F0; color: #175C36; border: 1px solid #B7E0C6; }
    .msg.err { display: block; background: #FDF0EF; color: #8A2520; border: 1px solid #F0C4C1; }
  </style>
</head>
<body>
  <main class="card">
    <h1>Reset Your Password</h1>
    <p>Choose a new password for your Loupe account (at least 8 characters).</p>
    <form id="reset-form">
      <label for="new-password">New password</label>
      <input id="new-password" type="password" minlength="8" maxlength="128" required autocomplete="new-password" />
      <label for="confirm-password">Confirm password</label>
      <input id="confirm-password" type="password" minlength="8" maxlength="128" required autocomplete="new-password" />
      <button id="submit-btn" type="submit">Update Password</button>
    </form>
    <div id="status-msg" class="msg" role="status"></div>
  </main>
  <script>
    const params = new URLSearchParams(window.location.search);
    const token = (params.get("token") || "").trim();
    const form = document.getElementById("reset-form");
    const msg = document.getElementById("status-msg");
    const btn = document.getElementById("submit-btn");

    function show(kind, text) {
      msg.className = "msg " + kind;
      msg.textContent = text;
    }

    if (!token) {
      show("err", "Missing reset token. Please open the full link from your email.");
      btn.disabled = true;
    }

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const pw = document.getElementById("new-password").value;
      const cf = document.getElementById("confirm-password").value;
      if (pw !== cf) {
        show("err", "Passwords do not match.");
        return;
      }
      btn.disabled = true;
      try {
        const res = await fetch("/api/v1/auth/reset-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token, new_password: pw }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          show("err", data.detail || "Reset link is invalid or expired.");
          btn.disabled = false;
          return;
        }
        show("ok", "Password updated. You can now sign in from the Loupe app.");
        form.reset();
      } catch (_err) {
        show("err", "Network error. Please try again.");
        btn.disabled = false;
      }
    });
  </script>
</body>
</html>"""
    )


@router.post(
    "/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED
)
def register(
    body: RegisterRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthResponse:
    if not settings.registration_open:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Registration is closed on this server",
        )

    normalized_email = body.email.strip().lower()
    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    user = User(
        email=normalized_email,
        password_hash=hash_password(body.password),
        display_name=body.display_name,
        role="user",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    if settings.email_enabled:
        background_tasks.add_task(
            send_welcome_email,
            settings,
            to_email=user.email,
            display_name=user.display_name,
        )

    tokens = create_token_pair(user, settings)
    return AuthResponse(user=UserResponse.model_validate(user), **tokens)


@router.post("/login", response_model=AuthResponse)
def login(
    body: LoginRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthResponse:
    normalized_email = body.email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is None or not verify_password(body.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if user.totp_enabled:
        if not body.totp_code or not body.totp_code.strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA code required",
                headers={"X-MFA-Required": "totp"},
            )
        if not verify_totp_or_backup(user, body.totp_code):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authenticator or backup code",
                headers={"X-MFA-Required": "totp"},
            )
        db.commit()

    tokens = create_token_pair(user, settings)
    return AuthResponse(user=UserResponse.model_validate(user), **tokens)


@router.post("/refresh", response_model=TokenPairResponse)
def refresh(
    body: RefreshRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> TokenPairResponse:
    payload = decode_token(body.refresh_token, settings, expected_type="refresh")
    try:
        user_id = uuid.UUID(payload["sub"])
    except (KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        ) from exc

    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )

    return TokenPairResponse(**create_token_pair(user, settings))


@router.post("/forgot-password", response_model=StatusMessageResponse)
def forgot_password(
    body: ForgotPasswordRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> StatusMessageResponse:
    normalized_email = body.email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is not None and settings.email_enabled:
        reset_token = create_password_reset_token(user, settings)
        background_tasks.add_task(
            send_password_reset_email,
            settings,
            to_email=user.email,
            reset_token=reset_token,
        )
    # Always return identical 200 response to avoid account enumeration.
    return StatusMessageResponse(
        status="ok",
        detail="If an account matches that email, a password reset link has been sent.",
    )


@router.post("/reset-password", response_model=StatusMessageResponse)
def reset_password(
    body: ResetPasswordRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> StatusMessageResponse:
    payload = decode_password_reset_token(body.token, settings)
    try:
        user_id = uuid.UUID(payload["sub"])
    except (KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid password reset token",
        ) from exc

    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid password reset token",
        )

    current_fp = hashlib.sha256(user.password_hash.encode("utf-8")).hexdigest()[:16]
    if payload.get("pwd_fp") != current_fp:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Password reset token has already been used",
        )

    user.password_hash = hash_password(body.new_password)
    db.commit()
    return StatusMessageResponse(status="ok", detail="Password has been updated.")


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)


@router.get("/me/export")
def export_my_data(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """GDPR Article 20 portable export of the authenticated user's account data."""
    devices = db.scalars(
        select(Device)
        .where(Device.owner_user_id == current_user.id)
        .order_by(Device.created_at.asc())
    ).all()
    body_sites = db.scalars(
        select(BodySite)
        .where(BodySite.user_id == current_user.id)
        .order_by(BodySite.created_at.asc())
    ).all()
    captures = db.scalars(
        select(Capture)
        .options(selectinload(Capture.analysis_results))
        .where(Capture.user_id == current_user.id)
        .order_by(Capture.captured_at_utc.asc())
    ).all()
    orders = db.scalars(
        select(Order)
        .where(Order.user_id == current_user.id)
        .order_by(Order.created_at.asc())
    ).all()

    payload: dict[str, Any] = {
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "user": UserResponse.model_validate(current_user).model_dump(mode="json"),
        "devices": [
            {
                "id": str(d.id),
                "serial_number": d.serial_number,
                "hw_rev": d.hw_rev,
                "nickname": d.nickname,
                "firmware_version": d.firmware_version,
                "claimed_at": d.claimed_at.isoformat() if d.claimed_at else None,
            }
            for d in devices
        ],
        "body_sites": [
            {
                "id": str(s.id),
                "label": s.label,
                "notes": s.notes,
                "created_at": s.created_at.isoformat(),
            }
            for s in body_sites
        ],
        "captures": [
            {
                "id": str(c.id),
                "device_id": str(c.device_id),
                "body_site_id": str(c.body_site_id) if c.body_site_id else None,
                "capture_counter": c.capture_counter,
                "captured_at_utc": c.captured_at_utc.isoformat(),
                "archive_size_bytes": c.archive_size_bytes,
                "archive_sha256": c.archive_sha256,
                "signature_verified": c.signature_verified,
                "telemetry": c.telemetry_json,
                "analysis_results": [
                    {
                        "id": str(r.id),
                        "pipeline_kind": r.pipeline_kind,
                        "pipeline_version": r.pipeline_version,
                        "status": r.status,
                        "metrics": r.metrics_json,
                        "ai_feedback_md": r.ai_feedback_md,
                        "created_at": r.created_at.isoformat(),
                        "completed_at": (
                            r.completed_at.isoformat() if r.completed_at else None
                        ),
                    }
                    for r in c.analysis_results
                ],
            }
            for c in captures
        ],
        "orders": [
            {
                "id": str(o.id),
                "status": o.status,
                "currency": o.currency,
                "amount_total_cents": o.amount_total_cents,
                "carrier": o.carrier,
                "tracking_number": o.tracking_number,
                "created_at": o.created_at.isoformat(),
            }
            for o in orders
        ],
    }

    return JSONResponse(
        content=payload,
        headers={
            "Content-Disposition": 'attachment; filename="loupe-account-export.json"'
        },
    )


@router.delete("/me", response_model=StatusMessageResponse)
def delete_my_account(
    request: Request,
    body: DeleteAccountRequest | None = Body(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> StatusMessageResponse:
    """Permanently delete the authenticated user's account, captures, and stored blobs."""
    if body is not None and body.password is not None:
        if not verify_password(body.password, current_user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid password",
            )

    rmas = db.scalars(select(RMA).where(RMA.user_id == current_user.id)).all()
    open_rmas = [
        r for r in rmas if r.status not in ("refunded", "replaced", "rejected")
    ]
    if open_rmas:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete account while an RMA is still open. Contact support@loupe.care.",
        )

    captures = db.scalars(
        select(Capture)
        .options(selectinload(Capture.analysis_results))
        .where(Capture.user_id == current_user.id)
    ).all()
    storage_keys: list[str] = []
    for capture in captures:
        if capture.archive_storage_key:
            storage_keys.append(capture.archive_storage_key)
        for result in capture.analysis_results:
            if isinstance(result.artifacts_json, dict):
                for val in result.artifacts_json.values():
                    if isinstance(val, str) and val:
                        storage_keys.append(val)

    # Unclaim owned hardware devices so they can be re-claimed cleanly
    devices = db.scalars(
        select(Device).where(Device.owner_user_id == current_user.id)
    ).all()
    for device in devices:
        device.owner_user_id = None
        device.claimed_at = None
        device.nickname = None

    # Detach commercial order records (accounting retention)
    orders = db.scalars(select(Order).where(Order.user_id == current_user.id)).all()
    for order in orders:
        order.user_id = None

    for rma in rmas:
        db.delete(rma)

    for capture in captures:
        db.delete(capture)

    body_sites = db.scalars(
        select(BodySite).where(BodySite.user_id == current_user.id)
    ).all()
    for site in body_sites:
        db.delete(site)

    challenges = db.scalars(
        select(DeviceChallenge).where(DeviceChallenge.user_id == current_user.id)
    ).all()
    for challenge in challenges:
        db.delete(challenge)

    wa_challenges = db.scalars(
        select(WebAuthnChallenge).where(WebAuthnChallenge.user_id == current_user.id)
    ).all()
    for wa_challenge in wa_challenges:
        db.delete(wa_challenge)

    passkeys = db.scalars(
        select(UserPasskey).where(UserPasskey.user_id == current_user.id)
    ).all()
    for pk in passkeys:
        db.delete(pk)

    db.delete(current_user)
    db.commit()

    storage = getattr(request.app.state, "storage", None)
    if storage is not None:
        for key in storage_keys:
            try:
                storage.delete(key)
            except Exception:
                logger.warning("Failed to delete storage object %s", key, exc_info=True)

    return StatusMessageResponse(
        status="ok",
        detail="Account and associated captures have been permanently deleted.",
    )


# ============================================================================
# Optional TOTP (Authenticator App) & WebAuthn Passkeys
# ============================================================================


@router.get("/mfa/status", response_model=MfaStatusResponse)
def mfa_status(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MfaStatusResponse:
    passkeys = db.scalars(
        select(UserPasskey)
        .where(UserPasskey.user_id == current_user.id)
        .order_by(UserPasskey.created_at.desc())
    ).all()
    return MfaStatusResponse(
        totp_enabled=bool(current_user.totp_enabled),
        backup_codes_remaining=len(current_user.totp_backup_codes_json or []),
        passkeys=[PasskeySummary.model_validate(pk) for pk in passkeys],
    )


@router.post("/totp/setup", response_model=TotpSetupResponse)
def totp_setup(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> TotpSetupResponse:
    secret, otpauth_uri = generate_totp_setup(
        current_user, issuer=settings.webauthn_rp_name or "Loupe"
    )
    db.commit()
    return TotpSetupResponse(secret=secret, otpauth_uri=otpauth_uri)


@router.post("/totp/confirm", response_model=TotpConfirmResponse)
def totp_confirm(
    body: TotpConfirmRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TotpConfirmResponse:
    backup_codes = confirm_totp_setup(current_user, body.code)
    db.commit()
    return TotpConfirmResponse(backup_codes=backup_codes)


@router.post("/totp/disable", response_model=StatusMessageResponse)
def totp_disable(
    body: TotpDisableRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> StatusMessageResponse:
    if not verify_password(body.password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid password",
        )
    if current_user.totp_enabled and body.code is not None:
        if not verify_totp_or_backup(current_user, body.code):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authenticator or backup code",
            )
    disable_totp(current_user)
    db.commit()
    return StatusMessageResponse(status="ok", detail="Authenticator OTP disabled.")


@router.get("/passkeys", response_model=list[PasskeySummary])
def list_passkeys(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[PasskeySummary]:
    passkeys = db.scalars(
        select(UserPasskey)
        .where(UserPasskey.user_id == current_user.id)
        .order_by(UserPasskey.created_at.desc())
    ).all()
    return [PasskeySummary.model_validate(pk) for pk in passkeys]


@router.post("/passkeys/register/options", response_model=PasskeyOptionsResponse)
def passkey_register_options(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> PasskeyOptionsResponse:
    rp_id, rp_name, _ = resolve_webauthn_rp(request, settings)
    challenge_id, options = begin_passkey_registration(
        db, current_user, rp_id=rp_id, rp_name=rp_name
    )
    return PasskeyOptionsResponse(challenge_id=challenge_id, options=options)


@router.post(
    "/passkeys/register/verify",
    response_model=PasskeySummary,
    status_code=status.HTTP_201_CREATED,
)
def passkey_register_verify(
    body: PasskeyRegisterVerifyRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> PasskeySummary:
    rp_id, _, expected_origin = resolve_webauthn_rp(request, settings)
    pk = finish_passkey_registration(
        db,
        current_user,
        challenge_id=body.challenge_id,
        credential=body.credential,
        label=body.label,
        rp_id=rp_id,
        expected_origin=expected_origin,
    )
    return PasskeySummary.model_validate(pk)


@router.delete("/passkeys/{passkey_id}", response_model=StatusMessageResponse)
def delete_passkey(
    passkey_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> StatusMessageResponse:
    pk = db.get(UserPasskey, passkey_id)
    if pk is None or pk.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey not found",
        )
    db.delete(pk)
    db.commit()
    return StatusMessageResponse(status="ok", detail="Passkey removed.")


@router.post("/passkeys/login/options", response_model=PasskeyOptionsResponse)
def passkey_login_options(
    request: Request,
    body: PasskeyLoginOptionsRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> PasskeyOptionsResponse:
    rp_id, _, _ = resolve_webauthn_rp(request, settings)
    challenge_id, options = begin_passkey_authentication(
        db, email=body.email if body else None, rp_id=rp_id
    )
    return PasskeyOptionsResponse(challenge_id=challenge_id, options=options)


@router.post("/passkeys/login/verify", response_model=AuthResponse)
def passkey_login_verify(
    body: PasskeyLoginVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthResponse:
    rp_id, _, expected_origin = resolve_webauthn_rp(request, settings)
    user, _pk = finish_passkey_authentication(
        db,
        challenge_id=body.challenge_id,
        credential=body.credential,
        rp_id=rp_id,
        expected_origin=expected_origin,
    )
    tokens = create_token_pair(user, settings)
    return AuthResponse(user=UserResponse.model_validate(user), **tokens)
