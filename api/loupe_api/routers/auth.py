from __future__ import annotations

import hashlib
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from loupe_api.config import Settings
from loupe_api.db import User
from loupe_api.mailer import send_password_reset_email, send_welcome_email
from loupe_api.schemas import (
    AuthResponse,
    ForgotPasswordRequest,
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    ResetPasswordRequest,
    StatusMessageResponse,
    TokenPairResponse,
    UserResponse,
)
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
