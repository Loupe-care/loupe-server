from __future__ import annotations

from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from loupe_api.config import Settings
from loupe_api.db import build_engine
from loupe_api.mailer import send_email
from loupe_api.main import create_app


def _make_settings(**overrides) -> Settings:
    defaults = {
        "DATABASE_URL": "sqlite:///:memory:",
        "JWT_SECRET": "test-jwt-secret-key-at-least-32-bytes-long",
        "APP_BASE_URL": "https://cloud.loupe.care",
        "SMTP_FROM": "noreply@loupe.care",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_send_email_noop_when_unconfigured() -> None:
    cfg = _make_settings()
    assert cfg.email_enabled is False
    assert (
        send_email(
            cfg,
            to_email="user@example.com",
            subject="Hello",
            text_body="Body",
        )
        is False
    )


def test_send_email_postal_http_payload() -> None:
    cfg = _make_settings(
        POSTAL_API_URL="https://postal.loupe.care/api/v1/",
        POSTAL_API_KEY="postal-secret-key",
    )
    assert cfg.email_enabled is True
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None

    with patch("loupe_api.mailer.httpx.post", return_value=mock_resp) as mock_post:
        ok = send_email(
            cfg,
            to_email="stan@example.com",
            subject="Test Subject",
            text_body="Plain text",
            html_body="<p>HTML text</p>",
        )

    assert ok is True
    mock_post.assert_called_once()
    args, kwargs = mock_post.call_args
    assert args[0] == "https://postal.loupe.care/api/v1/send/message"
    assert kwargs["headers"] == {"X-Server-API-Key": "postal-secret-key"}
    assert kwargs["json"] == {
        "to": ["stan@example.com"],
        "from": "noreply@loupe.care",
        "subject": "Test Subject",
        "plain_body": "Plain text",
        "html_body": "<p>HTML text</p>",
    }


def test_send_email_smtp_fallback() -> None:
    cfg = _make_settings(
        SMTP_HOST="mail.loupe.care",
        SMTP_PORT=587,
        SMTP_USER="smtp-user",
        SMTP_PASS="smtp-pass",
        SMTP_USE_TLS=True,
    )
    assert cfg.email_enabled is True

    mock_server = MagicMock()
    mock_ctx = MagicMock()
    mock_ctx.__enter__.return_value = mock_server
    mock_ctx.__exit__.return_value = False

    with patch("loupe_api.mailer.smtplib.SMTP", return_value=mock_ctx) as mock_smtp:
        ok = send_email(
            cfg,
            to_email="stan@example.com",
            subject="SMTP Test",
            text_body="Hello via SMTP",
        )

    assert ok is True
    mock_smtp.assert_called_once_with("mail.loupe.care", 587, timeout=10.0)
    mock_server.starttls.assert_called_once()
    mock_server.login.assert_called_once_with("smtp-user", "smtp-pass")
    mock_server.send_message.assert_called_once()


def test_forgot_and_reset_password_single_use() -> None:
    cfg = _make_settings(
        POSTAL_API_URL="https://postal.loupe.care/api/v1",
        POSTAL_API_KEY="postal-secret-key",
    )
    app = create_app(settings=cfg, engine=build_engine(cfg.database_url))

    captured_emails: list[dict[str, object]] = []

    def _fake_post(_url, json, headers, timeout):
        captured_emails.append(json)
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        return resp

    with patch("loupe_api.mailer.httpx.post", side_effect=_fake_post):
        with TestClient(app) as client:
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "email": "alice@example.com",
                    "password": "OldPassword123!",
                    "display_name": "Alice",
                },
            )
            assert reg.status_code == 201
            assert len(captured_emails) == 1
            assert "Welcome to Loupe" in str(captured_emails[0]["subject"])

            # Non-existent email returns identical 200 without sending email
            missing = client.post(
                "/api/v1/auth/forgot-password",
                json={"email": "nobody@example.com"},
            )
            assert missing.status_code == 200
            assert len(captured_emails) == 1

            # Real user triggers reset email
            forgot = client.post(
                "/api/v1/auth/forgot-password",
                json={"email": "alice@example.com"},
            )
            assert forgot.status_code == 200
            assert forgot.json() == missing.json()
            assert len(captured_emails) == 2

            plain_body = str(captured_emails[1]["plain_body"])
            reset_line = [ln for ln in plain_body.splitlines() if "reset-password?token=" in ln][0]
            token = parse_qs(urlparse(reset_line).query)["token"][0]

            # Reset password succeeds
            reset = client.post(
                "/api/v1/auth/reset-password",
                json={"token": token, "new_password": "NewPassword456!"},
            )
            assert reset.status_code == 200

            # Reusing the same token fails
            replay = client.post(
                "/api/v1/auth/reset-password",
                json={"token": token, "new_password": "AnotherPassword789!"},
            )
            assert replay.status_code == 401

            # Old password fails, new password succeeds
            old_login = client.post(
                "/api/v1/auth/login",
                json={"email": "alice@example.com", "password": "OldPassword123!"},
            )
            assert old_login.status_code == 401

            new_login = client.post(
                "/api/v1/auth/login",
                json={"email": "alice@example.com", "password": "NewPassword456!"},
            )
            assert new_login.status_code == 200


def test_reset_password_web_page_and_factory_ca_key() -> None:
    import base64
    from loupe_api.crypto import DEFAULT_FACTORY_CA_PUBKEY_B64

    assert len(base64.b64decode(DEFAULT_FACTORY_CA_PUBKEY_B64)) == 32
    assert DEFAULT_FACTORY_CA_PUBKEY_B64 == "LvsbMP+58mOH06X7A70qv+819h1HtV5egekQmfKST6A="

    cfg = _make_settings()
    app = create_app(settings=cfg, engine=build_engine(cfg.database_url))
    with TestClient(app) as client:
        page = client.get("/reset-password?token=sample-token")
        assert page.status_code == 200
        assert "Reset Your Password" in page.text
        assert "/api/v1/auth/reset-password" in page.text
