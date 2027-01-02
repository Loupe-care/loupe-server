from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest
import zstandard as zstd
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

import loupe_api.crypto as crypto_mod
from loupe_api.config import INSECURE_DEFAULT_JWT_SECRET, Settings
from loupe_api.crypto import (
    CryptoVerificationError,
    canonical_cert_payload,
    verify_loupe_archive,
)
from loupe_api.db import Base, Device, build_engine
from loupe_api.main import create_app
from loupe_api.mfa import resolve_webauthn_rp
from loupe_api.security import create_token
from loupe_api.storage import LocalStorageBackend
from tests.conftest import make_device_crypto


def _make_app(tmp_path: Path, ca_pub_b64: str, **settings_overrides):
    defaults = {
        "DATABASE_URL": "sqlite:///:memory:",
        "JWT_SECRET": "test-jwt-secret-key-with-at-least-32-bytes",
        "FACTORY_CA_PUBKEY_B64": ca_pub_b64,
        "STORAGE_DRIVER": "local",
        "LOCAL_STORAGE_DIR": str(tmp_path / "storage"),
    }
    defaults.update(settings_overrides)
    cfg = Settings(**defaults)
    engine = build_engine(cfg.database_url)
    Base.metadata.create_all(bind=engine)
    storage = LocalStorageBackend(cfg.local_storage_dir)
    return create_app(settings=cfg, engine=engine, storage=storage)


def _register(client: TestClient, email: str, password: str = "StrongPassword123!") -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


# ============================================================================
# 1. Upload size cap & zstd decompression bomb cap
# ============================================================================


def test_capture_upload_rejects_oversized_payload_with_413(
    tmp_path: Path, factory_ca_keypair
):
    ca_priv, _, pub_b64 = factory_ca_keypair
    app = _make_app(tmp_path, pub_b64, MAX_UPLOAD_BYTES=512)
    with TestClient(app) as client:
        auth = _register(client, "capsize@example.com")
        headers = {"Authorization": f"Bearer {auth['access_token']}"}

        oversized = b"A" * 513
        resp = client.post(
            "/api/v1/captures",
            headers=headers,
            files={"file": ("huge.loupe", oversized, "application/x-loupe")},
        )
        assert resp.status_code == 413
        assert "maximum allowed size" in resp.json()["detail"].lower()


def test_zstd_decompression_bomb_rejected(factory_ca_keypair):
    _, ca_pub, _ = factory_ca_keypair
    # Highly compressible 2 MiB payload compresses to a few hundred bytes
    raw_bomb = b"\x00" * (2 * 1024 * 1024)
    compressed = zstd.ZstdCompressor().compress(raw_bomb)
    assert len(compressed) < 4096

    with pytest.raises(CryptoVerificationError, match="maximum allowed size"):
        verify_loupe_archive(compressed, ca_pub, max_decompressed_bytes=64 * 1024)


def test_zstd_decompression_bomb_rejected_via_upload_endpoint(
    tmp_path: Path, factory_ca_keypair, monkeypatch
):
    _, _, pub_b64 = factory_ca_keypair
    monkeypatch.setattr(crypto_mod, "MAX_DECOMPRESSED_BYTES", 32 * 1024)
    app = _make_app(tmp_path, pub_b64, MAX_UPLOAD_BYTES=1024 * 1024)

    raw_bomb = b"\x00" * (512 * 1024)
    compressed = zstd.ZstdCompressor().compress(raw_bomb)

    with TestClient(app) as client:
        auth = _register(client, "zstdbomb@example.com")
        headers = {"Authorization": f"Bearer {auth['access_token']}"}
        resp = client.post(
            "/api/v1/captures",
            headers=headers,
            files={"file": ("bomb.loupe", compressed, "application/x-loupe")},
        )
        assert resp.status_code == 422
        assert "maximum allowed size" in resp.json()["detail"].lower()


# ============================================================================
# 2. Hardened WebAuthn Origin / rp_id resolution
# ============================================================================


def test_resolve_webauthn_rp_ignores_caller_origin_header():
    fake_request = SimpleNamespace(
        headers={"origin": "https://attacker.evil"},
        url=SimpleNamespace(scheme="https", netloc="attacker.evil", hostname="attacker.evil"),
    )

    # Derived from APP_BASE_URL (stripping path) when WEBAUTHN_* unset
    cfg = Settings(
        APP_BASE_URL="https://cloud.loupe.care/app/login",
        WEBAUTHN_ORIGIN="",
        WEBAUTHN_RP_ID="",
    )
    rp_id, rp_name, origin = resolve_webauthn_rp(fake_request, cfg)
    assert origin == "https://cloud.loupe.care"
    assert rp_id == "cloud.loupe.care"
    assert rp_name == "Loupe"

    # Explicit WEBAUTHN_ORIGIN / WEBAUTHN_RP_ID take precedence
    cfg_explicit = Settings(
        APP_BASE_URL="https://cloud.loupe.care",
        WEBAUTHN_ORIGIN="https://auth.loupe.care/",
        WEBAUTHN_RP_ID="loupe.care",
    )
    rp_id2, _, origin2 = resolve_webauthn_rp(fake_request, cfg_explicit)
    assert origin2 == "https://auth.loupe.care"
    assert rp_id2 == "loupe.care"


# ============================================================================
# 3. Auth & MFA hardening
# ============================================================================


def test_totp_disable_requires_valid_code_or_backup_code(client: TestClient):
    auth = _register(client, "totp-hard@example.com")
    headers = {"Authorization": f"Bearer {auth['access_token']}"}

    setup = client.post("/api/v1/auth/totp/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]

    confirm = client.post(
        "/api/v1/auth/totp/confirm",
        headers=headers,
        json={"code": pyotp.TOTP(secret).now()},
    )
    assert confirm.status_code == 200
    backup_codes = confirm.json()["backup_codes"]

    # Missing, empty, whitespace, and wrong codes are all rejected
    for payload in (
        {"password": "StrongPassword123!"},
        {"password": "StrongPassword123!", "code": ""},
        {"password": "StrongPassword123!", "code": "   "},
        {"password": "StrongPassword123!", "code": "000000"},
    ):
        resp = client.post("/api/v1/auth/totp/disable", headers=headers, json=payload)
        assert resp.status_code == 401, payload

    # Backup code works to disable TOTP
    ok = client.post(
        "/api/v1/auth/totp/disable",
        headers=headers,
        json={"password": "StrongPassword123!", "code": backup_codes[0]},
    )
    assert ok.status_code == 200


def test_delete_account_requires_body_and_password(client: TestClient):
    auth = _register(client, "del-req@example.com")
    headers = {"Authorization": f"Bearer {auth['access_token']}"}

    # Missing body -> 422
    assert client.request("DELETE", "/api/v1/auth/me", headers=headers).status_code == 422
    # Empty JSON -> 422
    assert (
        client.request("DELETE", "/api/v1/auth/me", headers=headers, json={}).status_code
        == 422
    )
    # Empty password -> 422
    assert (
        client.request(
            "DELETE", "/api/v1/auth/me", headers=headers, json={"password": ""}
        ).status_code
        == 422
    )
    # Wrong password -> 401
    assert (
        client.request(
            "DELETE", "/api/v1/auth/me", headers=headers, json={"password": "nope"}
        ).status_code
        == 401
    )
    # Account still exists
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200

    # Valid password deletes account
    ok = client.request(
        "DELETE",
        "/api/v1/auth/me",
        headers=headers,
        json={"password": "StrongPassword123!"},
    )
    assert ok.status_code == 200


def test_refresh_token_invalidated_after_password_reset(tmp_path: Path, factory_ca_keypair):
    _, _, pub_b64 = factory_ca_keypair
    app = _make_app(
        tmp_path,
        pub_b64,
        POSTAL_API_URL="https://postal.loupe.care/api/v1",
        POSTAL_API_KEY="postal-secret-key",
    )
    captured_emails: list[dict[str, object]] = []

    def _fake_post(_url, json, headers, timeout):
        captured_emails.append(json)
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        return resp

    with patch("loupe_api.mailer.httpx.post", side_effect=_fake_post):
        with TestClient(app) as client:
            auth = _register(client, "refresh-inv@example.com", "OldPassword123!")
            old_refresh = auth["refresh_token"]

            # Refresh works before reset
            r1 = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
            assert r1.status_code == 200

            # Trigger password reset
            forgot = client.post(
                "/api/v1/auth/forgot-password",
                json={"email": "refresh-inv@example.com"},
            )
            assert forgot.status_code == 200
            plain_body = str(captured_emails[-1]["plain_body"])
            reset_line = [
                ln for ln in plain_body.splitlines() if "reset-password?token=" in ln
            ][0]
            reset_token = parse_qs(urlparse(reset_line).query)["token"][0]

            reset = client.post(
                "/api/v1/auth/reset-password",
                json={"token": reset_token, "new_password": "NewPassword456!"},
            )
            assert reset.status_code == 200

            # Old refresh token is now invalidated
            r2 = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
            assert r2.status_code == 401

            # Legacy refresh token missing pwd_fp is also rejected
            import uuid
            from datetime import timedelta

            legacy_refresh = create_token(
                user_id=uuid.UUID(auth["user"]["id"]),
                role="user",
                token_type="refresh",
                secret=app.state.settings.jwt_secret,
                algorithm=app.state.settings.jwt_algorithm,
                expires_delta=timedelta(days=1),
            )
            r3 = client.post(
                "/api/v1/auth/refresh", json={"refresh_token": legacy_refresh}
            )
            assert r3.status_code == 401

            # Fresh login produces a working refresh token
            login = client.post(
                "/api/v1/auth/login",
                json={"email": "refresh-inv@example.com", "password": "NewPassword456!"},
            )
            assert login.status_code == 200
            r4 = client.post(
                "/api/v1/auth/refresh",
                json={"refresh_token": login.json()["refresh_token"]},
            )
            assert r4.status_code == 200


def test_production_jwt_secret_guard():
    # Development allows default secret
    dev_cfg = Settings(LOUPE_ENV="development", JWT_SECRET=INSECURE_DEFAULT_JWT_SECRET)
    assert dev_cfg.jwt_secret == INSECURE_DEFAULT_JWT_SECRET

    # Production rejects default secret
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(LOUPE_ENV="production", JWT_SECRET=INSECURE_DEFAULT_JWT_SECRET)

    # Production rejects short secret
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(LOUPE_ENV="production", JWT_SECRET="too-short-secret")

    # Production accepts strong secret
    prod_cfg = Settings(LOUPE_ENV="production", JWT_SECRET="s" * 40)
    assert prod_cfg.jwt_secret == "s" * 40


def test_rate_limiting_on_auth_and_ai_endpoints(tmp_path: Path, factory_ca_keypair):
    _, _, pub_b64 = factory_ca_keypair
    app = _make_app(
        tmp_path,
        pub_b64,
        RATE_LIMIT_ENABLED=True,
        RATE_LIMIT_WINDOW_SECONDS=60,
        RATE_LIMIT_AUTH_MAX=2,
        RATE_LIMIT_AI_MAX=2,
        AI_BASE_URL="https://ai.example.test/v1",
        AI_API_KEY="server-ai-key",
    )

    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = {
        "model": "gpt-4o-mini",
        "choices": [{"message": {"content": "Looks calm and hydrated."}}],
    }

    with patch("loupe_api.routers.ai.httpx.post", return_value=mock_resp):
        with TestClient(app) as client:
            # /register limited after 2 hits
            assert (
                client.post(
                    "/api/v1/auth/register",
                    json={"email": "rl1@example.com", "password": "StrongPassword123!"},
                ).status_code
                == 201
            )
            reg2 = client.post(
                "/api/v1/auth/register",
                json={"email": "rl2@example.com", "password": "StrongPassword123!"},
            )
            assert reg2.status_code == 201
            headers = {"Authorization": f"Bearer {reg2.json()['access_token']}"}
            reg3 = client.post(
                "/api/v1/auth/register",
                json={"email": "rl3@example.com", "password": "StrongPassword123!"},
            )
            assert reg3.status_code == 429
            assert "retry-after" in reg3.headers

            # /login limited after 2 hits
            for _ in range(2):
                client.post(
                    "/api/v1/auth/login",
                    json={"email": "rl1@example.com", "password": "wrong"},
                )
            assert (
                client.post(
                    "/api/v1/auth/login",
                    json={"email": "rl1@example.com", "password": "wrong"},
                ).status_code
                == 429
            )

            # /forgot-password limited after 2 hits
            for _ in range(2):
                assert (
                    client.post(
                        "/api/v1/auth/forgot-password",
                        json={"email": "rl1@example.com"},
                    ).status_code
                    == 200
                )
            assert (
                client.post(
                    "/api/v1/auth/forgot-password",
                    json={"email": "rl1@example.com"},
                ).status_code
                == 429
            )

            # /totp/confirm limited after 2 hits
            client.post("/api/v1/auth/totp/setup", headers=headers)
            for _ in range(2):
                assert (
                    client.post(
                        "/api/v1/auth/totp/confirm",
                        headers=headers,
                        json={"code": "000000"},
                    ).status_code
                    == 400
                )
            assert (
                client.post(
                    "/api/v1/auth/totp/confirm",
                    headers=headers,
                    json={"code": "000000"},
                ).status_code
                == 429
            )

            # /api/v1/ai/feedback limited after 2 hits
            for _ in range(2):
                assert (
                    client.post(
                        "/api/v1/ai/feedback",
                        headers=headers,
                        json={"metrics": {"overall_tone": 80}},
                    ).status_code
                    == 200
                )
            assert (
                client.post(
                    "/api/v1/ai/feedback",
                    headers=headers,
                    json={"metrics": {"overall_tone": 80}},
                ).status_code
                == 429
            )

            # Resetting limiter restores access
            app.state.rate_limiter.reset()
            assert (
                client.post(
                    "/api/v1/ai/feedback",
                    headers=headers,
                    json={"metrics": {"overall_tone": 80}},
                ).status_code
                == 200
            )


# ============================================================================
# 4. Device re-claim identity consistency
# ============================================================================


def test_device_reclaim_rejects_mismatched_pubkey_or_mcu_uid(
    client: TestClient, app_core, factory_ca_keypair
):
    ca_priv, _, _ = factory_ca_keypair
    auth = _register(client, "dev-consistency@example.com")
    headers = {"Authorization": f"Bearer {auth['access_token']}"}

    serial = "LOUPE-D2-009001"
    orig_dev = make_device_crypto(ca_priv, serial=serial)

    # Pre-register factory device in DB (unowned, as provisioned at factory)
    session = app_core.state.session_factory()
    try:
        session.add(
            Device(
                serial_number=serial,
                hw_rev=orig_dev.hw_rev,
                mcu_uid_sha256=orig_dev.mcu_uid_sha256,
                pubkey_b64=orig_dev.cert["pubkey_b64"],
                device_cert_json=orig_dev.cert,
                lcal_version=1,
                lcal_sha256=orig_dev.lcal_sha256,
                last_counter=0,
                lifecycle_status="in_stock",
                qc_passed=True,
            )
        )
        session.commit()
    finally:
        session.close()

    # 1. Valid CA-signed cert with same serial & mcu_uid but DIFFERENT pubkey_b64 -> 409
    different_key_dev = make_device_crypto(ca_priv, serial=serial)
    # Force same mcu_uid_sha256, keep different pubkey_b64, re-sign with Factory CA
    cert_diff_pub = dict(different_key_dev.cert)
    cert_diff_pub["mcu_uid_sha256"] = orig_dev.mcu_uid_sha256
    cert_diff_pub["ca_sig_b64"] = base64.b64encode(
        ca_priv.sign(canonical_cert_payload(cert_diff_pub))
    ).decode("ascii")

    ch1 = client.post("/api/v1/devices/challenge", headers=headers).json()
    res1 = client.post(
        "/api/v1/devices/claim",
        headers=headers,
        json={
            "challenge_id": ch1["challenge_id"],
            "device_cert": cert_diff_pub,
            "counter": 1,
            "sig_b64": different_key_dev.sign_challenge(ch1["nonce_b64"], counter=1),
        },
    )
    assert res1.status_code == 409
    assert "identity" in res1.json()["detail"].lower()

    # 2. Valid CA-signed cert with same serial & pubkey_b64 but DIFFERENT mcu_uid_sha256 -> 409
    cert_diff_mcu = dict(orig_dev.cert)
    cert_diff_mcu["mcu_uid_sha256"] = hashlib.sha256(b"other-mcu").hexdigest()
    cert_diff_mcu["ca_sig_b64"] = base64.b64encode(
        ca_priv.sign(canonical_cert_payload(cert_diff_mcu))
    ).decode("ascii")

    ch2 = client.post("/api/v1/devices/challenge", headers=headers).json()
    res2 = client.post(
        "/api/v1/devices/claim",
        headers=headers,
        json={
            "challenge_id": ch2["challenge_id"],
            "device_cert": cert_diff_mcu,
            "counter": 1,
            "sig_b64": orig_dev.sign_challenge(ch2["nonce_b64"], counter=1),
        },
    )
    assert res2.status_code == 409
    assert "identity" in res2.json()["detail"].lower()

    # 3. Genuine cert with matching pubkey_b64 and mcu_uid_sha256 succeeds
    ch3 = client.post("/api/v1/devices/challenge", headers=headers).json()
    res3 = client.post(
        "/api/v1/devices/claim",
        headers=headers,
        json={
            "challenge_id": ch3["challenge_id"],
            "device_cert": orig_dev.cert,
            "counter": 1,
            "sig_b64": orig_dev.sign_challenge(ch3["nonce_b64"], counter=1),
        },
    )
    assert res3.status_code == 200, res3.text
    assert res3.json()["serial_number"] == serial
