from __future__ import annotations

from types import SimpleNamespace

import pyotp
from fastapi.testclient import TestClient

from loupe_api import mfa as mfa_mod


def _register_user(client: TestClient, email: str = "mfa@example.com") -> tuple[str, dict[str, str]]:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "display_name": "MFA User",
        },
    )
    assert reg.status_code == 201, reg.text
    token = reg.json()["access_token"]
    return token, {"Authorization": f"Bearer {token}"}


def test_totp_setup_confirm_login_backup_and_disable(client: TestClient):
    _, headers = _register_user(client, "totp@example.com")

    # Initially disabled
    st0 = client.get("/api/v1/auth/mfa/status", headers=headers)
    assert st0.status_code == 200
    assert st0.json()["totp_enabled"] is False
    assert st0.json()["backup_codes_remaining"] == 0

    # Setup returns secret + otpauth URI
    setup = client.post("/api/v1/auth/totp/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")

    # Invalid code rejected
    bad_confirm = client.post(
        "/api/v1/auth/totp/confirm", headers=headers, json={"code": "000000"}
    )
    assert bad_confirm.status_code == 400

    # Valid code enables TOTP and emits 8 backup codes
    valid_code = pyotp.TOTP(secret).now()
    confirm = client.post(
        "/api/v1/auth/totp/confirm", headers=headers, json={"code": valid_code}
    )
    assert confirm.status_code == 200
    backup_codes = confirm.json()["backup_codes"]
    assert len(backup_codes) == 8

    # Login without totp_code fails with X-MFA-Required: totp
    no_code = client.post(
        "/api/v1/auth/login",
        json={"email": "totp@example.com", "password": "StrongPassword123!"},
    )
    assert no_code.status_code == 401
    assert no_code.headers.get("x-mfa-required") == "totp"

    # Login with valid TOTP code succeeds
    ok_totp = client.post(
        "/api/v1/auth/login",
        json={
            "email": "totp@example.com",
            "password": "StrongPassword123!",
            "totp_code": pyotp.TOTP(secret).now(),
        },
    )
    assert ok_totp.status_code == 200
    assert "access_token" in ok_totp.json()

    # Login with single-use backup code succeeds once, then fails on replay
    backup = backup_codes[0]
    ok_backup = client.post(
        "/api/v1/auth/login",
        json={
            "email": "totp@example.com",
            "password": "StrongPassword123!",
            "totp_code": backup,
        },
    )
    assert ok_backup.status_code == 200

    replay_backup = client.post(
        "/api/v1/auth/login",
        json={
            "email": "totp@example.com",
            "password": "StrongPassword123!",
            "totp_code": backup,
        },
    )
    assert replay_backup.status_code == 401

    st1 = client.get("/api/v1/auth/mfa/status", headers=headers)
    assert st1.json()["backup_codes_remaining"] == 7

    # Disable TOTP with wrong password fails
    bad_dis = client.post(
        "/api/v1/auth/totp/disable",
        headers=headers,
        json={"password": "WrongPassword!"},
    )
    assert bad_dis.status_code == 401

    # Disable TOTP without code fails when TOTP is enabled
    missing_code_dis = client.post(
        "/api/v1/auth/totp/disable",
        headers=headers,
        json={"password": "StrongPassword123!"},
    )
    assert missing_code_dis.status_code == 401

    # Disable TOTP with valid password + TOTP code succeeds and password-only login works again
    dis = client.post(
        "/api/v1/auth/totp/disable",
        headers=headers,
        json={"password": "StrongPassword123!", "code": pyotp.TOTP(secret).now()},
    )
    assert dis.status_code == 200
    pw_only = client.post(
        "/api/v1/auth/login",
        json={"email": "totp@example.com", "password": "StrongPassword123!"},
    )
    assert pw_only.status_code == 200


def test_passkey_registration_login_and_delete(client: TestClient, monkeypatch):
    _, headers = _register_user(client, "passkey@example.com")

    # Request registration options (caller Origin header is ignored; rp.id comes from app_base_url)
    reg_opts = client.post(
        "/api/v1/auth/passkeys/register/options",
        headers={**headers, "Origin": "https://evil.example"},
    )
    assert reg_opts.status_code == 200
    reg_body = reg_opts.json()
    assert reg_body["options"]["rp"]["id"] == "localhost"
    challenge_id = reg_body["challenge_id"]

    cred_id_bytes = b"test-passkey-credential-id-001"
    pubkey_bytes = b"test-cose-pubkey-bytes-001"

    monkeypatch.setattr(
        mfa_mod,
        "verify_registration_response",
        lambda **_kwargs: SimpleNamespace(
            credential_id=cred_id_bytes,
            credential_public_key=pubkey_bytes,
            sign_count=1,
        ),
    )

    from webauthn.helpers import bytes_to_base64url

    cred_id_b64 = bytes_to_base64url(cred_id_bytes)
    reg_verify = client.post(
        "/api/v1/auth/passkeys/register/verify",
        headers={**headers, "Origin": "https://cloud.loupe.care"},
        json={
            "challenge_id": challenge_id,
            "label": "MacBook Touch ID",
            "credential": {
                "id": cred_id_b64,
                "rawId": cred_id_b64,
                "type": "public-key",
                "response": {"transports": ["internal"]},
            },
        },
    )
    assert reg_verify.status_code == 201, reg_verify.text
    pk_id = reg_verify.json()["id"]
    assert reg_verify.json()["label"] == "MacBook Touch ID"

    # Challenge replay rejected
    replay = client.post(
        "/api/v1/auth/passkeys/register/verify",
        headers={**headers, "Origin": "https://cloud.loupe.care"},
        json={
            "challenge_id": challenge_id,
            "label": "Replay",
            "credential": {"id": cred_id_b64, "type": "public-key", "response": {}},
        },
    )
    assert replay.status_code == 400

    # List passkeys
    listed = client.get("/api/v1/auth/passkeys", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    # Passwordless passkey login
    login_opts = client.post(
        "/api/v1/auth/passkeys/login/options",
        headers={"Origin": "https://cloud.loupe.care"},
        json={"email": "passkey@example.com"},
    )
    assert login_opts.status_code == 200
    auth_challenge_id = login_opts.json()["challenge_id"]

    monkeypatch.setattr(
        mfa_mod,
        "verify_authentication_response",
        lambda **_kwargs: SimpleNamespace(new_sign_count=2),
    )

    login_verify = client.post(
        "/api/v1/auth/passkeys/login/verify",
        headers={"Origin": "https://cloud.loupe.care"},
        json={
            "challenge_id": auth_challenge_id,
            "credential": {
                "id": cred_id_b64,
                "rawId": cred_id_b64,
                "type": "public-key",
                "response": {},
            },
        },
    )
    assert login_verify.status_code == 200, login_verify.text
    assert login_verify.json()["user"]["email"] == "passkey@example.com"
    assert "access_token" in login_verify.json()

    # Delete passkey
    deleted = client.delete(f"/api/v1/auth/passkeys/{pk_id}", headers=headers)
    assert deleted.status_code == 200
    assert client.get("/api/v1/auth/passkeys", headers=headers).json() == []
