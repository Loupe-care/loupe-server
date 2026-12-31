from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import _build_test_app


def test_healthz_and_capabilities_core(client: TestClient):
    h = client.get("/healthz")
    assert h.status_code == 200
    assert h.json() == {"status": "ok", "db": "ok"}

    cap = client.get("/api/v1/capabilities")
    assert cap.status_code == 200
    data = cap.json()
    assert data["server_version"] == "1.0.0"
    assert data["loupe_core_version"] == "1.0.0"
    assert data["storage_mode"] == "local"
    assert data["ai_feedback_enabled"] is False
    assert data["registration_open"] is True
    assert data["ops_enabled"] is False

    # Ops routes must NOT be mounted when ENABLE_OPS_MODULE=false
    assert client.get("/admin").status_code == 404
    assert client.get("/api/v1/admin/orders").status_code == 404


def test_register_login_refresh_and_me(client: TestClient):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "Alice@Example.com",
            "password": "StrongPassword123!",
            "display_name": "Alice",
        },
    )
    assert reg.status_code == 201, reg.text
    body = reg.json()
    assert body["user"]["email"] == "alice@example.com"
    assert body["user"]["role"] == "user"
    assert body["token_type"] == "bearer"
    access_token = body["access_token"]
    refresh_token = body["refresh_token"]

    # Duplicate email returns 409
    dup = client.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert dup.status_code == 409

    # /me requires valid access token
    assert client.get("/api/v1/auth/me").status_code == 401
    assert (
        client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {refresh_token}"}
        ).status_code
        == 401
    )
    me = client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {access_token}"}
    )
    assert me.status_code == 200
    assert me.json()["email"] == "alice@example.com"

    # Login with wrong password fails
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword!"},
    )
    assert bad_login.status_code == 401

    # Login succeeds
    good_login = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert good_login.status_code == 200
    assert "access_token" in good_login.json()

    # Refresh returns new token pair
    ref = client.post(
        "/api/v1/auth/refresh", json={"refresh_token": refresh_token}
    )
    assert ref.status_code == 200
    assert ref.json()["access_token"] != access_token


def test_registration_closed_flag(tmp_path, factory_ca_keypair):
    _, _, pub_b64 = factory_ca_keypair
    app = _build_test_app(
        tmp_path,
        pub_b64,
        registration_open=False,
        ai_base_url="https://ai.loupe.care/v1",
    )
    with TestClient(app) as c:
        cap = c.get("/api/v1/capabilities").json()
        assert cap["registration_open"] is False
        assert cap["ai_feedback_enabled"] is True

        resp = c.post(
            "/api/v1/auth/register",
            json={"email": "bob@example.com", "password": "StrongPassword123!"},
        )
        assert resp.status_code == 403


def test_account_export_and_deletion(client: TestClient):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "gdpr@example.com",
            "password": "StrongPassword123!",
            "display_name": "GDPR User",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Create a body site so export has user data
    site = client.post(
        "/api/v1/body-sites",
        headers=headers,
        json={"label": "Left Cheek", "notes": "Baseline"},
    )
    assert site.status_code == 201

    # Export returns structured JSON attachment
    exp = client.get("/api/v1/auth/me/export", headers=headers)
    assert exp.status_code == 200
    assert "loupe-account-export.json" in exp.headers.get("content-disposition", "")
    data = exp.json()
    assert data["user"]["email"] == "gdpr@example.com"
    assert len(data["body_sites"]) == 1
    assert data["body_sites"][0]["label"] == "Left Cheek"

    # Wrong password rejected on delete
    bad_del = client.request(
        "DELETE",
        "/api/v1/auth/me",
        headers=headers,
        json={"password": "WrongPassword!"},
    )
    assert bad_del.status_code == 401

    # Correct password permanently deletes account
    ok_del = client.request(
        "DELETE",
        "/api/v1/auth/me",
        headers=headers,
        json={"password": "StrongPassword123!"},
    )
    assert ok_del.status_code == 200
    assert ok_del.json()["status"] == "ok"

    # Subsequent /me and login fail
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "gdpr@example.com", "password": "StrongPassword123!"},
        ).status_code
        == 401
    )


def test_cors_explicit_origins(client: TestClient):
    allowed = client.options(
        "/api/v1/capabilities",
        headers={
            "Origin": "https://loupe.care",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert allowed.headers.get("access-control-allow-origin") == "https://loupe.care"
    assert allowed.headers.get("access-control-allow-credentials") == "true"

    blocked = client.options(
        "/api/v1/capabilities",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert "access-control-allow-origin" not in blocked.headers
