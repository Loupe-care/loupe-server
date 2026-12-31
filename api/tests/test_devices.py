from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from tests.conftest import make_device_crypto


def _register_user(client: TestClient, email: str, password: str = "Password123!") -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 201, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_device_claim_multi_device_replay_protection_and_unlink(
    client: TestClient, factory_ca_keypair
):
    ca_priv, _, _ = factory_ca_keypair
    alice_headers = _register_user(client, "alice@example.com")
    bob_headers = _register_user(client, "bob@example.com")

    dev1 = make_device_crypto(ca_priv, serial="LOUPE-D2-000101")
    dev2 = make_device_crypto(ca_priv, serial="LOUPE-D2-000102")

    # 1. Challenge + Claim Device 1
    ch1 = client.post("/api/v1/devices/challenge", headers=alice_headers)
    assert ch1.status_code == 201
    ch1_data = ch1.json()

    sig1 = dev1.sign_challenge(ch1_data["nonce_b64"], counter=1)
    claim1 = client.post(
        "/api/v1/devices/claim",
        headers=alice_headers,
        json={
            "challenge_id": ch1_data["challenge_id"],
            "device_cert": dev1.cert,
            "counter": 1,
            "sig_b64": sig1,
            "nickname": "Clinic Room 1",
            "firmware_version": "1.0.0",
        },
    )
    assert claim1.status_code == 200, claim1.text
    dev1_id = claim1.json()["id"]
    assert claim1.json()["serial_number"] == "LOUPE-D2-000101"
    assert claim1.json()["last_counter"] == 1
    assert claim1.json()["lifecycle_status"] == "active"

    # Reusing the same challenge fails (409)
    reuse = client.post(
        "/api/v1/devices/claim",
        headers=alice_headers,
        json={
            "challenge_id": ch1_data["challenge_id"],
            "device_cert": dev1.cert,
            "counter": 2,
            "sig_b64": dev1.sign_challenge(ch1_data["nonce_b64"], counter=2),
        },
    )
    assert reuse.status_code == 409

    # 2. Monotonic counter replay protection (counter <= 1 fails)
    ch_replay = client.post("/api/v1/devices/challenge", headers=alice_headers).json()
    replay = client.post(
        "/api/v1/devices/claim",
        headers=alice_headers,
        json={
            "challenge_id": ch_replay["challenge_id"],
            "device_cert": dev1.cert,
            "counter": 1,
            "sig_b64": dev1.sign_challenge(ch_replay["nonce_b64"], counter=1),
        },
    )
    assert replay.status_code == 409
    assert "replay" in replay.json()["detail"].lower()

    # 3. Another user cannot steal an already-claimed device
    ch_bob = client.post("/api/v1/devices/challenge", headers=bob_headers).json()
    steal = client.post(
        "/api/v1/devices/claim",
        headers=bob_headers,
        json={
            "challenge_id": ch_bob["challenge_id"],
            "device_cert": dev1.cert,
            "counter": 2,
            "sig_b64": dev1.sign_challenge(ch_bob["nonce_b64"], counter=2),
        },
    )
    assert steal.status_code == 409

    # 4. Multi-device (1:N): Alice claims Device 2
    ch2 = client.post("/api/v1/devices/challenge", headers=alice_headers).json()
    claim2 = client.post(
        "/api/v1/devices/claim",
        headers=alice_headers,
        json={
            "challenge_id": ch2["challenge_id"],
            "device_cert": dev2.cert,
            "counter": 1,
            "sig_b64": dev2.sign_challenge(ch2["nonce_b64"], counter=1),
            "nickname": "Home Bathroom",
        },
    )
    assert claim2.status_code == 200
    listed = client.get("/api/v1/devices", headers=alice_headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 2

    # 5. Unlink requires correct password, then Bob can cleanly claim Device 1
    bad_unlink = client.post(
        f"/api/v1/devices/{dev1_id}/unlink",
        headers=alice_headers,
        json={"password": "WrongPassword!"},
    )
    assert bad_unlink.status_code == 401

    ok_unlink = client.post(
        f"/api/v1/devices/{dev1_id}/unlink",
        headers=alice_headers,
        json={"password": "Password123!"},
    )
    assert ok_unlink.status_code == 200
    assert ok_unlink.json()["owner_user_id"] is None

    # Now Bob claims Device 1 with counter=5
    ch_bob2 = client.post("/api/v1/devices/challenge", headers=bob_headers).json()
    bob_claim = client.post(
        "/api/v1/devices/claim",
        headers=bob_headers,
        json={
            "challenge_id": ch_bob2["challenge_id"],
            "device_cert": dev1.cert,
            "counter": 5,
            "sig_b64": dev1.sign_challenge(ch_bob2["nonce_b64"], counter=5),
        },
    )
    assert bob_claim.status_code == 200
    assert bob_claim.json()["last_counter"] == 5


def test_device_claim_rejects_forged_ca_and_bad_ecdsa_sig(
    client: TestClient, factory_ca_keypair
):
    ca_priv, _, _ = factory_ca_keypair
    headers = _register_user(client, "charlie@example.com")

    # Forged CA certificate
    rogue_ca = ed25519.Ed25519PrivateKey.generate()
    forged_dev = make_device_crypto(rogue_ca, serial="LOUPE-D2-999999")
    ch = client.post("/api/v1/devices/challenge", headers=headers).json()
    res_forged = client.post(
        "/api/v1/devices/claim",
        headers=headers,
        json={
            "challenge_id": ch["challenge_id"],
            "device_cert": forged_dev.cert,
            "counter": 1,
            "sig_b64": forged_dev.sign_challenge(ch["nonce_b64"], counter=1),
        },
    )
    assert res_forged.status_code == 400
    assert "Factory CA" in res_forged.json()["detail"]

    # Valid CA cert, wrong ECDSA challenge signature (signed with wrong counter)
    real_dev = make_device_crypto(ca_priv, serial="LOUPE-D2-000200")
    ch2 = client.post("/api/v1/devices/challenge", headers=headers).json()
    res_bad_sig = client.post(
        "/api/v1/devices/claim",
        headers=headers,
        json={
            "challenge_id": ch2["challenge_id"],
            "device_cert": real_dev.cert,
            "counter": 10,
            "sig_b64": real_dev.sign_challenge(ch2["nonce_b64"], counter=11),
        },
    )
    assert res_bad_sig.status_code == 400
    assert "challenge signature" in res_bad_sig.json()["detail"].lower()


def test_self_hosted_default_factory_ca_claim_and_capture_upload(tmp_path, monkeypatch):
    """Verify a zero-config self-hosted server (blank FACTORY_CA_PUBKEY_B64, as passed by
    docker-compose.yml) falls back to the built-in Loupe Factory CA public key to verify
    both live device claiming and signed `.loupe` capture uploads offline.
    """
    import base64
    from cryptography.hazmat.primitives import serialization
    import loupe_api.crypto as crypto_mod
    from loupe_api.config import Settings
    from loupe_api.db import Base, build_engine
    from loupe_api.main import create_app
    from loupe_api.storage import LocalStorageBackend

    # Ephemeral test CA keypair monkeypatched onto DEFAULT_FACTORY_CA_PUBKEY_B64 so
    # tests verify the blank-env fallback path without using the offline production key.
    builtin_ca_priv = ed25519.Ed25519PrivateKey.generate()
    builtin_ca_pub_raw = builtin_ca_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setattr(
        crypto_mod,
        "DEFAULT_FACTORY_CA_PUBKEY_B64",
        base64.b64encode(builtin_ca_pub_raw).decode("ascii"),
    )

    # Simulate docker-compose passing empty FACTORY_CA_PUBKEY_B64 / FACTORY_CA_PUBKEY_PEM
    settings = Settings(
        DATABASE_URL="sqlite:///:memory:",
        JWT_SECRET="self-host-jwt-secret-key-with-at-least-32-bytes",
        FACTORY_CA_PUBKEY_B64="",
        FACTORY_CA_PUBKEY_PEM="",
        STORAGE_DRIVER="local",
        LOCAL_STORAGE_DIR=str(tmp_path / "selfhost_storage"),
        ENABLE_OPS_MODULE=False,
    )
    engine = build_engine(settings.database_url)
    Base.metadata.create_all(bind=engine)
    app = create_app(
        settings=settings,
        engine=engine,
        storage=LocalStorageBackend(settings.local_storage_dir),
    )

    genuine_dev = make_device_crypto(builtin_ca_priv, serial="LOUPE-D2-000777")
    rogue_dev = make_device_crypto(
        ed25519.Ed25519PrivateKey.generate(), serial="LOUPE-D2-888888"
    )

    with TestClient(app) as selfhost_client:
        caps = selfhost_client.get("/api/v1/capabilities")
        assert caps.status_code == 200
        assert caps.json()["ai_feedback_enabled"] is False

        headers = _register_user(selfhost_client, "selfhoster@home.lan")

        # 1. Challenge + Claim succeeds with built-in default Factory CA
        ch = selfhost_client.post("/api/v1/devices/challenge", headers=headers)
        assert ch.status_code == 201
        ch_data = ch.json()

        claim = selfhost_client.post(
            "/api/v1/devices/claim",
            headers=headers,
            json={
                "challenge_id": ch_data["challenge_id"],
                "device_cert": genuine_dev.cert,
                "counter": 1,
                "sig_b64": genuine_dev.sign_challenge(ch_data["nonce_b64"], counter=1),
                "nickname": "Home Lab Loupe",
            },
        )
        assert claim.status_code == 200, claim.text
        assert claim.json()["serial_number"] == "LOUPE-D2-000777"
        assert claim.json()["lifecycle_status"] == "active"

        # 2. Signed .loupe capture upload verifies offline against built-in default CA
        archive = genuine_dev.build_loupe_archive(capture_counter=1)
        upload = selfhost_client.post(
            "/api/v1/captures",
            headers=headers,
            files={"file": ("capture_001.loupe", archive, "application/x-loupe")},
        )
        assert upload.status_code == 201, upload.text
        assert upload.json()["capture"]["signature_verified"] is True

        # 3. Rogue CA device is still rejected
        ch_rogue = selfhost_client.post(
            "/api/v1/devices/challenge", headers=headers
        ).json()
        rogue_claim = selfhost_client.post(
            "/api/v1/devices/claim",
            headers=headers,
            json={
                "challenge_id": ch_rogue["challenge_id"],
                "device_cert": rogue_dev.cert,
                "counter": 1,
                "sig_b64": rogue_dev.sign_challenge(ch_rogue["nonce_b64"], counter=1),
            },
        )
        assert rogue_claim.status_code == 400
        assert "Factory CA" in rogue_claim.json()["detail"]
