from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import zstandard as zstd
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient

from loupe_api.config import Settings
from loupe_api.crypto import build_challenge_message, canonical_cert_payload
from loupe_api.db import Base, User, build_engine
from loupe_api.main import create_app
from loupe_api.security import hash_password
from loupe_api.storage import LocalStorageBackend


@dataclass
class MockDeviceCrypto:
    serial: str
    hw_rev: str
    mcu_uid_sha256: str
    lcal_sha256: str
    privkey: ec.EllipticCurvePrivateKey
    cert: dict[str, Any]

    def sign_challenge(self, nonce_b64: str, counter: int) -> str:
        msg = build_challenge_message(base64.b64decode(nonce_b64), counter)
        sig = self.privkey.sign(msg, ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(sig).decode("ascii")

    def build_loupe_archive(
        self,
        *,
        capture_counter: int = 1,
        captured_at_utc: str = "2026-12-23T10:15:00Z",
        firmware_version: str = "1.0.0",
        frames: dict[str, bytes] | None = None,
        lcal_bytes: bytes | None = None,
        compress_zstd: bool = False,
        tamper_frame: bool = False,
        tamper_sig: bool = False,
    ) -> bytes:
        frame_map = frames or {
            "frames/frame_00_dark.raw10": b"\x00\x01\x02\x03" * 64,
            "frames/frame_01_xpol_white.raw10": b"\x10\x20\x30\x40" * 64,
        }
        frame_entries = []
        for path, data in frame_map.items():
            frame_entries.append(
                {
                    "path": path,
                    "exposure_us": 5000,
                    "gain": 1.0,
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )

        manifest = {
            "format_version": 1,
            "device_serial": self.serial,
            "capture_counter": capture_counter,
            "captured_at_utc": captured_at_utc,
            "firmware_version": firmware_version,
            "lcal_sha256": self.lcal_sha256,
            "telemetry": {
                "temp_led_c": 29.4,
                "temp_sensor_c": 31.1,
                "tof_distance_mm": 38.2,
                "hydration_pf": 14.8,
                "battery_mv": 3980,
            },
            "frames": frame_entries,
        }
        manifest_raw = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
        sig = self.privkey.sign(manifest_raw, ec.ECDSA(hashes.SHA256()))
        if tamper_sig:
            sig = bytes([sig[0] ^ 0xFF]) + sig[1:]

        cert_raw = json.dumps(self.cert).encode("utf-8")

        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:") as tf:
            for name, payload in (
                ("manifest.json", manifest_raw),
                ("device_cert.json", cert_raw),
                ("capture.sig", sig),
            ):
                info = tarfile.TarInfo(name=name)
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))

            if lcal_bytes is not None:
                info = tarfile.TarInfo(name="lcal.bin")
                info.size = len(lcal_bytes)
                tf.addfile(info, io.BytesIO(lcal_bytes))

            for idx, (fpath, fbytes) in enumerate(frame_map.items()):
                actual = fbytes
                if tamper_frame and idx == 0:
                    actual = b"\xff" + fbytes[1:]
                info = tarfile.TarInfo(name=fpath)
                info.size = len(actual)
                tf.addfile(info, io.BytesIO(actual))

        raw_tar = tar_buf.getvalue()
        if compress_zstd:
            return zstd.ZstdCompressor().compress(raw_tar)
        return raw_tar


def make_device_crypto(
    ca_privkey: ed25519.Ed25519PrivateKey,
    *,
    serial: str = "LOUPE-D2-000142",
    hw_rev: str = "Loupe-Main-RevD.2",
    lcal_bytes: bytes | None = None,
) -> MockDeviceCrypto:
    dev_privkey = ec.generate_private_key(ec.SECP256R1())
    pub_der = dev_privkey.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    mcu_uid_sha = hashlib.sha256(f"mcu-{serial}".encode("utf-8")).hexdigest()
    lcal_sha = (
        hashlib.sha256(lcal_bytes).hexdigest()
        if lcal_bytes is not None
        else hashlib.sha256(f"lcal-{serial}".encode("utf-8")).hexdigest()
    )

    cert: dict[str, Any] = {
        "version": 1,
        "serial": serial,
        "hw_rev": hw_rev,
        "mcu_uid_sha256": mcu_uid_sha,
        "pubkey_alg": "ES256",
        "pubkey_b64": base64.b64encode(pub_der).decode("ascii"),
        "lcal_version": 1,
        "lcal_sha256": lcal_sha,
        "provisioned_at": "2026-12-23T10:00:00Z",
        "ca_key_id": "loupe-factory-ca-v1",
    }
    ca_sig = ca_privkey.sign(canonical_cert_payload(cert))
    cert["ca_sig_b64"] = base64.b64encode(ca_sig).decode("ascii")

    return MockDeviceCrypto(
        serial=serial,
        hw_rev=hw_rev,
        mcu_uid_sha256=mcu_uid_sha,
        lcal_sha256=lcal_sha,
        privkey=dev_privkey,
        cert=cert,
    )


@pytest.fixture
def factory_ca_keypair():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_raw_b64 = base64.b64encode(
        pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    return priv, pub, pub_raw_b64


def _build_test_app(
    tmp_path: Path,
    ca_pub_b64: str,
    *,
    enable_ops: bool = False,
    stripe_webhook_secret: str = "whsec_test_secret",
    registration_open: bool = True,
    ai_base_url: str = "",
):
    settings = Settings(
        DATABASE_URL="sqlite:///:memory:",
        JWT_SECRET="test-jwt-secret-key-with-at-least-32-bytes",
        FACTORY_CA_PUBKEY_B64=ca_pub_b64,
        STORAGE_DRIVER="local",
        LOCAL_STORAGE_DIR=str(tmp_path / "storage"),
        ENABLE_OPS_MODULE=enable_ops,
        STRIPE_WEBHOOK_SECRET=stripe_webhook_secret,
        STRIPE_API_KEY="sk_test_dummy",
        REGISTRATION_OPEN=registration_open,
        AI_BASE_URL=ai_base_url,
    )
    engine = build_engine(settings.database_url)
    Base.metadata.create_all(bind=engine)
    storage = LocalStorageBackend(settings.local_storage_dir)
    app = create_app(settings=settings, engine=engine, storage=storage)
    return app


@pytest.fixture
def app_core(tmp_path: Path, factory_ca_keypair):
    _, _, pub_b64 = factory_ca_keypair
    return _build_test_app(tmp_path, pub_b64, enable_ops=False)


@pytest.fixture
def client(app_core):
    with TestClient(app_core) as c:
        yield c


@pytest.fixture
def app_ops(tmp_path: Path, factory_ca_keypair):
    _, _, pub_b64 = factory_ca_keypair
    return _build_test_app(tmp_path, pub_b64, enable_ops=True)


@pytest.fixture
def ops_client(app_ops):
    with TestClient(app_ops) as c:
        yield c


def create_user_with_role(app, *, email: str, password: str, role: str) -> User:
    session = app.state.session_factory()
    try:
        user = User(
            email=email.lower(),
            password_hash=hash_password(password),
            display_name=role.title(),
            role=role,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return user
    finally:
        session.close()


def auth_headers(client: TestClient, email: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login", json={"email": email, "password": password}
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
