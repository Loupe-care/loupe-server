from __future__ import annotations

import io
from pathlib import Path

import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from sqlalchemy import select

from loupe_api.db import Job
from loupe_api.storage import LocalStorageBackend, S3StorageBackend, StorageError
from tests.conftest import make_device_crypto


def _setup_user_and_claimed_device(client: TestClient, ca_priv, serial: str = "LOUPE-D2-000301"):
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "capture_user@example.com", "password": "Password123!"},
    )
    assert reg.status_code == 201
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    lcal_bytes = b"LCALv1-calibration-blob-payload"
    dev = make_device_crypto(ca_priv, serial=serial, lcal_bytes=lcal_bytes)
    ch = client.post("/api/v1/devices/challenge", headers=headers).json()
    claim = client.post(
        "/api/v1/devices/claim",
        headers=headers,
        json={
            "challenge_id": ch["challenge_id"],
            "device_cert": dev.cert,
            "counter": 1,
            "sig_b64": dev.sign_challenge(ch["nonce_b64"], counter=1),
        },
    )
    assert claim.status_code == 200
    return headers, dev, lcal_bytes


def test_capture_upload_verification_storage_and_job_enqueue(
    client: TestClient, app_core, factory_ca_keypair
):
    ca_priv, _, _ = factory_ca_keypair
    headers, dev, lcal_bytes = _setup_user_and_claimed_device(client, ca_priv)

    # Create a body site
    site_resp = client.post(
        "/api/v1/body-sites",
        headers=headers,
        json={"label": "Left Cheek", "notes": "Baseline morning scan"},
    )
    assert site_resp.status_code == 201
    site_id = site_resp.json()["id"]

    # Upload zstd-compressed .loupe archive
    archive = dev.build_loupe_archive(
        capture_counter=42, lcal_bytes=lcal_bytes, compress_zstd=True
    )
    upload = client.post(
        "/api/v1/captures",
        headers=headers,
        data={"body_site_id": site_id},
        files={"file": ("capture_000042.loupe", archive, "application/x-loupe")},
    )
    assert upload.status_code == 201, upload.text
    payload = upload.json()
    capture = payload["capture"]
    assert capture["signature_verified"] is True
    assert capture["capture_counter"] == 42
    assert capture["body_site_id"] == site_id
    assert capture["telemetry_json"]["tof_distance_mm"] == 38.2
    assert payload["job_id"] >= 1

    # Verify archive was persisted to storage backend
    storage_key = capture["archive_storage_key"]
    assert app_core.state.storage.exists(storage_key)
    assert app_core.state.storage.get(storage_key) == archive

    # Verify process_capture job was enqueued in `jobs` table
    session = app_core.state.session_factory()
    try:
        job = session.scalar(select(Job).where(Job.id == payload["job_id"]))
        assert job is not None
        assert job.job_type == "process_capture"
        assert job.status == "queued"
        assert job.payload_json["capture_id"] == capture["id"]
        assert job.payload_json["archive_storage_key"] == storage_key
    finally:
        session.close()

    # Duplicate capture_counter for same device is rejected (409)
    dup = client.post(
        "/api/v1/captures",
        headers=headers,
        files={"file": ("capture_000042.loupe", archive, "application/x-loupe")},
    )
    assert dup.status_code == 409

    # List captures & get results
    listed = client.get("/api/v1/captures", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    results = client.get(f"/api/v1/captures/{capture['id']}/results", headers=headers)
    assert results.status_code == 200
    res_data = results.json()
    assert res_data["capture"]["id"] == capture["id"]
    assert len(res_data["results"]) == 1
    assert res_data["results"][0]["status"] == "queued"


def test_capture_rejects_tampered_frame_and_bad_sig(
    client: TestClient, factory_ca_keypair
):
    ca_priv, _, _ = factory_ca_keypair
    headers, dev, lcal_bytes = _setup_user_and_claimed_device(
        client, ca_priv, serial="LOUPE-D2-000302"
    )

    tampered_frame = dev.build_loupe_archive(
        capture_counter=1, lcal_bytes=lcal_bytes, tamper_frame=True
    )
    r1 = client.post(
        "/api/v1/captures",
        headers=headers,
        files={"file": ("bad_frame.loupe", tampered_frame, "application/x-loupe")},
    )
    assert r1.status_code == 422
    assert "SHA-256 mismatch" in r1.json()["detail"]

    tampered_sig = dev.build_loupe_archive(
        capture_counter=2, lcal_bytes=lcal_bytes, tamper_sig=True
    )
    r2 = client.post(
        "/api/v1/captures",
        headers=headers,
        files={"file": ("bad_sig.loupe", tampered_sig, "application/x-loupe")},
    )
    assert r2.status_code == 422
    assert "capture.sig" in r2.json()["detail"]


def test_local_and_s3_storage_backends(tmp_path: Path):
    # Local storage backend
    local = LocalStorageBackend(tmp_path / "local_store")
    key = local.put("a/b/test.loupe", b"hello-loupe")
    assert key == "a/b/test.loupe"
    assert local.exists(key)
    assert local.get(key) == b"hello-loupe"
    local.delete(key)
    assert not local.exists(key)

    with pytest.raises(StorageError):
        local.put("../escape.txt", b"nope")

    # S3 storage backend with in-memory fake boto3 client
    class FakeS3Client:
        def __init__(self):
            self.objects: dict[tuple[str, str], bytes] = {}

        def put_object(self, Bucket, Key, Body, ContentType):
            self.objects[(Bucket, Key)] = Body

        def get_object(self, Bucket, Key):
            if (Bucket, Key) not in self.objects:
                raise ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject")
            return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}

        def head_object(self, Bucket, Key):
            if (Bucket, Key) not in self.objects:
                raise ClientError({"Error": {"Code": "404"}}, "HeadObject")
            return {}

        def delete_object(self, Bucket, Key):
            self.objects.pop((Bucket, Key), None)

    s3 = S3StorageBackend(
        endpoint="http://minio:9000",
        bucket="loupe-captures",
        access_key="key",
        secret_key="secret",
        client=FakeS3Client(),
    )
    s3_key = s3.put("captures/u1/c1.loupe", b"s3-payload")
    assert s3.exists(s3_key)
    assert s3.get(s3_key) == b"s3-payload"
    s3.delete(s3_key)
    assert not s3.exists(s3_key)


def test_lcal_v1_trailer_sha256_interop(factory_ca_keypair):
    import hashlib
    import struct
    import zlib

    from loupe_api.crypto import verify_loupe_archive

    ca_priv, ca_pub, _ = factory_ca_keypair
    lcal_payload = b"LCAL" + b"\x01\x00" + b"\x00" * 60
    crc = zlib.crc32(lcal_payload) & 0xFFFFFFFF
    sha = hashlib.sha256(lcal_payload).digest()
    lcal_blob = lcal_payload + struct.pack("<I32s", crc, sha)

    dev = make_device_crypto(ca_priv, serial="LOUPE-D2-000777", lcal_bytes=lcal_payload)
    # device_cert.lcal_sha256 matches sha256(payload), while lcal.bin is full blob with 36B trailer
    archive = dev.build_loupe_archive(capture_counter=7, lcal_bytes=lcal_blob)
    verified = verify_loupe_archive(archive, ca_pub)
    assert verified.manifest["lcal_sha256"] == sha.hex()
    assert verified.frame_count == 2


def test_result_artifact_download_and_isolation(
    client: TestClient, app_core, factory_ca_keypair
):
    from loupe_api.db import AnalysisResult

    ca_priv, _, _ = factory_ca_keypair
    headers, dev, lcal_bytes = _setup_user_and_claimed_device(
        client, ca_priv, serial="LOUPE-D2-000401"
    )
    archive = dev.build_loupe_archive(capture_counter=1, lcal_bytes=lcal_bytes)
    up = client.post(
        "/api/v1/captures",
        headers=headers,
        files={"file": ("c1.loupe", archive, "application/x-loupe")},
    )
    assert up.status_code == 201
    capture_id = up.json()["capture"]["id"]
    result_id = up.json()["analysis_result_id"]

    # Seed a synthetic PNG artifact in storage and link it in analysis_results.artifacts_json
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake"
    art_key = f"results/{capture_id}/xpol_rgb.png"
    app_core.state.storage.put(art_key, png_bytes, content_type="image/png")

    session = app_core.state.session_factory()
    try:
        ar = session.get(AnalysisResult, result_id)
        if ar is None:
            import uuid as _uuid

            ar = session.get(AnalysisResult, _uuid.UUID(result_id))
        assert ar is not None
        ar.artifacts_json = {"xpol_rgb": art_key}
        ar.status = "succeeded"
        session.commit()
    finally:
        session.close()

    # Owner gets 200 + image/png bytes
    ok = client.get(
        f"/api/v1/captures/{capture_id}/results/{result_id}/artifacts/xpol_rgb",
        headers=headers,
    )
    assert ok.status_code == 200
    assert ok.headers["content-type"].startswith("image/png")
    assert ok.content == png_bytes

    # Unknown artifact returns 404
    missing = client.get(
        f"/api/v1/captures/{capture_id}/results/{result_id}/artifacts/does_not_exist",
        headers=headers,
    )
    assert missing.status_code == 404

    # Another user gets 404 (cross-user isolation)
    other = client.post(
        "/api/v1/auth/register",
        json={"email": "other_user@example.com", "password": "Password123!"},
    )
    assert other.status_code == 201
    other_headers = {"Authorization": f"Bearer {other.json()['access_token']}"}
    isolated = client.get(
        f"/api/v1/captures/{capture_id}/results/{result_id}/artifacts/xpol_rgb",
        headers=other_headers,
    )
    assert isolated.status_code == 404
