from __future__ import annotations

import base64
import hashlib
import io
import json
import struct
import tarfile
import zlib
from dataclasses import dataclass
from typing import Any

import zstandard as zstd
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
AUTH_DOMAIN_PREFIX = b"LOUPE_AUTH_V1"
MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024

# Default Factory Root CA key identifier referenced in `device_cert.json`.
DEFAULT_FACTORY_CA_KEY_ID = "loupe-factory-ca-v1"

# Official Loupe Factory Root CA Ed25519 public key (raw 32 bytes, base64),
# matching `00_Production_Factory_CA_DO_NOT_COMMIT/loupe-factory-ca-v1.pub`,
# `loupe-core/src/loupe_core/archive.py`, and `loupe-client-core/src/crypto.rs`.
DEFAULT_FACTORY_CA_PUBKEY_B64 = "LvsbMP+58mOH06X7A70qv+819h1HtV5egekQmfKST6A="


class CryptoVerificationError(ValueError):
    """Raised when device certificate, challenge signature, or .loupe archive fails verification."""


def canonical_cert_payload(cert: dict[str, Any]) -> bytes:
    """Return canonical JSON bytes over all device_cert fields except ca_sig_b64."""
    fields = {k: v for k, v in cert.items() if k != "ca_sig_b64"}
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")


def load_factory_ca_public_key(
    pubkey_b64: str = "",
    pubkey_pem: str = "",
    *,
    use_default: bool = True,
) -> ed25519.Ed25519PublicKey:
    """Load the Loupe Factory Root CA Ed25519 public key from PEM, base64 (raw 32B or SPKI DER),
    or fall back to the built-in Loupe Factory CA public key when neither override is set.
    """
    if pubkey_pem.strip():
        key = serialization.load_pem_public_key(pubkey_pem.encode("utf-8"))
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise CryptoVerificationError("Factory CA PEM key is not Ed25519")
        return key

    effective_b64 = pubkey_b64.strip()
    if not effective_b64 and use_default:
        effective_b64 = DEFAULT_FACTORY_CA_PUBKEY_B64

    if effective_b64:
        raw = base64.b64decode(effective_b64)
        if len(raw) == 32:
            return ed25519.Ed25519PublicKey.from_public_bytes(raw)
        key = serialization.load_der_public_key(raw)
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise CryptoVerificationError("Factory CA DER key is not Ed25519")
        return key

    raise CryptoVerificationError("Factory CA public key is not configured")


def load_device_ec_public_key(pubkey_b64: str) -> ec.EllipticCurvePublicKey:
    """Load a device ECDSA P-256 public key from base64 SPKI DER or uncompressed SEC1 point (65 bytes)."""
    try:
        raw = base64.b64decode(pubkey_b64)
    except Exception as exc:
        raise CryptoVerificationError(f"Invalid base64 device public key: {exc}") from exc

    if len(raw) == 65 and raw[0] == 0x04:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
        return key

    try:
        key = serialization.load_der_public_key(raw)
    except Exception as exc:
        raise CryptoVerificationError(f"Invalid DER device public key: {exc}") from exc

    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise CryptoVerificationError("Device public key must be ECDSA P-256 (SECP256R1)")
    return key


def _normalize_ecdsa_sig(sig_bytes: bytes) -> bytes:
    """Accept either ASN.1 DER signature or raw 64-byte IEEE P1363 (r || s) signature."""
    if len(sig_bytes) == 64:
        r = int.from_bytes(sig_bytes[:32], "big")
        s = int.from_bytes(sig_bytes[32:], "big")
        return encode_dss_signature(r, s)
    return sig_bytes


def verify_device_certificate(
    cert: dict[str, Any], factory_ca_pubkey: ed25519.Ed25519PublicKey
) -> ec.EllipticCurvePublicKey:
    """Verify device_cert.json against the Loupe Factory Root CA Ed25519 key.

    Returns the verified device ECDSA P-256 public key.
    """
    required_fields = (
        "version",
        "serial",
        "hw_rev",
        "mcu_uid_sha256",
        "pubkey_alg",
        "pubkey_b64",
        "lcal_version",
        "lcal_sha256",
        "provisioned_at",
        "ca_key_id",
        "ca_sig_b64",
    )
    missing = [f for f in required_fields if f not in cert]
    if missing:
        raise CryptoVerificationError(
            f"Device certificate missing required fields: {', '.join(missing)}"
        )

    if cert.get("pubkey_alg") != "ES256":
        raise CryptoVerificationError(
            f"Unsupported device pubkey_alg: {cert.get('pubkey_alg')}"
        )

    try:
        ca_sig = base64.b64decode(cert["ca_sig_b64"])
    except Exception as exc:
        raise CryptoVerificationError(f"Invalid ca_sig_b64: {exc}") from exc

    payload = canonical_cert_payload(cert)
    try:
        factory_ca_pubkey.verify(ca_sig, payload)
    except InvalidSignature as exc:
        raise CryptoVerificationError("Invalid Factory CA signature on device certificate") from exc

    return load_device_ec_public_key(cert["pubkey_b64"])


def build_challenge_message(nonce_bytes: bytes, counter: int) -> bytes:
    """Construct the canonical message signed by STM32N657 PKA during live auth:
    "LOUPE_AUTH_V1" || nonce || uint64_be(monotonic_counter).
    """
    if counter < 0:
        raise CryptoVerificationError("Counter must be non-negative")
    return AUTH_DOMAIN_PREFIX + nonce_bytes + struct.pack(">Q", counter)


def verify_challenge_signature(
    device_pubkey: ec.EllipticCurvePublicKey,
    nonce_b64: str,
    counter: int,
    sig_b64: str,
) -> None:
    """Verify ECDSA P-256 SHA-256 signature over the live challenge message."""
    try:
        nonce_bytes = base64.b64decode(nonce_b64)
        sig_bytes = base64.b64decode(sig_b64)
    except Exception as exc:
        raise CryptoVerificationError(f"Invalid base64 in challenge/signature: {exc}") from exc

    message = build_challenge_message(nonce_bytes, counter)
    der_sig = _normalize_ecdsa_sig(sig_bytes)
    try:
        device_pubkey.verify(der_sig, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise CryptoVerificationError("Invalid device challenge signature") from exc


@dataclass
class VerifiedLoupeArchive:
    manifest: dict[str, Any]
    device_cert: dict[str, Any]
    archive_sha256: str
    archive_size_bytes: int
    frame_count: int


def _open_tar_bytes(
    archive_bytes: bytes,
    *,
    max_decompressed_bytes: int | None = None,
) -> tarfile.TarFile:
    """Open an uncompressed, gzip, or zstd-compressed .loupe tar archive."""
    limit = (
        MAX_DECOMPRESSED_BYTES
        if max_decompressed_bytes is None
        else max_decompressed_bytes
    )
    if archive_bytes[:4] == ZSTD_MAGIC:
        dctx = zstd.ZstdDecompressor()
        chunks: list[bytes] = []
        total = 0
        chunk_size = 1024 * 1024
        with dctx.stream_reader(io.BytesIO(archive_bytes)) as reader:
            while True:
                to_read = min(chunk_size, limit - total + 1)
                chunk = reader.read(to_read)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise CryptoVerificationError(
                        f"Decompressed .loupe archive exceeds maximum allowed size of {limit} bytes"
                    )
                chunks.append(chunk)
        decompressed = b"".join(chunks)
        return tarfile.open(fileobj=io.BytesIO(decompressed), mode="r:")
    return tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*")


def _safe_member_name(name: str) -> str:
    cleaned = name.lstrip("./")
    if ".." in cleaned.split("/") or cleaned.startswith("/"):
        raise CryptoVerificationError(f"Unsafe tar member path: {name}")
    return cleaned


def verify_loupe_archive(
    archive_bytes: bytes,
    factory_ca_pubkey: ed25519.Ed25519PublicKey,
    *,
    max_decompressed_bytes: int | None = None,
) -> VerifiedLoupeArchive:
    """Perform the full 3-step offline cryptographic verification of a `.loupe` archive:
    1. Verify `device_cert.json` signature against Factory CA Ed25519 public key.
    2. Verify `capture.sig` ECDSA P-256 signature over raw `manifest.json` bytes.
    3. Verify every frame's SHA-256 matches `manifest.json`, `device_serial` and
       `lcal_sha256` match `device_cert.json`, and optional `lcal.bin` matches `lcal_sha256`.
    """
    if not archive_bytes:
        raise CryptoVerificationError("Empty archive")

    limit = (
        MAX_DECOMPRESSED_BYTES
        if max_decompressed_bytes is None
        else max_decompressed_bytes
    )

    archive_sha256 = hashlib.sha256(archive_bytes).hexdigest()
    archive_size_bytes = len(archive_bytes)

    members_data: dict[str, bytes] = {}
    extracted_total = 0
    try:
        with _open_tar_bytes(archive_bytes, max_decompressed_bytes=limit) as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                norm_name = _safe_member_name(member.name)
                extracted = tf.extractfile(member)
                if extracted is not None:
                    data = extracted.read(limit - extracted_total + 1)
                    extracted_total += len(data)
                    if extracted_total > limit:
                        raise CryptoVerificationError(
                            f"Decompressed .loupe archive exceeds maximum allowed size of {limit} bytes"
                        )
                    members_data[norm_name] = data
    except CryptoVerificationError:
        raise
    except Exception as exc:
        raise CryptoVerificationError(f"Failed to read .loupe tar archive: {exc}") from exc

    for required in ("manifest.json", "device_cert.json", "capture.sig"):
        if required not in members_data:
            raise CryptoVerificationError(f".loupe archive missing required file: {required}")

    manifest_raw = members_data["manifest.json"]
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
        device_cert = json.loads(members_data["device_cert.json"].decode("utf-8"))
    except Exception as exc:
        raise CryptoVerificationError(f"Malformed JSON in .loupe archive: {exc}") from exc

    # Step 1: Verify device_cert.json against Factory CA
    device_pubkey = verify_device_certificate(device_cert, factory_ca_pubkey)

    # Step 2: Verify capture.sig over raw manifest.json bytes
    sig_raw = members_data["capture.sig"]
    # Support raw binary DER/64B signature OR ascii base64 signature
    sig_candidates = [sig_raw]
    try:
        decoded_b64 = base64.b64decode(sig_raw.strip(), validate=True)
        if decoded_b64:
            sig_candidates.append(decoded_b64)
    except Exception:
        pass

    sig_valid = False
    for candidate in sig_candidates:
        try:
            device_pubkey.verify(
                _normalize_ecdsa_sig(candidate),
                manifest_raw,
                ec.ECDSA(hashes.SHA256()),
            )
            sig_valid = True
            break
        except InvalidSignature:
            continue
        except Exception:
            continue

    if not sig_valid:
        raise CryptoVerificationError("Invalid capture.sig over manifest.json")

    # Step 3: Cross-check manifest fields & frame hashes
    if manifest.get("device_serial") != device_cert.get("serial"):
        raise CryptoVerificationError(
            "manifest.device_serial does not match device_cert.serial"
        )
    if manifest.get("lcal_sha256") != device_cert.get("lcal_sha256"):
        raise CryptoVerificationError(
            "manifest.lcal_sha256 does not match device_cert.lcal_sha256"
        )

    if "lcal.bin" in members_data:
        lcal_bytes = members_data["lcal.bin"]
        expected_lcal = str(manifest["lcal_sha256"]).lower()
        actual_full = hashlib.sha256(lcal_bytes).hexdigest()
        lcal_ok = actual_full == expected_lcal
        if not lcal_ok and len(lcal_bytes) >= 68 and lcal_bytes[:4] == b"LCAL":
            payload_part = lcal_bytes[:-36]
            trailer_crc, trailer_sha = struct.unpack("<I32s", lcal_bytes[-36:])
            calc_crc = zlib.crc32(payload_part) & 0xFFFFFFFF
            calc_sha = hashlib.sha256(payload_part).digest()
            lcal_ok = (
                calc_crc == trailer_crc
                and calc_sha == trailer_sha
                and calc_sha.hex() == expected_lcal
            )
        if not lcal_ok:
            raise CryptoVerificationError("lcal.bin SHA-256 does not match manifest.lcal_sha256")

    frames = manifest.get("frames")
    if not isinstance(frames, list) or len(frames) == 0:
        raise CryptoVerificationError("manifest.frames must be a non-empty list")

    for frame in frames:
        fpath = _safe_member_name(str(frame.get("path", "")))
        expected_sha = str(frame.get("sha256", "")).lower()
        if fpath not in members_data:
            raise CryptoVerificationError(f"Frame missing from archive: {fpath}")
        actual_sha = hashlib.sha256(members_data[fpath]).hexdigest()
        if actual_sha != expected_sha:
            raise CryptoVerificationError(
                f"SHA-256 mismatch for frame {fpath}: expected {expected_sha}, got {actual_sha}"
            )

    return VerifiedLoupeArchive(
        manifest=manifest,
        device_cert=device_cert,
        archive_sha256=archive_sha256,
        archive_size_bytes=archive_size_bytes,
        frame_count=len(frames),
    )
