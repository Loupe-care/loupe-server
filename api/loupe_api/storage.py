from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError

from loupe_api.config import Settings


class StorageError(RuntimeError):
    pass


class StorageBackend(ABC):
    """Minimal object storage interface supporting local disk and S3/MinIO."""

    @abstractmethod
    def put(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        """Store bytes under `key` and return the canonical key."""

    @abstractmethod
    def get(self, key: str) -> bytes:
        """Retrieve bytes stored under `key`."""

    @abstractmethod
    def delete(self, key: str) -> None:
        """Delete object stored under `key` if present."""

    @abstractmethod
    def exists(self, key: str) -> bool:
        """Return True if object exists."""


class LocalStorageBackend(StorageBackend):
    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir).resolve()

    def _resolve(self, key: str) -> Path:
        clean = key.lstrip("/")
        target = (self.base_dir / clean).resolve()
        if self.base_dir != target and self.base_dir not in target.parents:
            raise StorageError(f"Path traversal detected for key: {key}")
        return target

    def put(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        target = self._resolve(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_bytes(data)
        tmp.replace(target)
        return key.lstrip("/")

    def get(self, key: str) -> bytes:
        target = self._resolve(key)
        if not target.is_file():
            raise FileNotFoundError(f"Storage key not found: {key}")
        return target.read_bytes()

    def delete(self, key: str) -> None:
        target = self._resolve(key)
        if target.is_file():
            target.unlink()

    def exists(self, key: str) -> bool:
        return self._resolve(key).is_file()


class S3StorageBackend(StorageBackend):
    def __init__(
        self,
        *,
        endpoint: str,
        bucket: str,
        access_key: str,
        secret_key: str,
        region: str = "us-east-1",
        client: Any | None = None,
    ) -> None:
        self.bucket = bucket
        self.client = client or boto3.client(
            "s3",
            endpoint_url=endpoint or None,
            aws_access_key_id=access_key or None,
            aws_secret_access_key=secret_key or None,
            region_name=region,
        )

    def put(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        clean_key = key.lstrip("/")
        self.client.put_object(
            Bucket=self.bucket,
            Key=clean_key,
            Body=data,
            ContentType=content_type,
        )
        return clean_key

    def get(self, key: str) -> bytes:
        clean_key = key.lstrip("/")
        try:
            resp = self.client.get_object(Bucket=self.bucket, Key=clean_key)
            return resp["Body"].read()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in ("NoSuchKey", "404"):
                raise FileNotFoundError(f"S3 key not found: {clean_key}") from exc
            raise StorageError(f"S3 get failed: {exc}") from exc

    def delete(self, key: str) -> None:
        clean_key = key.lstrip("/")
        self.client.delete_object(Bucket=self.bucket, Key=clean_key)

    def exists(self, key: str) -> bool:
        clean_key = key.lstrip("/")
        try:
            self.client.head_object(Bucket=self.bucket, Key=clean_key)
            return True
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in ("404", "NoSuchKey", "NotFound"):
                return False
            raise StorageError(f"S3 head failed: {exc}") from exc


def build_storage_backend(settings: Settings) -> StorageBackend:
    if settings.storage_driver == "s3":
        return S3StorageBackend(
            endpoint=settings.s3_endpoint,
            bucket=settings.s3_bucket,
            access_key=settings.s3_access_key,
            secret_key=settings.s3_secret_key,
            region=settings.s3_region,
        )
    return LocalStorageBackend(settings.local_storage_dir)
