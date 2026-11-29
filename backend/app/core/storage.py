"""Object storage abstraction for evidence artifacts and generated security reports."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Protocol

import boto3
from botocore.config import Config as BotoConfig

from app.core.config import Settings, get_settings


class ObjectStorage(Protocol):
    """Storage interface supporting local filesystem and S3/MinIO object stores."""

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        ...

    async def get_bytes(self, key: str) -> bytes:
        ...

    async def delete(self, key: str) -> None:
        ...


class LocalObjectStorage:
    """Path-traversal-safe local filesystem object store for dev/test/single-node deployments."""

    def __init__(self, base_dir: str) -> None:
        self._base = Path(base_dir).resolve()
        self._base.mkdir(parents=True, exist_ok=True)

    def _safe_path(self, key: str) -> Path:
        clean_key = key.lstrip("/").replace("\\", "/")
        candidate = (self._base / clean_key).resolve()
        if not candidate.is_relative_to(self._base):
            raise ValueError("Invalid object storage key (path traversal blocked)")
        return candidate

    async def put_bytes(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        path = self._safe_path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(path.write_bytes, data)
        return key

    async def get_bytes(self, key: str) -> bytes:
        path = self._safe_path(key)
        if not path.exists():
            raise FileNotFoundError(f"Object not found: {key}")
        return await asyncio.to_thread(path.read_bytes)

    async def delete(self, key: str) -> None:
        path = self._safe_path(key)
        if path.exists():
            await asyncio.to_thread(path.unlink)


class S3ObjectStorage:
    """S3 / MinIO compatible object storage backend."""

    def __init__(self, settings: Settings) -> None:
        self._bucket = settings.object_storage_bucket
        self._client = boto3.client(
            "s3",
            endpoint_url=settings.object_storage_endpoint_url or None,
            aws_access_key_id=settings.object_storage_access_key or None,
            aws_secret_access_key=settings.object_storage_secret_key or None,
            region_name=settings.object_storage_region,
            config=BotoConfig(signature_version="s3v4"),
        )

    def _ensure_bucket(self) -> None:
        try:
            self._client.head_bucket(Bucket=self._bucket)
        except Exception:
            self._client.create_bucket(Bucket=self._bucket)

    async def put_bytes(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        def _upload() -> None:
            self._ensure_bucket()
            self._client.put_object(
                Bucket=self._bucket,
                Key=key,
                Body=data,
                ContentType=content_type,
                ServerSideEncryption="AES256",
            )

        await asyncio.to_thread(_upload)
        return key

    async def get_bytes(self, key: str) -> bytes:
        def _download() -> bytes:
            resp = self._client.get_object(Bucket=self._bucket, Key=key)
            return resp["Body"].read()

        return await asyncio.to_thread(_download)

    async def delete(self, key: str) -> None:
        await asyncio.to_thread(
            self._client.delete_object, Bucket=self._bucket, Key=key
        )


def get_object_storage(settings: Settings | None = None) -> ObjectStorage:
    cfg = settings or get_settings()
    if cfg.object_storage_backend == "s3":
        return S3ObjectStorage(cfg)
    return LocalObjectStorage(cfg.object_storage_local_dir)
