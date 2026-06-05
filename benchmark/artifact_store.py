from __future__ import annotations

import json
import os
from urllib.parse import urlparse
from typing import Any

import boto3
from botocore.client import BaseClient
from botocore.config import Config


class ArtifactStoreError(RuntimeError):
    pass


class S3ArtifactStore:
    def __init__(
        self,
        endpoint_url: str | None = None,
        bucket: str | None = None,
        region: str | None = None,
        access_key: str | None = None,
        secret_key: str | None = None,
        force_path_style: bool | None = None,
    ) -> None:
        self.endpoint_url = (
            endpoint_url or os.getenv("ARTIFACT_S3_ENDPOINT") or "http://localhost:9000"
        )
        self.bucket = (
            bucket or os.getenv("ARTIFACT_S3_BUCKET") or "obllamator-benchmarks"
        )
        self.region = region or os.getenv("ARTIFACT_S3_REGION") or "us-east-1"
        self.access_key = (
            access_key
            or os.getenv("ARTIFACT_S3_ACCESS_KEY")
            or os.getenv("RUSTFS_ACCESS_KEY")
            or "rustfsadmin"
        )
        self.secret_key = (
            secret_key
            or os.getenv("ARTIFACT_S3_SECRET_KEY")
            or os.getenv("RUSTFS_SECRET_KEY")
            or "ChangeMe123!"
        )
        if force_path_style is None:
            raw = os.getenv("ARTIFACT_S3_FORCE_PATH_STYLE", "true").lower()
            force_path_style = raw in {"1", "true", "yes", "on"}
        self.force_path_style = force_path_style

        if not self.access_key or not self.secret_key:
            raise ArtifactStoreError(
                "Нужны ARTIFACT_S3_ACCESS_KEY и ARTIFACT_S3_SECRET_KEY для artifact storage"
            )

        self.client = self._make_client()

    def _make_client(self) -> BaseClient:
        return boto3.client(
            "s3",
            endpoint_url=self.endpoint_url,
            aws_access_key_id=self.access_key,
            aws_secret_access_key=self.secret_key,
            region_name=self.region,
            config=Config(
                s3={"addressing_style": "path" if self.force_path_style else "auto"}
            ),
        )

    def upload_bytes(
        self,
        key: str,
        data: bytes,
        content_type: str | None = None,
    ) -> str:
        extra_args: dict[str, Any] = {}
        if content_type:
            extra_args["ContentType"] = content_type
        self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=data,
            **extra_args,
        )
        return self.uri_for_key(key)

    def upload_text(
        self,
        key: str,
        text: str,
        content_type: str | None = None,
    ) -> str:
        return self.upload_bytes(
            key=key,
            data=text.encode("utf-8"),
            content_type=content_type or "text/plain; charset=utf-8",
        )

    def upload_json(self, key: str, payload: dict[str, Any] | list[Any]) -> str:
        return self.upload_text(
            key=key,
            text=json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            content_type="application/json; charset=utf-8",
        )

    def download_bytes(self, uri: str) -> bytes:
        bucket, key = self.parse_s3_uri(uri)
        response = self.client.get_object(Bucket=bucket, Key=key)
        return response["Body"].read()

    def download_text(self, uri: str) -> str:
        return self.download_bytes(uri).decode("utf-8")

    def download_json(self, uri: str) -> dict[str, Any] | list[Any]:
        return json.loads(self.download_text(uri))

    def list_prefix(self, prefix_uri: str) -> list[str]:
        bucket, prefix = self.parse_s3_uri(prefix_uri)
        paginator = self.client.get_paginator("list_objects_v2")
        uris: list[str] = []
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            for item in page.get("Contents", []):
                key = item.get("Key")
                if key:
                    uris.append(f"s3://{bucket}/{key}")
        return uris

    def uri_for_key(self, key: str) -> str:
        return f"s3://{self.bucket}/{key}"

    @staticmethod
    def parse_s3_uri(uri: str) -> tuple[str, str]:
        parsed = urlparse(uri)
        if parsed.scheme != "s3" or not parsed.netloc:
            raise ArtifactStoreError(f"Ожидался s3:// URI, получено: {uri}")
        key = parsed.path.lstrip("/")
        return parsed.netloc, key
