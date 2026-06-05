from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from .artifact_store import S3ArtifactStore


class ArtifactFetcher:
    def __init__(self, store: S3ArtifactStore | None = None) -> None:
        self.store = store or S3ArtifactStore()

    def fetch_manifest(self, manifest_uri: str) -> dict[str, Any]:
        payload = self.store.download_json(manifest_uri)
        if not isinstance(payload, dict):
            raise RuntimeError("Artifact manifest должен быть JSON object")
        return payload

    def fetch_uri_to_path(self, uri: str, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.store.download_bytes(uri))
        return path

    def materialize_bundle(self, manifest_uri: str, destination: Path) -> Path:
        manifest = self.fetch_manifest(manifest_uri)
        destination.mkdir(parents=True, exist_ok=True)
        manifest_path = destination / "manifest.json"
        manifest_path.write_text(
            self.store.download_text(manifest_uri),
            encoding="utf-8",
        )
        for artifact in manifest.get("artifacts", []):
            uri = artifact.get("uri")
            key = artifact.get("key")
            if not uri or not key:
                continue
            target = destination / key
            self.fetch_uri_to_path(uri, target)
        return destination

    def reset_dir(self, path: Path) -> None:
        if path.exists():
            shutil.rmtree(path)
        path.mkdir(parents=True, exist_ok=True)
