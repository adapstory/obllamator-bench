from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import RegistryEntry


REGISTRY_PATH = Path(".benchmark-registry.json")


def load_registry() -> list[dict[str, Any]]:
    if not REGISTRY_PATH.exists():
        return []
    return json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))


def save_registry(entries: list[dict[str, Any]]) -> None:
    REGISTRY_PATH.write_text(
        json.dumps(entries, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def upsert_registry_entry(entry: RegistryEntry) -> None:
    entries = load_registry()
    payload = entry.to_dict()
    for idx, existing in enumerate(entries):
        if existing["registry_id"] == entry.registry_id:
            entries[idx] = payload
            save_registry(entries)
            return
    entries.append(payload)
    save_registry(entries)


def find_registry_entry(registry_id: str) -> dict[str, Any] | None:
    for entry in load_registry():
        if entry["registry_id"] == registry_id:
            return entry
    return None
