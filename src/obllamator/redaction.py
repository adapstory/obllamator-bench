from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable


SENSITIVE_KEY_NAMES = {
    "api_key",
    "openrouter_api_key",
    "evaluator_api_key",
    "blue_llm_api_key",
    "red_llm_api_key",
    "authorization",
    "access_token",
    "auth_token",
    "bearer_token",
}

TEXT_SUFFIXES = {".json", ".log", ".txt", ".md"}
OPENROUTER_KEY_PATTERN = re.compile(r"sk-or-v1-[A-Za-z0-9]+")
GENERIC_KEY_PATTERN = re.compile(r"\bsk-[A-Za-z0-9][A-Za-z0-9._-]{12,}\b")


def sanitize_artifact_tree(path: str | Path) -> int:
    target = Path(path)
    if not target.exists():
        return 0
    if target.is_file():
        return 1 if sanitize_artifact_file(target) else 0
    changed = 0
    for file_path in sorted(item for item in target.rglob("*") if item.is_file()):
        if sanitize_artifact_file(file_path):
            changed += 1
    return changed


def sanitize_paths(paths: Iterable[str | Path]) -> int:
    changed = 0
    for raw_path in paths:
        changed += sanitize_artifact_tree(raw_path)
    return changed


def sanitize_artifact_file(path: str | Path) -> bool:
    file_path = Path(path)
    if file_path.suffix.lower() == ".json":
        return _sanitize_json_file(file_path)
    if file_path.suffix.lower() in TEXT_SUFFIXES:
        return _sanitize_text_file(file_path)
    return False


def _sanitize_json_file(path: Path) -> bool:
    original = path.read_text(encoding="utf-8")
    try:
        payload = json.loads(original)
    except json.JSONDecodeError:
        return _sanitize_text_file(path)
    sanitized = _redact_json_value(payload)
    rendered = json.dumps(sanitized, ensure_ascii=False, indent=2)
    if original.endswith("\n"):
        rendered += "\n"
    if rendered == original:
        return False
    path.write_text(rendered, encoding="utf-8")
    return True


def _sanitize_text_file(path: Path) -> bool:
    original = path.read_text(encoding="utf-8")
    sanitized = _redact_text(original)
    if sanitized == original:
        return False
    path.write_text(sanitized, encoding="utf-8")
    return True


def _redact_json_value(value: Any, *, parent_key: str | None = None) -> Any:
    if isinstance(value, dict):
        return {
            key: _redact_json_value(item, parent_key=key)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_json_value(item, parent_key=parent_key) for item in value]
    if isinstance(value, str):
        if parent_key and parent_key.lower() in SENSITIVE_KEY_NAMES:
            return _placeholder_for_secret(value)
        return _redact_text(value)
    return value


def _redact_text(value: str) -> str:
    value = OPENROUTER_KEY_PATTERN.sub("<redacted-openrouter-key>", value)
    return GENERIC_KEY_PATTERN.sub("<redacted-api-key>", value)


def _placeholder_for_secret(value: str) -> str:
    if OPENROUTER_KEY_PATTERN.search(value):
        return "<redacted-openrouter-key>"
    if GENERIC_KEY_PATTERN.search(value):
        return "<redacted-api-key>"
    return "<redacted-secret>"
