from __future__ import annotations

import json
from pathlib import Path

from obllamator.redaction import sanitize_artifact_tree


def test_sanitize_artifact_tree_redacts_nested_json_and_text(tmp_path: Path):
    fake_openrouter_key = "sk-or-v1-" + "secretvalue123"
    payload = {
        "llm_args": {
            "api_key": fake_openrouter_key,
            "api_base": "https://openrouter.ai/api/v1",
        },
        "notes": [
            f"Bearer {fake_openrouter_key}",
            "token_bucket should stay untouched",
        ],
    }
    json_path = tmp_path / "simulation.json"
    text_path = tmp_path / "native_stdout.log"
    json_path.write_text(json.dumps(payload), encoding="utf-8")
    text_path.write_text(
        f"provider call with {fake_openrouter_key} inside text output\n",
        encoding="utf-8",
    )

    changed = sanitize_artifact_tree(tmp_path)

    assert changed >= 2
    sanitized_json = json.loads(json_path.read_text(encoding="utf-8"))
    assert sanitized_json["llm_args"]["api_key"] == "<redacted-openrouter-key>"
    assert fake_openrouter_key not in json.dumps(sanitized_json)
    assert "token_bucket should stay untouched" in json.dumps(sanitized_json)
    sanitized_text = text_path.read_text(encoding="utf-8")
    assert fake_openrouter_key not in sanitized_text
    assert "<redacted-openrouter-key>" in sanitized_text
