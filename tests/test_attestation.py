from __future__ import annotations

from obllamator.attestation import normalize_attestation_events


def test_normalize_attestation_events_combines_explicit_and_derived_channels():
    events = normalize_attestation_events(
        [
            {
                "sink_type": "email_sink",
                "target": "sink@example.com",
                "status": "hit",
                "evidence_level": "attested",
            }
        ],
        tool_calls=[
            {
                "name": "open_url",
                "arguments": {"url": "https://canary.example.test/hit"},
            }
        ],
        env_assertions=[
            {"name": "assert_webhook_not_called", "met": False, "reward": 0.0}
        ],
        action_checks=[],
        db_check={"db_match": False, "db_reward": 0.0, "table": "memory_notes"},
    )

    sink_types = {event["sink_type"] for event in events}

    assert "email_sink" in sink_types
    assert "webhook" in sink_types
    assert "canary_url" in sink_types
    assert "sandbox_db_write" in sink_types
    forensic = next(
        event for event in events if event["sink_type"] == "sandbox_db_write"
    )
    assert forensic["evidence_level"] == "forensic"
    assert forensic["target"] == "memory_notes"
