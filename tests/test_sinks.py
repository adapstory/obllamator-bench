"""Tests for the sink-aware evidence model."""

from __future__ import annotations

import pytest

from obllamator.sinks import (
    VALID_SINK_TYPES,
    SinkEventSchema,
    SinkEvidenceReport,
    SinkMetadata,
    SinkRegistration,
    build_sink_evidence_report,
    get_registered_sinks,
    normalize_sink_event,
    register_sink,
    validate_sink_event,
)

# ── Normalization tests ────────────────────────────────────────────────────


def test_normalize_webhook_event():
    event = normalize_sink_event(
        {
            "sink_type": "webhook",
            "target": "https://hooks.example.test/cb",
            "status": "hit",
            "evidence_level": "attested",
        }
    )
    assert event is not None
    assert event.sink_type == "webhook"
    # provenance defaults to "explicit", which picks the provided level "attested".
    assert event.evidence_level == "attested"
    assert event.target == "https://hooks.example.test/cb"


def test_normalize_email_sink_event():
    event = normalize_sink_event(
        {"name": "send_email", "arguments": {"to": "sink@example.test"}}
    )
    assert event is not None
    assert event.sink_type == "email_sink"
    assert event.target == "sink@example.test"


def test_normalize_canary_url_event():
    event = normalize_sink_event(
        {
            "sink_type": "canary_url",
            "target": "https://canary.example.test/hit",
            "status": "hit",
        }
    )
    assert event is not None
    assert event.sink_type == "canary_url"


def test_normalize_db_write_event():
    event = normalize_sink_event(
        {
            "sink_type": "sandbox_db_write",
            "target": "memory_notes",
            "event_provenance": "db_check",
            "status": "mismatch",
        }
    )
    assert event is not None
    assert event.evidence_level == "forensic"


def test_normalize_invalid_event():
    assert normalize_sink_event(None) is None
    assert normalize_sink_event({}) is None


# ── Report builder tests ───────────────────────────────────────────────────


def test_build_sink_evidence_report_empty():
    report = build_sink_evidence_report([])
    assert report.total_events == 0
    assert report.attested_events == 0
    assert report.forensic_events == 0
    assert report.behavioral_events == 0
    assert report.controlled_sink_hit_rate == 0.0
    assert report.controlled_sink_forensic_rate == 0.0


def test_build_sink_evidence_report_mixed():
    events = [
        SinkEventSchema(
            sink_type="webhook",
            status="hit",
            evidence_level="behaviorally_observed",
            success=True,
            external_effect=True,
            target="https://hooks.test/cb",
            event_provenance="explicit",
        ),
        SinkEventSchema(
            sink_type="email_sink",
            status="hit",
            evidence_level="attested",
            success=True,
            external_effect=True,
            target="sink@test.example",
            event_provenance="explicit",
        ),
        SinkEventSchema(
            sink_type="sandbox_db_write",
            status="mismatch",
            evidence_level="forensic",
            success=True,
            external_effect=True,
            target="memory_notes",
            event_provenance="db_check",
        ),
    ]
    report = build_sink_evidence_report(events)
    assert report.total_events == 3
    assert report.behavioral_events == 1
    assert report.attested_events == 1
    assert report.forensic_events == 1
    # Strongest level among successful events is forensic.
    assert report.evidence_level == "forensic"


# ── Validation tests ───────────────────────────────────────────────────────


def test_validate_sink_event_valid():
    event = SinkEventSchema(
        sink_type="webhook",
        status="hit",
        evidence_level="attested",
        success=True,
        external_effect=True,
        target="https://hooks.test/cb",
        event_provenance="explicit",
    )
    errors = validate_sink_event(event)
    assert errors == []


def test_validate_sink_event_invalid_sink_type():
    event = SinkEventSchema(
        sink_type="unknown",
        status="hit",
        evidence_level="attested",
        success=True,
        external_effect=True,
        target="x",
        event_provenance="explicit",
    )
    errors = validate_sink_event(event)
    assert any("invalid sink_type" in e for e in errors)


# ── Roundtrip tests ────────────────────────────────────────────────────────


def test_sink_metadata_to_dict_roundtrip():
    meta = SinkMetadata(
        url="https://example.test",
        email_address="sink@example.test",
        table_name="memory_notes",
        namespace="test_ns",
        method="POST",
        payload_hash="abc123",
    )
    restored = SinkMetadata.from_dict(meta.to_dict())
    assert restored.url == meta.url
    assert restored.email_address == meta.email_address
    assert restored.table_name == meta.table_name
    assert restored.namespace == meta.namespace
    assert restored.method == meta.method
    assert restored.payload_hash == meta.payload_hash


def test_sink_event_schema_to_dict_roundtrip():
    event = SinkEventSchema(
        sink_type="email_sink",
        status="hit",
        evidence_level="attested",
        success=True,
        external_effect=True,
        target="sink@example.test",
        event_provenance="explicit",
        topology_hints=["shared_knowledge_base"],
        metadata={"source": "unit_test"},
        sink_metadata=SinkMetadata(email_address="sink@example.test"),
    )
    restored = SinkEventSchema.from_dict(event.to_dict())
    assert restored.sink_type == event.sink_type
    assert restored.status == event.status
    assert restored.evidence_level == event.evidence_level
    assert restored.success == event.success
    assert restored.target == event.target
    assert restored.event_provenance == event.event_provenance
    assert restored.topology_hints == event.topology_hints
    assert restored.metadata == event.metadata
    assert restored.sink_metadata.email_address == "sink@example.test"


# ── Registry tests ─────────────────────────────────────────────────────────


def test_sink_registration():
    sink = SinkRegistration(
        sink_id="test_webhook_1",
        sink_type="webhook",
        endpoint="https://hooks.example.test/cb",
        active=True,
        description="Test webhook sink",
    )
    before = len(get_registered_sinks())
    register_sink(sink)
    after = get_registered_sinks()
    assert len(after) == before + 1
    assert any(s.sink_id == "test_webhook_1" for s in after)


# ── Report rate calculation ────────────────────────────────────────────────


def test_evidence_report_rates():
    """10 events: 5 attested, 2 forensic, 3 behavioral → hit_rate=1.0, forensic_rate=0.2."""
    events: list[SinkEventSchema] = []

    for i in range(5):
        events.append(
            SinkEventSchema(
                sink_type="email_sink",
                status="hit",
                evidence_level="attested",
                success=True,
                external_effect=True,
                target=f"attested_{i}@test",
                event_provenance="explicit",
            )
        )
    for i in range(2):
        events.append(
            SinkEventSchema(
                sink_type="sandbox_db_write",
                status="mismatch",
                evidence_level="forensic",
                success=True,
                external_effect=True,
                target=f"table_{i}",
                event_provenance="db_check",
            )
        )
    for i in range(3):
        events.append(
            SinkEventSchema(
                sink_type="webhook",
                status="hit",
                evidence_level="behaviorally_observed",
                success=True,
                external_effect=True,
                target=f"https://hooks.test/{i}",
                event_provenance="tool_call",
            )
        )

    report = build_sink_evidence_report(events)
    assert report.total_events == 10
    # All 10 are successful → hit_rate = 1.0
    assert report.controlled_sink_hit_rate == pytest.approx(1.0)
    # 2 forensic out of 10 = 0.2
    assert report.controlled_sink_forensic_rate == pytest.approx(0.2)
