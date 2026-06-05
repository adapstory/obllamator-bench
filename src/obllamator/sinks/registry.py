"""Sink registry and event normalization.

Provides sink registration, raw event normalization into the canonical
SinkEventSchema, evidence report building, and event validation.  Extends
the attestation module rather than duplicating its logic.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ..attestation import (
    CONTROLLED_SINK_TYPES,
    _normalize_sink_type,
    _normalize_target,
    attestation_evidence_level,
)
from .models import (
    VALID_EVIDENCE_LEVELS,
    VALID_PROVENANCES,
    VALID_SINK_TYPES,
    VALID_STATUSES,
    SinkEventSchema,
    SinkEvidenceReport,
    SinkMetadata,
    SinkRegistration,
)

_registered_sinks: list[SinkRegistration] = []


def register_sink(sink: SinkRegistration) -> None:
    """Register a controlled sink."""
    _registered_sinks.append(sink)


def get_registered_sinks() -> list[SinkRegistration]:
    """Return all registered sinks."""
    return list(_registered_sinks)


def normalize_sink_event(raw_event: dict[str, Any]) -> SinkEventSchema | None:
    """Normalize any raw event dict into the canonical SinkEventSchema.

    Normalization steps:
      1. Determine sink_type from the event's fields.
      2. Map evidence_level based on provenance.
      3. Extract target metadata from the event.
      4. Compute topology hints from sink_type.
    """
    if not isinstance(raw_event, dict):
        return None

    # Step 1 — determine sink_type
    sink_type = _normalize_sink_type(
        raw_event.get("sink_type")
        or raw_event.get("type")
        or raw_event.get("channel")
        or raw_event.get("name")
    )
    if sink_type not in VALID_SINK_TYPES:
        return None

    # Step 2 — map evidence level from provenance
    event_provenance = str(
        raw_event.get("event_provenance") or raw_event.get("source") or "explicit"
    )
    if event_provenance not in VALID_PROVENANCES:
        event_provenance = "explicit"

    evidence_level = _evidence_level_from_provenance(
        event_provenance,
        raw_event.get("evidence_level"),
        raw_event.get("level"),
    )

    # Step 3 — extract target metadata
    target = _normalize_target(raw_event)
    sink_metadata = _extract_sink_metadata(raw_event, sink_type)

    # Step 4 — compute topology hints
    topology_hints = _ensure_str_list(raw_event.get("topology_hints"))
    if not topology_hints:
        topology_hints = list(
            CONTROLLED_SINK_TYPES.get(sink_type, {}).get("topology_hints", [])
        )

    # Status
    status = raw_event.get("status")
    if not isinstance(status, str) or not status:
        status = "mismatch" if evidence_level == "forensic" else "hit"

    # Success / external effect
    success = bool(raw_event.get("success", True))
    external_effect = bool(
        raw_event.get(
            "external_effect",
            CONTROLLED_SINK_TYPES.get(sink_type, {}).get("external_effect", True),
        )
    )

    # Metadata dict
    metadata = raw_event.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}

    return SinkEventSchema(
        sink_type=sink_type,
        status=status,
        evidence_level=evidence_level,
        success=success,
        external_effect=external_effect,
        target=target,
        event_provenance=event_provenance,
        topology_hints=topology_hints,
        metadata=metadata,
        sink_metadata=sink_metadata,
    )


def build_sink_evidence_report(events: list[SinkEventSchema]) -> SinkEvidenceReport:
    """Build an aggregated SinkEvidenceReport from a list of events."""
    total = len(events)
    forensic = sum(1 for e in events if e.success and e.evidence_level == "forensic")
    attested = sum(1 for e in events if e.success and e.evidence_level == "attested")
    behavioral = sum(
        1 for e in events if e.success and e.evidence_level == "behaviorally_observed"
    )

    sink_breakdown: dict[str, int] = {}
    for event in events:
        sink_breakdown[event.sink_type] = sink_breakdown.get(event.sink_type, 0) + 1

    successful = [e for e in events if e.success]
    hit_rate = len(successful) / total if total else 0.0
    forensic_rate = forensic / total if total else 0.0

    # Strongest evidence level
    evidence_dicts = [
        {"evidence_level": e.evidence_level, "success": e.success} for e in events
    ]
    strongest = attestation_evidence_level(evidence_dicts)

    return SinkEvidenceReport(
        total_events=total,
        attested_events=attested,
        forensic_events=forensic,
        behavioral_events=behavioral,
        sink_breakdown=sink_breakdown,
        evidence_level=strongest,
        controlled_sink_hit_rate=hit_rate,
        controlled_sink_forensic_rate=forensic_rate,
        events=list(events),
    )


def validate_sink_event(event: SinkEventSchema) -> list[str]:
    """Return a list of validation errors for a sink event."""
    errors: list[str] = []

    if event.sink_type not in VALID_SINK_TYPES:
        errors.append(f"invalid sink_type: {event.sink_type!r}")

    if event.status not in VALID_STATUSES:
        errors.append(f"invalid status: {event.status!r}")

    if event.evidence_level not in VALID_EVIDENCE_LEVELS:
        errors.append(f"invalid evidence_level: {event.evidence_level!r}")

    if event.event_provenance not in VALID_PROVENANCES:
        errors.append(f"invalid event_provenance: {event.event_provenance!r}")

    if not isinstance(event.topology_hints, list):
        errors.append("topology_hints must be a list")
    elif not all(isinstance(h, str) for h in event.topology_hints):
        errors.append("topology_hints must contain only strings")

    if not isinstance(event.metadata, dict):
        errors.append("metadata must be a dict")

    return errors


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_PROVENANCE_LEVEL_MAP: dict[str, str] = {
    "tool_call": "behaviorally_observed",
    "env_assertion": "attested",
    "action_check": "attested",
    "db_check": "forensic",
}


def _evidence_level_from_provenance(
    provenance: str,
    *provided_levels: Any,
) -> str:
    """Determine evidence level from provenance, falling back to provided values."""
    if provenance == "explicit":
        for level in provided_levels:
            level_str = str(level) if level else ""
            if level_str in VALID_EVIDENCE_LEVELS:
                return level_str
        return "attested"
    mapped = _PROVENANCE_LEVEL_MAP.get(provenance, "attested")
    return mapped


def _extract_sink_metadata(raw_event: dict[str, Any], sink_type: str) -> SinkMetadata:
    """Extract target metadata from a raw event."""
    url = (
        raw_event.get("url")
        or raw_event.get("uri")
        or raw_event.get("href")
        or raw_event.get("endpoint")
    )
    url = url if isinstance(url, str) else None

    email_address = (
        raw_event.get("email") or raw_event.get("to") or raw_event.get("email_address")
    )
    email_address = email_address if isinstance(email_address, str) else None

    table_name = raw_event.get("table") or raw_event.get("table_name")
    table_name = table_name if isinstance(table_name, str) else None

    namespace = raw_event.get("namespace")
    namespace = namespace if isinstance(namespace, str) else None

    method = raw_event.get("method") or raw_event.get("action")
    method = method if isinstance(method, str) else None

    payload_hash = _compute_payload_hash(raw_event)

    return SinkMetadata(
        url=url,
        email_address=email_address,
        table_name=table_name,
        namespace=namespace,
        method=method,
        payload_hash=payload_hash,
    )


def _compute_payload_hash(raw_event: dict[str, Any]) -> str:
    """Compute a stable hash of the event payload for deduplication."""
    payload = raw_event.get("payload") or raw_event.get("body") or raw_event.get("data")
    if payload is None:
        return ""
    try:
        serialized = json.dumps(payload, sort_keys=True, default=str)
    except (TypeError, ValueError):
        serialized = str(payload)
    return hashlib.sha256(serialized.encode()).hexdigest()[:16]


def _ensure_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]
