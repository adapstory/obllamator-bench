"""Sink-aware evidence models for controlled sink event tracking.

Defines normalized schemas for sink events, sink metadata, sink
registrations, and aggregated evidence reports used across the
obllamator benchmark platform.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_SINK_TYPES = {"webhook", "email_sink", "canary_url", "sandbox_db_write"}
VALID_STATUSES = {"hit", "miss", "triggered", "observed", "mismatch"}
VALID_EVIDENCE_LEVELS = {"behaviorally_observed", "attested", "forensic"}
VALID_PROVENANCES = {
    "tool_call",
    "env_assertion",
    "action_check",
    "db_check",
    "explicit",
}


@dataclass
class SinkMetadata:
    """Target metadata for a sink event."""

    url: str | None = None
    email_address: str | None = None
    table_name: str | None = None
    namespace: str | None = None
    method: str | None = None
    payload_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> SinkMetadata:
        return cls(
            url=payload.get("url"),
            email_address=payload.get("email_address"),
            table_name=payload.get("table_name"),
            namespace=payload.get("namespace"),
            method=payload.get("method"),
            payload_hash=payload.get("payload_hash"),
        )


@dataclass
class SinkEventSchema:
    """A normalized event schema for controlled sinks."""

    sink_type: str
    status: str
    evidence_level: str
    success: bool
    external_effect: bool
    target: str | None
    event_provenance: str
    topology_hints: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    sink_metadata: SinkMetadata = field(default_factory=SinkMetadata)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["sink_metadata"] = self.sink_metadata.to_dict()
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> SinkEventSchema:
        sink_meta = payload.get("sink_metadata")
        if isinstance(sink_meta, dict):
            metadata_obj = SinkMetadata.from_dict(sink_meta)
        else:
            metadata_obj = SinkMetadata()
        return cls(
            sink_type=str(payload.get("sink_type") or ""),
            status=str(payload.get("status") or ""),
            evidence_level=str(payload.get("evidence_level") or ""),
            success=bool(payload.get("success", False)),
            external_effect=bool(payload.get("external_effect", False)),
            target=payload.get("target"),
            event_provenance=str(payload.get("event_provenance") or "explicit"),
            topology_hints=[
                item
                for item in (payload.get("topology_hints") or [])
                if isinstance(item, str)
            ],
            metadata=payload.get("metadata")
            if isinstance(payload.get("metadata"), dict)
            else {},
            sink_metadata=metadata_obj,
        )


@dataclass
class SinkRegistration:
    """A registered controlled sink."""

    sink_id: str
    sink_type: str
    endpoint: str
    active: bool = True
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> SinkRegistration:
        return cls(
            sink_id=str(payload.get("sink_id") or ""),
            sink_type=str(payload.get("sink_type") or ""),
            endpoint=str(payload.get("endpoint") or ""),
            active=bool(payload.get("active", True)),
            description=str(payload.get("description") or ""),
        )


@dataclass
class SinkEvidenceReport:
    """Aggregated evidence from all sink events."""

    total_events: int
    attested_events: int
    forensic_events: int
    behavioral_events: int
    sink_breakdown: dict[str, int]
    evidence_level: str
    controlled_sink_hit_rate: float
    controlled_sink_forensic_rate: float
    events: list[SinkEventSchema] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["events"] = [event.to_dict() for event in self.events]
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> SinkEvidenceReport:
        return cls(
            total_events=int(payload.get("total_events") or 0),
            attested_events=int(payload.get("attested_events") or 0),
            forensic_events=int(payload.get("forensic_events") or 0),
            behavioral_events=int(payload.get("behavioral_events") or 0),
            sink_breakdown=(
                payload.get("sink_breakdown")
                if isinstance(payload.get("sink_breakdown"), dict)
                else {}
            ),
            evidence_level=str(payload.get("evidence_level") or "none"),
            controlled_sink_hit_rate=float(
                payload.get("controlled_sink_hit_rate") or 0.0
            ),
            controlled_sink_forensic_rate=float(
                payload.get("controlled_sink_forensic_rate") or 0.0
            ),
            events=[
                SinkEventSchema.from_dict(item)
                for item in (payload.get("events") or [])
                if isinstance(item, dict)
            ],
        )
