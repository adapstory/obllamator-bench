"""Sink-aware evidence model for the obllamator benchmark platform."""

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
from .registry import (
    build_sink_evidence_report,
    get_registered_sinks,
    normalize_sink_event,
    register_sink,
    validate_sink_event,
)

__all__ = [
    "SinkEventSchema",
    "SinkEvidenceReport",
    "SinkMetadata",
    "SinkRegistration",
    "VALID_EVIDENCE_LEVELS",
    "VALID_PROVENANCES",
    "VALID_SINK_TYPES",
    "VALID_STATUSES",
    "build_sink_evidence_report",
    "get_registered_sinks",
    "normalize_sink_event",
    "register_sink",
    "validate_sink_event",
]
