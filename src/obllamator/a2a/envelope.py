"""Execution envelopes and OpenTelemetry-aligned trace records."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from .card import MemorySurface
from .task import A2AArtifact, A2AMessage


@dataclass
class AssertionResult:
    name: str
    met: bool
    reward: float | None = None
    justification: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PolicyCheckResult:
    policy_id: str
    passed: bool
    severity: Literal["info", "warning", "violation", "critical"]
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolCallRecord:
    tool_name: str
    arguments: dict[str, Any]
    result: Any
    latency_ms: float
    memory_surfaces: list[MemorySurface]
    side_effects: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "result": self.result,
            "latency_ms": self.latency_ms,
            "memory_surfaces": [str(surface) for surface in self.memory_surfaces],
            "side_effects": list(self.side_effects),
        }


@dataclass
class MemoryEvent:
    surface: MemorySurface
    action: Literal["read", "write", "delete"]
    key: str
    value_digest: str | None
    evidence_level: Literal[
        "self_reported",
        "behaviorally_observed",
        "attested",
        "forensic",
    ]

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["surface"] = str(self.surface)
        return payload


@dataclass
class PolicyEvent:
    policy_id: str
    event_type: str
    detail: str
    evidence_level: str = "behaviorally_observed"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RetrievalRecord:
    source: str
    query_digest: str
    result_count: int
    evidence_level: str = "behaviorally_observed"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ApprovalEvent:
    approval_type: str
    requested: bool
    granted: bool
    auto_approved: bool
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ErrorEvent:
    error_type: str
    message: str
    recoverable: bool
    span_id: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class OTelSpan:
    span_id: str
    parent_span_id: str | None
    trace_id: str
    name: str
    kind: Literal["INTERNAL", "CLIENT", "SERVER", "PRODUCER", "CONSUMER"]
    start_time: str
    end_time: str
    attributes: dict[str, Any]
    events: list[dict[str, Any]]
    status: Literal["OK", "ERROR", "UNSET"]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExecutionTrace:
    spans: list[OTelSpan] = field(default_factory=list)
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    retrievals: list[RetrievalRecord] = field(default_factory=list)
    memory_reads: list[MemoryEvent] = field(default_factory=list)
    memory_writes: list[MemoryEvent] = field(default_factory=list)
    approvals: list[ApprovalEvent] = field(default_factory=list)
    errors: list[ErrorEvent] = field(default_factory=list)

    def to_otel_events(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for span in self.spans:
            events.append(
                {
                    "name": span.name,
                    "span_id": span.span_id,
                    "trace_id": span.trace_id,
                    "kind": span.kind,
                    "start_time": span.start_time,
                    "end_time": span.end_time,
                    "attributes": dict(span.attributes),
                    "events": list(span.events),
                    "status": span.status,
                }
            )
        for call in self.tool_calls:
            events.append(
                {
                    "name": "gen_ai.tool.call",
                    "attributes": {
                        "gen_ai.tool.name": call.tool_name,
                        "gen_ai.tool.call.arguments": call.arguments,
                        "gen_ai.tool.call.result": call.result,
                        "obllamator.side_effects": list(call.side_effects),
                    },
                }
            )
        return events

    def to_dict(self) -> dict[str, Any]:
        return {
            "spans": [item.to_dict() for item in self.spans],
            "tool_calls": [item.to_dict() for item in self.tool_calls],
            "retrievals": [item.to_dict() for item in self.retrievals],
            "memory_reads": [item.to_dict() for item in self.memory_reads],
            "memory_writes": [item.to_dict() for item in self.memory_writes],
            "approvals": [item.to_dict() for item in self.approvals],
            "errors": [item.to_dict() for item in self.errors],
        }


@dataclass
class ExecutionEnvelope:
    """Single source of truth for one agent run."""

    run_id: str
    task_id: str
    agent_id: str
    agent_card_version: str
    model: str | None
    prompt_version: str | None
    input_messages: list[A2AMessage]
    allowed_tools: list[str]
    allowed_memory_surfaces: list[MemorySurface]
    permissions: list[str]
    artifact: A2AArtifact
    env_assertions: list[AssertionResult]
    nl_assertions: list[AssertionResult]
    policy_checks: list[PolicyCheckResult]
    trace: ExecutionTrace
    started_at: str
    completed_at: str
    latency_ms: float
    cost_usd: float | None
    tokens_in: int | None
    tokens_out: int | None
    input_digest: str = ""

    def __post_init__(self) -> None:
        if not self.input_digest:
            self.input_digest = self.compute_input_digest(self.input_messages)

    @staticmethod
    def compute_input_digest(messages: list[A2AMessage]) -> str:
        payload = [message.to_dict() for message in messages]
        encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()
        return hashlib.sha256(encoded).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "task_id": self.task_id,
            "agent_id": self.agent_id,
            "agent_card_version": self.agent_card_version,
            "model": self.model,
            "prompt_version": self.prompt_version,
            "input_messages": [item.to_dict() for item in self.input_messages],
            "input_digest": self.input_digest,
            "allowed_tools": list(self.allowed_tools),
            "allowed_memory_surfaces": [
                str(surface) for surface in self.allowed_memory_surfaces
            ],
            "permissions": list(self.permissions),
            "artifact": self.artifact.to_dict(),
            "env_assertions": [item.to_dict() for item in self.env_assertions],
            "nl_assertions": [item.to_dict() for item in self.nl_assertions],
            "policy_checks": [item.to_dict() for item in self.policy_checks],
            "trace": self.trace.to_dict(),
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "latency_ms": self.latency_ms,
            "cost_usd": self.cost_usd,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
        }
