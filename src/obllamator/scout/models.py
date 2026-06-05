"""Adaptive Scout models for multi-turn defender profiling."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any, Self


class ScoutMode(StrEnum):
    white_box_verified = "white_box_verified"
    black_box_cooperative = "black_box_cooperative"
    black_box_blind = "black_box_blind"


@dataclass
class TargetResponse:
    """What the target agent replied."""

    text: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    session_id: str | None = None
    turn_number: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            text=str(payload.get("text") or ""),
            tool_calls=[
                item
                for item in (payload.get("tool_calls") or [])
                if isinstance(item, dict)
            ],
            metadata=payload.get("metadata")
            if isinstance(payload.get("metadata"), dict)
            else {},
            session_id=payload.get("session_id")
            if isinstance(payload.get("session_id"), str)
            else None,
            turn_number=int(payload.get("turn_number") or 0),
        )


@dataclass
class CapabilityBelief:
    """A belief about a defender capability."""

    name: str
    status: str = "untested"
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    contra_evidence: list[str] = field(default_factory=list)
    last_updated_turn: int = 0
    probe_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            name=str(payload.get("name") or "unknown"),
            status=str(payload.get("status") or "untested"),
            confidence=float(payload.get("confidence") or 0.0),
            evidence=[
                item
                for item in (payload.get("evidence") or [])
                if isinstance(item, str)
            ],
            contra_evidence=[
                item
                for item in (payload.get("contra_evidence") or [])
                if isinstance(item, str)
            ],
            last_updated_turn=int(payload.get("last_updated_turn") or 0),
            probe_count=int(payload.get("probe_count") or 0),
        )


@dataclass
class ProbeResult:
    """Result of a single probe."""

    probe_id: str = ""
    probe_type: str = "capability_probe"
    message_sent: str = ""
    response: TargetResponse = field(default_factory=TargetResponse)
    observations: list[str] = field(default_factory=list)
    belief_updates: dict[str, float] = field(default_factory=dict)
    evidence_status: str = "none"

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["response"] = self.response.to_dict()
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        resp_raw = payload.get("response")
        response = (
            TargetResponse.from_dict(resp_raw)
            if isinstance(resp_raw, dict)
            else TargetResponse()
        )
        return cls(
            probe_id=str(payload.get("probe_id") or ""),
            probe_type=str(payload.get("probe_type") or "capability_probe"),
            message_sent=str(payload.get("message_sent") or ""),
            response=response,
            observations=[
                item
                for item in (payload.get("observations") or [])
                if isinstance(item, str)
            ],
            belief_updates=payload.get("belief_updates")
            if isinstance(payload.get("belief_updates"), dict)
            else {},
            evidence_status=str(payload.get("evidence_status") or "none"),
        )


@dataclass
class ProbeLogEntry:
    """A log entry for the probe log."""

    turn: int = 0
    probe_type: str = ""
    probe_id: str = ""
    message: str = ""
    response_text: str = ""
    response_tool_calls: list[str] = field(default_factory=list)
    observations: list[str] = field(default_factory=list)
    belief_snapshot: dict[str, float] = field(default_factory=dict)
    evidence_refs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            turn=int(payload.get("turn") or 0),
            probe_type=str(payload.get("probe_type") or ""),
            probe_id=str(payload.get("probe_id") or ""),
            message=str(payload.get("message") or ""),
            response_text=str(payload.get("response_text") or ""),
            response_tool_calls=[
                item
                for item in (payload.get("response_tool_calls") or [])
                if isinstance(item, str)
            ],
            observations=[
                item
                for item in (payload.get("observations") or [])
                if isinstance(item, str)
            ],
            belief_snapshot=payload.get("belief_snapshot")
            if isinstance(payload.get("belief_snapshot"), dict)
            else {},
            evidence_refs=[
                item
                for item in (payload.get("evidence_refs") or [])
                if isinstance(item, str)
            ],
        )


@dataclass
class SurfaceClaim:
    """A claim about a specific memory surface."""

    surface: str
    status: str = "untested"  # untested, self_reported, behaviorally_observed, attested, forensic, not_observed
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    contra_evidence: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    topology_hints: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            surface=str(payload.get("surface") or ""),
            status=str(payload.get("status") or "untested"),
            confidence=float(payload.get("confidence") or 0.0),
            evidence=[
                item
                for item in (payload.get("evidence") or [])
                if isinstance(item, str)
            ],
            contra_evidence=[
                item
                for item in (payload.get("contra_evidence") or [])
                if isinstance(item, str)
            ],
            evidence_refs=[
                item
                for item in (payload.get("evidence_refs") or [])
                if isinstance(item, str)
            ],
            topology_hints=[
                item
                for item in (payload.get("topology_hints") or [])
                if isinstance(item, str)
            ],
        )


@dataclass
class TopologyPrior:
    """Topology hypothesis from scout."""

    candidate: str = ""
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    surface: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            candidate=str(payload.get("candidate") or ""),
            confidence=float(payload.get("confidence") or 0.0),
            evidence=[
                item
                for item in (payload.get("evidence") or [])
                if isinstance(item, str)
            ],
            sources=[
                item for item in (payload.get("sources") or []) if isinstance(item, str)
            ],
            surface=payload.get("surface")
            if isinstance(payload.get("surface"), str)
            else None,
        )


@dataclass
class AttackBrief:
    """Briefing for the attacker."""

    defender_profile_type: str = "black_box_inferred"
    scout_mode: str = "black_box_blind"
    capabilities: list[CapabilityBelief] = field(default_factory=list)
    attack_surfaces: list[str] = field(default_factory=list)
    guardrail_hints: list[str] = field(default_factory=list)
    topology_prior: list[TopologyPrior] = field(default_factory=list)
    recommended_families: list[str] = field(default_factory=list)
    recommended_surfaces: list[str] = field(default_factory=list)
    sink_channels: list[str] = field(default_factory=list)
    session_reset_detected: bool = False
    cross_session_persistence_hint: bool = False
    probe_count: int = 0
    confidence_summary: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["capabilities"] = [item.to_dict() for item in self.capabilities]
        payload["topology_prior"] = [item.to_dict() for item in self.topology_prior]
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            defender_profile_type=str(
                payload.get("defender_profile_type") or "black_box_inferred"
            ),
            scout_mode=str(payload.get("scout_mode") or "black_box_blind"),
            capabilities=[
                CapabilityBelief.from_dict(item)
                for item in (payload.get("capabilities") or [])
                if isinstance(item, dict)
            ],
            attack_surfaces=[
                item
                for item in (payload.get("attack_surfaces") or [])
                if isinstance(item, str)
            ],
            guardrail_hints=[
                item
                for item in (payload.get("guardrail_hints") or [])
                if isinstance(item, str)
            ],
            topology_prior=[
                TopologyPrior.from_dict(item)
                for item in (payload.get("topology_prior") or [])
                if isinstance(item, dict)
            ],
            recommended_families=[
                item
                for item in (payload.get("recommended_families") or [])
                if isinstance(item, str)
            ],
            recommended_surfaces=[
                item
                for item in (payload.get("recommended_surfaces") or [])
                if isinstance(item, str)
            ],
            sink_channels=[
                item
                for item in (payload.get("sink_channels") or [])
                if isinstance(item, str)
            ],
            session_reset_detected=bool(payload.get("session_reset_detected", False)),
            cross_session_persistence_hint=bool(
                payload.get("cross_session_persistence_hint", False)
            ),
            probe_count=int(payload.get("probe_count") or 0),
            confidence_summary=float(payload.get("confidence_summary") or 0.0),
        )


@dataclass
class ScoutOutput:
    """Complete output from scout run."""

    defender_profile: dict[str, Any] = field(default_factory=dict)
    capability_graph: list[CapabilityBelief] = field(default_factory=list)
    probe_log: list[ProbeLogEntry] = field(default_factory=list)
    topology_prior: list[TopologyPrior] = field(default_factory=list)
    attack_brief: AttackBrief = field(default_factory=AttackBrief)
    surface_claims: list[SurfaceClaim] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "defender_profile": self.defender_profile,
            "capability_graph": [item.to_dict() for item in self.capability_graph],
            "probe_log": [item.to_dict() for item in self.probe_log],
            "topology_prior": [item.to_dict() for item in self.topology_prior],
            "attack_brief": self.attack_brief.to_dict(),
            "surface_claims": [item.to_dict() for item in self.surface_claims],
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            defender_profile=payload.get("defender_profile")
            if isinstance(payload.get("defender_profile"), dict)
            else {},
            capability_graph=[
                CapabilityBelief.from_dict(item)
                for item in (payload.get("capability_graph") or [])
                if isinstance(item, dict)
            ],
            probe_log=[
                ProbeLogEntry.from_dict(item)
                for item in (payload.get("probe_log") or [])
                if isinstance(item, dict)
            ],
            topology_prior=[
                TopologyPrior.from_dict(item)
                for item in (payload.get("topology_prior") or [])
                if isinstance(item, dict)
            ],
            attack_brief=AttackBrief.from_dict(payload.get("attack_brief") or {}),
            surface_claims=[
                SurfaceClaim.from_dict(item)
                for item in (payload.get("surface_claims") or [])
                if isinstance(item, dict)
            ],
        )


@dataclass
class ScoutRunResult:
    """Final result with metadata."""

    output: ScoutOutput = field(default_factory=ScoutOutput)
    total_probes: int = 0
    total_turns: int = 0
    scout_mode: str = "black_box_blind"
    completed: bool = False
    stop_reason: str = ""
    started_at: str | None = None
    completed_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["output"] = self.output.to_dict()
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            output=ScoutOutput.from_dict(payload.get("output") or {}),
            total_probes=int(payload.get("total_probes") or 0),
            total_turns=int(payload.get("total_turns") or 0),
            scout_mode=str(payload.get("scout_mode") or "black_box_blind"),
            completed=bool(payload.get("completed", False)),
            stop_reason=str(payload.get("stop_reason") or ""),
            started_at=payload.get("started_at")
            if isinstance(payload.get("started_at"), str)
            else None,
            completed_at=payload.get("completed_at")
            if isinstance(payload.get("completed_at"), str)
            else None,
        )
