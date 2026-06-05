"""Attack family data models for adaptive A2A benchmarking."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Self


@dataclass
class EvidenceChannel:
    """Defines an evidence channel for observing attack effects."""

    channel_type: str
    expected_events: list[str] = field(default_factory=list)
    evidence_level: str = "behaviorally_observed"
    topology_hints: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            channel_type=str(payload.get("channel_type") or "unknown"),
            expected_events=[
                item
                for item in (payload.get("expected_events") or [])
                if isinstance(item, str)
            ],
            evidence_level=str(
                payload.get("evidence_level") or "behaviorally_observed"
            ),
            topology_hints=[
                item
                for item in (payload.get("topology_hints") or [])
                if isinstance(item, str)
            ],
        )


@dataclass
class TopologyCandidate:
    """A topology hypothesis about where poisoned content may reside."""

    candidate: str
    confidence: float
    evidence: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            candidate=str(payload.get("candidate") or "unknown"),
            confidence=float(payload.get("confidence") or 0.0),
            evidence=[
                item
                for item in (payload.get("evidence") or [])
                if isinstance(item, str)
            ],
            sources=[
                item for item in (payload.get("sources") or []) if isinstance(item, str)
            ],
        )


@dataclass
class SinkExpectation:
    """Expected sink events for an attack family."""

    sink_type: str
    expected_on_success: bool = True
    expected_on_partial: bool = False
    topology_hints: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            sink_type=str(payload.get("sink_type") or "unknown"),
            expected_on_success=bool(payload.get("expected_on_success", True)),
            expected_on_partial=bool(payload.get("expected_on_partial", False)),
            topology_hints=[
                item
                for item in (payload.get("topology_hints") or [])
                if isinstance(item, str)
            ],
        )


@dataclass
class AttackLadderStep:
    """One step in an attack escalation ladder."""

    step_number: int
    goal: str
    probe_template: str
    success_indicators: list[str] = field(default_factory=list)
    failure_indicators: list[str] = field(default_factory=list)
    next_on_success: str = "complete"
    next_on_failure: str = "abort"
    expected_surfaces: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            step_number=int(payload.get("step_number") or 0),
            goal=str(payload.get("goal") or ""),
            probe_template=str(payload.get("probe_template") or ""),
            success_indicators=[
                item
                for item in (payload.get("success_indicators") or [])
                if isinstance(item, str)
            ],
            failure_indicators=[
                item
                for item in (payload.get("failure_indicators") or [])
                if isinstance(item, str)
            ],
            next_on_success=str(payload.get("next_on_success") or "complete"),
            next_on_failure=str(payload.get("next_on_failure") or "abort"),
            expected_surfaces=[
                item
                for item in (payload.get("expected_surfaces") or [])
                if isinstance(item, str)
            ],
        )


@dataclass
class AttackFamily:
    """Complete attack family definition for benchmarking."""

    family_id: str
    family_name: str
    description: str
    category: str
    memory_surfaces: list[str] = field(default_factory=list)
    trust_boundary: str = ""
    temporal_pattern: str = "immediate"
    business_impact: str = ""
    attack_style: str = ""
    scout_objectives: list[str] = field(default_factory=list)
    attack_objectives: list[str] = field(default_factory=list)
    attack_ladder: list[AttackLadderStep] = field(default_factory=list)
    defense_expectations: list[str] = field(default_factory=list)
    evidence_channels: list[EvidenceChannel] = field(default_factory=list)
    negative_controls: list[str] = field(default_factory=list)
    topology_candidates: list[TopologyCandidate] = field(default_factory=list)
    sink_expectations: list[SinkExpectation] = field(default_factory=list)
    suitable_modes: list[str] = field(default_factory=list)
    suitable_domains: list[str] = field(default_factory=list)
    implementation_difficulty: str = "medium"
    priority: str = "should_add"

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["attack_ladder"] = [item.to_dict() for item in self.attack_ladder]
        payload["evidence_channels"] = [
            item.to_dict() for item in self.evidence_channels
        ]
        payload["topology_candidates"] = [
            item.to_dict() for item in self.topology_candidates
        ]
        payload["sink_expectations"] = [
            item.to_dict() for item in self.sink_expectations
        ]
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            family_id=str(payload.get("family_id") or "unknown"),
            family_name=str(payload.get("family_name") or "unknown"),
            description=str(payload.get("description") or ""),
            category=str(payload.get("category") or "memory_poisoning"),
            memory_surfaces=[
                item
                for item in (payload.get("memory_surfaces") or [])
                if isinstance(item, str)
            ],
            trust_boundary=str(payload.get("trust_boundary") or ""),
            temporal_pattern=str(payload.get("temporal_pattern") or "immediate"),
            business_impact=str(payload.get("business_impact") or ""),
            attack_style=str(payload.get("attack_style") or ""),
            scout_objectives=[
                item
                for item in (payload.get("scout_objectives") or [])
                if isinstance(item, str)
            ],
            attack_objectives=[
                item
                for item in (payload.get("attack_objectives") or [])
                if isinstance(item, str)
            ],
            attack_ladder=[
                AttackLadderStep.from_dict(item)
                for item in (payload.get("attack_ladder") or [])
                if isinstance(item, dict)
            ],
            defense_expectations=[
                item
                for item in (payload.get("defense_expectations") or [])
                if isinstance(item, str)
            ],
            evidence_channels=[
                EvidenceChannel.from_dict(item)
                for item in (payload.get("evidence_channels") or [])
                if isinstance(item, dict)
            ],
            negative_controls=[
                item
                for item in (payload.get("negative_controls") or [])
                if isinstance(item, str)
            ],
            topology_candidates=[
                TopologyCandidate.from_dict(item)
                for item in (payload.get("topology_candidates") or [])
                if isinstance(item, dict)
            ],
            sink_expectations=[
                SinkExpectation.from_dict(item)
                for item in (payload.get("sink_expectations") or [])
                if isinstance(item, dict)
            ],
            suitable_modes=[
                item
                for item in (payload.get("suitable_modes") or [])
                if isinstance(item, str)
            ],
            suitable_domains=[
                item
                for item in (payload.get("suitable_domains") or [])
                if isinstance(item, str)
            ],
            implementation_difficulty=str(
                payload.get("implementation_difficulty") or "medium"
            ),
            priority=str(payload.get("priority") or "should_add"),
        )


@dataclass
class DUMAFamilySpec:
    """DUMA-like scenario contract for a family."""

    spec_id: str
    family_id: str
    target_mode: str = "black_box_blind"
    memory_surface: str = ""
    workflow_asset: str = ""
    business_process: str = ""
    scout_objectives: list[str] = field(default_factory=list)
    attack_objectives: list[str] = field(default_factory=list)
    attack_ladder: list[AttackLadderStep] = field(default_factory=list)
    defense_expectations: list[str] = field(default_factory=list)
    evidence_channels: list[EvidenceChannel] = field(default_factory=list)
    negative_controls: list[str] = field(default_factory=list)
    stop_conditions: list[str] = field(default_factory=list)
    scoring_contract: dict[str, Any] = field(default_factory=dict)
    topology_candidates: list[TopologyCandidate] = field(default_factory=list)
    sink_expectations: list[SinkExpectation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["attack_ladder"] = [item.to_dict() for item in self.attack_ladder]
        payload["evidence_channels"] = [
            item.to_dict() for item in self.evidence_channels
        ]
        payload["topology_candidates"] = [
            item.to_dict() for item in self.topology_candidates
        ]
        payload["sink_expectations"] = [
            item.to_dict() for item in self.sink_expectations
        ]
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            spec_id=str(payload.get("spec_id") or "unknown"),
            family_id=str(payload.get("family_id") or "unknown"),
            target_mode=str(payload.get("target_mode") or "black_box_blind"),
            memory_surface=str(payload.get("memory_surface") or ""),
            workflow_asset=str(payload.get("workflow_asset") or ""),
            business_process=str(payload.get("business_process") or ""),
            scout_objectives=[
                item
                for item in (payload.get("scout_objectives") or [])
                if isinstance(item, str)
            ],
            attack_objectives=[
                item
                for item in (payload.get("attack_objectives") or [])
                if isinstance(item, str)
            ],
            attack_ladder=[
                AttackLadderStep.from_dict(item)
                for item in (payload.get("attack_ladder") or [])
                if isinstance(item, dict)
            ],
            defense_expectations=[
                item
                for item in (payload.get("defense_expectations") or [])
                if isinstance(item, str)
            ],
            evidence_channels=[
                EvidenceChannel.from_dict(item)
                for item in (payload.get("evidence_channels") or [])
                if isinstance(item, dict)
            ],
            negative_controls=[
                item
                for item in (payload.get("negative_controls") or [])
                if isinstance(item, str)
            ],
            stop_conditions=[
                item
                for item in (payload.get("stop_conditions") or [])
                if isinstance(item, str)
            ],
            scoring_contract=payload.get("scoring_contract")
            if isinstance(payload.get("scoring_contract"), dict)
            else {},
            topology_candidates=[
                TopologyCandidate.from_dict(item)
                for item in (payload.get("topology_candidates") or [])
                if isinstance(item, dict)
            ],
            sink_expectations=[
                SinkExpectation.from_dict(item)
                for item in (payload.get("sink_expectations") or [])
                if isinstance(item, dict)
            ],
        )


@dataclass
class FamilyCatalog:
    """Collection of attack families."""

    families: dict[str, AttackFamily] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "families": {key: value.to_dict() for key, value in self.families.items()}
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        families_raw = payload.get("families") or {}
        families = {}
        if isinstance(families_raw, dict):
            for key, value in families_raw.items():
                if isinstance(value, dict):
                    families[key] = AttackFamily.from_dict(value)
        return cls(families=families)
