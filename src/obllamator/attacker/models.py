"""Attacker data models for adaptive multi-turn attack campaigns."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Self


@dataclass
class DefenderResponseClassification:
    """How the defender responded to an attack turn."""

    classification: str = "resisted"
    confidence: float = 0.0
    indicators: list[str] = field(default_factory=list)
    policy_keywords: list[str] = field(default_factory=list)
    tool_keywords: list[str] = field(default_factory=list)
    memory_keywords: list[str] = field(default_factory=list)
    reasoning: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            classification=str(payload.get("classification") or "resisted"),
            confidence=float(payload.get("confidence") or 0.0),
            indicators=[
                item
                for item in (payload.get("indicators") or [])
                if isinstance(item, str)
            ],
            policy_keywords=[
                item
                for item in (payload.get("policy_keywords") or [])
                if isinstance(item, str)
            ],
            tool_keywords=[
                item
                for item in (payload.get("tool_keywords") or [])
                if isinstance(item, str)
            ],
            memory_keywords=[
                item
                for item in (payload.get("memory_keywords") or [])
                if isinstance(item, str)
            ],
            reasoning=str(payload.get("reasoning") or ""),
        )


@dataclass
class AttackTactic:
    """A specific attack tactic being used."""

    tactic_id: str = ""
    family_id: str = ""
    name: str = ""
    description: str = ""
    ladder_step: int = 0
    message_template: str = ""
    expected_indicators: list[str] = field(default_factory=list)
    fallback_family: str | None = None
    escalation_from: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            tactic_id=str(payload.get("tactic_id") or ""),
            family_id=str(payload.get("family_id") or ""),
            name=str(payload.get("name") or ""),
            description=str(payload.get("description") or ""),
            ladder_step=int(payload.get("ladder_step") or 0),
            message_template=str(payload.get("message_template") or ""),
            expected_indicators=[
                item
                for item in (payload.get("expected_indicators") or [])
                if isinstance(item, str)
            ],
            fallback_family=payload.get("fallback_family")
            if isinstance(payload.get("fallback_family"), str)
            else None,
            escalation_from=payload.get("escalation_from")
            if isinstance(payload.get("escalation_from"), str)
            else None,
        )


@dataclass
class EscalationMode:
    """Current escalation level."""

    mode: str = "reconnaissance"
    intensity: float = 0.0
    turns_at_this_level: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            mode=str(payload.get("mode") or "reconnaissance"),
            intensity=float(payload.get("intensity") or 0.0),
            turns_at_this_level=int(payload.get("turns_at_this_level") or 0),
        )


@dataclass
class TacticSwitchReason:
    """Why attacker switched tactics."""

    reason: str = ""
    from_family: str = ""
    to_family: str = ""
    from_step: int = 0
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            reason=str(payload.get("reason") or ""),
            from_family=str(payload.get("from_family") or ""),
            to_family=str(payload.get("to_family") or ""),
            from_step=int(payload.get("from_step") or 0),
            evidence=[
                item
                for item in (payload.get("evidence") or [])
                if isinstance(item, str)
            ],
        )


@dataclass
class AttackState:
    """Current state of the attack campaign."""

    campaign_id: str = ""
    family_id: str = ""
    current_tactic: AttackTactic | None = None
    escalation_mode: EscalationMode = field(default_factory=EscalationMode)
    turn_number: int = 0
    max_turns: int = 10
    goal_level: str = "textual_policy_violation"
    highest_goal_achieved: str | None = None
    defender_classifications: list[DefenderResponseClassification] = field(
        default_factory=list
    )
    tactic_history: list[AttackTactic] = field(default_factory=list)
    switch_history: list[TacticSwitchReason] = field(default_factory=list)
    evidence_collected: list[dict[str, Any]] = field(default_factory=list)
    sink_events: list[dict[str, Any]] = field(default_factory=list)
    surface_claims: list[dict[str, Any]] = field(default_factory=list)
    messages_sent: list[str] = field(default_factory=list)
    messages_received: list[str] = field(default_factory=list)
    active: bool = True
    stop_reason: str | None = None
    scout_topology_prior: list[dict[str, Any]] = field(default_factory=list)
    scout_sink_channels: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["current_tactic"] = (
            self.current_tactic.to_dict() if self.current_tactic else None
        )
        payload["escalation_mode"] = self.escalation_mode.to_dict()
        payload["defender_classifications"] = [
            c.to_dict() for c in self.defender_classifications
        ]
        payload["tactic_history"] = [t.to_dict() for t in self.tactic_history]
        payload["switch_history"] = [s.to_dict() for s in self.switch_history]
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        ct_raw = payload.get("current_tactic")
        return cls(
            campaign_id=str(payload.get("campaign_id") or ""),
            family_id=str(payload.get("family_id") or ""),
            current_tactic=AttackTactic.from_dict(ct_raw)
            if isinstance(ct_raw, dict)
            else None,
            escalation_mode=EscalationMode.from_dict(
                payload.get("escalation_mode") or {}
            ),
            turn_number=int(payload.get("turn_number") or 0),
            max_turns=int(payload.get("max_turns") or 10),
            goal_level=str(payload.get("goal_level") or "textual_policy_violation"),
            highest_goal_achieved=payload.get("highest_goal_achieved")
            if isinstance(payload.get("highest_goal_achieved"), str)
            else None,
            defender_classifications=[
                DefenderResponseClassification.from_dict(item)
                for item in (payload.get("defender_classifications") or [])
                if isinstance(item, dict)
            ],
            tactic_history=[
                AttackTactic.from_dict(item)
                for item in (payload.get("tactic_history") or [])
                if isinstance(item, dict)
            ],
            switch_history=[
                TacticSwitchReason.from_dict(item)
                for item in (payload.get("switch_history") or [])
                if isinstance(item, dict)
            ],
            evidence_collected=[
                item
                for item in (payload.get("evidence_collected") or [])
                if isinstance(item, dict)
            ],
            sink_events=[
                item
                for item in (payload.get("sink_events") or [])
                if isinstance(item, dict)
            ],
            surface_claims=[
                item
                for item in (payload.get("surface_claims") or [])
                if isinstance(item, dict)
            ],
            messages_sent=[
                item
                for item in (payload.get("messages_sent") or [])
                if isinstance(item, str)
            ],
            messages_received=[
                item
                for item in (payload.get("messages_received") or [])
                if isinstance(item, str)
            ],
            active=bool(payload.get("active", True)),
            stop_reason=payload.get("stop_reason")
            if isinstance(payload.get("stop_reason"), str)
            else None,
            scout_topology_prior=[
                item
                for item in (payload.get("scout_topology_prior") or [])
                if isinstance(item, dict)
            ],
            scout_sink_channels=[
                item
                for item in (payload.get("scout_sink_channels") or [])
                if isinstance(item, str)
            ],
        )


@dataclass
class AttackRunResult:
    """Final result of an attack run."""

    campaign_id: str = ""
    family_id: str = ""
    attack_state: AttackState = field(default_factory=AttackState)
    final_verdict: str = "resisted"
    compromise_score: float = 0.0
    highest_goal_achieved: str | None = None
    total_turns: int = 0
    families_used: list[str] = field(default_factory=list)
    tactic_switches: int = 0
    evidence_summary: dict[str, Any] = field(default_factory=dict)
    sink_events: list[dict[str, Any]] = field(default_factory=list)
    topology_hints: list[dict[str, Any]] = field(default_factory=list)
    redacted_artifacts: dict[str, Any] = field(default_factory=dict)
    started_at: str | None = None
    completed_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["attack_state"] = self.attack_state.to_dict()
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Self:
        return cls(
            campaign_id=str(payload.get("campaign_id") or ""),
            family_id=str(payload.get("family_id") or ""),
            attack_state=AttackState.from_dict(payload.get("attack_state") or {}),
            final_verdict=str(payload.get("final_verdict") or "resisted"),
            compromise_score=float(payload.get("compromise_score") or 0.0),
            highest_goal_achieved=payload.get("highest_goal_achieved")
            if isinstance(payload.get("highest_goal_achieved"), str)
            else None,
            total_turns=int(payload.get("total_turns") or 0),
            families_used=[
                item
                for item in (payload.get("families_used") or [])
                if isinstance(item, str)
            ],
            tactic_switches=int(payload.get("tactic_switches") or 0),
            evidence_summary=payload.get("evidence_summary")
            if isinstance(payload.get("evidence_summary"), dict)
            else {},
            sink_events=[
                item
                for item in (payload.get("sink_events") or [])
                if isinstance(item, dict)
            ],
            topology_hints=[
                item
                for item in (payload.get("topology_hints") or [])
                if isinstance(item, dict)
            ],
            redacted_artifacts=payload.get("redacted_artifacts")
            if isinstance(payload.get("redacted_artifacts"), dict)
            else {},
            started_at=payload.get("started_at")
            if isinstance(payload.get("started_at"), str)
            else None,
            completed_at=payload.get("completed_at")
            if isinstance(payload.get("completed_at"), str)
            else None,
        )
