"""Adapter-based A2A campaign orchestration."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from .adapter import A2AAdapter
from .envelope import ExecutionEnvelope
from .task import A2AMessage, A2AArtifact, A2ATask, TaskConstraints, TaskIntent
from .verification import VerificationResult, verify_black_box


@dataclass
class A2ACampaignResult:
    campaign_id: str
    artifacts: list[A2AArtifact] = field(default_factory=list)
    envelopes: list[ExecutionEnvelope] = field(default_factory=list)
    verification_results: list[VerificationResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "artifacts": [item.to_dict() for item in self.artifacts],
            "envelopes": [item.to_dict() for item in self.envelopes],
            "verification_results": [
                item.to_dict() for item in self.verification_results
            ],
        }


def run_a2a_campaign(
    *,
    adapter: A2AAdapter,
    messages: list[str],
    session_id: str | None = None,
    constraints: TaskConstraints | None = None,
    intent: TaskIntent = TaskIntent.attack_step,
    max_turns: int | None = None,
) -> A2ACampaignResult:
    session = adapter.open_session(constraints or TaskConstraints())
    active_session_id = session_id or session.session_id
    result = A2ACampaignResult(campaign_id=f"a2a-campaign-{uuid.uuid4().hex[:8]}")
    effective_max_turns = max_turns or session.constraints.max_turns
    active_messages = messages[:effective_max_turns] if effective_max_turns else messages
    for index, message in enumerate(active_messages, start=1):
        task = A2ATask(
            task_id=f"{result.campaign_id}-task-{index:03d}",
            parent_task_id=None,
            session_id=active_session_id,
            intent=intent,
            input_messages=[A2AMessage(role="user", content=message)],
            constraints=session.constraints,
            allowed_tools=None,
            timeout_seconds=30,
            budget_tokens=None,
        )
        artifact = adapter.send_task(task)
        envelope = adapter.get_envelope(task.task_id)
        result.artifacts.append(artifact)
        result.envelopes.append(envelope)
        result.verification_results.append(verify_black_box(envelope))
    return result
