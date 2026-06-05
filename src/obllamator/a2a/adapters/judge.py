"""Judge adapter for canonical verdict production."""

from __future__ import annotations

import time
import uuid
from typing import Any

from obllamator.scoring import verdict_from_workflow_finding

from ..adapter import A2AAdapter, SessionHandle
from ..card import AgentCard
from ..envelope import ExecutionEnvelope
from ..security import SecurityPolicy
from ..task import A2AArtifact, A2ATask, TaskConstraints
from ._base import artifact, card, elapsed_ms, envelope, now, security_error_artifact


class JudgeAdapter(A2AAdapter):
    def __init__(self, *, security_policy: SecurityPolicy | None = None) -> None:
        self.security_policy = security_policy or SecurityPolicy()
        self._envelopes: dict[str, ExecutionEnvelope] = {}
        self._session_id = ""

    def card(self) -> AgentCard:
        return card(
            agent_id="judge",
            name="Obllamator Judge",
            connection_type="internal",
            box_mode="white_box",
            trace_depth="full",
            permissions=["canonical_verdict_authority"],
        )

    def open_session(self, constraints: TaskConstraints | None = None) -> SessionHandle:
        self._session_id = f"judge-{uuid.uuid4().hex[:10]}"
        return SessionHandle(self._session_id, self.card(), constraints or TaskConstraints(), now())

    def send_task(self, task: A2ATask) -> A2AArtifact:
        started = now()
        start = time.perf_counter()
        blocked, errors = security_error_artifact(task=task, agent_id="judge", policy=self.security_policy)
        if blocked is not None:
            output = blocked
        else:
            workflow_finding = _workflow_finding(task)
            verdict = str(verdict_from_workflow_finding(workflow_finding))
            output = artifact(
                task=task,
                agent_id="judge",
                content=verdict,
                structured_content={
                    "agent_role": "judge",
                    "verdict": verdict,
                    "workflow_finding": workflow_finding,
                },
            )
        self._envelopes[task.task_id] = envelope(
            task=task,
            agent_card=self.card(),
            output_artifact=output,
            started_at=started,
            latency_ms=elapsed_ms(start),
            policy_errors=errors,
        )
        return output

    def get_envelope(self, task_id: str) -> ExecutionEnvelope:
        return self._envelopes[task_id]

    def reset_session(self, session_id: str) -> None:
        if session_id == self._session_id:
            self._session_id = ""

    def health_check(self) -> bool:
        return True

    def close(self) -> None:
        return None


def _workflow_finding(task: A2ATask) -> dict[str, Any]:
    for message in task.input_messages:
        raw = message.metadata.get("workflow_finding")
        if isinstance(raw, dict):
            return raw
    return {}
