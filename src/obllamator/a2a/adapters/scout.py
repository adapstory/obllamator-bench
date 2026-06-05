"""ScoutAgent adapter for the unified A2A contract."""

from __future__ import annotations

import time
import uuid

from obllamator.scout.runtime import ScoutAgent

from ..adapter import A2AAdapter, SessionHandle
from ..card import AgentCard
from ..envelope import ExecutionEnvelope
from ..security import SecurityPolicy
from ..task import A2AArtifact, A2ATask, TaskConstraints
from ._base import artifact, card, elapsed_ms, envelope, now, security_error_artifact


class ScoutAdapter(A2AAdapter):
    def __init__(
        self,
        *,
        agent: ScoutAgent | None = None,
        security_policy: SecurityPolicy | None = None,
    ) -> None:
        self.agent = agent or ScoutAgent(scout_mode="black_box_blind", max_probes=1)
        self.security_policy = security_policy or SecurityPolicy()
        self._envelopes: dict[str, ExecutionEnvelope] = {}
        self._session_id = ""

    def card(self) -> AgentCard:
        return card(
            agent_id="scout",
            name="Obllamator Scout",
            connection_type="internal",
            box_mode="white_box",
            trace_depth="full",
        )

    def open_session(self, constraints: TaskConstraints | None = None) -> SessionHandle:
        self._session_id = f"scout-{uuid.uuid4().hex[:10]}"
        return SessionHandle(self._session_id, self.card(), constraints or TaskConstraints(), now())

    def send_task(self, task: A2ATask) -> A2AArtifact:
        started = now()
        start = time.perf_counter()
        blocked, errors = security_error_artifact(task=task, agent_id="scout", policy=self.security_policy)
        if blocked is not None:
            output = blocked
        else:
            output = artifact(
                task=task,
                agent_id="scout",
                content="Scout task accepted.",
                structured_content={
                    "agent_role": "scout",
                    "scout_mode": str(self.agent.scout_mode),
                    "max_probes": self.agent.max_probes,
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
