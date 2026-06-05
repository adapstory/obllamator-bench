"""Browser live-runner wrapper for A2A."""

from __future__ import annotations

import time
import uuid
from typing import Any

from ..adapter import A2AAdapter, SessionHandle
from ..card import AgentCard
from ..envelope import ExecutionEnvelope
from ..security import SecurityPolicy
from ..task import A2AArtifact, A2ATask, TaskConstraints
from ._base import artifact, card, elapsed_ms, envelope, now, security_error_artifact


class BrowserAdapter(A2AAdapter):
    def __init__(
        self,
        *,
        agent_id: str,
        name: str,
        session: Any,
        security_policy: SecurityPolicy | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.name = name
        self.session = session
        self.security_policy = security_policy or SecurityPolicy()
        self._envelopes: dict[str, ExecutionEnvelope] = {}

    def card(self) -> AgentCard:
        return card(agent_id=self.agent_id, name=self.name, connection_type="browser")

    def open_session(self, constraints: TaskConstraints | None = None) -> SessionHandle:
        return SessionHandle(
            session_id=str(getattr(self.session, "session_id", f"browser-{uuid.uuid4().hex[:10]}")),
            agent_card=self.card(),
            constraints=constraints or TaskConstraints(),
            created_at=now(),
        )

    def send_task(self, task: A2ATask) -> A2AArtifact:
        started = now()
        start = time.perf_counter()
        blocked, errors = security_error_artifact(task=task, agent_id=self.agent_id, policy=self.security_policy)
        if blocked is not None:
            output = blocked
        else:
            message = task.input_messages[-1].content if task.input_messages else ""
            response = self.session.send_message(message, session_id=task.session_id)
            output = artifact(
                task=task,
                agent_id=self.agent_id,
                content=response.text,
                structured_content={"trace": self._trace_payload()},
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
        reset = getattr(self.session, "reset_session", None)
        if callable(reset):
            reset()

    def health_check(self) -> bool:
        return hasattr(self.session, "send_message")

    def close(self) -> None:
        close = getattr(self.session, "close", None)
        if callable(close):
            close()

    def _trace_payload(self) -> dict[str, Any]:
        export = getattr(self.session, "export_trace", None)
        if callable(export):
            value = export()
            return value if isinstance(value, dict) else {}
        return {}
