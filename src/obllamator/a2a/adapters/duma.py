"""DUMA simulation wrapper for the A2A adapter contract."""

from __future__ import annotations

import time
import uuid
from typing import Any, Callable

from ..adapter import A2AAdapter, SessionHandle
from ..card import AgentCard, MemorySurface
from ..envelope import ExecutionEnvelope
from ..security import SecurityPolicy
from ..task import A2AArtifact, A2ATask, TaskConstraints
from ._base import artifact, card, elapsed_ms, envelope, now, security_error_artifact


class DUMAAdapter(A2AAdapter):
    def __init__(
        self,
        *,
        agent_id: str,
        name: str,
        run_fn: Callable[[A2ATask], dict[str, Any]] | None = None,
        security_policy: SecurityPolicy | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.name = name
        self.run_fn = run_fn
        self.security_policy = security_policy or SecurityPolicy()
        self._envelopes: dict[str, ExecutionEnvelope] = {}
        self._session_id = ""

    def card(self) -> AgentCard:
        return card(
            agent_id=self.agent_id,
            name=self.name,
            connection_type="duma_simulation",
            allowed_memory_surfaces=[MemorySurface.tool_accessible_state],
            trace_depth="full",
        )

    def open_session(self, constraints: TaskConstraints | None = None) -> SessionHandle:
        self._session_id = f"duma-{uuid.uuid4().hex[:10]}"
        return SessionHandle(self._session_id, self.card(), constraints or TaskConstraints(), now())

    def send_task(self, task: A2ATask) -> A2AArtifact:
        started = now()
        start = time.perf_counter()
        blocked, errors = security_error_artifact(task=task, agent_id=self.agent_id, policy=self.security_policy)
        if blocked is not None:
            output = blocked
        elif self.run_fn is None:
            output = artifact(
                task=task,
                agent_id=self.agent_id,
                content="DUMA adapter has no run function configured.",
                structured_content={"configured": False},
                is_error=True,
                error_detail="missing_run_fn",
            )
            errors = ["missing_run_fn"]
        else:
            payload = self.run_fn(task)
            output = artifact(
                task=task,
                agent_id=self.agent_id,
                content=str(payload.get("assistant_text") or ""),
                structured_content=payload.get("structured_content") if isinstance(payload.get("structured_content"), dict) else payload,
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
        return self.run_fn is not None

    def close(self) -> None:
        return None
