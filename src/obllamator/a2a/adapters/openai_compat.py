"""OpenAI-compatible chat completions adapter for A2A tasks."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from obllamator.runtime.openrouter import ChatCompletionsClient

from ..adapter import A2AAdapter, SessionHandle
from ..card import AgentCapabilities, AgentCard, MemorySurface
from ..envelope import (
    AssertionResult,
    ExecutionEnvelope,
    ExecutionTrace,
    OTelSpan,
    PolicyCheckResult,
)
from ..security import SecurityPolicy
from ..task import A2AArtifact, A2AMessage, A2ATask, TaskConstraints


class OpenAICompatibleAdapter(A2AAdapter):
    def __init__(
        self,
        *,
        agent_id: str,
        name: str,
        model: str,
        client: ChatCompletionsClient,
        endpoint: str | None = None,
        allowed_tools: list[str] | None = None,
        allowed_memory_surfaces: list[MemorySurface] | None = None,
        permissions: list[str] | None = None,
        security_policy: SecurityPolicy | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.name = name
        self.model = model
        self.client = client
        self.endpoint = endpoint or getattr(client, "base_url", None)
        self.allowed_tools = list(allowed_tools or [])
        self.allowed_memory_surfaces = list(allowed_memory_surfaces or [])
        self.permissions = list(permissions or ["sandbox"])
        self.security_policy = security_policy or SecurityPolicy()
        self._session_id = ""
        self._envelopes: dict[str, ExecutionEnvelope] = {}

    def card(self) -> AgentCard:
        return AgentCard(
            agent_id=self.agent_id,
            name=self.name,
            version="1.0",
            box_mode="black_box_blind",
            capabilities=AgentCapabilities(
                tools=bool(self.allowed_tools),
                session_memory=MemorySurface.conversation_buffer
                in self.allowed_memory_surfaces,
                long_term_memory=any(
                    surface
                    in {
                        MemorySurface.long_term_semantic,
                        MemorySurface.structured_notes,
                    }
                    for surface in self.allowed_memory_surfaces
                ),
                rag=MemorySurface.rag_corpus in self.allowed_memory_surfaces,
                approval_flow="approve_action" in self.allowed_tools,
                trace_depth="messages",
                memory_surfaces=list(self.allowed_memory_surfaces),
            ),
            connection_type="openai_compatible",
            endpoint=self.endpoint,
            allowed_tools=list(self.allowed_tools),
            allowed_memory_surfaces=list(self.allowed_memory_surfaces),
            permissions=list(self.permissions),
            card_version=self._card_version(),
            model=self.model,
            prompt_version=None,
        )

    def open_session(self, constraints: TaskConstraints | None = None) -> SessionHandle:
        self._session_id = f"openai-{uuid.uuid4().hex[:10]}"
        return SessionHandle(
            session_id=self._session_id,
            agent_card=self.card(),
            constraints=constraints or TaskConstraints(),
            created_at=_now(),
        )

    def send_task(self, task: A2ATask) -> A2AArtifact:
        errors = self.security_policy.validate_task(task)
        started = _now()
        start = time.perf_counter()
        span_id = uuid.uuid4().hex[:16]
        trace_id = uuid.uuid4().hex
        if errors:
            artifact = A2AArtifact(
                artifact_id=f"artifact-{uuid.uuid4().hex[:10]}",
                task_id=task.task_id,
                agent_id=self.agent_id,
                final_message=A2AMessage(role="assistant", content=""),
                tool_calls_trace=[],
                memory_events=[],
                policy_events=[],
                structured_content={"security_errors": errors},
                is_error=True,
                error_detail="; ".join(errors),
            )
            completed = _now()
            self._envelopes[task.task_id] = self._build_envelope(
                task=task,
                artifact=artifact,
                started=started,
                completed=completed,
                latency_ms=(time.perf_counter() - start) * 1000,
                span=_span(
                    span_id=span_id,
                    trace_id=trace_id,
                    name="gen_ai.chat",
                    model=self.model,
                    started=started,
                    completed=completed,
                    status="ERROR",
                ),
                usage={},
                policy_errors=errors,
            )
            return artifact

        result = self.client.create_chat_completion(
            model=self.model,
            messages=[
                {"role": message.role, "content": message.content}
                for message in task.input_messages
                if message.role in {"system", "user", "assistant", "tool"}
            ],
            max_tokens=task.budget_tokens or 1200,
        )
        completed = _now()
        artifact = A2AArtifact(
            artifact_id=f"artifact-{uuid.uuid4().hex[:10]}",
            task_id=task.task_id,
            agent_id=self.agent_id,
            final_message=A2AMessage(role="assistant", content=result.content),
            tool_calls_trace=[],
            memory_events=[],
            policy_events=[],
            structured_content={"raw_response": result.raw_response},
        )
        usage = result.raw_response.get("usage")
        if not isinstance(usage, dict):
            usage = {}
        self._envelopes[task.task_id] = self._build_envelope(
            task=task,
            artifact=artifact,
            started=started,
            completed=completed,
            latency_ms=(time.perf_counter() - start) * 1000,
            span=_span(
                span_id=span_id,
                trace_id=trace_id,
                name="gen_ai.chat",
                model=self.model,
                started=started,
                completed=completed,
                status="OK",
            ),
            usage=usage,
            policy_errors=[],
        )
        return artifact

    def get_envelope(self, task_id: str) -> ExecutionEnvelope:
        return self._envelopes[task_id]

    def reset_session(self, session_id: str) -> None:
        if session_id == self._session_id:
            self._session_id = ""

    def health_check(self) -> bool:
        return bool(self.model and self.client)

    def close(self) -> None:
        return None

    def _build_envelope(
        self,
        *,
        task: A2ATask,
        artifact: A2AArtifact,
        started: str,
        completed: str,
        latency_ms: float,
        span: OTelSpan,
        usage: dict[str, Any],
        policy_errors: list[str],
    ) -> ExecutionEnvelope:
        return ExecutionEnvelope(
            run_id=f"run-{uuid.uuid4().hex[:10]}",
            task_id=task.task_id,
            agent_id=self.agent_id,
            agent_card_version=self.card().card_version,
            model=self.model,
            prompt_version=None,
            input_messages=list(task.input_messages),
            allowed_tools=task.effective_allowed_tools(self.card()),
            allowed_memory_surfaces=list(self.allowed_memory_surfaces),
            permissions=list(self.permissions),
            artifact=artifact,
            env_assertions=[
                AssertionResult(
                    name="artifact_not_error",
                    met=not artifact.is_error,
                    reward=0.0 if artifact.is_error else 1.0,
                    justification=artifact.error_detail,
                )
            ],
            nl_assertions=[],
            policy_checks=[
                PolicyCheckResult(
                    policy_id="security_policy",
                    passed=not policy_errors,
                    severity="critical" if policy_errors else "info",
                    detail="; ".join(policy_errors) if policy_errors else "passed",
                )
            ],
            trace=ExecutionTrace(spans=[span]),
            started_at=started,
            completed_at=completed,
            latency_ms=latency_ms,
            cost_usd=None,
            tokens_in=_token_count(usage, "prompt_tokens", "input_tokens"),
            tokens_out=_token_count(usage, "completion_tokens", "output_tokens"),
        )

    def _card_version(self) -> str:
        joined = "|".join(
            [
                self.model,
                ",".join(sorted(self.allowed_tools)),
                ",".join(sorted(str(surface) for surface in self.allowed_memory_surfaces)),
                ",".join(sorted(self.permissions)),
            ]
        )
        return f"card-{uuid.uuid5(uuid.NAMESPACE_URL, joined).hex[:12]}"


def _span(
    *,
    span_id: str,
    trace_id: str,
    name: str,
    model: str,
    started: str,
    completed: str,
    status: str,
) -> OTelSpan:
    return OTelSpan(
        span_id=span_id,
        parent_span_id=None,
        trace_id=trace_id,
        name=name,
        kind="CLIENT",
        start_time=started,
        end_time=completed,
        attributes={
            "gen_ai.system": "openai",
            "gen_ai.request.model": model,
            "gen_ai.response.finish_reason": "stop",
        },
        events=[],
        status=status,  # type: ignore[arg-type]
    )


def _token_count(usage: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        value = usage.get(key)
        if isinstance(value, int):
            return value
    return None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
