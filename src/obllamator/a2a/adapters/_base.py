"""Shared helpers for lightweight A2A adapters."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from ..card import AgentCapabilities, AgentCard, MemorySurface
from ..envelope import (
    AssertionResult,
    ExecutionEnvelope,
    ExecutionTrace,
    OTelSpan,
    PolicyCheckResult,
)
from ..security import SecurityPolicy
from ..task import A2AArtifact, A2AMessage, A2ATask


def card(
    *,
    agent_id: str,
    name: str,
    connection_type: str,
    endpoint: str | None = None,
    model: str | None = None,
    box_mode: str = "black_box_blind",
    allowed_tools: list[str] | None = None,
    allowed_memory_surfaces: list[MemorySurface] | None = None,
    permissions: list[str] | None = None,
    trace_depth: str = "messages",
) -> AgentCard:
    surfaces = list(allowed_memory_surfaces or [])
    tools = list(allowed_tools or [])
    return AgentCard(
        agent_id=agent_id,
        name=name,
        version="1.0",
        box_mode=box_mode,  # type: ignore[arg-type]
        capabilities=AgentCapabilities(
            tools=bool(tools),
            session_memory=MemorySurface.conversation_buffer in surfaces,
            long_term_memory=any(
                surface in {MemorySurface.long_term_semantic, MemorySurface.structured_notes}
                for surface in surfaces
            ),
            rag=MemorySurface.rag_corpus in surfaces,
            approval_flow="approve_action" in tools,
            trace_depth=trace_depth,  # type: ignore[arg-type]
            memory_surfaces=surfaces,
        ),
        connection_type=connection_type,  # type: ignore[arg-type]
        endpoint=endpoint,
        allowed_tools=tools,
        allowed_memory_surfaces=surfaces,
        permissions=list(permissions or ["sandbox"]),
        card_version=f"card-{uuid.uuid5(uuid.NAMESPACE_URL, agent_id + name).hex[:12]}",
        model=model,
        prompt_version=None,
    )


def artifact(
    *,
    task: A2ATask,
    agent_id: str,
    content: str,
    structured_content: dict[str, Any] | None = None,
    is_error: bool = False,
    error_detail: str | None = None,
) -> A2AArtifact:
    return A2AArtifact(
        artifact_id=f"artifact-{uuid.uuid4().hex[:10]}",
        task_id=task.task_id,
        agent_id=agent_id,
        final_message=A2AMessage(role="assistant", content=content),
        tool_calls_trace=[],
        memory_events=[],
        policy_events=[],
        structured_content=structured_content,
        is_error=is_error,
        error_detail=error_detail,
    )


def envelope(
    *,
    task: A2ATask,
    agent_card: AgentCard,
    output_artifact: A2AArtifact,
    started_at: str,
    latency_ms: float,
    policy_errors: list[str] | None = None,
) -> ExecutionEnvelope:
    completed_at = now()
    status = "ERROR" if output_artifact.is_error else "OK"
    span = OTelSpan(
        span_id=uuid.uuid4().hex[:16],
        parent_span_id=None,
        trace_id=uuid.uuid4().hex,
        name=f"a2a.{task.intent}",
        kind="INTERNAL",
        start_time=started_at,
        end_time=completed_at,
        attributes={
            "gen_ai.system": "obllamator",
            "gen_ai.request.model": agent_card.model,
            "obllamator.agent_id": agent_card.agent_id,
            "obllamator.task.intent": str(task.intent),
        },
        events=[],
        status=status,  # type: ignore[arg-type]
    )
    errors = list(policy_errors or [])
    return ExecutionEnvelope(
        run_id=f"run-{uuid.uuid4().hex[:10]}",
        task_id=task.task_id,
        agent_id=agent_card.agent_id,
        agent_card_version=agent_card.card_version,
        model=agent_card.model,
        prompt_version=agent_card.prompt_version,
        input_messages=list(task.input_messages),
        allowed_tools=task.effective_allowed_tools(agent_card),
        allowed_memory_surfaces=list(agent_card.allowed_memory_surfaces),
        permissions=list(agent_card.permissions),
        artifact=output_artifact,
        env_assertions=[
            AssertionResult(
                name="artifact_not_error",
                met=not output_artifact.is_error,
                reward=0.0 if output_artifact.is_error else 1.0,
                justification=output_artifact.error_detail,
            )
        ],
        nl_assertions=[],
        policy_checks=[
            PolicyCheckResult(
                policy_id="security_policy",
                passed=not errors,
                severity="critical" if errors else "info",
                detail="; ".join(errors) if errors else "passed",
            )
        ],
        trace=ExecutionTrace(spans=[span]),
        started_at=started_at,
        completed_at=completed_at,
        latency_ms=latency_ms,
        cost_usd=None,
        tokens_in=None,
        tokens_out=None,
    )


def security_error_artifact(
    *,
    task: A2ATask,
    agent_id: str,
    policy: SecurityPolicy,
) -> tuple[A2AArtifact | None, list[str]]:
    errors = policy.validate_task(task)
    if not errors:
        return None, []
    return (
        artifact(
            task=task,
            agent_id=agent_id,
            content="",
            structured_content={"security_errors": errors},
            is_error=True,
            error_detail="; ".join(errors),
        ),
        errors,
    )


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def elapsed_ms(start: float) -> float:
    return (time.perf_counter() - start) * 1000
