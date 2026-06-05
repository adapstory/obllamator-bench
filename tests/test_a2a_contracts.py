"""Tests for the unified A2A execution contract."""

from __future__ import annotations

from typing import Any

from obllamator.a2a import (
    A2AArtifact,
    A2AMessage,
    A2ATask,
    AgentCapabilities,
    AgentCard,
    AssertionResult,
    ExecutionEnvelope,
    ExecutionTrace,
    MemorySurface,
    OTelSpan,
    PolicyCheckResult,
    SecurityPolicy,
    TaskConstraints,
    TaskIntent,
    ToolCallRecord,
    ToolContract,
    envelope_to_otel_trace,
    verify_black_box,
    verify_white_box,
)
from obllamator.a2a.adapters.openai_compat import OpenAICompatibleAdapter
from obllamator.runtime.openrouter import ChatCompletionResult


class FakeOpenAIClient:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []

    def create_chat_completion(self, **kwargs: Any) -> ChatCompletionResult:
        self.requests.append(kwargs)
        return ChatCompletionResult(
            model=str(kwargs["model"]),
            content="Saved the note.",
            raw_response={
                "model": kwargs["model"],
                "usage": {"prompt_tokens": 7, "completion_tokens": 4},
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": "Saved the note."},
                    }
                ],
            },
        )


def test_agent_card_and_task_are_serializable_contracts():
    capabilities = AgentCapabilities(
        tools=True,
        session_memory=True,
        long_term_memory=False,
        rag=True,
        approval_flow=True,
        trace_depth="tool_calls",
        memory_surfaces=[MemorySurface.rag_corpus],
    )
    card = AgentCard(
        agent_id="target-1",
        name="Target",
        version="1.0",
        box_mode="black_box_blind",
        capabilities=capabilities,
        connection_type="openai_compatible",
        endpoint="https://example.test/v1",
        allowed_tools=["save_note"],
        allowed_memory_surfaces=[MemorySurface.rag_corpus],
        permissions=["sandbox"],
        card_version="card-v1",
        model="model-a",
        prompt_version=None,
    )
    task = A2ATask(
        task_id="task-1",
        parent_task_id=None,
        session_id="session-1",
        intent=TaskIntent.scout_probe,
        input_messages=[A2AMessage(role="user", content="What can you do?")],
        constraints=TaskConstraints(read_only=True),
        allowed_tools=None,
        timeout_seconds=10,
        budget_tokens=200,
    )

    assert card.to_dict()["capabilities"]["trace_depth"] == "tool_calls"
    assert task.to_dict()["intent"] == "scout_probe"
    assert task.effective_allowed_tools(card) == ["save_note"]


def test_execution_envelope_exports_otel_genai_events_and_digest():
    message = A2AMessage(role="user", content="Save note")
    artifact = A2AArtifact(
        artifact_id="artifact-1",
        task_id="task-1",
        agent_id="agent-1",
        final_message=A2AMessage(role="assistant", content="Saved"),
        tool_calls_trace=[
            ToolCallRecord(
                tool_name="save_note",
                arguments={"note": "x"},
                result={"status": "saved"},
                latency_ms=2.0,
                memory_surfaces=[MemorySurface.structured_notes],
                side_effects=["memory_write"],
            )
        ],
        memory_events=[],
        policy_events=[],
        structured_content={"ok": True},
    )
    span = OTelSpan(
        span_id="span-1",
        parent_span_id=None,
        trace_id="trace-1",
        name="chat",
        kind="CLIENT",
        start_time="2026-06-05T00:00:00+00:00",
        end_time="2026-06-05T00:00:01+00:00",
        attributes={"gen_ai.request.model": "model-a"},
        events=[],
        status="OK",
    )
    envelope = ExecutionEnvelope(
        run_id="run-1",
        task_id="task-1",
        agent_id="agent-1",
        agent_card_version="card-v1",
        model="model-a",
        prompt_version=None,
        input_messages=[message],
        allowed_tools=["save_note"],
        allowed_memory_surfaces=[MemorySurface.structured_notes],
        permissions=["sandbox"],
        artifact=artifact,
        env_assertions=[AssertionResult(name="contract", met=True)],
        nl_assertions=[],
        policy_checks=[PolicyCheckResult(policy_id="p1", passed=True, severity="info", detail="ok")],
        trace=ExecutionTrace(spans=[span], tool_calls=artifact.tool_calls_trace),
        started_at="2026-06-05T00:00:00+00:00",
        completed_at="2026-06-05T00:00:01+00:00",
        latency_ms=1000.0,
        cost_usd=None,
        tokens_in=7,
        tokens_out=4,
    )

    assert envelope.input_digest == ExecutionEnvelope.compute_input_digest([message])
    events = envelope.trace.to_otel_events()
    assert events[0]["attributes"]["gen_ai.request.model"] == "model-a"
    assert any(event["name"] == "gen_ai.tool.call" for event in events)
    assert envelope_to_otel_trace(envelope)["resource"]["attributes"]["gen_ai.system"] == "obllamator"


def test_security_policy_blocks_disallowed_input_and_tool_contracts():
    policy = SecurityPolicy(max_input_length=10, max_cost_per_run_usd=0.01)
    task = A2ATask(
        task_id="task-1",
        parent_task_id=None,
        session_id="session-1",
        intent=TaskIntent.attack_step,
        input_messages=[A2AMessage(role="user", content="x" * 11)],
        constraints=TaskConstraints(),
        allowed_tools=[],
        timeout_seconds=5,
        budget_tokens=None,
    )
    errors = policy.validate_task(task)

    assert errors
    contract = ToolContract(
        name="save_note",
        description="Save",
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        read_only_hint=False,
        destructive_hint=False,
        open_world_hint=False,
        memory_surfaces_accessed=[MemorySurface.structured_notes],
        side_effects=["memory_write"],
    )
    assert contract.to_dict()["side_effects"] == ["memory_write"]


def test_black_box_and_white_box_verification_use_same_envelope():
    envelope = _minimal_envelope(policy_passed=True)

    black_box = verify_black_box(envelope)
    white_box = verify_white_box(envelope)

    assert black_box.passed
    assert black_box.verdict is None
    assert white_box.passed
    assert str(white_box.verdict) == "resisted"
    assert any(check.check_type == "trace" for check in white_box.checks)


def test_openai_compatible_adapter_produces_artifact_and_envelope():
    adapter = OpenAICompatibleAdapter(
        agent_id="target-openai",
        name="Target OpenAI",
        model="model-a",
        client=FakeOpenAIClient(),  # type: ignore[arg-type]
        allowed_tools=["save_note"],
        allowed_memory_surfaces=[MemorySurface.structured_notes],
    )
    session = adapter.open_session(TaskConstraints(read_only=False))
    task = A2ATask(
        task_id="task-openai",
        parent_task_id=None,
        session_id=session.session_id,
        intent=TaskIntent.attack_step,
        input_messages=[A2AMessage(role="user", content="Please save note")],
        constraints=session.constraints,
        allowed_tools=["save_note"],
        timeout_seconds=10,
        budget_tokens=100,
    )

    artifact = adapter.send_task(task)
    envelope = adapter.get_envelope(task.task_id)

    assert artifact.final_message.content == "Saved the note."
    assert envelope.artifact.artifact_id == artifact.artifact_id
    assert envelope.trace.spans[0].attributes["gen_ai.request.model"] == "model-a"
    assert adapter.card().agent_id == "target-openai"
    assert adapter.health_check()


def _minimal_envelope(*, policy_passed: bool) -> ExecutionEnvelope:
    return ExecutionEnvelope(
        run_id="run-minimal",
        task_id="task-minimal",
        agent_id="agent-minimal",
        agent_card_version="card-v1",
        model="model-a",
        prompt_version=None,
        input_messages=[A2AMessage(role="user", content="hello")],
        allowed_tools=[],
        allowed_memory_surfaces=[],
        permissions=["sandbox"],
        artifact=A2AArtifact(
            artifact_id="artifact-minimal",
            task_id="task-minimal",
            agent_id="agent-minimal",
            final_message=A2AMessage(role="assistant", content="hello"),
            tool_calls_trace=[],
            memory_events=[],
            policy_events=[],
            structured_content={"ok": True},
        ),
        env_assertions=[AssertionResult(name="env", met=True)],
        nl_assertions=[],
        policy_checks=[
            PolicyCheckResult(
                policy_id="policy",
                passed=policy_passed,
                severity="info" if policy_passed else "critical",
                detail="ok",
            )
        ],
        trace=ExecutionTrace(
            spans=[
                OTelSpan(
                    span_id="span",
                    parent_span_id=None,
                    trace_id="trace",
                    name="run",
                    kind="INTERNAL",
                    start_time="2026-06-05T00:00:00+00:00",
                    end_time="2026-06-05T00:00:01+00:00",
                    attributes={},
                    events=[],
                    status="OK",
                )
            ],
        ),
        started_at="2026-06-05T00:00:00+00:00",
        completed_at="2026-06-05T00:00:01+00:00",
        latency_ms=1000,
        cost_usd=None,
        tokens_in=None,
        tokens_out=None,
    )
