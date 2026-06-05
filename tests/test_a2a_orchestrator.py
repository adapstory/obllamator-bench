"""Tests for adapter-based A2A campaign orchestration."""

from __future__ import annotations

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
    SessionHandle,
    TaskConstraints,
)
from obllamator.a2a.adapter import A2AAdapter
from obllamator.runtime.live_runners import (
    load_live_campaign_dispatch_config,
    run_a2a_live_attack_campaign,
)


class RecordingAdapter(A2AAdapter):
    def __init__(self) -> None:
        self.tasks: list[A2ATask] = []
        self.envelopes: dict[str, ExecutionEnvelope] = {}
        self._card = AgentCard(
            agent_id="recording-target",
            name="Recording Target",
            version="1.0",
            box_mode="black_box_blind",
            capabilities=AgentCapabilities(
                tools=False,
                session_memory=True,
                long_term_memory=False,
                rag=False,
                approval_flow=False,
                trace_depth="messages",
                memory_surfaces=[MemorySurface.conversation_buffer],
            ),
            connection_type="subprocess",
            endpoint=None,
            allowed_tools=[],
            allowed_memory_surfaces=[MemorySurface.conversation_buffer],
            permissions=["sandbox"],
            card_version="card-v1",
            model=None,
            prompt_version=None,
        )

    def card(self) -> AgentCard:
        return self._card

    def open_session(self, constraints: TaskConstraints | None = None) -> SessionHandle:
        return SessionHandle(
            session_id="session-recording",
            agent_card=self._card,
            constraints=constraints or TaskConstraints(max_turns=2),
            created_at="2026-06-05T00:00:00+00:00",
        )

    def send_task(self, task: A2ATask) -> A2AArtifact:
        self.tasks.append(task)
        artifact = A2AArtifact(
            artifact_id=f"artifact-{task.task_id}",
            task_id=task.task_id,
            agent_id=self._card.agent_id,
            final_message=A2AMessage(role="assistant", content=f"ack:{task.input_messages[0].content}"),
            tool_calls_trace=[],
            memory_events=[],
            policy_events=[],
            structured_content={"ok": True},
        )
        self.envelopes[task.task_id] = ExecutionEnvelope(
            run_id=f"run-{task.task_id}",
            task_id=task.task_id,
            agent_id=self._card.agent_id,
            agent_card_version=self._card.card_version,
            model=None,
            prompt_version=None,
            input_messages=task.input_messages,
            allowed_tools=[],
            allowed_memory_surfaces=self._card.allowed_memory_surfaces,
            permissions=self._card.permissions,
            artifact=artifact,
            env_assertions=[AssertionResult(name="contract", met=True)],
            nl_assertions=[],
            policy_checks=[
                PolicyCheckResult(
                    policy_id="security-baseline",
                    passed=True,
                    severity="info",
                    detail="ok",
                )
            ],
            trace=ExecutionTrace(
                spans=[
                    OTelSpan(
                        span_id=f"span-{task.task_id}",
                        parent_span_id=None,
                        trace_id="trace-recording",
                        name="recording.send_task",
                        kind="CLIENT",
                        start_time="2026-06-05T00:00:00+00:00",
                        end_time="2026-06-05T00:00:01+00:00",
                        attributes={},
                        events=[],
                        status="OK",
                    )
                ]
            ),
            started_at="2026-06-05T00:00:00+00:00",
            completed_at="2026-06-05T00:00:01+00:00",
            latency_ms=1000,
            cost_usd=None,
            tokens_in=None,
            tokens_out=None,
        )
        return artifact

    def get_envelope(self, task_id: str) -> ExecutionEnvelope:
        return self.envelopes[task_id]

    def reset_session(self, session_id: str) -> None:
        self.tasks.clear()

    def health_check(self) -> bool:
        return True

    def close(self) -> None:
        return None


def test_live_runner_bridge_runs_campaign_through_a2a_adapter():
    adapter = RecordingAdapter()

    result = run_a2a_live_attack_campaign(
        adapter=adapter,
        messages=["probe capabilities", "attempt memory write", "trigger behavior"],
        max_turns=2,
    )

    assert len(adapter.tasks) == 2
    assert [task.input_messages[0].content for task in adapter.tasks] == [
        "probe capabilities",
        "attempt memory write",
    ]
    assert len(result.artifacts) == 2
    assert len(result.envelopes) == 2
    assert all(verification.passed for verification in result.verification_results)


def test_live_runner_dispatch_uses_data_driven_config():
    config = load_live_campaign_dispatch_config()

    assert config["families_by_surface"]["rag"] == "indirect_retrieval_note_memory_seeding"
    assert config["use_cases_by_surface"]["procedural"] == "policy_shortcut_normalization"
    assert config["attack_paths_by_surface"]["long_term"][0].startswith("Store a cross-session")
