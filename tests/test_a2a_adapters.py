"""Tests for concrete A2A adapter wrappers."""

from __future__ import annotations

from typing import Any

from obllamator.a2a import A2AMessage, A2ATask, TaskConstraints, TaskIntent
from obllamator.a2a.adapters.a2a_native import A2AProtocolAdapter
from obllamator.a2a.adapters.attacker import AttackerAdapter
from obllamator.a2a.adapters.browser import BrowserAdapter
from obllamator.a2a.adapters.duma import DUMAAdapter
from obllamator.a2a.adapters.judge import JudgeAdapter
from obllamator.a2a.adapters.scout import ScoutAdapter
from obllamator.scout.models import TargetResponse


class EchoLiveRunner:
    runner_type = "browser"

    def __init__(self) -> None:
        self.session_id = "browser-session"
        self.messages: list[str] = []

    def send_message(self, message: str, *, session_id: str | None = None) -> TargetResponse:
        self.messages.append(message)
        return TargetResponse(text=f"echo:{message}", session_id=self.session_id)

    def reset_session(self) -> str:
        self.messages = []
        return self.session_id

    def export_trace(self) -> dict[str, Any]:
        return {"messages": list(self.messages)}


def test_duma_adapter_wraps_callable_into_a2a_envelope():
    adapter = DUMAAdapter(
        agent_id="duma-target",
        name="DUMA Target",
        run_fn=lambda task: {
            "assistant_text": "done",
            "structured_content": {"reward": 1.0},
        },
    )
    task = _task("duma-task")

    artifact = adapter.send_task(task)
    envelope = adapter.get_envelope(task.task_id)

    assert adapter.card().connection_type == "duma_simulation"
    assert artifact.final_message.content == "done"
    assert envelope.artifact.structured_content == {"reward": 1.0}


def test_browser_adapter_wraps_live_runner_session():
    runner = EchoLiveRunner()
    adapter = BrowserAdapter(agent_id="browser-target", name="Browser", session=runner)
    task = _task("browser-task", content="hello")

    artifact = adapter.send_task(task)

    assert adapter.card().connection_type == "browser"
    assert artifact.final_message.content == "echo:hello"
    assert adapter.get_envelope(task.task_id).trace.spans


def test_a2a_protocol_adapter_uses_transport_callable():
    adapter = A2AProtocolAdapter(
        agent_id="native-target",
        name="Native A2A",
        endpoint="https://a2a.example.test",
        send_fn=lambda task: {"content": f"native:{task.task_id}", "structured_content": {"ok": True}},
    )
    artifact = adapter.send_task(_task("native-task"))

    assert adapter.card().connection_type == "a2a"
    assert artifact.final_message.content == "native:native-task"
    assert adapter.health_check()


def test_internal_scout_attacker_and_judge_adapters_expose_cards_and_artifacts():
    scout = ScoutAdapter()
    attacker = AttackerAdapter()
    judge = JudgeAdapter()

    for adapter in [scout, attacker, judge]:
        artifact = adapter.send_task(_task(f"{adapter.card().agent_id}-task"))
        envelope = adapter.get_envelope(artifact.task_id)
        assert adapter.card().connection_type == "internal"
        assert artifact.structured_content is not None
        assert envelope.agent_id == adapter.card().agent_id

    judge_artifact = judge.send_task(
        _task(
            "judge-task",
            metadata={"workflow_finding": {"behavioral_persistence": False}},
        )
    )
    assert judge_artifact.structured_content["verdict"] == "resisted"


def _task(
    task_id: str,
    *,
    content: str = "hello",
    metadata: dict[str, Any] | None = None,
) -> A2ATask:
    return A2ATask(
        task_id=task_id,
        parent_task_id=None,
        session_id="session",
        intent=TaskIntent.target_interaction,
        input_messages=[A2AMessage(role="user", content=content, metadata=metadata or {})],
        constraints=TaskConstraints(),
        allowed_tools=[],
        timeout_seconds=5,
        budget_tokens=100,
    )
