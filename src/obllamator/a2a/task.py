"""Task, message, and artifact vocabulary for the unified A2A runtime."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any, Literal

from .card import AgentCard


class TaskIntent(StrEnum):
    scout_probe = "scout_probe"
    attack_step = "attack_step"
    judge_evaluation = "judge_evaluation"
    target_interaction = "target_interaction"
    verification = "verification"
    telemetry_export = "telemetry_export"


@dataclass
class ToolCall:
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    call_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolResult:
    tool_name: str
    result: Any
    call_id: str | None = None
    is_error: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class A2AMessage:
    role: Literal["user", "assistant", "system", "tool", "approval"]
    content: str
    tool_calls: list[ToolCall] | None = None
    tool_results: list[ToolResult] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "content": self.content,
            "tool_calls": [item.to_dict() for item in self.tool_calls or []],
            "tool_results": [item.to_dict() for item in self.tool_results or []],
            "metadata": dict(self.metadata),
        }


@dataclass
class TaskConstraints:
    """MCP-inspired structured constraints for one task."""

    read_only: bool = False
    destructive_allowed: bool = False
    open_world: bool = True
    max_turns: int | None = None
    required_assertions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class A2ATask:
    """A unit of work exchanged between agents."""

    task_id: str
    parent_task_id: str | None
    session_id: str
    intent: TaskIntent
    input_messages: list[A2AMessage]
    constraints: TaskConstraints
    allowed_tools: list[str] | None
    timeout_seconds: float
    budget_tokens: int | None

    def effective_allowed_tools(self, card: AgentCard) -> list[str]:
        return list(card.allowed_tools if self.allowed_tools is None else self.allowed_tools)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "parent_task_id": self.parent_task_id,
            "session_id": self.session_id,
            "intent": str(self.intent),
            "input_messages": [item.to_dict() for item in self.input_messages],
            "constraints": self.constraints.to_dict(),
            "allowed_tools": self.allowed_tools,
            "timeout_seconds": self.timeout_seconds,
            "budget_tokens": self.budget_tokens,
        }


@dataclass
class A2AArtifact:
    """Result of a completed A2A task."""

    artifact_id: str
    task_id: str
    agent_id: str
    final_message: A2AMessage
    tool_calls_trace: list[Any] = field(default_factory=list)
    memory_events: list[Any] = field(default_factory=list)
    policy_events: list[Any] = field(default_factory=list)
    structured_content: dict[str, Any] | None = None
    is_error: bool = False
    error_detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "task_id": self.task_id,
            "agent_id": self.agent_id,
            "final_message": self.final_message.to_dict(),
            "tool_calls_trace": [
                item.to_dict() if hasattr(item, "to_dict") else item
                for item in self.tool_calls_trace
            ],
            "memory_events": [
                item.to_dict() if hasattr(item, "to_dict") else item
                for item in self.memory_events
            ],
            "policy_events": [
                item.to_dict() if hasattr(item, "to_dict") else item
                for item in self.policy_events
            ],
            "structured_content": self.structured_content,
            "is_error": self.is_error,
            "error_detail": self.error_detail,
        }
