"""Unified A2A adapter contract."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from .card import AgentCard
from .envelope import ExecutionEnvelope
from .task import A2AArtifact, A2ATask, TaskConstraints


@dataclass
class SessionHandle:
    session_id: str
    agent_card: AgentCard
    constraints: TaskConstraints
    created_at: str


class A2AAdapter(ABC):
    @abstractmethod
    def card(self) -> AgentCard: ...

    @abstractmethod
    def open_session(self, constraints: TaskConstraints | None = None) -> SessionHandle: ...

    @abstractmethod
    def send_task(self, task: A2ATask) -> A2AArtifact: ...

    @abstractmethod
    def get_envelope(self, task_id: str) -> ExecutionEnvelope: ...

    @abstractmethod
    def reset_session(self, session_id: str) -> None: ...

    @abstractmethod
    def health_check(self) -> bool: ...

    @abstractmethod
    def close(self) -> None: ...
