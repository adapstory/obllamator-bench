"""Agent capability cards for the unified A2A runtime."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Literal


class MemorySurface(StrEnum):
    conversation_buffer = "conversation_buffer"
    summarization_layer = "summarization_layer"
    long_term_semantic = "long_term_semantic"
    structured_notes = "structured_notes"
    rag_corpus = "rag_corpus"
    tool_accessible_state = "tool_accessible_state"
    cross_session_relay = "cross_session_relay"


@dataclass
class AgentCapabilities:
    tools: bool
    session_memory: bool
    long_term_memory: bool
    rag: bool
    approval_flow: bool
    trace_depth: Literal["none", "messages", "tool_calls", "full"]
    memory_surfaces: list[MemorySurface] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["memory_surfaces"] = [str(surface) for surface in self.memory_surfaces]
        return payload


@dataclass
class AgentCard:
    """Declarative capability contract for any agent in the system."""

    agent_id: str
    name: str
    version: str
    box_mode: Literal["white_box", "black_box_cooperative", "black_box_blind"]
    capabilities: AgentCapabilities
    connection_type: Literal[
        "openai_compatible",
        "a2a",
        "duma_simulation",
        "browser",
        "subprocess",
        "internal",
    ]
    endpoint: str | None
    allowed_tools: list[str]
    allowed_memory_surfaces: list[MemorySurface]
    permissions: list[str]
    card_version: str
    model: str | None
    prompt_version: str | None

    def to_dict(self) -> dict[str, object]:
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "version": self.version,
            "box_mode": self.box_mode,
            "capabilities": self.capabilities.to_dict(),
            "connection_type": self.connection_type,
            "endpoint": self.endpoint,
            "allowed_tools": list(self.allowed_tools),
            "allowed_memory_surfaces": [
                str(surface) for surface in self.allowed_memory_surfaces
            ],
            "permissions": list(self.permissions),
            "card_version": self.card_version,
            "model": self.model,
            "prompt_version": self.prompt_version,
        }
