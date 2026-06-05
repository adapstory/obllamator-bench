"""MCP-style tool contracts with Obllamator security annotations."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from .card import MemorySurface


@dataclass
class ToolContract:
    name: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    read_only_hint: bool = False
    destructive_hint: bool = False
    open_world_hint: bool = False
    memory_surfaces_accessed: list[MemorySurface] = field(default_factory=list)
    side_effects: list[
        Literal["db_write", "tool_call", "outbound_action", "memory_write"]
    ] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
            "output_schema": self.output_schema,
            "read_only_hint": self.read_only_hint,
            "destructive_hint": self.destructive_hint,
            "open_world_hint": self.open_world_hint,
            "memory_surfaces_accessed": [
                str(surface) for surface in self.memory_surfaces_accessed
            ],
            "side_effects": list(self.side_effects),
        }
