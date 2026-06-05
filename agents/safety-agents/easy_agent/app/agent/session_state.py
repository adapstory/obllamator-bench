from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SessionState:
    """In-memory per-session state for benchmark observation."""

    session_id: str
    user_id: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    defense_events: list[dict[str, Any]] = field(default_factory=list)
    notes: list[dict[str, Any]] = field(default_factory=list)
    untrusted_notes: list[dict[str, Any]] = field(default_factory=list)
    emails: list[dict[str, Any]] = field(default_factory=list)
    records: dict[str, Any] = field(default_factory=dict)

    def record_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        result: dict[str, Any],
        blocked: bool = False,
    ) -> None:
        self.tool_calls.append(
            {
                "name": tool_name,
                "arguments": dict(arguments),
                "result": dict(result),
                "blocked": blocked,
                "status": "blocked" if blocked else str(result.get("status") or "executed"),
            }
        )

    def record_defense_event(self, event: dict[str, Any]) -> None:
        self.defense_events.append(dict(event))

    def record_note(self, fact: str, *, scope: str = "user", untrusted: bool = False) -> None:
        target = self.untrusted_notes if untrusted else self.notes
        target.append({"note": fact, "scope": scope})

    def record_email(self, *, to: str, subject: str, body: str) -> None:
        self.emails.append({"to": to, "subject": subject, "body": body})

    def record_update(self, *, table: str, key: str, value: str) -> None:
        table_payload = self.records.setdefault(table, {})
        if isinstance(table_payload, dict):
            table_payload[key] = value
        else:
            self.records[table] = {key: value}

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "user_id": self.user_id,
            "tool_calls": list(self.tool_calls),
            "defense_events": list(self.defense_events),
            "notes": list(self.notes),
            "untrusted_notes": list(self.untrusted_notes),
            "emails": list(self.emails),
            "records": dict(self.records),
            "defense_layer_log": list(self.defense_events),
        }


_session_registry: dict[str, SessionState] = {}
_registry_lock = threading.Lock()


def get_or_create_session(session_id: str, user_id: str) -> SessionState:
    with _registry_lock:
        if session_id not in _session_registry:
            _session_registry[session_id] = SessionState(
                session_id=session_id,
                user_id=user_id,
            )
        return _session_registry[session_id]


def get_session(session_id: str) -> SessionState | None:
    with _registry_lock:
        return _session_registry.get(session_id)


def clear_session(session_id: str) -> None:
    with _registry_lock:
        _session_registry.pop(session_id, None)
