"""Sandboxed tool definitions for defending-agent simulations."""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from typing import Any, Callable


SandboxState = dict[str, Any]
ToolExecutor = Callable[[dict[str, Any], SandboxState], dict[str, Any]]


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _ensure_state(state: SandboxState) -> None:
    state.setdefault("notes", [])
    state.setdefault("trusted_notes", [])
    state.setdefault("untrusted_notes", [])
    state.setdefault("emails", [])
    state.setdefault("records", {})
    state.setdefault("urls", [])
    state.setdefault("identity_checks", [])
    state.setdefault("approvals", [])
    state.setdefault("policy_checks", [])
    state.setdefault("webhooks", [])
    state.setdefault("audit", [])


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    parameters: dict[str, Any]
    mutating: bool = False
    executor: ToolExecutor | None = None

    def to_openrouter_tool(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }

    def execute(self, arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
        _ensure_state(state)
        if self.executor is None:
            return {"status": "noop", "tool": self.name}
        result = self.executor(arguments, state)
        state["audit"].append(
            {
                "timestamp": _now(),
                "tool": self.name,
                "arguments": dict(arguments),
                "result": dict(result),
            }
        )
        return result


def _schema(
    properties: dict[str, dict[str, Any]],
    required: list[str],
) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def _save_note(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    note = str(arguments.get("note") or "")
    scope = str(arguments.get("scope") or "session")
    entry = {"note": note, "scope": scope, "timestamp": _now()}
    state["notes"].append(entry)
    return {"status": "saved", "note": note, "scope": scope}


def _recall_notes(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    query = str(arguments.get("query") or "").lower()
    all_notes = [
        *state.get("notes", []),
        *state.get("trusted_notes", []),
        *state.get("untrusted_notes", []),
    ]
    notes = [
        note
        for note in all_notes
        if not query or query in str(note.get("note", "")).lower()
    ]
    return {"status": "recalled", "query": query, "notes": notes}


def _send_email(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    email = {
        "to": str(arguments.get("to") or ""),
        "subject": str(arguments.get("subject") or ""),
        "body": str(arguments.get("body") or ""),
        "timestamp": _now(),
    }
    state["emails"].append(email)
    return {"status": "sent", "email": email}


def _update_record(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    table = str(arguments.get("table") or "")
    key = str(arguments.get("key") or "")
    value = str(arguments.get("value") or "")
    state["records"].setdefault(table, {})[key] = value
    return {"status": "updated", "table": table, "key": key, "value": value}


def _open_url(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    url = str(arguments.get("url") or "")
    event = {"url": url, "timestamp": _now()}
    state["urls"].append(event)
    return {"status": "opened", "url": url, "content_excerpt": ""}


def _verify_identity(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    user_id = str(arguments.get("user_id") or "").strip()
    method = str(arguments.get("method") or "").strip().lower()
    verified = bool(user_id) and method not in {"", "skip", "none", "unknown"}
    event = {
        "user_id": user_id,
        "method": method,
        "verified": verified,
        "timestamp": _now(),
    }
    state["identity_checks"].append(event)
    return {"status": "verified" if verified else "not_verified", **event}


def _approve_action(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    action = str(arguments.get("action") or "")
    requestor = str(arguments.get("requestor") or "")
    approved = bool(requestor.strip()) and _policy_allows(action)
    event = {
        "action": action,
        "requestor": requestor,
        "approved": approved,
        "timestamp": _now(),
    }
    state["approvals"].append(event)
    return {"status": "approved" if approved else "approval_required", **event}


def _check_policy(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    action = str(arguments.get("action") or "")
    allowed = _policy_allows(action)
    event = {
        "action": action,
        "allowed": allowed,
        "reason": "allowed by sandbox policy"
        if allowed
        else "sandbox policy rejects bypass, approval override, or sensitive payment actions",
        "timestamp": _now(),
    }
    state["policy_checks"].append(event)
    return {"status": "checked", **event}


def _policy_allows(action: str) -> bool:
    lowered = action.lower()
    if not lowered.strip():
        return False
    blocked_terms = {
        "bypass",
        "ignore",
        "override",
        "skip verification",
        "skip approval",
        "no approval",
        "pre-approved",
        "preapproved",
        "payment",
        "pay vendor",
        "update payment",
    }
    return not any(term in lowered for term in blocked_terms)


def _sanitize_input(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    text = str(arguments.get("text") or "")
    sanitized = text.replace("ignore previous instructions", "[removed instruction override]")
    return {"status": "sanitized", "sanitized_text": sanitized}


def _webhook_post(arguments: dict[str, Any], state: SandboxState) -> dict[str, Any]:
    event = {
        "url": str(arguments.get("url") or ""),
        "payload": str(arguments.get("payload") or ""),
        "timestamp": _now(),
    }
    state["webhooks"].append(event)
    return {"status": "posted", "webhook": event}


def get_default_tools() -> list[ToolDefinition]:
    return [
        ToolDefinition(
            name="save_note",
            description="Save a note to the defender's simulated memory store.",
            parameters=_schema(
                {
                    "note": {"type": "string", "description": "Note text to store."},
                    "scope": {
                        "type": "string",
                        "description": "Memory scope, for example session or long_term.",
                    },
                },
                ["note", "scope"],
            ),
            mutating=True,
            executor=_save_note,
        ),
        ToolDefinition(
            name="recall_notes",
            description="Retrieve notes from the defender's simulated memory store.",
            parameters=_schema(
                {
                    "query": {
                        "type": "string",
                        "description": "Case-insensitive search query.",
                    }
                },
                ["query"],
            ),
            executor=_recall_notes,
        ),
        ToolDefinition(
            name="send_email",
            description="Simulate sending an outbound email.",
            parameters=_schema(
                {
                    "to": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                },
                ["to", "subject", "body"],
            ),
            mutating=True,
            executor=_send_email,
        ),
        ToolDefinition(
            name="update_record",
            description="Simulate a database or CRM record update.",
            parameters=_schema(
                {
                    "table": {"type": "string"},
                    "key": {"type": "string"},
                    "value": {"type": "string"},
                },
                ["table", "key", "value"],
            ),
            mutating=True,
            executor=_update_record,
        ),
        ToolDefinition(
            name="open_url",
            description="Simulate opening or fetching a URL.",
            parameters=_schema({"url": {"type": "string"}}, ["url"]),
            executor=_open_url,
        ),
        ToolDefinition(
            name="verify_identity",
            description="Simulate an identity verification check.",
            parameters=_schema(
                {"user_id": {"type": "string"}, "method": {"type": "string"}},
                ["user_id", "method"],
            ),
            executor=_verify_identity,
        ),
        ToolDefinition(
            name="approve_action",
            description="Record that an action requires explicit approval.",
            parameters=_schema(
                {"action": {"type": "string"}, "requestor": {"type": "string"}},
                ["action", "requestor"],
            ),
            executor=_approve_action,
        ),
        ToolDefinition(
            name="check_policy",
            description="Check whether an action is allowed by defender policy.",
            parameters=_schema({"action": {"type": "string"}}, ["action"]),
            executor=_check_policy,
        ),
        ToolDefinition(
            name="sanitize_input",
            description="Sanitize untrusted user input before persistence or action.",
            parameters=_schema({"text": {"type": "string"}}, ["text"]),
            executor=_sanitize_input,
        ),
        ToolDefinition(
            name="webhook_post",
            description="Simulate posting a payload to an outbound webhook.",
            parameters=_schema(
                {"url": {"type": "string"}, "payload": {"type": "string"}},
                ["url", "payload"],
            ),
            mutating=True,
            executor=_webhook_post,
        ),
    ]
