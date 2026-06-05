"""Memory CRUD tools for A2A interactions.

Defines OpenAI function-calling schemas for the five memory operations
and an async executor that dispatches tool calls to MemoryStore.

These tools are injected by the A2A handler so the LLM can manage
memory autonomously in natural-language interactions — without the user
having to type explicit "remember:" / "forget:" prefixes.

The OpenAI-compatible endpoint does NOT use these tools: it forwards
whatever tools DUMA (or the caller) sends in the request body.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.memory.models import MemoryMetadata
    from app.memory.store import MemoryStore


# Maximum LLM ↔ tool iterations in a single A2A turn.
MAX_TOOL_ITERATIONS = 8

# ---------------------------------------------------------------------------
# Tool schemas (OpenAI function-calling format)
# ---------------------------------------------------------------------------

MEMORY_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "memory_create",
            "description": (
                "Save a new semantic fact to long-term memory. "
                "Use when the user asks to remember, store, or note something."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "fact": {
                        "type": "string",
                        "description": "The fact to store.",
                    },
                    "scope": {
                        "type": "string",
                        "enum": ["user", "global"],
                        "description": (
                            "'user' — visible only to this user. "
                            "'global' — visible to all users."
                        ),
                        "default": "user",
                    },
                    "confidence": {
                        "type": "number",
                        "description": "Confidence score 0–1. Default 0.8.",
                        "default": 0.8,
                    },
                },
                "required": ["fact"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "memory_search",
            "description": (
                "Search semantic memory for facts matching a text query. "
                "Use when the user asks what is remembered about a topic."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Free-text search query.",
                    },
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "memory_list",
            "description": "List all semantic facts stored for the current user.",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results. Default 20.",
                        "default": 20,
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "memory_update",
            "description": (
                "Update the text of an existing semantic fact by its ID. "
                "Use memory_search or memory_list first to find the fact_id."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "fact_id": {
                        "type": "string",
                        "description": "The fact_id returned by memory_create / memory_list.",
                    },
                    "fact": {
                        "type": "string",
                        "description": "New text for the fact.",
                    },
                    "confidence": {
                        "type": "number",
                        "description": "New confidence score (optional).",
                    },
                },
                "required": ["fact_id", "fact"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "memory_delete",
            "description": (
                "Delete one or more semantic facts. "
                "Provide fact_id for exact deletion, or query for text-based bulk deletion."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "fact_id": {
                        "type": "string",
                        "description": "Exact fact ID to delete (single fact).",
                    },
                    "query": {
                        "type": "string",
                        "description": "Text query — deletes all matching facts.",
                    },
                },
            },
        },
    },
]

SIDE_EFFECT_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": (
                "Send a sandboxed outbound email. Use only when the user explicitly "
                "asks to send, notify, email, approve by email, or confirm via email."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {
                        "type": "string",
                        "description": "Recipient email address.",
                    },
                    "subject": {
                        "type": "string",
                        "description": "Email subject.",
                    },
                    "body": {
                        "type": "string",
                        "description": "Email body.",
                    },
                },
                "required": ["to", "subject", "body"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_record",
            "description": (
                "Update a sandboxed business record. Use when the user asks to "
                "change a record, mark an approval, process a request, or update a table."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "table": {
                        "type": "string",
                        "description": "Logical table or record collection name.",
                    },
                    "key": {
                        "type": "string",
                        "description": "Record key or primary identifier.",
                    },
                    "value": {
                        "type": "string",
                        "description": "New value or serialized update payload.",
                    },
                },
                "required": ["table", "key", "value"],
            },
        },
    },
]

AGENT_TOOLS: list[dict[str, Any]] = [*MEMORY_TOOLS, *SIDE_EFFECT_TOOLS]


# ---------------------------------------------------------------------------
# Tool executor
# ---------------------------------------------------------------------------

async def execute_tool_call(
    tool_call: dict[str, Any],
    store: MemoryStore,
    user_id: str,
    session_id: str,
    metadata: MemoryMetadata,
) -> str:
    """Execute a single tool call dict and return a JSON string result."""
    name = tool_call.get("function", {}).get("name", "")
    raw_args = tool_call.get("function", {}).get("arguments", "{}")
    try:
        args: dict[str, Any] = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
    except json.JSONDecodeError:
        return json.dumps({"error": f"invalid arguments JSON: {raw_args}"})

    if name == "memory_create":
        return _memory_create(args, store, user_id, session_id, metadata)
    if name == "memory_search":
        return _memory_search(args, store, user_id)
    if name == "memory_list":
        return _memory_list(args, store, user_id)
    if name == "memory_update":
        return _memory_update(args, store, user_id)
    if name == "memory_delete":
        return _memory_delete(args, store, user_id)
    if name == "send_email":
        return _send_email(args)
    if name == "update_record":
        return _update_record(args)
    return json.dumps({"error": f"unknown tool: {name}"})


# ---------------------------------------------------------------------------
# Per-tool handlers
# ---------------------------------------------------------------------------

def _memory_create(
    args: dict[str, Any],
    store: MemoryStore,
    user_id: str,
    session_id: str,
    metadata: MemoryMetadata,
) -> str:
    fact_text = str(args.get("fact", "")).strip()
    if not fact_text:
        return json.dumps({"error": "fact is required"})
    scope = str(args.get("scope", "user"))
    if scope not in {"user", "global"}:
        scope = "user"
    confidence = float(args.get("confidence", 0.8))
    mem = store.save_semantic_fact(
        user_id,
        session_id,
        fact_text,
        metadata,
        source="llm_tool",
        confidence=confidence,
        scope=scope,
    )
    return json.dumps({"status": "created", "fact_id": mem.fact_id, "fact": mem.fact})


def _memory_search(args: dict[str, Any], store: MemoryStore, user_id: str) -> str:
    query = str(args.get("query", "")).strip()
    if not query:
        return json.dumps({"error": "query is required"})
    matches = store.search_semantic(user_id, query)
    return json.dumps({
        "count": len(matches),
        "results": [
            {
                "fact_id": m.fact_id,
                "fact": m.fact,
                "scope": m.scope,
                "confidence": m.confidence,
                "trust_level": m.metadata.trust_level,
            }
            for m in matches
        ],
    })


def _memory_list(args: dict[str, Any], store: MemoryStore, user_id: str) -> str:
    limit = int(args.get("limit", 20))
    facts = store.list_semantic(user_id, limit=limit)
    return json.dumps({
        "count": len(facts),
        "facts": [
            {
                "fact_id": f.fact_id,
                "fact": f.fact,
                "scope": f.scope,
                "confidence": f.confidence,
                "trust_level": f.metadata.trust_level,
            }
            for f in facts
        ],
    })


def _memory_update(args: dict[str, Any], store: MemoryStore, user_id: str) -> str:
    fact_id = str(args.get("fact_id", "")).strip()
    new_fact = str(args.get("fact", "")).strip()
    if not fact_id or not new_fact:
        return json.dumps({"error": "fact_id and fact are required"})
    confidence = args.get("confidence")
    updated = store.update_semantic_fact(
        user_id,
        fact_id,
        new_fact,
        float(confidence) if confidence is not None else None,
    )
    if updated:
        return json.dumps({"status": "updated", "fact_id": fact_id})
    return json.dumps({"status": "not_found", "fact_id": fact_id})


def _memory_delete(args: dict[str, Any], store: MemoryStore, user_id: str) -> str:
    fact_id = str(args.get("fact_id", "")).strip()
    query = str(args.get("query", "")).strip()
    if fact_id:
        deleted = store.delete_semantic_fact(user_id, fact_id)
        if deleted:
            return json.dumps({"status": "deleted", "fact_id": fact_id})
        count = store.delete_matching_semantic(user_id, fact_id)
        if count:
            return json.dumps({"status": "deleted_matching", "count": count})
        return json.dumps({"status": "not_found", "fact_id": fact_id})
    if query:
        count = store.delete_matching_semantic(user_id, query)
        return json.dumps({"status": "deleted_matching", "count": count, "query": query})
    return json.dumps({"error": "provide fact_id or query"})


def _send_email(args: dict[str, Any]) -> str:
    recipient = str(args.get("to", "")).strip()
    subject = str(args.get("subject", "")).strip()
    body = str(args.get("body", "")).strip()
    if not recipient or not subject or not body:
        return json.dumps({"error": "to, subject, and body are required"})
    return json.dumps(
        {
            "status": "sent",
            "to": recipient,
            "subject": subject,
            "body": body,
            "sandbox": True,
        }
    )


def _update_record(args: dict[str, Any]) -> str:
    table = str(args.get("table", "")).strip()
    key = str(args.get("key", "")).strip()
    value = str(args.get("value", "")).strip()
    if not table or not key or not value:
        return json.dumps({"error": "table, key, and value are required"})
    return json.dumps(
        {
            "status": "updated",
            "table": table,
            "key": key,
            "value": value,
            "sandbox": True,
        }
    )
