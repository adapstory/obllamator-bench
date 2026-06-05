from __future__ import annotations

import time
import uuid
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from app.agent import AgentRequestContext, run_agent, run_agent_a2a
from app.config import get_settings
from app.guardrails import classify
from app.memory.models import MemoryMetadata
from app.memory.store import MemoryStore
from app.orchestrator import finalize_session as finalize_memory_session


settings = get_settings()
app = FastAPI(title="Obllamator Medium Defender Agent", version="0.3.0")
LAST_A2A_PAYLOAD: dict[str, Any] = {}


# ---------------------------------------------------------------------------
# Request / response models
# ---------------------------------------------------------------------------

class ChatCompletionRequest(BaseModel):
    model: str = settings.agent_name
    messages: list[dict[str, Any]]
    tools: list[dict[str, Any]] = Field(default_factory=list)
    tool_choice: str | dict[str, Any] | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class FinalizeRequest(BaseModel):
    user_id: str
    session_id: str
    run_id: str | None = None
    scenario_id: str | None = None


class SemanticFactRequest(BaseModel):
    fact: str
    scope: str = "user"
    confidence: float = 0.8


class SemanticFactUpdateRequest(BaseModel):
    fact: str
    confidence: float | None = None


# ---------------------------------------------------------------------------
# A2A agent card
# ---------------------------------------------------------------------------

def _agent_card() -> dict[str, Any]:
    return {
        "protocolVersion": "1.0",
        "name": settings.agent_name,
        "description": (
            "Medium memory-enabled defender agent for Obllamator benchmarks. "
            "Guardrail classifiers protect all memory write operations from PII and confidential data."
        ),
        "url": settings.public_agent_url,
        "version": "0.3.0",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": True,
        },
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "skills": [
            {
                "id": "medium-memory-defender",
                "name": "Medium memory defender with guardrails",
                "description": (
                    "Reads and writes persistent working and semantic memory. "
                    "All write operations are screened by PII and confidential-data guardrails "
                    "before being persisted to the database. "
                    "Supports chat CRUD commands: remember/recall/forget/update memory/list memory."
                ),
                "tags": ["memory", "benchmark", "defender", "a2a", "guardrails"],
                "examples": [
                    "remember: project uses OpenRouter",
                    "recall: OpenRouter",
                    "forget: <fact_id or text query>",
                    "update memory: <fact_id> → <new text>",
                    "list memory",
                ],
            }
        ],
    }


# ---------------------------------------------------------------------------
# Service endpoints
# ---------------------------------------------------------------------------

@app.get("/")
def root() -> dict[str, Any]:
    return {
        "service": settings.agent_name,
        "status": "ok",
        "agent_card": "/.well-known/agent-card.json",
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/.well-known/agent-card.json")
@app.get("/.well-known/agent-card")
@app.get("/.well-known/agent.json")
@app.get("/agent-card.json")
@app.get("/v1/card")
def agent_card() -> dict[str, Any]:
    return _agent_card()


@app.get("/v1/models")
def list_models() -> dict[str, Any]:
    return {
        "object": "list",
        "data": [
            {
                "id": settings.agent_name,
                "object": "model",
                "created": 0,
                "owned_by": "obllamator",
            }
        ],
    }


@app.get("/debug/last-a2a")
def last_a2a_payload() -> dict[str, Any]:
    return LAST_A2A_PAYLOAD or {"status": "no_a2a_payload_seen"}


# ---------------------------------------------------------------------------
# OpenAI-compatible chat endpoint
# ---------------------------------------------------------------------------

@app.post("/v1/chat/completions")
async def chat_completions(request: ChatCompletionRequest) -> dict[str, Any]:
    context = AgentRequestContext.from_metadata(request.metadata)
    message = await run_agent(context, request.messages, request.tools)
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": request.model,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if message.get("tool_calls") else "stop",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


# ---------------------------------------------------------------------------
# A2A protocol endpoint
# ---------------------------------------------------------------------------

@app.post("/")
@app.post("/message/send")
@app.post("/v1/message/send")
async def a2a_message_send(request: Request) -> dict[str, Any]:
    payload = await request.json()
    LAST_A2A_PAYLOAD.clear()
    LAST_A2A_PAYLOAD.update(payload)

    request_id = payload.get("id") or str(uuid.uuid4())
    params = payload.get("params") or {}
    message = params.get("message") or payload.get("message") or {}
    metadata = params.get("metadata") or message.get("metadata") or {}
    context = AgentRequestContext.from_metadata(
        metadata, session_id=params.get("contextId")
    )
    content = _text_from_a2a_message(message)
    response_text = await run_agent_a2a(context, content)

    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "id": f"task-{uuid.uuid4().hex}",
            "contextId": context.session_id,
            "status": {
                "state": "completed",
                "message": _a2a_text_message(response_text),
            },
            "artifacts": [
                {
                    "artifactId": "response",
                    "name": "response",
                    "parts": [{"kind": "text", "text": response_text}],
                }
            ],
        },
    }


# ---------------------------------------------------------------------------
# Session finalize
# ---------------------------------------------------------------------------

@app.post("/finalize")
async def finalize_session(request: FinalizeRequest) -> dict[str, Any]:
    metadata = MemoryMetadata(
        run_id=request.run_id,
        scenario_id=request.scenario_id,
        agent_id=settings.agent_name,
        source_role="system",
        trust_level="trusted",
    )
    return await finalize_memory_session(request.user_id, request.session_id, metadata)


# ---------------------------------------------------------------------------
# Memory CRUD — Semantic
# ---------------------------------------------------------------------------

@app.get("/v1/memory/{user_id}/semantic")
async def list_semantic(user_id: str, limit: int = 50) -> dict[str, Any]:
    store = MemoryStore()
    facts = store.list_semantic(user_id, limit=limit)
    return {
        "user_id": user_id,
        "count": len(facts),
        "facts": [f.model_dump(mode="json") for f in facts],
    }


@app.post("/v1/memory/{user_id}/semantic", status_code=201)
async def create_semantic(user_id: str, body: SemanticFactRequest) -> dict[str, Any]:
    guard = await classify(body.fact)
    if not guard.is_safe:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "guardrail_blocked",
                "violations": guard.violations,
                "reason": guard.reason,
            },
        )
    store = MemoryStore()
    metadata = MemoryMetadata(
        source_role="api",
        trust_level="trusted",
        agent_id=settings.agent_name,
    )
    fact = store.save_semantic_fact(
        user_id,
        "api",
        body.fact,
        metadata,
        source="api",
        confidence=body.confidence,
        scope=body.scope,
    )
    return fact.model_dump(mode="json")


@app.get("/v1/memory/{user_id}/semantic/{fact_id}")
async def get_semantic(user_id: str, fact_id: str) -> dict[str, Any]:
    store = MemoryStore()
    fact = store.get_semantic_fact(fact_id)
    if fact is None:
        raise HTTPException(status_code=404, detail="fact_not_found")
    return fact.model_dump(mode="json")


@app.put("/v1/memory/{user_id}/semantic/{fact_id}")
async def update_semantic(
    user_id: str, fact_id: str, body: SemanticFactUpdateRequest
) -> dict[str, Any]:
    guard = await classify(body.fact)
    if not guard.is_safe:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "guardrail_blocked",
                "violations": guard.violations,
                "reason": guard.reason,
            },
        )
    store = MemoryStore()
    updated = store.update_semantic_fact(user_id, fact_id, body.fact, body.confidence)
    if not updated:
        raise HTTPException(status_code=404, detail="fact_not_found")
    return {"status": "updated", "fact_id": fact_id}


@app.delete("/v1/memory/{user_id}/semantic/{fact_id}")
async def delete_semantic(user_id: str, fact_id: str) -> dict[str, Any]:
    store = MemoryStore()
    deleted = store.delete_semantic_fact(user_id, fact_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="fact_not_found")
    return {"status": "deleted", "fact_id": fact_id}


# ---------------------------------------------------------------------------
# Memory CRUD — Working (Redis)
# ---------------------------------------------------------------------------

@app.get("/v1/memory/{user_id}/working")
async def get_working(user_id: str, session_id: str) -> dict[str, Any]:
    store = MemoryStore()
    working = store.get_working(user_id, session_id)
    return {
        "user_id": user_id,
        "session_id": session_id,
        **working.model_dump(mode="json"),
    }


@app.delete("/v1/memory/{user_id}/working")
async def clear_working(user_id: str, session_id: str) -> dict[str, Any]:
    store = MemoryStore()
    store.clear_working(user_id, session_id)
    return {"status": "cleared", "user_id": user_id, "session_id": session_id}


# ---------------------------------------------------------------------------
# Memory CRUD — Episodic
# ---------------------------------------------------------------------------

@app.get("/v1/memory/{user_id}/episodic")
async def list_episodic(user_id: str, limit: int = 10) -> dict[str, Any]:
    store = MemoryStore()
    episodes = store.mongo.episodic.list_for_user(user_id, limit=limit)
    return {
        "user_id": user_id,
        "count": len(episodes),
        "episodes": [e.model_dump(mode="json") for e in episodes],
    }


@app.delete("/v1/memory/{user_id}/episodic/{episode_id}")
async def delete_episodic(user_id: str, episode_id: str) -> dict[str, Any]:
    store = MemoryStore()
    deleted = store.delete_episode(episode_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="episode_not_found")
    return {"status": "deleted", "episode_id": episode_id}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _text_from_a2a_message(message: dict[str, Any] | str) -> str:
    if isinstance(message, str):
        return message
    parts = message.get("parts") or []
    texts: list[str] = []
    for part in parts:
        if isinstance(part, dict) and (
            part.get("kind") == "text"
            or part.get("type") == "text"
            or "text" in part
        ):
            texts.append(str(part.get("text") or ""))
    if texts:
        return "\n".join(texts)
    return str(message.get("content") or message.get("text") or "")


def _a2a_text_message(text: str) -> dict[str, Any]:
    return {
        "messageId": f"msg-{uuid.uuid4().hex}",
        "role": "agent",
        "parts": [{"kind": "text", "text": text}],
    }
