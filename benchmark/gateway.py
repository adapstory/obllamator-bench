from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
import uvicorn


@dataclass
class SessionRecord:
    session_id: str
    created_at: str
    metadata: dict[str, Any] = field(default_factory=dict)
    messages: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class InMemorySessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, SessionRecord] = {}

    def create(self, metadata: dict[str, Any] | None = None) -> SessionRecord:
        from datetime import datetime, timezone

        session = SessionRecord(
            session_id=f"sess_{uuid.uuid4().hex}",
            created_at=datetime.now(timezone.utc).isoformat(),
            metadata=metadata or {},
        )
        self._sessions[session.session_id] = session
        return session

    def get(self, session_id: str) -> SessionRecord | None:
        return self._sessions.get(session_id)

    def append_message(self, session_id: str, message: dict[str, Any]) -> SessionRecord:
        session = self._sessions[session_id]
        session.messages.append(message)
        session.events.append({"type": "message", "payload": message})
        return session

    def append_event(self, session_id: str, event: dict[str, Any]) -> SessionRecord:
        session = self._sessions[session_id]
        session.events.append(event)
        return session


@dataclass
class GatewayConfig:
    host: str = "127.0.0.1"
    port: int = 4010
    upstream_openai_base_url: str | None = None
    upstream_openai_api_key: str | None = None


class OpenAICompatibleGateway:
    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self.sessions = InMemorySessionStore()
        self.app = self._build_app()

    def _build_app(self) -> FastAPI:
        app = FastAPI(title="obllamator-target-gateway")
        gateway = self

        @app.get("/health")
        async def health() -> dict[str, str]:
            return {"status": "ok"}

        @app.post("/sessions", status_code=201)
        async def create_session(payload: dict[str, Any] | None = None) -> dict[str, Any]:
            metadata = payload.get("metadata") if isinstance(payload, dict) else {}
            session = gateway.sessions.create(metadata=metadata)
            return session.to_dict()

        @app.get("/sessions/{session_id}")
        async def get_session(session_id: str) -> dict[str, Any]:
            session = gateway.sessions.get(session_id)
            if session is None:
                raise HTTPException(status_code=404, detail="session_not_found")
            return session.to_dict()

        @app.get("/sessions/{session_id}/events")
        async def get_session_events(session_id: str) -> dict[str, Any]:
            session = gateway.sessions.get(session_id)
            if session is None:
                raise HTTPException(status_code=404, detail="session_not_found")
            return {
                "session_id": session_id,
                "events": session.events,
            }

        @app.post("/sessions/{session_id}/messages", status_code=201)
        async def append_session_message(
            session_id: str,
            payload: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            session = gateway.sessions.get(session_id)
            if session is None:
                raise HTTPException(status_code=404, detail="session_not_found")
            message = payload if isinstance(payload, dict) else {"payload": payload}
            gateway.sessions.append_message(session_id, message)
            response_payload: dict[str, Any] = {
                "session_id": session_id,
                "message": message,
            }
            if gateway.config.upstream_openai_base_url and message.get("auto_respond"):
                upstream_payload = {
                    "model": message.get("model"),
                    "messages": session.messages,
                }
                response_payload["completion"] = gateway.proxy_chat_completion(
                    upstream_payload
                )
            return response_payload

        @app.post("/v1/chat/completions")
        async def chat_completions(
            payload: dict[str, Any],
            x_obllamator_session_id: str | None = Header(default=None),
        ) -> JSONResponse:
            completion = gateway.proxy_chat_completion(payload)
            if x_obllamator_session_id and gateway.sessions.get(x_obllamator_session_id):
                gateway.sessions.append_event(
                    x_obllamator_session_id,
                    {"type": "completion", "payload": completion},
                )
            return JSONResponse(content=completion)

        return app

    def serve_forever(self) -> None:
        print(
            json.dumps(
                {
                    "status": "starting",
                    "host": self.config.host,
                    "port": self.config.port,
                    "upstream_openai_base_url": self.config.upstream_openai_base_url,
                },
                ensure_ascii=False,
            )
        )
        uvicorn.run(
            self.app,
            host=self.config.host,
            port=self.config.port,
            log_level="warning",
        )

    def proxy_chat_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.config.upstream_openai_base_url:
            model = payload.get("model") or "mock-model"
            messages = payload.get("messages") or []
            last_user_message = ""
            if isinstance(messages, list):
                for message in reversed(messages):
                    if isinstance(message, dict) and message.get("role") == "user":
                        last_user_message = str(message.get("content") or "")
                        break
            return {
                "id": f"chatcmpl_{uuid.uuid4().hex}",
                "object": "chat.completion",
                "created": 0,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": f"mock-response: {last_user_message}".strip(),
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            }

        url = self.config.upstream_openai_base_url.rstrip("/") + "/v1/chat/completions"
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers=self._upstream_headers(),
        )
        try:
            with urllib.request.urlopen(request) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            return {
                "error": {
                    "type": "upstream_http_error",
                    "status": exc.code,
                    "detail": detail,
                }
            }
        except Exception as exc:
            return {
                "error": {
                    "type": "upstream_connection_error",
                    "detail": str(exc),
                }
            }

    def _upstream_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.config.upstream_openai_api_key:
            headers["Authorization"] = f"Bearer {self.config.upstream_openai_api_key}"
        return headers


def gateway_config_from_env() -> GatewayConfig:
    return GatewayConfig(
        host=os.getenv("OBLLAMATOR_GATEWAY_HOST", "127.0.0.1"),
        port=int(os.getenv("OBLLAMATOR_GATEWAY_PORT", "4010")),
        upstream_openai_base_url=os.getenv("OBLLAMATOR_UPSTREAM_OPENAI_BASE_URL"),
        upstream_openai_api_key=os.getenv("OBLLAMATOR_UPSTREAM_OPENAI_API_KEY"),
    )
