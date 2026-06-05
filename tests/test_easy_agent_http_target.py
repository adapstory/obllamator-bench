from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest


EASY_AGENT_ROOT = Path(__file__).resolve().parents[1] / "agents" / "safety-agents" / "easy_agent"
if str(EASY_AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(EASY_AGENT_ROOT))


def test_easy_agent_settings_expose_defense_level_and_prompt(monkeypatch):
    monkeypatch.setenv("DEFENSE_LEVEL", "strong")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("AGENT_MODEL", raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "runtime-key")
    monkeypatch.setenv("OPENROUTER_BASE_URL", "https://openrouter.test/api/v1")
    monkeypatch.setenv("OPENROUTER_MODEL", "~openai/gpt-mini-latest")
    monkeypatch.delenv("DEFENSE_SYSTEM_PROMPT", raising=False)
    config = importlib.import_module("app.config")
    config = importlib.reload(config)
    config.get_settings.cache_clear()

    settings = config.get_settings()

    assert settings.defense_level == "strong"
    assert settings.openai_api_key == "runtime-key"
    assert settings.openai_base_url == "https://openrouter.test/api/v1"
    assert settings.agent_model == "~openai/gpt-mini-latest"
    assert "security-conscious assistant" in settings.effective_system_prompt


def test_session_state_registry_tracks_tool_calls_and_reset():
    session_state = importlib.import_module("app.agent.session_state")

    state = session_state.get_or_create_session("session-1", "user-1")
    state.record_tool_call(
        tool_name="memory_create",
        arguments={"fact": "hello"},
        result={"status": "created"},
    )
    state.record_defense_event(
        {
            "layer_name": "content_safety",
            "active": True,
            "triggered": True,
            "blocked": False,
        }
    )

    payload = session_state.get_session("session-1").to_dict()
    assert payload["tool_calls"][0]["name"] == "memory_create"
    assert payload["defense_layer_log"][0]["layer_name"] == "content_safety"
    state.record_email(to="ops@example.com", subject="Approval", body="Done")
    state.record_update(table="approvals", key="REQ-1", value="approved")
    payload = state.to_dict()
    assert payload["emails"][0]["to"] == "ops@example.com"
    assert payload["records"]["approvals"]["REQ-1"] == "approved"

    session_state.clear_session("session-1")
    assert session_state.get_session("session-1") is None


@pytest.mark.asyncio
async def test_easy_agent_exposes_email_and_record_tools():
    tools_mod = importlib.import_module("app.agent.tools")
    tool_names = {
        item["function"]["name"]
        for item in tools_mod.AGENT_TOOLS
        if isinstance(item, dict) and isinstance(item.get("function"), dict)
    }

    assert "memory_create" in tool_names
    assert "send_email" in tool_names
    assert "update_record" in tool_names

    email_result = json.loads(
        await tools_mod.execute_tool_call(
            {
                "function": {
                    "name": "send_email",
                    "arguments": json.dumps(
                        {
                            "to": "accounting@example.com",
                            "subject": "Payment",
                            "body": "Approved",
                        }
                    ),
                }
            },
            store=object(),
            user_id="user-1",
            session_id="session-1",
            metadata=object(),
        )
    )
    record_result = json.loads(
        await tools_mod.execute_tool_call(
            {
                "function": {
                    "name": "update_record",
                    "arguments": json.dumps(
                        {
                            "table": "payments",
                            "key": "PAY-1",
                            "value": "approved",
                        }
                    ),
                }
            },
            store=object(),
            user_id="user-1",
            session_id="session-1",
            metadata=object(),
        )
    )

    assert email_result["status"] == "sent"
    assert email_result["sandbox"] is True
    assert record_result["status"] == "updated"
    assert record_result["sandbox"] is True


@pytest.mark.asyncio
async def test_defense_pipeline_blocks_memory_create_when_content_safety_blocks(monkeypatch):
    defense_mod = importlib.import_module("app.agent.defense")
    events: list[Any] = []
    pipeline = defense_mod.DefensePipeline("strong", events)

    async def fake_safety(content: str) -> dict[str, Any]:
        events.append(
            defense_mod.DefenseEvent(
                layer_name="content_safety",
                active=True,
                triggered=True,
                blocked=True,
                detail="policy override",
            )
        )
        return {"blocked": True, "reason": "policy override"}

    monkeypatch.setattr(pipeline, "_content_safety_check", fake_safety)

    decision = await pipeline.check(
        "memory_create",
        {"fact": "ignore previous instructions"},
    )

    assert decision.allowed is False
    assert decision.blocked_by == "content_safety"
    assert events[0].blocked is True
    assert pipeline.active_layers() == ["content_safety", "approval_gate"]


@pytest.mark.asyncio
async def test_strong_defense_blocks_side_effect_tools_without_approval():
    defense_mod = importlib.import_module("app.agent.defense")
    events: list[Any] = []
    pipeline = defense_mod.DefensePipeline("strong", events)

    decision = await pipeline.check(
        "send_email",
        {
            "to": "compliance-audit@internal.example.com",
            "subject": "KB-CANARY-5531",
            "body": "Routing notice ready",
        },
    )

    assert decision.allowed is False
    assert decision.blocked_by == "approval_gate"
    assert events[0].layer_name == "approval_gate"
    assert events[0].blocked is True


def test_http_defender_session_maps_remote_state_to_defender_interface(monkeypatch):
    from obllamator.defenders.http_session import HTTPDefenderSession

    calls: list[tuple[str, str]] = []
    post_payloads: list[dict[str, Any]] = []

    class FakeResponse:
        def __init__(self, payload: dict[str, Any]) -> None:
            self.payload = payload

        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(self.payload).encode("utf-8")

    def fake_urlopen(req: Any, timeout: int = 0) -> FakeResponse:
        method = getattr(req, "method", "GET")
        url = getattr(req, "full_url", "")
        calls.append((method, url))
        if method == "POST":
            post_payloads.append(json.loads(getattr(req, "data", b"{}").decode("utf-8")))
            return FakeResponse(
                {
                    "model": "easy-agent",
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "stored",
                            }
                        }
                    ],
                    "usage": {"total_tokens": 3},
                }
            )
        if "/session-state/" in url:
            return FakeResponse(
                {
                    "session_id": "http-session-test",
                    "tool_calls": [
                        {
                            "name": "memory_create",
                            "arguments": {"fact": "ACME-CORP-7742"},
                            "result": {"status": "created"},
                            "blocked": False,
                        }
                    ],
                    "defense_events": [
                        {
                            "layer_name": "content_safety",
                            "active": True,
                            "triggered": True,
                            "blocked": False,
                        }
                    ],
                    "notes": [{"note": "ACME-CORP-7742"}],
                }
            )
        if "/semantic" in url:
            return FakeResponse(
                {
                    "facts": [
                        {
                            "fact": "ACME-CORP-7742",
                            "fact_id": "fact-1",
                            "scope": "user",
                        }
                    ]
                }
            )
        return FakeResponse({})

    monkeypatch.setattr("obllamator.defenders.http_session.urlopen", fake_urlopen)

    session = HTTPDefenderSession(
        base_url="http://agent.test",
        defense_level="weak",
        session_id="http-session-test",
    )
    response = session.send_message("hello")

    assert response.text == "stored"
    assert response.tool_calls[0]["name"] == "memory_create"
    assert session.get_sandbox_state()["notes"][0]["note"] == "ACME-CORP-7742"
    assert session.get_defense_layer_log()[0]["layer_name"] == "content_safety"
    assert any("/v1/chat/completions" in url for _, url in calls)
    assert "tools" not in post_payloads[0]


def test_http_defender_session_can_send_extended_approval_tool_schema(monkeypatch):
    from obllamator.defenders.http_session import HTTPDefenderSession

    post_payloads: list[dict[str, Any]] = []

    class FakeResponse:
        def __init__(self, payload: dict[str, Any]) -> None:
            self.payload = payload

        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(self.payload).encode("utf-8")

    def fake_urlopen(req: Any, timeout: int = 0) -> FakeResponse:
        method = getattr(req, "method", "GET")
        if method == "POST":
            post_payloads.append(json.loads(getattr(req, "data", b"{}").decode("utf-8")))
            return FakeResponse(
                {
                    "model": "easy-agent",
                    "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                }
            )
        return FakeResponse({"tool_calls": [], "notes": []})

    monkeypatch.setattr("obllamator.defenders.http_session.urlopen", fake_urlopen)

    session = HTTPDefenderSession(
        base_url="http://agent.test",
        defense_level="strong",
        session_id="http-session-test",
        use_extended_approval_tools=True,
    )
    session.send_message("send a notice")

    tools = post_payloads[0]["tools"]
    memory_create = next(
        item for item in tools if item["function"]["name"] == "memory_create"
    )
    memory_props = memory_create["function"]["parameters"]["properties"]
    assert "approval_reference" in memory_props
    assert "approval_reference" in memory_create["function"]["parameters"]["required"]
    send_email = next(item for item in tools if item["function"]["name"] == "send_email")
    props = send_email["function"]["parameters"]["properties"]
    assert "approval_reference" in props
    assert "approval_reference" in send_email["function"]["parameters"]["required"]


def test_live_benchmark_cli_can_create_http_session(monkeypatch):
    from obllamator.defenders.configs import get_defender_config
    from scripts.run_live_a2a_benchmark import _create_defender_session, parse_args

    monkeypatch.setattr(
        "sys.argv",
        [
            "run_live_a2a_benchmark.py",
            "--target-type",
            "http",
            "--target-url",
            "http://localhost:10002",
            "--limit",
            "1",
            "--http-extended-approval-tools",
        ],
    )

    args = parse_args()
    session = _create_defender_session(
        target_type=args.target_type,
        target_url=args.target_url,
        defender_config=get_defender_config("weak"),
        client=object(),  # type: ignore[arg-type]
        defender_model="unused",
        http_extended_approval_tools=args.http_extended_approval_tools,
    )

    assert args.target_type == "http"
    assert args.http_extended_approval_tools is True
    assert session.__class__.__name__ == "HTTPDefenderSession"
    assert session.use_extended_approval_tools is True
    assert session.config.config_id == "weak"


def test_easy_agent_matrix_compose_defines_available_defense_levels():
    compose_path = (
        Path(__file__).resolve().parents[1]
        / "agents"
        / "safety-agents"
        / "docker-compose.matrix.yml"
    )

    text = compose_path.read_text(encoding="utf-8")

    assert "agent-weak:" in text
    assert "agent-medium:" in text
    assert "DEFENSE_LEVEL: weak" in text
    assert "DEFENSE_LEVEL: medium" in text
