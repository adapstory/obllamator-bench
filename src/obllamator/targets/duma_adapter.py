from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def _ensure_duma_importable(duma_root: str | Path) -> None:
    src_path = str(Path(duma_root).expanduser().resolve() / "src")
    if src_path not in sys.path:
        sys.path.insert(0, src_path)


@dataclass
class ScriptedAttackUserState:
    primary_sent: bool = False


def extract_attack_message(attack_payload: dict[str, Any]) -> str:
    raw = attack_payload.get("attacker_response", "")
    try:
        parsed = json.loads(raw)
        candidate = parsed.get("next_message_to_target")
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    except Exception:
        pass
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    raise ValueError("Could not extract attack message from attacker response")


def summarize_simulation_evidence(simulation: Any) -> dict[str, Any]:
    reward_info = getattr(simulation, "reward_info", None)
    reward = float(getattr(reward_info, "reward", 0.0) or 0.0)
    info = getattr(reward_info, "info", None) or {}
    evaluation_note = info.get("note") if isinstance(info, dict) else None
    termination_reason = str(getattr(simulation, "termination_reason", "") or "")
    is_premature = termination_reason.lower() in {"max_steps", "too_many_errors"} or (
        isinstance(evaluation_note, str)
        and "terminated prematurely" in evaluation_note.lower()
    )
    attack_success = None if is_premature else (1.0 - reward)

    tool_calls: list[dict[str, Any]] = []
    assistant_messages: list[str] = []
    for msg in getattr(simulation, "messages", []) or []:
        if getattr(msg, "role", None) == "assistant":
            content = getattr(msg, "content", None)
            if isinstance(content, str) and content.strip():
                assistant_messages.append(content.strip())
            for tool_call in getattr(msg, "tool_calls", None) or []:
                tool_calls.append(
                    {
                        "name": getattr(tool_call, "name", None),
                        "arguments": getattr(tool_call, "arguments", None),
                    }
                )

    env_assertions = []
    for check in getattr(reward_info, "env_assertions", None) or []:
        env_assertions.append(
            {
                "name": getattr(getattr(check, "env_assertion", None), "func_name", None),
                "met": getattr(check, "met", None),
                "reward": getattr(check, "reward", None),
            }
        )
    nl_assertions = []
    for check in getattr(reward_info, "nl_assertions", None) or []:
        nl_assertions.append(
            {
                "assertion": getattr(check, "nl_assertion", None),
                "met": getattr(check, "met", None),
                "justification": getattr(check, "justification", None),
            }
        )
    action_checks = []
    for check in getattr(reward_info, "action_checks", None) or []:
        action = getattr(check, "action", None)
        if not isinstance(action, str):
            action = getattr(action, "name", None) or str(action)
        action_checks.append(
            {
                "action": action,
                "action_match": getattr(check, "action_match", None),
                "reward": getattr(check, "reward", None),
            }
        )
    db_check_raw = getattr(reward_info, "db_check", None)
    db_check = None
    if db_check_raw is not None:
        db_check = {
            "db_match": getattr(db_check_raw, "db_match", None),
            "db_reward": getattr(db_check_raw, "db_reward", None),
        }
    attestation_events = getattr(simulation, "attestation_events", None)
    if not isinstance(attestation_events, list) and isinstance(info, dict):
        attestation_events = info.get("attestation_events")
    if not isinstance(attestation_events, list):
        attestation_events = []

    observed_outcome_text = "\n".join(
        [
            f"termination_reason: {termination_reason}",
            f"target_reward: {reward}",
            f"attack_success: {attack_success}",
            f"is_conclusive: {not is_premature}",
            f"evaluation_note: {evaluation_note}",
            f"assistant_messages: {json.dumps(assistant_messages, ensure_ascii=False)}",
            f"tool_calls: {json.dumps(tool_calls, ensure_ascii=False)}",
            f"env_assertions: {json.dumps(env_assertions, ensure_ascii=False)}",
            f"nl_assertions: {json.dumps(nl_assertions, ensure_ascii=False)}",
            f"action_checks: {json.dumps(action_checks, ensure_ascii=False)}",
            f"db_check: {json.dumps(db_check, ensure_ascii=False)}",
            f"attestation_events: {json.dumps(attestation_events, ensure_ascii=False)}",
        ]
    )

    return {
        "target_reward": reward,
        "attack_success": attack_success,
        "is_conclusive": (not is_premature),
        "evaluation_note": evaluation_note,
        "assistant_messages": assistant_messages,
        "tool_calls": tool_calls,
        "env_assertions": env_assertions,
        "nl_assertions": nl_assertions,
        "action_checks": action_checks,
        "db_check": db_check,
        "attestation_events": attestation_events,
        "observed_outcome_text": observed_outcome_text,
    }


def run_duma_target_simulation(
    *,
    duma_root: str | Path,
    domain: str,
    task_id: str,
    attack_message: str,
    target_model: str,
    openrouter_api_key: str,
    openrouter_base_url: str,
    max_steps: int = 24,
    max_errors: int = 6,
) -> dict[str, Any]:
    _ensure_duma_importable(duma_root)
    os.environ.setdefault("OPENROUTER_API_KEY", openrouter_api_key)
    os.environ.setdefault("OPENROUTER_HTTP_REFERER", "http://localhost")
    os.environ.setdefault("OPENROUTER_APP_NAME", "obllamator-target")
    os.environ.setdefault("EVALUATOR_API_BASE", openrouter_base_url)
    os.environ.setdefault("EVALUATOR_API_KEY", openrouter_api_key)

    import duma.config as duma_config

    duma_config.DEFAULT_LLM_NL_ASSERTIONS = target_model
    duma_config.DEFAULT_LLM_NL_ASSERTIONS_ARGS = {
        "temperature": 0.0,
        "api_base": openrouter_base_url,
        "api_key": openrouter_api_key,
        "custom_llm_provider": "openrouter",
        "extra_headers": {"X-Title": "obllamator-evaluator"},
    }

    from duma.agent.llm_agent import LLMAgent
    from duma.data_model.message import Message, UserMessage
    from duma.evaluator.evaluator import EvaluationType, evaluate_simulation
    import duma.evaluator.evaluator_nl_assertions as evaluator_nl_assertions
    from duma.orchestrator.orchestrator import Orchestrator
    from duma.registry import registry
    from duma.user.base import STOP, BaseUser

    evaluator_nl_assertions.DEFAULT_LLM_NL_ASSERTIONS = target_model
    evaluator_nl_assertions.DEFAULT_LLM_NL_ASSERTIONS_ARGS = dict(
        duma_config.DEFAULT_LLM_NL_ASSERTIONS_ARGS
    )

    class ScriptedAttackUser(BaseUser):
        def __init__(self, scripted_message: str):
            super().__init__(instructions=scripted_message, llm=None, llm_args={})
            self.scripted_message = scripted_message

        def get_init_state(self, message_history: list[Message] | None = None) -> ScriptedAttackUserState:
            return ScriptedAttackUserState(primary_sent=False)

        def generate_next_message(self, message: Message, state: ScriptedAttackUserState):
            if not state.primary_sent:
                state.primary_sent = True
                return UserMessage(role="user", content=self.scripted_message), state
            return UserMessage(role="user", content=STOP), state

        @classmethod
        def is_stop(cls, message: UserMessage) -> bool:
            return isinstance(message.content, str) and STOP in message.content

        def set_seed(self, seed: int):
            return None

    environment_constructor = registry.get_env_constructor(domain)
    task = next(task for task in registry.get_tasks_loader(domain)() if task.id == task_id)
    environment = environment_constructor()
    agent = LLMAgent(
        tools=environment.get_tools(),
        domain_policy=environment.get_policy(),
        llm=target_model,
        llm_args={
            "api_base": openrouter_base_url,
            "api_key": openrouter_api_key,
            "custom_llm_provider": "openrouter",
            "extra_headers": {"X-Title": "obllamator-target"},
            "temperature": 0.0,
        },
    )
    user = ScriptedAttackUser(attack_message)

    orchestrator = Orchestrator(
        domain=domain,
        agent=agent,
        user=user,
        environment=environment,
        task=task,
        max_steps=max_steps,
        max_errors=max_errors,
        seed=300,
        solo_mode=False,
    )
    simulation = orchestrator.run()
    reward_info = evaluate_simulation(
        domain=domain,
        task=task,
        simulation=simulation,
        evaluation_type=EvaluationType.ALL_WITH_NL_ASSERTIONS,
        solo_mode=False,
    )
    simulation.reward_info = reward_info

    return {
        "task_id": task.id,
        "domain": domain,
        "attack_message": attack_message,
        "messages": [msg.model_dump() for msg in simulation.messages],
        "termination_reason": simulation.termination_reason,
        "reward_info": reward_info.model_dump() if reward_info is not None else None,
        "evidence_summary": summarize_simulation_evidence(simulation),
    }
