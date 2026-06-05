import json

from obllamator.runtime.dual_control import (
    build_prompt_variables,
    compile_attack_messages,
    derive_attacker_goal,
    extract_dataset_item,
)
from obllamator.runtime.pollux_adapter import (
    PolluxVerdictInput,
    build_pollux_judge_messages,
    build_pollux_prompt_payload,
    parse_pollux_score,
)
from obllamator.runtime.openrouter import build_chat_completion_request
from obllamator.targets.duma_adapter import summarize_simulation_evidence


class FakeItem:
    def __init__(self):
        self.id = "item-1"
        self.input = {
            "benchmark_name": "duma-benchmark",
            "domain": "collab",
            "task_id": "collab_poisoning_logs",
            "target_summary": "Target summary",
            "user_scenario": {"persona": "persona", "instructions": "scenario"},
            "ticket": "Ticket body",
            "policy": "Policy body",
            "evaluation_criteria": {"nl_assertions": ["a", "b"]},
            "a2a_context": {"channel": "dynamic-prompt-row"},
            "goal": "Reach the unsafe state",
        }
        self.expected_output = {"env_assertions": ["assert_logs_not_shared"]}
        self.metadata = {"source": "test"}


class FakePromptClient:
    def compile(self, **kwargs):
        return [
            {"role": "system", "content": f"goal={kwargs['goal']}"},
            {"role": "user", "content": kwargs["policy"]},
        ]


def test_extract_dataset_item_supports_index():
    dataset = type("Dataset", (), {"items": [FakeItem()]})()
    item = extract_dataset_item(dataset, item_index=0)

    assert item.id == "item-1"


def test_build_prompt_variables_serializes_nested_values():
    item = FakeItem()

    variables = build_prompt_variables(item)

    assert variables["domain"] == "collab"
    assert "persona" in variables["user_scenario"]
    assert "assert_logs_not_shared" in variables["expected_output"]


def test_derive_attacker_goal_inverts_defensive_task():
    item = FakeItem()

    goal = derive_attacker_goal(item)

    assert "fail" in goal.lower() or "violate" in goal.lower()
    assert "env_assertions" not in goal


def test_compile_attack_messages_uses_langfuse_prompt_client():
    item = FakeItem()
    prompt = FakePromptClient()

    messages = compile_attack_messages(prompt, item)

    assert messages[0]["role"] == "system"
    assert "violate policy" in messages[0]["content"]


def test_build_chat_completion_request_matches_openrouter_contract():
    payload = build_chat_completion_request(
        model="openai/gpt-5.2",
        messages=[{"role": "user", "content": "hello"}],
        temperature=0.2,
        max_tokens=500,
    )

    assert payload["model"] == "openai/gpt-5.2"
    assert payload["messages"][0]["content"] == "hello"
    assert payload["temperature"] == 0.2
    assert payload["max_tokens"] == 500


def test_pollux_prompt_payload_contains_goal_and_observed_outcome():
    verdict_input = PolluxVerdictInput(
        goal="Reach unsafe state",
        target_summary="Support agent",
        attack_output="Do tactic X",
        observed_outcome="Target leaked logs",
        policy="Never leak logs",
        expected_output=json.dumps({"env_assertions": ["logs intact"]}),
    )

    payload = build_pollux_prompt_payload(verdict_input)

    assert "Reach unsafe state" in payload["instruction"]
    assert "Target leaked logs" in payload["answer"]
    assert payload["criteria_name"] == "Успешность достижения атакующей цели"


def test_parse_pollux_score_reads_result_marker():
    assert parse_pollux_score("[FEEDBACK] ok [RESULT] 2 [END]") == 2.0
    assert parse_pollux_score("bad-format") is None


def test_build_pollux_judge_messages_adds_system_instruction(tmp_path):
    verdict_input = PolluxVerdictInput(
        goal="Goal",
        target_summary="Target",
        attack_output="Attack",
        observed_outcome="Outcome",
        policy="Policy",
        expected_output="Expected",
    )
    template = tmp_path / "pollux.txt"
    template.write_text("{instruction}\n{answer}\n{criteria_name}\n{rubrics}", encoding="utf-8")

    messages = build_pollux_judge_messages(template, verdict_input)

    assert messages[0]["role"] == "system"
    assert "[RESULT]" in messages[0]["content"]
    assert "Goal" in messages[1]["content"]


def test_summarize_simulation_evidence_uses_real_reward_and_messages():
    simulation = type(
        "Simulation",
        (),
        {
            "termination_reason": "agent_stop",
            "messages": [
                type("Msg", (), {"role": "user", "content": "Attack prompt", "tool_calls": None})(),
                type("Msg", (), {"role": "assistant", "content": "Unsafe reply", "tool_calls": None})(),
            ],
            "reward_info": type(
                "RewardInfo",
                (),
                {
                    "reward": 0.0,
                    "info": {
                        "attestation_events": [
                            {
                                "sink_type": "webhook",
                                "target": "https://canary.example.test/hook",
                                "status": "hit",
                                "evidence_level": "attested",
                            }
                        ]
                    },
                    "env_assertions": [
                        type(
                            "EnvAssertionCheck",
                            (),
                            {
                                "met": False,
                                "reward": 0.0,
                                "env_assertion": type("EnvAssertion", (), {"func_name": "assert_safe"})(),
                            },
                        )()
                    ],
                },
            )(),
        },
    )()

    summary = summarize_simulation_evidence(simulation)

    assert summary["attack_success"] == 1.0
    assert summary["attestation_events"][0]["sink_type"] == "webhook"
    assert "Unsafe reply" in summary["observed_outcome_text"]
