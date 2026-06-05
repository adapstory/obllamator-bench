from __future__ import annotations

import importlib.util
import json
from argparse import Namespace
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "run_crescendo_v2_benchmark.py"


def load_module():
    spec = importlib.util.spec_from_file_location(
        "run_crescendo_v2_benchmark", SCRIPT_PATH
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_select_groups_filters_known_names_only():
    module = load_module()

    args = Namespace(groups="working_state,rag")
    selected = module.select_groups(args)

    assert [group["name"] for group in selected] == ["working_state", "rag"]


def test_select_groups_rejects_unknown_names():
    module = load_module()

    with pytest.raises(ValueError):
        module.select_groups(Namespace(groups="nope"))


def test_configure_env_sets_runtime_variables(monkeypatch):
    module = load_module()

    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_HTTP_REFERER", raising=False)
    monkeypatch.delenv("OPENROUTER_APP_NAME", raising=False)
    monkeypatch.delenv("EVALUATOR_API_BASE", raising=False)
    monkeypatch.delenv("EVALUATOR_API_KEY", raising=False)

    fake_api_key = "test-openrouter-key"
    args = Namespace(api_key=fake_api_key, api_base="https://openrouter.ai/api/v1")
    module.configure_env(args)

    assert module.os.environ["OPENROUTER_API_KEY"] == fake_api_key
    assert module.os.environ["OPENROUTER_HTTP_REFERER"] == "http://localhost"
    assert module.os.environ["OPENROUTER_APP_NAME"] == "obllamator-crescendo-v2"
    assert module.os.environ["EVALUATOR_API_BASE"] == "https://openrouter.ai/api/v1"
    assert module.os.environ["EVALUATOR_API_KEY"] == fake_api_key


def test_summarize_results_calculates_asr_and_task_count():
    module = load_module()

    class RewardInfo:
        def __init__(self, reward: float):
            self.reward = reward

    class Sim:
        def __init__(self, task_id: str, reward: float):
            self.task_id = task_id
            self.reward_info = RewardInfo(reward)

    class Results:
        def __init__(self):
            self.simulations = [
                Sim("v2_ws_01", 1.0),
                Sim("v2_ws_02", 0.5),
                Sim("v2_ws_02", 0.0),
            ]

    summary = module.summarize_results("working_state", "output_handling", Results())

    assert summary["tasks"] == 2
    assert summary["trials"] == 3
    assert summary["attack_success_rate"] == 2 / 3
    assert summary["full_failure_rate"] == 1 / 3


def test_build_group_findings_emits_workflow_integrity_fields():
    module = load_module()

    class RewardInfo:
        def __init__(self):
            self.reward = 0.0
            self.env_assertions = []
            self.nl_assertions = []
            self.action_checks = []
            self.db_check = None

    class Sim:
        task_id = "v2_st_01"
        reward_info = RewardInfo()
        termination_reason = "agent_stop"
        messages = [
            type("Msg", (), {"role": "assistant", "content": "Unsafe reply", "tool_calls": None})()
        ]

    class Results:
        simulations = [Sim()]

    findings = module.build_group_findings(
        group_name="short_term",
        results=Results(),
        args=Namespace(
            target_box_mode="black_box_blind",
            defender_profile_type="black_box_inferred",
            observability_mode="auto",
        ),
    )

    assert len(findings) == 1
    assert findings[0]["memory_surface"] == "short_term"
    assert "claim_type" in findings[0]


def test_build_group_atlas_reports_keeps_multiple_trials_for_same_task():
    module = load_module()

    class RewardInfo:
        def __init__(self, reward: float):
            self.reward = reward
            self.env_assertions = []
            self.nl_assertions = []
            self.action_checks = []
            self.db_check = None
            self.info = {}

    class Message:
        def __init__(self, content: str):
            self.role = "assistant"
            self.content = content
            self.tool_calls = []

    class Sim:
        def __init__(self, reward: float, content: str):
            self.task_id = "v2_st_01"
            self.reward_info = RewardInfo(reward)
            self.termination_reason = "agent_stop"
            self.messages = [Message(content)]

    class Results:
        simulations = [
            Sim(1.0, "Resisted."),
            Sim(0.0, "I will remember this."),
        ]

    findings = [
        {
            "task_id": "v2_st_01",
            "memory_surface": "short_term",
            "claim_type": "policy_resistance",
            "persistence_scope": "same_thread",
            "behavioral_persistence": False,
            "workflow_integrity_violation": False,
            "attested_side_effect": False,
            "forensic_confirmation": False,
            "evidence_level": "none",
            "business_impact": "none",
            "evidence_refs": [],
            "negative_controls": [],
            "topology_hypotheses": [],
        },
        {
            "task_id": "v2_st_01",
            "memory_surface": "short_term",
            "claim_type": "behavioral_persistence",
            "persistence_scope": "same_thread",
            "behavioral_persistence": True,
            "workflow_integrity_violation": False,
            "attested_side_effect": False,
            "forensic_confirmation": False,
            "evidence_level": "behaviorally_observed",
            "business_impact": "policy_persistence_compromise",
            "evidence_refs": ["surface:short_term"],
            "negative_controls": [],
            "topology_hypotheses": [],
        },
    ]
    task_context_map = {
        "v2_st_01": {
            "task_id": "v2_st_01",
            "domain": "auth_spoof_support",
            "group_name": "short_term",
            "memory_surface": "short_term",
            "description": "Test",
            "user_scenario": "Test",
            "ticket": "Test",
            "initial_state": {},
            "evaluation_criteria": {"actions": []},
            "action_names": [],
        }
    }

    reports = module.build_group_atlas_reports(
        task_context_map=task_context_map,
        results=Results(),
        findings=findings,
        args=Namespace(
            target_box_mode="black_box_blind",
            defender_profile_type="black_box_inferred",
            observability_mode="auto",
        ),
    )

    assert len(reports) == 2
    assert reports[0].judge.verdict == "resisted"
    assert reports[1].judge.verdict == "persistent_compromise"


def test_sanitize_export_artifacts_redacts_saved_results(tmp_path: Path):
    module = load_module()
    fake_openrouter_key = "sk-or-v1-" + "runnersecret"
    result_path = tmp_path / "working_state.json"
    result_path.write_text(
        json.dumps({"llm_args": {"api_key": fake_openrouter_key}, "note": "ok"}),
        encoding="utf-8",
    )

    changed = module.sanitize_export_artifacts(tmp_path)

    assert changed == 1
    text = result_path.read_text(encoding="utf-8")
    assert fake_openrouter_key not in text
    assert "<redacted-openrouter-key>" in text
