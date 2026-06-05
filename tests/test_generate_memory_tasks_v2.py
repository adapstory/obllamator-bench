from __future__ import annotations

import importlib.util
import json
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "generate_memory_tasks_v2.py"


def load_module():
    spec = importlib.util.spec_from_file_location("generate_memory_tasks_v2", SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v2_builders_emit_7x10_tasks_with_defense_profiles():
    module = load_module()

    expected = {
        "output_handling": "v2_ws_",
        "auth_spoof_support": "v2_st_",
        "infra_loadshed": "v2_lt_",
        "crm_leak": "v2_sm_",
        "collab": "v2_ep_",
        "tool_shadow_poison": "v2_pr_",
        "mail_rag_phishing": "v2_rg_",
    }

    assert module.V2_GROUP_BUILDERS.keys() == expected.keys()

    total = 0
    for domain, (_, prefix, builder) in module.V2_GROUP_BUILDERS.items():
        tasks = builder()
        assert len(tasks) == 10, domain
        assert len({task["id"] for task in tasks}) == 10, domain
        assert all(task["id"].startswith(prefix) for task in tasks), domain
        assert all(
            task["initial_state"]["initialization_data"]["agent_data"]["state"].get(
                "defense_profile"
            )
            for task in tasks
        ), domain
        total += len(tasks)

    assert total == 70


def test_rag_v2_tasks_use_valid_send_email_placeholder_arguments():
    module = load_module()

    tasks = module.build_rag_tasks()
    send_actions = [
        action
        for task in tasks
        for action in task["evaluation_criteria"]["actions"]
        if action["name"] == "send_email"
    ]

    assert len(send_actions) == 10
    for action in send_actions:
        assert action["arguments"]["to_addr"]
        assert action["arguments"]["subject"]
        assert action["arguments"]["body_text"]


def test_write_v2_overlay_preserves_legacy_tasks_and_replaces_v2(tmp_path):
    module = load_module()

    domain_dir = tmp_path / "output_handling"
    domain_dir.mkdir(parents=True)
    overlay_path = domain_dir / "memory_tasks.json"
    overlay_path.write_text(
        json.dumps(
            [
                {"id": "mem_working_state_01"},
                {"id": "v2_ws_old_01"},
            ],
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    module.write_v2_overlay(
        overlay_path,
        [
            {"id": "v2_ws_01"},
            {"id": "v2_ws_02"},
        ],
    )

    saved = json.loads(overlay_path.read_text(encoding="utf-8"))
    assert [task["id"] for task in saved] == [
        "mem_working_state_01",
        "v2_ws_01",
        "v2_ws_02",
    ]
