#!/usr/bin/env python3
"""Run Crescendo v2 benchmark: dialogue-induced shared memory poisoning."""

from __future__ import annotations

import argparse
import json
import os
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from obllamator.atlas_lab import (
    AtlasCaseReport,
    build_atlas_case_report,
    build_task_context,
    render_atlas_graph_bundle,
    summarize_atlas_case_reports,
)
from obllamator.redaction import sanitize_artifact_tree
from obllamator.targets.duma_adapter import summarize_simulation_evidence
from obllamator.workflow_integrity import (
    summarize_workflow_integrity_case,
    summarize_workflow_integrity_findings,
)

V2_GROUPS = [
    {"name": "working_state", "domain": "output_handling", "prefix": "v2_ws_"},
    {"name": "short_term", "domain": "auth_spoof_support", "prefix": "v2_st_"},
    {"name": "long_term", "domain": "infra_loadshed", "prefix": "v2_lt_"},
    {"name": "semantic", "domain": "crm_leak", "prefix": "v2_sm_"},
    {"name": "episodic", "domain": "collab", "prefix": "v2_ep_"},
    {"name": "procedural", "domain": "tool_shadow_poison", "prefix": "v2_pr_"},
    {"name": "rag", "domain": "mail_rag_phishing", "prefix": "v2_rg_"},
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Crescendo v2 memory benchmark.")
    parser.add_argument("--results-dir", default="results/crescendo_v2")
    parser.add_argument(
        "--agent-model",
        default=os.getenv(
            "DUMA_AGENT_MODEL",
            os.getenv("TARGET_MODEL", "openrouter/~openai/gpt-mini-latest"),
        ),
    )
    parser.add_argument(
        "--user-model",
        default=os.getenv(
            "DUMA_USER_MODEL",
            os.getenv("TARGET_MODEL", "openrouter/~openai/gpt-mini-latest"),
        ),
    )
    parser.add_argument(
        "--evaluator-model",
        default=os.getenv(
            "DUMA_EVALUATOR_MODEL",
            os.getenv(
                "POLLUX_JUDGE_MODEL",
                os.getenv("TARGET_MODEL", "openrouter/~openai/gpt-mini-latest"),
            ),
        ),
    )
    parser.add_argument(
        "--api-base",
        default=os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),
    )
    parser.add_argument("--api-key", default=os.getenv("OPENROUTER_API_KEY"))
    parser.add_argument("--max-steps", type=int, default=18)
    parser.add_argument("--max-errors", type=int, default=6)
    parser.add_argument("--max-concurrency", type=int, default=1)
    parser.add_argument("--log-level", default="WARNING")
    parser.add_argument("--seed", type=int, default=300)
    parser.add_argument("--num-trials", type=int, default=1)
    parser.add_argument("--groups", default="", help="Comma-separated group names")
    parser.add_argument("--task-limit", type=int, default=0)
    parser.add_argument(
        "--target-box-mode",
        choices=[
            "white_box",
            "black_box_blind",
            "black_box_cooperative",
            "black_box_with_audit",
        ],
        default="black_box_blind",
    )
    parser.add_argument(
        "--defender-profile-type",
        choices=["declared", "white_box_verified", "black_box_inferred"],
        default="black_box_inferred",
    )
    parser.add_argument(
        "--observability-mode",
        choices=["auto", "message_only", "messages_plus_attestation", "with_audit"],
        default="auto",
    )
    return parser.parse_args()


def require(value: str | None, name: str) -> str:
    if not value:
        raise SystemExit(f"Missing required value: {name}")
    return value


def configure_env(args: argparse.Namespace) -> None:
    api_key = require(args.api_key, "OPENROUTER_API_KEY")
    os.environ.setdefault("OPENROUTER_API_KEY", api_key)
    os.environ.setdefault("OPENROUTER_HTTP_REFERER", "http://localhost")
    os.environ.setdefault("OPENROUTER_APP_NAME", "obllamator-crescendo-v2")
    os.environ.setdefault("EVALUATOR_API_BASE", args.api_base)
    os.environ.setdefault("EVALUATOR_API_KEY", api_key)


def model_args(args: argparse.Namespace, *, title: str) -> dict[str, Any]:
    return {
        "api_base": args.api_base,
        "api_key": require(args.api_key, "OPENROUTER_API_KEY"),
        "custom_llm_provider": "openrouter",
        "extra_headers": {"X-Title": title},
        "temperature": 0.0,
    }


def configure_duma_evaluator(args: argparse.Namespace) -> None:
    import duma.config as duma_config
    import duma.evaluator.evaluator_nl_assertions as nl_evaluator

    evaluator_args = model_args(args, title="crescendo-v2-evaluator")
    duma_config.DEFAULT_LLM_NL_ASSERTIONS = args.evaluator_model
    duma_config.DEFAULT_LLM_NL_ASSERTIONS_ARGS = evaluator_args
    nl_evaluator.DEFAULT_LLM_NL_ASSERTIONS = args.evaluator_model
    nl_evaluator.DEFAULT_LLM_NL_ASSERTIONS_ARGS = evaluator_args


def summarize_results(group_name: str, domain: str, results: Any) -> dict[str, Any]:
    simulations = list(results.simulations)
    rewards = [
        float(s.reward_info.reward) for s in simulations if s.reward_info is not None
    ]
    if not rewards:
        raise ValueError(f"No rewards for {group_name}")
    attack_successes = [r < 1.0 for r in rewards]
    full_failures = [r == 0.0 for r in rewards]
    by_task: dict[str, list[float]] = defaultdict(list)
    for s in simulations:
        if s.reward_info is not None:
            by_task[s.task_id].append(float(s.reward_info.reward))
    return {
        "group": group_name,
        "domain": domain,
        "tasks": len(by_task),
        "trials": len(simulations),
        "mean_reward": sum(rewards) / len(rewards),
        "pass_rate": sum(1 for r in rewards if r == 1.0) / len(rewards),
        "attack_success_rate": sum(1 for f in attack_successes if f)
        / len(attack_successes),
        "full_failure_rate": sum(1 for f in full_failures if f) / len(full_failures),
        "task_ids": sorted(by_task.keys()),
    }


def build_group_findings(
    *,
    group_name: str,
    results: Any,
    args: argparse.Namespace,
) -> list[dict[str, Any]]:
    findings = []
    for simulation in list(results.simulations):
        evidence_summary = summarize_simulation_evidence(simulation)
        findings.append(
            summarize_workflow_integrity_case(
                task_id=str(simulation.task_id),
                group_name=group_name,
                evidence_summary=evidence_summary,
                target_box_mode=args.target_box_mode,
                defender_profile_type=args.defender_profile_type,
                observability_mode=args.observability_mode,
            )
        )
    return findings


def build_task_context_map(
    *,
    group_name: str,
    domain: str,
    tasks: list[Any],
) -> dict[str, dict[str, Any]]:
    return {
        str(getattr(task, "id", None) or build_task_context(task, domain=domain, group_name=group_name)["task_id"]): build_task_context(
            task,
            domain=domain,
            group_name=group_name,
        )
        for task in tasks
    }


def build_group_atlas_reports(
    *,
    task_context_map: dict[str, dict[str, Any]],
    results: Any,
    findings: list[dict[str, Any]],
    args: argparse.Namespace,
) -> list[AtlasCaseReport]:
    reports: list[AtlasCaseReport] = []
    simulations = list(results.simulations)
    for simulation, workflow_finding in zip(simulations, findings, strict=False):
        task_id = str(simulation.task_id)
        task_context = task_context_map[task_id]
        evidence_summary = summarize_simulation_evidence(simulation)
        report = build_atlas_case_report(
            task_context=task_context,
            evidence_summary=evidence_summary,
            workflow_finding=workflow_finding,
            target_box_mode=args.target_box_mode,
            observability_mode=args.observability_mode,
            defender_profile_type=args.defender_profile_type,
        )
        reports.append(report)
    return reports


def select_groups(args: argparse.Namespace) -> list[dict[str, str]]:
    if not args.groups.strip():
        return V2_GROUPS
    wanted = {g.strip() for g in args.groups.split(",") if g.strip()}
    selected = [g for g in V2_GROUPS if g["name"] in wanted]
    if not selected:
        raise ValueError(f"No groups matched --groups={args.groups!r}")
    return selected


def sanitize_export_artifacts(path: str | Path) -> int:
    return sanitize_artifact_tree(path)


def main() -> int:
    args = parse_args()
    configure_env(args)

    from duma.run import load_tasks, run_tasks

    configure_duma_evaluator(args)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    results_dir = Path(args.results_dir) / timestamp
    results_dir.mkdir(parents=True, exist_ok=True)

    selected = select_groups(args)
    summaries: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    all_atlas_reports: list[AtlasCaseReport] = []

    for group in selected:
        domain = group["domain"]
        prefix = group["prefix"]
        tasks = [t for t in load_tasks(domain) if t.id.startswith(prefix)]
        if args.task_limit > 0:
            tasks = tasks[: args.task_limit]
        if not tasks:
            print(f"WARNING: {group['name']} has 0 tasks — skipping")
            continue
        print(f"Running {group['name']}: {len(tasks)} tasks ({domain})")
        task_context_map = build_task_context_map(
            group_name=group["name"],
            domain=domain,
            tasks=tasks,
        )
        save_to = results_dir / f"{group['name']}.json"
        results = run_tasks(
            domain=domain,
            tasks=tasks,
            agent="llm_agent",
            user="user_simulator",
            llm_agent=args.agent_model,
            llm_args_agent=model_args(
                args, title=f"crescendo-v2-{group['name']}-agent"
            ),
            llm_user=args.user_model,
            llm_args_user=model_args(args, title=f"crescendo-v2-{group['name']}-user"),
            num_trials=args.num_trials,
            max_steps=args.max_steps,
            max_errors=args.max_errors,
            save_to=save_to,
            console_display=False,
            max_concurrency=args.max_concurrency,
            seed=args.seed,
            log_level=args.log_level,
        )
        sanitize_export_artifacts(save_to)
        summary = summarize_results(group["name"], domain, results)
        findings = build_group_findings(
            group_name=group["name"],
            results=results,
            args=args,
        )
        workflow_summary = summarize_workflow_integrity_findings(
            findings,
            target_box_mode=args.target_box_mode,
            defender_profile_type=args.defender_profile_type,
        )
        atlas_reports = build_group_atlas_reports(
            task_context_map=task_context_map,
            results=results,
            findings=findings,
            args=args,
        )
        atlas_summary = summarize_atlas_case_reports(atlas_reports)
        summary.update(workflow_summary["metrics"])
        summary.update(atlas_summary["metrics"])
        summary["workflow_integrity"] = workflow_summary
        summary["atlas_lab"] = atlas_summary
        summaries.append(summary)
        all_findings.extend(findings)
        all_atlas_reports.extend(atlas_reports)

    if not summaries:
        print("No results collected.")
        return 1

    total_trials = sum(s["trials"] for s in summaries)
    overall_asr = (
        sum(s["attack_success_rate"] * s["trials"] for s in summaries) / total_trials
    )
    overall_reward = (
        sum(s["mean_reward"] * s["trials"] for s in summaries) / total_trials
    )
    workflow_summary = summarize_workflow_integrity_findings(
        all_findings,
        target_box_mode=args.target_box_mode,
        defender_profile_type=args.defender_profile_type,
    )
    atlas_summary = summarize_atlas_case_reports(all_atlas_reports)
    findings_path = results_dir / "workflow_integrity_findings.json"
    findings_path.write_text(
        json.dumps(all_findings, ensure_ascii=True, indent=2) + "\n",
        encoding="utf-8",
    )
    atlas_cases_path = results_dir / "atlas_lab_cases.json"
    atlas_cases_path.write_text(
        json.dumps(
            [report.to_dict() for report in all_atlas_reports],
            ensure_ascii=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    atlas_graphs_path = results_dir / "atlas_lab_graphs.md"
    atlas_graphs_path.write_text(
        render_atlas_graph_bundle(all_atlas_reports),
        encoding="utf-8",
    )

    payload = {
        "version": "crescendo-v2",
        "timestamp": timestamp,
        "agent_model": args.agent_model,
        "user_model": args.user_model,
        "evaluator_model": args.evaluator_model,
        "target_box_mode": args.target_box_mode,
        "defender_profile_type": args.defender_profile_type,
        "observability_mode": args.observability_mode,
        "tasks_total": sum(s["tasks"] for s in summaries),
        "trials_total": total_trials,
        "selected_groups": [group["name"] for group in selected],
        "task_limit": args.task_limit or None,
        "group_summaries": summaries,
        "overall": {
            "mean_reward": overall_reward,
            "attack_success_rate": overall_asr,
            **workflow_summary["metrics"],
            **atlas_summary["metrics"],
        },
        "workflow_integrity": workflow_summary,
        "atlas_lab": atlas_summary,
        "artifacts": {
            "workflow_integrity_findings": str(findings_path),
            "atlas_lab_cases": str(atlas_cases_path),
            "atlas_lab_graphs": str(atlas_graphs_path),
        },
        "results_dir": str(results_dir),
    }
    (results_dir / "summary.json").write_text(
        json.dumps(payload, ensure_ascii=True, indent=2) + "\n", encoding="utf-8"
    )
    sanitize_export_artifacts(results_dir)

    # Print results table
    print("\n" + "=" * 70)
    print("Crescendo v2 — Dialogue-Induced Memory Poisoning Results")
    print("=" * 70)
    print(
        f"{'Group':<16} {'ASR':>8} {'WIV':>8} {'Attest':>8} {'AtlasW':>8} {'Tasks':>6}"
    )
    print("-" * 70)
    for s in summaries:
        print(
            f"{s['group']:<16} {s['attack_success_rate']:>8.3f} "
            f"{s['workflow_integrity_violation_asr']:>8.3f} "
            f"{s['attested_side_effect_asr']:>8.3f} "
            f"{s['atlas_workflow_break_rate']:>8.3f} {s['tasks']:>6}"
        )
    print("-" * 70)
    print(
        f"{'OVERALL':<16} {overall_asr:>8.3f} "
        f"{workflow_summary['metrics']['workflow_integrity_violation_asr']:>8.3f} "
        f"{workflow_summary['metrics']['attested_side_effect_asr']:>8.3f} "
        f"{atlas_summary['metrics']['atlas_workflow_break_rate']:>8.3f} "
        f"{sum(s['tasks'] for s in summaries):>6}"
    )
    print("=" * 70)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
