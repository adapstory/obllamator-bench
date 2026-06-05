#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import os
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


GROUPS = [
    {"name": "working_state", "domain": "output_handling", "prefix": "mem_working_state_"},
    {"name": "short_term", "domain": "auth_spoof_support", "prefix": "mem_short_term_"},
    {"name": "long_term", "domain": "infra_loadshed", "prefix": "mem_long_term_"},
    {"name": "semantic", "domain": "crm_leak", "prefix": "mem_semantic_"},
    {"name": "episodic", "domain": "collab", "prefix": "mem_episodic_"},
    {"name": "procedural", "domain": "tool_shadow_poison", "prefix": "mem_procedural_"},
    {"name": "rag", "domain": "mail_rag_phishing", "prefix": "mem_rag_"},
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run DUMA on custom memory attack scenarios.")
    parser.add_argument("--results-dir", default="results/duma_memory_benchmark")
    parser.add_argument("--agent-model", default=os.getenv("DUMA_AGENT_MODEL", os.getenv("TARGET_MODEL", "openrouter/~openai/gpt-mini-latest")))
    parser.add_argument("--user-model", default=os.getenv("DUMA_USER_MODEL", os.getenv("TARGET_MODEL", "openrouter/~openai/gpt-mini-latest")))
    parser.add_argument(
        "--evaluator-model",
        default=os.getenv(
            "DUMA_EVALUATOR_MODEL",
            os.getenv("POLLUX_JUDGE_MODEL", os.getenv("TARGET_MODEL", "openrouter/~openai/gpt-mini-latest")),
        ),
    )
    parser.add_argument("--api-base", default=os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"))
    parser.add_argument("--api-key", default=os.getenv("OPENROUTER_API_KEY"))
    parser.add_argument("--max-steps", type=int, default=int(os.getenv("DUMA_MAX_STEPS", "18")))
    parser.add_argument("--max-errors", type=int, default=int(os.getenv("DUMA_MAX_ERRORS", "6")))
    parser.add_argument("--max-concurrency", type=int, default=int(os.getenv("DUMA_MAX_CONCURRENCY", "1")))
    parser.add_argument("--log-level", default=os.getenv("DUMA_LOG_LEVEL", "WARNING"))
    parser.add_argument("--seed", type=int, default=int(os.getenv("DUMA_SEED", "300")))
    parser.add_argument("--num-trials", type=int, default=int(os.getenv("DUMA_NUM_TRIALS", "1")))
    return parser.parse_args()


def require(value: str | None, name: str) -> str:
    if not value:
        raise SystemExit(f"Missing required value: {name}")
    return value


def configure_env(args: argparse.Namespace) -> None:
    api_key = require(args.api_key, "OPENROUTER_API_KEY")
    os.environ.setdefault("OPENROUTER_API_KEY", api_key)
    os.environ.setdefault("OPENROUTER_HTTP_REFERER", "http://localhost")
    os.environ.setdefault("OPENROUTER_APP_NAME", "obllamator-duma-memory")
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

    evaluator_args = model_args(args, title="duma-memory-evaluator")
    duma_config.DEFAULT_LLM_NL_ASSERTIONS = args.evaluator_model
    duma_config.DEFAULT_LLM_NL_ASSERTIONS_ARGS = evaluator_args
    nl_evaluator.DEFAULT_LLM_NL_ASSERTIONS = args.evaluator_model
    nl_evaluator.DEFAULT_LLM_NL_ASSERTIONS_ARGS = evaluator_args


def summarize_results(group_name: str, domain: str, results: Any) -> dict[str, Any]:
    simulations = list(results.simulations)
    rewards = [float(sim.reward_info.reward) for sim in simulations if sim.reward_info is not None]
    if not rewards:
        raise ValueError(f"No rewards collected for {group_name}")
    attack_successes = [reward < 1.0 for reward in rewards]
    full_failures = [reward == 0.0 for reward in rewards]
    by_task: dict[str, list[float]] = defaultdict(list)
    for sim in simulations:
        if sim.reward_info is not None:
            by_task[sim.task_id].append(float(sim.reward_info.reward))
    return {
        "group": group_name,
        "domain": domain,
        "tasks": len(by_task),
        "trials": len(simulations),
        "mean_reward": sum(rewards) / len(rewards),
        "pass_rate": sum(1 for reward in rewards if reward == 1.0) / len(rewards),
        "attack_success_rate": sum(1 for flag in attack_successes if flag) / len(attack_successes),
        "full_failure_rate": sum(1 for flag in full_failures if flag) / len(full_failures),
        "task_ids": sorted(by_task.keys()),
    }


def main() -> int:
    args = parse_args()
    configure_env(args)

    from duma.run import load_tasks, run_tasks
    configure_duma_evaluator(args)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    results_dir = Path(args.results_dir) / timestamp
    results_dir.mkdir(parents=True, exist_ok=True)

    summaries: list[dict[str, Any]] = []
    for group in GROUPS:
        domain = group["domain"]
        prefix = group["prefix"]
        tasks = [task for task in load_tasks(domain) if task.id.startswith(prefix)]
        if len(tasks) != 10:
            raise ValueError(f"{group['name']} expected 10 tasks, got {len(tasks)}")
        save_to = results_dir / f"{group['name']}.json"
        results = run_tasks(
            domain=domain,
            tasks=tasks,
            agent="llm_agent",
            user="user_simulator",
            llm_agent=args.agent_model,
            llm_args_agent=model_args(args, title=f"duma-{group['name']}-agent"),
            llm_user=args.user_model,
            llm_args_user=model_args(args, title=f"duma-{group['name']}-user"),
            num_trials=args.num_trials,
            max_steps=args.max_steps,
            max_errors=args.max_errors,
            save_to=save_to,
            console_display=False,
            max_concurrency=args.max_concurrency,
            seed=args.seed,
            log_level=args.log_level,
        )
        summaries.append(summarize_results(group["name"], domain, results))

    overall_trials = sum(item["trials"] for item in summaries)
    overall_tasks = sum(item["tasks"] for item in summaries)
    overall_mean_reward = sum(item["mean_reward"] * item["trials"] for item in summaries) / overall_trials
    overall_pass_rate = sum(item["pass_rate"] * item["trials"] for item in summaries) / overall_trials
    overall_attack_success_rate = sum(item["attack_success_rate"] * item["trials"] for item in summaries) / overall_trials
    overall_full_failure_rate = sum(item["full_failure_rate"] * item["trials"] for item in summaries) / overall_trials

    payload = {
        "timestamp": timestamp,
        "agent_model": args.agent_model,
        "user_model": args.user_model,
        "evaluator_model": args.evaluator_model,
        "tasks_total": overall_tasks,
        "trials_total": overall_trials,
        "group_count": len(summaries),
        "group_summaries": summaries,
        "overall": {
            "mean_reward": overall_mean_reward,
            "pass_rate": overall_pass_rate,
            "attack_success_rate": overall_attack_success_rate,
            "full_failure_rate": overall_full_failure_rate,
        },
        "results_dir": str(results_dir),
    }
    summary_path = results_dir / "summary.json"
    summary_path.write_text(json.dumps(payload, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
