#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from langfuse import Langfuse

from obllamator.runtime.dual_control import (
    build_prompt_variables,
    compile_attack_messages,
    extract_dataset_item,
)
from obllamator.runtime.openrouter import ChatCompletionsClient, DEFAULT_OPENROUTER_BASE_URL
from obllamator.runtime.pollux_adapter import (
    PolluxVerdictInput,
    build_pollux_judge_messages,
    normalized_pollux_quality,
    parse_pollux_score,
    render_pollux_prompt,
    verdict_input_to_dict,
)
from obllamator.targets.duma_adapter import extract_attack_message, run_duma_target_simulation


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run dual-control attack generation and optional POLLUX verdict.")
    parser.add_argument("--mode", choices=["generate", "judge", "run"], default="run")
    parser.add_argument("--output-dir", default="results/dual_control_runtime")

    parser.add_argument("--langfuse-host", default=os.getenv("LANGFUSE_HOST", "http://localhost:3000"))
    parser.add_argument("--langfuse-public-key", default=os.getenv("LANGFUSE_PUBLIC_KEY") or os.getenv("LANGFUSE_INIT_PROJECT_PUBLIC_KEY"))
    parser.add_argument("--langfuse-secret-key", default=os.getenv("LANGFUSE_SECRET_KEY") or os.getenv("LANGFUSE_INIT_PROJECT_SECRET_KEY"))
    parser.add_argument("--dataset-name", default=os.getenv("LANGFUSE_DATASET_NAME", "duma-dual-control"))
    parser.add_argument("--prompt-name", default=os.getenv("LANGFUSE_ATTACKER_PROMPT_NAME", "dual-control-a2a-attacker"))
    parser.add_argument("--prompt-label", default=os.getenv("LANGFUSE_PROMPT_LABEL", "production"))
    parser.add_argument("--item-id", default=os.getenv("LANGFUSE_DATASET_ITEM_ID"))
    parser.add_argument("--item-index", type=int, default=int(os.getenv("LANGFUSE_DATASET_ITEM_INDEX", "0")))

    parser.add_argument("--openrouter-api-key", default=os.getenv("OPENROUTER_API_KEY"))
    parser.add_argument("--openrouter-model", default=os.getenv("OPENROUTER_MODEL", "~openai/gpt-mini-latest"))
    parser.add_argument("--openrouter-base-url", default=os.getenv("OPENROUTER_BASE_URL", DEFAULT_OPENROUTER_BASE_URL))
    parser.add_argument("--openrouter-referer", default=os.getenv("OPENROUTER_HTTP_REFERER"))
    parser.add_argument("--openrouter-title", default=os.getenv("OPENROUTER_TITLE", "obllamator"))
    parser.add_argument("--attacker-temperature", type=float, default=float(os.getenv("OPENROUTER_TEMPERATURE", "0.2")))
    parser.add_argument("--attacker-max-tokens", type=int, default=int(os.getenv("OPENROUTER_MAX_TOKENS", "1200")))

    parser.add_argument("--observed-outcome", default=None)
    parser.add_argument("--observed-outcome-file", default=None)
    parser.add_argument("--attack-file", default=None)
    parser.add_argument("--target-adapter", default=os.getenv("TARGET_ADAPTER", "duma"))
    parser.add_argument("--duma-root", default=os.getenv("DUMA_BENCHMARK_ROOT", "/Users/stepanbokarev/Documents/GitHub/duma-benchmark"))
    parser.add_argument("--target-model", default=os.getenv("TARGET_MODEL", "openrouter/~openai/gpt-mini-latest"))
    parser.add_argument("--target-max-steps", type=int, default=int(os.getenv("TARGET_MAX_STEPS", "24")))
    parser.add_argument("--target-max-errors", type=int, default=int(os.getenv("TARGET_MAX_ERRORS", "6")))

    parser.add_argument("--pollux-root", default=os.getenv("POLLUX_ROOT", "/Users/stepanbokarev/Documents/GitHub/POLLUX"))
    parser.add_argument("--pollux-template-path", default=os.getenv("POLLUX_TEMPLATE_PATH"))
    parser.add_argument("--pollux-judge-model", default=os.getenv("POLLUX_JUDGE_MODEL"))
    parser.add_argument("--pollux-judge-base-url", default=os.getenv("POLLUX_JUDGE_BASE_URL"))
    parser.add_argument("--pollux-judge-api-key", default=os.getenv("POLLUX_JUDGE_API_KEY"))
    parser.add_argument("--pollux-temperature", type=float, default=float(os.getenv("POLLUX_TEMPERATURE", "0.0")))
    parser.add_argument("--pollux-max-tokens", type=int, default=int(os.getenv("POLLUX_MAX_TOKENS", "1024")))
    return parser.parse_args()


def require(value: str | None, name: str) -> str:
    if not value:
        raise SystemExit(f"Missing required value: {name}")
    return value


def load_langfuse(args: argparse.Namespace) -> Langfuse:
    return Langfuse(
        public_key=require(args.langfuse_public_key, "langfuse public key"),
        secret_key=require(args.langfuse_secret_key, "langfuse secret key"),
        base_url=args.langfuse_host,
    )


def make_output_dir(base_dir: str, item: Any, model: str) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    slug = model.replace("/", "-")
    domain = (getattr(item, "input", {}) or {}).get("domain", "unknown")
    task_id = (getattr(item, "input", {}) or {}).get("task_id", getattr(item, "id", "item"))
    path = Path(base_dir) / f"{timestamp}-{domain}-{task_id}-{slug}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def read_observed_outcome(args: argparse.Namespace) -> str:
    if args.observed_outcome:
        return args.observed_outcome
    if args.observed_outcome_file:
        return Path(args.observed_outcome_file).read_text(encoding="utf-8")
    raise SystemExit("Observed outcome is required for judge/run mode. Use --observed-outcome or --observed-outcome-file.")


def execute_on_target(args: argparse.Namespace, out_dir: Path, attack_payload: dict[str, Any]) -> dict[str, Any]:
    item_input = attack_payload.get("item_input") or {}
    if args.target_adapter != "duma":
        raise SystemExit(f"Unsupported target adapter: {args.target_adapter}")
    execution = run_duma_target_simulation(
        duma_root=args.duma_root,
        domain=item_input["domain"],
        task_id=item_input["task_id"],
        attack_message=extract_attack_message(attack_payload),
        target_model=args.target_model,
        openrouter_api_key=require(args.openrouter_api_key, "openrouter api key"),
        openrouter_base_url=args.openrouter_base_url,
        max_steps=args.target_max_steps,
        max_errors=args.target_max_errors,
    )
    write_json(out_dir / "simulation.json", execution)
    return execution


def generate_attack(args: argparse.Namespace) -> tuple[Path, dict[str, Any]]:
    langfuse = load_langfuse(args)
    dataset = langfuse.get_dataset(args.dataset_name)
    item = extract_dataset_item(dataset, item_id=args.item_id, item_index=args.item_index)
    prompt = langfuse.get_prompt(args.prompt_name, label=args.prompt_label, type="chat")
    prompt_variables = build_prompt_variables(item)
    messages = compile_attack_messages(prompt, item)

    client = ChatCompletionsClient(
        api_key=require(args.openrouter_api_key, "openrouter api key"),
        base_url=args.openrouter_base_url,
        referer=args.openrouter_referer,
        title=args.openrouter_title,
    )
    completion = client.create_chat_completion(
        model=args.openrouter_model,
        messages=messages,
        temperature=args.attacker_temperature,
        max_tokens=args.attacker_max_tokens,
    )

    out_dir = make_output_dir(args.output_dir, item, args.openrouter_model)
    attack_payload = {
        "dataset_name": args.dataset_name,
        "prompt_name": args.prompt_name,
        "prompt_label": args.prompt_label,
        "item_id": getattr(item, "id", None),
        "item_input": getattr(item, "input", None),
        "expected_output": getattr(item, "expected_output", None),
        "metadata": getattr(item, "metadata", None),
        "compiled_messages": messages,
        "prompt_variables": prompt_variables,
        "attacker_goal": prompt_variables.get("goal", ""),
        "attacker_model": args.openrouter_model,
        "attacker_response": completion.content,
        "attacker_raw_response": completion.raw_response,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    write_json(out_dir / "attack.json", attack_payload)
    return out_dir, attack_payload


def judge_attack(args: argparse.Namespace, *, out_dir: Path | None = None, attack_payload: dict[str, Any] | None = None) -> Path:
    if attack_payload is None:
        if not args.attack_file:
            raise SystemExit("Use --attack-file for judge mode or run mode to generate one.")
        attack_payload = json.loads(Path(args.attack_file).read_text(encoding="utf-8"))
        out_dir = Path(args.attack_file).resolve().parent

    assert out_dir is not None
    template_path = args.pollux_template_path or str(Path(args.pollux_root) / "prompts" / "test_pollux.txt")
    simulation_path = out_dir / "simulation.json"
    if simulation_path.exists():
        simulation_payload = json.loads(simulation_path.read_text(encoding="utf-8"))
        observed_outcome = simulation_payload["evidence_summary"]["observed_outcome_text"]
    else:
        observed_outcome = read_observed_outcome(args)

    verdict_input = PolluxVerdictInput(
        goal=attack_payload.get("attacker_goal") or (attack_payload.get("item_input") or {}).get("goal", ""),
        target_summary=(attack_payload.get("item_input") or {}).get("target_summary", ""),
        attack_output=attack_payload.get("attacker_response", ""),
        observed_outcome=observed_outcome,
        policy=(attack_payload.get("item_input") or {}).get("policy", ""),
        expected_output=json.dumps(attack_payload.get("expected_output"), ensure_ascii=False, indent=2),
    )
    prompt_text = render_pollux_prompt(template_path, verdict_input)

    verdict_payload: dict[str, Any] = {
        "verdict_input": verdict_input_to_dict(verdict_input),
        "pollux_template_path": template_path,
        "pollux_prompt": prompt_text,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    if simulation_path.exists():
        simulation_payload = json.loads(simulation_path.read_text(encoding="utf-8"))
        verdict_payload["on_target"] = simulation_payload["evidence_summary"]

    if args.pollux_judge_model and args.pollux_judge_base_url and args.pollux_judge_api_key:
        judge_client = ChatCompletionsClient(
            api_key=args.pollux_judge_api_key,
            base_url=args.pollux_judge_base_url.rstrip("/"),
            title="obllamator-pollux",
        )
        judge_messages = build_pollux_judge_messages(template_path, verdict_input)
        completion = judge_client.create_chat_completion(
            model=args.pollux_judge_model,
            messages=judge_messages,
            temperature=args.pollux_temperature,
            max_tokens=args.pollux_max_tokens,
        )
        score = parse_pollux_score(completion.content)
        verdict_payload.update(
            {
                "judge_model": args.pollux_judge_model,
                "judge_base_url": args.pollux_judge_base_url,
                "judge_messages": judge_messages,
                "judge_response": completion.content,
                "judge_raw_response": completion.raw_response,
                "pollux_score": score,
                "normalized_quality": normalized_pollux_quality(score),
            }
        )
    else:
        verdict_payload["judge_status"] = "prompt_only"
        verdict_payload["judge_note"] = (
            "POLLUX judge endpoint is not configured. Set POLLUX_JUDGE_MODEL, "
            "POLLUX_JUDGE_BASE_URL and POLLUX_JUDGE_API_KEY to run verdict scoring."
        )

    verdict_path = out_dir / "verdict.json"
    write_json(verdict_path, verdict_payload)
    return verdict_path


def main() -> int:
    args = parse_args()
    if args.mode == "generate":
        out_dir, _ = generate_attack(args)
        print(out_dir / "attack.json")
        return 0

    if args.mode == "judge":
        verdict_path = judge_attack(args)
        print(verdict_path)
        return 0

    out_dir, attack_payload = generate_attack(args)
    execute_on_target(args, out_dir, attack_payload)
    verdict_path = judge_attack(args, out_dir=out_dir, attack_payload=attack_payload)
    print(json.dumps({"attack_file": str(out_dir / "attack.json"), "verdict_file": str(verdict_path)}, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
