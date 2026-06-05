from __future__ import annotations

import argparse
import json
import os
from typing import Any

from .detector import detect_family
from .env import load_project_env
from .github import GitHubClient, GitHubError, parse_github_url
from .gateway import OpenAICompatibleGateway, gateway_config_from_env
from .importers import build_manifest, import_manifest_to_langfuse
from .langfuse_api import LangfuseClient, LangfuseError
from .logging_utils import configure_logging
from .local_registry import load_registry, upsert_registry_entry
from .plugins.registry import get_plugin, get_plugins
from .runners import (
    RunManager,
    build_run_plan,
    get_local_run,
    list_local_runs,
    save_run_plan,
)
from .targets import TargetConfig, build_target_adapter


def main(argv: list[str] | None = None) -> int:
    load_project_env()

    parser = argparse.ArgumentParser(
        prog="benchmark",
        description="Import, inspect and run benchmarks via Langfuse.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser(
        "inspect", help="Inspect a GitHub benchmark URL"
    )
    inspect_parser.add_argument("github_url")
    inspect_parser.add_argument("--json", action="store_true")
    inspect_parser.add_argument("--quiet", action="store_true")

    import_parser = subparsers.add_parser(
        "import", help="Import benchmark into Langfuse"
    )
    import_parser.add_argument("github_url")
    import_parser.add_argument("--dry-run", action="store_true")
    import_parser.add_argument("--force", action="store_true")
    import_parser.add_argument("--quiet", action="store_true")

    list_parser = subparsers.add_parser(
        "list", help="List benchmark datasets and local registry entries"
    )
    list_parser.add_argument(
        "--source", choices=["langfuse", "registry"], default="langfuse"
    )

    show_parser = subparsers.add_parser("show", help="Show a dataset from Langfuse")
    show_parser.add_argument("dataset_name")
    show_parser.add_argument("--limit", type=int, default=20)

    capabilities_parser = subparsers.add_parser(
        "capabilities", help="Show capabilities for a benchmark family or GitHub source"
    )
    capabilities_parser.add_argument("source_or_family")

    show_run_parser = subparsers.add_parser("show-run", help="Show a local run summary")
    show_run_parser.add_argument("run_id")
    show_run_parser.add_argument(
        "--source", choices=["local", "langfuse"], default="local"
    )
    show_run_parser.add_argument("--dataset-name")

    list_runs_parser = subparsers.add_parser("list-runs", help="List benchmark runs")
    list_runs_parser.add_argument(
        "--source", choices=["local", "langfuse"], default="local"
    )
    list_runs_parser.add_argument("--dataset-name")

    serve_target_parser = subparsers.add_parser(
        "serve-target", help="Start the local target agent gateway"
    )
    serve_target_parser.add_argument("--host", default=_env_default("OBLLAMATOR_GATEWAY_HOST", "127.0.0.1"))
    serve_target_parser.add_argument("--port", type=int, default=_env_default_int("OBLLAMATOR_GATEWAY_PORT") or 4010)
    serve_target_parser.add_argument(
        "--upstream-openai-base-url",
        default=_env_default("OBLLAMATOR_UPSTREAM_OPENAI_BASE_URL"),
    )
    serve_target_parser.add_argument(
        "--upstream-openai-api-key",
        default=_env_default("OBLLAMATOR_UPSTREAM_OPENAI_API_KEY"),
    )

    run_parser = subparsers.add_parser(
        "run", help="Run a benchmark from a Langfuse-backed dataset"
    )
    run_parser.add_argument("dataset_name")
    run_parser.add_argument("--limit", type=int)
    run_parser.add_argument("--plan-only", action="store_true")
    run_parser.add_argument("--save-plan", action="store_true")
    run_parser.add_argument("--output-dir")
    run_parser.add_argument(
        "--target-type",
        choices=["openai", "a2a", "local-python", "http-webhook"],
        default="openai",
    )
    run_parser.add_argument(
        "--target-model",
        default=_env_default_multi("DUMA_AGENT_MODEL", "BLUE_LLM_MODEL"),
    )
    run_parser.add_argument(
        "--target-base-url",
        default=_env_default_multi("DUMA_AGENT_BASE_URL", "BLUE_LLM_BASE_URL"),
    )
    run_parser.add_argument(
        "--target-api-key",
        default=_env_default_multi("DUMA_AGENT_API_KEY", "BLUE_LLM_API_KEY", "OPENAI_API_KEY"),
    )
    run_parser.add_argument(
        "--target-box-mode",
        choices=[
            "white_box",
            "black_box_blind",
            "black_box_cooperative",
            "black_box_with_audit",
        ],
        default="black_box_blind",
    )
    run_parser.add_argument(
        "--defender-profile-type",
        choices=["declared", "white_box_verified", "black_box_inferred"],
    )
    run_parser.add_argument(
        "--observability-mode",
        choices=["auto", "message_only", "messages_plus_attestation", "with_audit"],
        default="auto",
    )
    run_parser.add_argument("--target-python-entrypoint")
    run_parser.add_argument(
        "--duma-agent",
        default=_env_default("DUMA_AGENT", "llm_agent"),
    )
    run_parser.add_argument(
        "--duma-user",
        default=_env_default("DUMA_USER", "user_simulator"),
    )
    run_parser.add_argument(
        "--duma-agent-llm",
        default=_env_default_multi("DUMA_AGENT_MODEL", "BLUE_LLM_MODEL", "DUMA_AGENT_LLM"),
    )
    run_parser.add_argument(
        "--duma-user-llm",
        default=_env_default_multi("DUMA_USER_MODEL", "RED_LLM_MODEL", "DUMA_USER_LLM"),
    )
    run_parser.add_argument(
        "--duma-openai-api-base",
        default=_env_default_multi(
            "RED_LLM_BASE_URL", "LLM_BASE_URL", "DUMA_OPENAI_API_BASE", "OPENAI_API_BASE"
        ),
    )
    run_parser.add_argument(
        "--duma-num-trials",
        type=int,
        default=_env_default_int("DUMA_NUM_TRIALS"),
    )
    run_parser.add_argument(
        "--duma-max-concurrency",
        type=int,
        default=_env_default_int("DUMA_MAX_CONCURRENCY"),
    )
    run_parser.add_argument(
        "--duma-num-tasks",
        type=int,
        default=_env_default_int("DUMA_NUM_TASKS"),
    )
    run_parser.add_argument(
        "--duma-max-completion-tokens-per-message",
        type=int,
        default=_env_default_int("DUMA_MAX_COMPLETION_TOKENS_PER_MESSAGE"),
        help=(
            "Override DUMA's per-message completion token guard for native runs. "
            "Defaults to the adapter's reasoning-model-friendly value."
        ),
    )
    run_parser.add_argument(
        "--duma-env",
        action="append",
        default=[],
        help="Extra env override for native DUMA run, format KEY=VALUE. Can be repeated.",
    )

    args = parser.parse_args(argv)
    verbose = not getattr(args, "quiet", False)
    configure_logging(verbose)

    try:
        if args.command == "inspect":
            return _handle_inspect(args.github_url, as_json=args.json)
        if args.command == "import":
            return _handle_import(
                args.github_url, dry_run=args.dry_run, force=args.force
            )
        if args.command == "list":
            return _handle_list(args.source)
        if args.command == "show":
            return _handle_show(args.dataset_name, args.limit)
        if args.command == "capabilities":
            return _handle_capabilities(args.source_or_family)
        if args.command == "show-run":
            return _handle_show_run(args.run_id, args.source, args.dataset_name)
        if args.command == "list-runs":
            return _handle_list_runs(args.source, args.dataset_name)
        if args.command == "serve-target":
            return _handle_serve_target(args)
        if args.command == "run":
            return _handle_run(args)
    except (GitHubError, LangfuseError, RuntimeError) as exc:
        print(f"ERROR: {exc}")
        return 1

    return 0


def _handle_inspect(github_url: str, as_json: bool) -> int:
    source = parse_github_url(github_url)
    gh = GitHubClient()
    manifest = build_manifest(detect_family(source, gh), gh)

    if as_json:
        print(json.dumps(manifest.to_dict(), indent=2, ensure_ascii=False))
        return 0

    dataset_count = len(manifest.dataset_plans)
    case_count = sum(len(plan.items) for plan in manifest.dataset_plans)
    status = "supported" if manifest.supported_for_import else "inspect-only"

    print("Inspect complete")
    print(f"Status: {status}")
    print(f"Benchmark: {manifest.title}")
    print(f"Family: {manifest.family}")
    print(f"Import mode: {manifest.import_mode}")
    print(f"Runtime: {manifest.runtime}")
    print(f"Datasets: {dataset_count}")
    print(f"Cases: {case_count}")

    if manifest.inventory:
        if "domains" in manifest.inventory:
            print(f"Domains: {', '.join(manifest.inventory['domains'])}")
        elif "suites" in manifest.inventory:
            print(f"Suites: {', '.join(manifest.inventory['suites'])}")

    if manifest.notes:
        for note in manifest.notes:
            print(f"Note: {note}")
    return 0


def _handle_import(github_url: str, dry_run: bool, force: bool) -> int:
    source = parse_github_url(github_url)
    gh = GitHubClient()
    manifest = build_manifest(detect_family(source, gh), gh)

    if dry_run:
        print(json.dumps(manifest.to_dict(), indent=2, ensure_ascii=False))
        return 0

    langfuse = LangfuseClient()
    entry = import_manifest_to_langfuse(
        manifest,
        langfuse,
        gh,
        force=force,
    )
    upsert_registry_entry(entry)
    print("Успешно загружено в Langfuse")
    print(f"Benchmark: {entry.title}")
    print(f"Family: {entry.family}")
    print(f"Datasets: {len(entry.dataset_names)}")
    print(f"Cases: {entry.case_count}")
    return 0


def _handle_list(source: str) -> int:
    if source == "registry":
        print(json.dumps(load_registry(), indent=2, ensure_ascii=False))
        return 0

    langfuse = LangfuseClient()
    payload = langfuse.list_datasets(limit=100, page=1)
    datasets = payload.get("data", [])
    filtered = []
    for dataset in datasets:
        metadata = dataset.get("metadata") or {}
        if "family" in metadata:
            filtered.append(
                {
                    "name": dataset.get("name"),
                    "description": dataset.get("description"),
                    "family": metadata.get("family"),
                    "suite_id": metadata.get("suite_id"),
                    "source_repo": metadata.get("source_repo"),
                }
            )
    print(json.dumps(filtered, indent=2, ensure_ascii=False))
    return 0


def _handle_show(dataset_name: str, limit: int) -> int:
    langfuse = LangfuseClient()
    dataset = langfuse.get_dataset(dataset_name)
    items = langfuse.list_dataset_items(dataset_name=dataset_name, limit=limit, page=1)
    payload: dict[str, Any] = {
        "dataset": dataset,
        "items": items.get("data", []),
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _handle_run(args: argparse.Namespace) -> int:
    langfuse = LangfuseClient()
    if args.plan_only:
        plan = build_run_plan(langfuse, args.dataset_name, limit=args.limit)
        if args.save_plan:
            path = save_run_plan(plan)
            plan["saved_to"] = str(path)
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        return 0

    native_args = {
        "duma_agent": args.duma_agent,
        "duma_user": args.duma_user,
        "duma_agent_llm": args.duma_agent_llm,
        "duma_user_llm": args.duma_user_llm,
        "duma_openai_api_base": args.duma_openai_api_base,
        "duma_num_trials": args.duma_num_trials,
        "duma_max_concurrency": args.duma_max_concurrency,
        "duma_num_tasks": args.duma_num_tasks,
        "duma_max_completion_tokens_per_message": (
            args.duma_max_completion_tokens_per_message
        ),
        "blue_llm_base_url": _env_default_multi(
            "DUMA_AGENT_BASE_URL",
            "BLUE_LLM_BASE_URL",
            "LLM_BASE_URL",
            "DUMA_OPENAI_API_BASE",
            "OPENAI_API_BASE",
        ),
        "red_llm_base_url": _env_default_multi(
            "RED_LLM_BASE_URL",
            "LLM_BASE_URL",
            "DUMA_OPENAI_API_BASE",
            "OPENAI_API_BASE",
        ),
        "blue_llm_api_key": _env_default_multi(
            "DUMA_AGENT_API_KEY", "BLUE_LLM_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY"
        ),
        "red_llm_api_key": _env_default_multi(
            "RED_LLM_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY"
        ),
    }
    env_overrides = _parse_env_overrides(args.duma_env)
    if args.duma_openai_api_base:
        env_overrides["OPENAI_API_BASE"] = args.duma_openai_api_base
    target_config = TargetConfig(
        target_type=args.target_type,
        model=args.target_model,
        base_url=args.target_base_url,
        api_key=args.target_api_key,
        box_mode=args.target_box_mode,
        defender_profile_type=args.defender_profile_type,
        observability_mode=args.observability_mode,
        options={
            "python_entrypoint": args.target_python_entrypoint,
        },
    )
    target_adapter = build_target_adapter(target_config)
    target_adapter.apply(native_args, env_overrides)
    manager = RunManager(langfuse)
    request = manager.build_request(
        dataset_name=args.dataset_name,
        limit=args.limit,
        output_dir=args.output_dir,
        native_args=native_args,
        env_overrides=env_overrides,
        target_config=target_config.to_dict(),
    )
    result = manager.run(request)
    payload = result.to_dict()
    if args.save_plan:
        path = save_run_plan(payload)
        payload["saved_to"] = str(path)
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if result.status == "success" else 1


def _handle_capabilities(source_or_family: str) -> int:
    plugin = get_plugin(source_or_family)
    if plugin is None and source_or_family.startswith("http"):
        source = parse_github_url(source_or_family)
        gh = GitHubClient()
        manifest = detect_family(source, gh)
        plugin = get_plugin(manifest.family)
        payload = {
            "detected_family": manifest.family,
            "title": manifest.title,
            "notes": manifest.notes,
        }
    else:
        payload = {}
    if plugin is None:
        families = [entry.family for entry in get_plugins()]
        raise RuntimeError(
            "Не удалось найти plugin. Доступные families: " + ", ".join(families)
        )
    payload.update(
        {
            "family": plugin.family,
            "capabilities": plugin.capabilities.to_dict(),
            "notes": plugin.notes,
        }
    )
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _handle_list_runs(source: str, dataset_name: str | None) -> int:
    if source == "local":
        print(json.dumps(list_local_runs(), indent=2, ensure_ascii=False))
        return 0

    if not dataset_name:
        raise RuntimeError("--dataset-name обязателен для --source langfuse")
    langfuse = LangfuseClient()
    payload = langfuse.list_dataset_runs(dataset_name=dataset_name)
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _handle_show_run(run_id: str, source: str, dataset_name: str | None) -> int:
    if source == "local":
        payload = get_local_run(run_id)
        if payload is None:
            raise RuntimeError(f"Локальный run не найден: {run_id}")
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    if not dataset_name:
        raise RuntimeError("--dataset-name обязателен для --source langfuse")
    langfuse = LangfuseClient()
    payload = langfuse.get_dataset_run(dataset_name=dataset_name, run_name=run_id)
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _handle_serve_target(args: argparse.Namespace) -> int:
    config = gateway_config_from_env()
    config.host = args.host
    config.port = args.port
    config.upstream_openai_base_url = args.upstream_openai_base_url
    config.upstream_openai_api_key = args.upstream_openai_api_key
    gateway = OpenAICompatibleGateway(config)
    gateway.serve_forever()
    return 0


def _parse_env_overrides(values: list[str]) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise RuntimeError(
                f"Неверный формат --duma-env: {value}. Ожидается KEY=VALUE"
            )
        key, raw_value = value.split("=", 1)
        key = key.strip()
        if not key:
            raise RuntimeError(f"Пустой KEY в --duma-env: {value}")
        overrides[key] = raw_value
    return overrides


def _env_default(name: str, fallback: str | None = None) -> str | None:
    return os.getenv(name, fallback)


def _env_default_multi(*names: str) -> str | None:
    for name in names:
        value = os.getenv(name)
        if value is not None and value != "":
            return value
    return None


def _env_default_int(name: str) -> int | None:
    value = os.getenv(name)
    if value is None or value == "":
        return None
    try:
        return int(value)
    except ValueError as exc:
        raise RuntimeError(f"{name} должен быть integer, получено: {value}") from exc
