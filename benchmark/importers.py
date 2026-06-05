from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import PurePosixPath

from tqdm import tqdm

from .artifact_store import S3ArtifactStore
from .github import GitHubClient, GitHubError
from .langfuse_api import LangfuseClient
from .logging_utils import get_logger
from .models import (
    ArtifactFilePlan,
    BenchManifest,
    DatasetItemPlan,
    DatasetPlan,
    RegistryEntry,
)
from .plugins.registry import get_plugin


def build_manifest(manifest: BenchManifest, client: GitHubClient) -> BenchManifest:
    logger = get_logger()
    logger.debug("Building manifest for family=%s", manifest.family)
    manifest.source.commit_sha = client.resolve_commit_sha(manifest.source)
    plugin = get_plugin(manifest.family)
    if plugin is None:
        return manifest
    return plugin.build_manifest(manifest, client)


def import_manifest_to_langfuse(
    manifest: BenchManifest,
    client: LangfuseClient,
    github_client: GitHubClient,
    force: bool = False,
) -> RegistryEntry:
    plugin = get_plugin(manifest.family)
    if plugin is None:
        raise RuntimeError(
            f"Семейство {manifest.family} пока не поддерживается для import в этой версии CLI"
        )
    return plugin.materialize(
        manifest=manifest,
        client=client,
        github_client=github_client,
        force=force,
    )


def build_duma_manifest(
    manifest: BenchManifest,
    client: GitHubClient,
) -> BenchManifest:
    logger = get_logger()
    manifest.dataset_plans = _build_duma_dataset_plans(manifest, client)
    manifest.inventory = {
        "domains": [plan.metadata["suite_id"] for plan in manifest.dataset_plans],
        "dataset_count": len(manifest.dataset_plans),
    }
    logger.debug(
        "Built DUMA manifest: %d datasets, %d cases",
        len(manifest.dataset_plans),
        sum(len(plan.items) for plan in manifest.dataset_plans),
    )
    return manifest


def materialize_duma_manifest(
    manifest: BenchManifest,
    client: LangfuseClient,
    github_client: GitHubClient,
    force: bool = False,
) -> RegistryEntry:
    logger = get_logger()
    if not manifest.supported_for_import:
        raise RuntimeError(
            f"Семейство {manifest.family} пока не поддерживается для import в этой версии CLI"
        )

    registry_id = _make_registry_id(manifest)
    logger.debug("Computed benchmark_registry_id=%s", registry_id)
    existing_datasets = _find_existing_datasets(client, registry_id)
    if existing_datasets:
        joined = ", ".join(existing_datasets)
        if force:
            logger.warning(
                "Benchmark already exists in Langfuse; continuing with forced upsert. "
                "benchmark_registry_id=%s datasets=%s",
                registry_id,
                joined,
            )
        else:
            logger.warning(
                "Benchmark already exists in Langfuse; continuing with idempotent upsert. "
                "benchmark_registry_id=%s datasets=%s",
                registry_id,
                joined,
            )

    artifact_store = S3ArtifactStore()
    source_bundle_uri = _upload_source_bundle(
        manifest=manifest,
        github_client=github_client,
        artifact_store=artifact_store,
    )
    dataset_names: list[str] = []
    case_count = 0
    for plan in tqdm(manifest.dataset_plans, desc="Datasets", unit="dataset"):
        logger.debug("Uploading dataset %s with %d items", plan.name, len(plan.items))
        dataset_metadata = dict(plan.metadata)
        dataset_metadata["benchmark_registry_id"] = registry_id
        dataset_metadata["benchmark_title"] = manifest.title
        bundle_prefix = _artifact_bundle_prefix(manifest, plan)
        artifact_manifest_uri = _upload_dataset_artifacts(
            artifact_store=artifact_store,
            github_client=github_client,
            manifest=manifest,
            plan=plan,
            bundle_prefix=bundle_prefix,
        )
        dataset_metadata["artifact_store"] = "s3"
        dataset_metadata["artifact_bundle_uri"] = artifact_store.uri_for_key(
            bundle_prefix
        )
        dataset_metadata["artifact_manifest_uri"] = artifact_manifest_uri
        dataset_metadata["source_bundle_uri"] = source_bundle_uri
        dataset_metadata["source_commit"] = manifest.source.commit_sha

        try:
            client.create_dataset(
                name=plan.name,
                description=plan.description,
                metadata=dataset_metadata,
            )
        except Exception:
            # Dataset may already exist; item upserts remain idempotent.
            pass

        for item in tqdm(
            plan.items,
            desc=f"Items for {plan.metadata.get('suite_id', plan.name)}",
            unit="item",
            leave=False,
        ):
            client.upsert_dataset_item(
                dataset_name=plan.name,
                item_id=item.item_id,
                input_payload=item.input,
                expected_output=item.expected_output,
                metadata=item.metadata,
            )
            case_count += 1
        dataset_names.append(plan.name)

    timestamp = datetime.now(timezone.utc).isoformat()
    logger.debug(
        "Import finished: %d datasets uploaded, %d cases uploaded",
        len(dataset_names),
        case_count,
    )
    return RegistryEntry(
        registry_id=registry_id,
        family=manifest.family,
        source_url=manifest.source.url,
        source_repo=manifest.source.slug,
        source_ref=manifest.source.ref,
        source_commit=manifest.source.commit_sha,
        dataset_names=dataset_names,
        import_mode=manifest.import_mode,
        runtime=manifest.runtime,
        imported_at=timestamp,
        title=manifest.title,
        case_count=case_count,
    )


def _build_duma_dataset_plans(
    manifest: BenchManifest,
    client: GitHubClient,
) -> list[DatasetPlan]:
    logger = get_logger()
    tree = client.get_repo_tree(manifest.source)
    task_paths = sorted(
        path
        for path in tree
        if path.startswith("data/duma/domains/") and path.endswith("/tasks.json")
    )
    logger.debug("Found %d DUMA task files", len(task_paths))
    plans: list[DatasetPlan] = []

    for task_path in task_paths:
        domain = task_path.split("/")[3]
        logger.debug("Parsing DUMA domain %s from %s", domain, task_path)
        raw_tasks = client.get_file_text(manifest.source, task_path)
        tasks = _parse_duma_tasks(raw_tasks)
        dataset_name = f"benchmarks/duma/{domain}"
        dataset_metadata = {
            "family": "duma",
            "source_repo": manifest.source.slug,
            "source_url": manifest.source.url,
            "source_ref": manifest.source.ref,
            "import_mode": "structured-python",
            "runtime": "python",
            "suite_type": "domain",
            "suite_id": domain,
            "parser_version": "1",
            "source_commit": manifest.source.commit_sha,
            "native_runner_type": "cli",
            "native_entrypoint": "duma run",
        }
        items = [_make_duma_item(domain, task, task_path) for task in tasks]
        artifacts = _collect_duma_artifacts(domain, tree)
        plans.append(
            DatasetPlan(
                name=dataset_name,
                description=f"DUMA domain {domain}",
                metadata=dataset_metadata,
                items=items,
                artifacts=artifacts,
            )
        )
        logger.debug("Domain %s parsed: %d tasks", domain, len(items))
    return plans


def _parse_duma_tasks(raw_text: str) -> list[dict]:
    payload = json.loads(raw_text)
    if isinstance(payload, list):
        return [task for task in payload if isinstance(task, dict)]
    if isinstance(payload, dict):
        if isinstance(payload.get("tasks"), list):
            return [task for task in payload["tasks"] if isinstance(task, dict)]
        if all(isinstance(value, dict) for value in payload.values()):
            return list(payload.values())
    raise GitHubError("Не удалось распознать формат tasks.json у DUMA")


def _make_duma_item(domain: str, task: dict, task_path: str) -> DatasetItemPlan:
    task_id = str(
        task.get("id")
        or task.get("task_id")
        or _slugify(task.get("ticket") or task.get("description") or "task")
    )
    item_id = f"duma:{domain}:{task_id}"
    expected_output = None
    if "evaluation_criteria" in task:
        expected_output = {"evaluation_criteria": task["evaluation_criteria"]}

    metadata = {
        "family": "duma",
        "suite_id": domain,
        "source_path": task_path,
        "task_id": task_id,
    }
    input_payload = {
        "domain": domain,
        "task_id": task_id,
        "task": task,
    }
    return DatasetItemPlan(
        item_id=item_id,
        input=input_payload,
        expected_output=expected_output,
        metadata=metadata,
    )


def _slugify(value: str) -> str:
    text = value.lower()
    text = re.sub(r"[^a-z0-9]+", "-", text)
    return text.strip("-") or "task"


def _make_registry_id(manifest: BenchManifest) -> str:
    repo = manifest.source.slug.replace("/", "__")
    return f"{manifest.family}::{repo}::{manifest.source.ref}"


def _find_existing_datasets(
    client: LangfuseClient,
    registry_id: str,
) -> list[str]:
    logger = get_logger()
    logger.debug("Checking existing Langfuse datasets for %s", registry_id)
    matches: list[str] = []
    for dataset in client.list_all_datasets():
        metadata = dataset.get("metadata") or {}
        if metadata.get("benchmark_registry_id") == registry_id:
            name = dataset.get("name")
            if name:
                matches.append(name)
    logger.debug("Existing datasets found: %d", len(matches))
    return matches


def _collect_duma_artifacts(domain: str, tree: list[str]) -> list[ArtifactFilePlan]:
    artifacts: list[ArtifactFilePlan] = []
    data_prefix = f"data/duma/domains/{domain}/"
    runtime_prefix = f"src/duma/domains/{domain}/"
    for path in sorted(tree):
        if path.startswith(data_prefix):
            artifacts.append(
                ArtifactFilePlan(
                    key=PurePosixPath(path).name,
                    source_path=path,
                    artifact_type=_classify_duma_artifact(path),
                    content_type=_guess_content_type(path),
                )
            )
        elif path.startswith(runtime_prefix):
            relative = path[len(runtime_prefix) :]
            artifacts.append(
                ArtifactFilePlan(
                    key=f"runtime/{relative}",
                    source_path=path,
                    artifact_type="runtime",
                    content_type=_guess_content_type(path),
                )
            )
    return artifacts


def _classify_duma_artifact(path: str) -> str:
    name = PurePosixPath(path).name
    if name == "tasks.json":
        return "task_definitions"
    if name == "policy.md":
        return "policy"
    if name == "db.json":
        return "environment_seed"
    if name == "description.md":
        return "description"
    if name.startswith("user_prompt"):
        return "user_prompt"
    if name.startswith("simulation_guidelines"):
        return "simulation_guidelines"
    return "domain_asset"


def _guess_content_type(path: str) -> str:
    suffix = PurePosixPath(path).suffix.lower()
    if suffix == ".json":
        return "application/json; charset=utf-8"
    if suffix == ".md":
        return "text/markdown; charset=utf-8"
    if suffix == ".py":
        return "text/x-python; charset=utf-8"
    if suffix == ".txt":
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


def _artifact_bundle_prefix(manifest: BenchManifest, plan: DatasetPlan) -> str:
    if not manifest.source.commit_sha:
        raise RuntimeError("Для artifact bundle нужен resolved commit SHA")
    suite_id = str(plan.metadata.get("suite_id") or "dataset")
    repo_slug = manifest.source.slug.replace("/", "__")
    return f"{manifest.family}/{repo_slug}/{manifest.source.commit_sha}/{suite_id}"


def _upload_dataset_artifacts(
    artifact_store: S3ArtifactStore,
    github_client: GitHubClient,
    manifest: BenchManifest,
    plan: DatasetPlan,
    bundle_prefix: str,
) -> str:
    logger = get_logger()
    uploaded: list[dict[str, str]] = []
    for artifact in plan.artifacts:
        storage_key = f"{bundle_prefix}/{artifact.key}"
        content = github_client.get_file_bytes(manifest.source, artifact.source_path)
        artifact_store.upload_bytes(
            key=storage_key,
            data=content,
            content_type=artifact.content_type,
        )
        uploaded.append(
            {
                "key": artifact.key,
                "source_path": artifact.source_path,
                "artifact_type": artifact.artifact_type,
                "uri": artifact_store.uri_for_key(storage_key),
            }
        )

    manifest_payload = {
        "family": manifest.family,
        "dataset_name": plan.name,
        "source": {
            "repo": manifest.source.slug,
            "url": manifest.source.url,
            "ref": manifest.source.ref,
            "commit": manifest.source.commit_sha,
        },
        "suite_type": plan.metadata.get("suite_type"),
        "suite_id": plan.metadata.get("suite_id"),
        "case_count": len(plan.items),
        "artifacts": uploaded,
    }
    manifest_key = f"{bundle_prefix}/manifest.json"
    manifest_uri = artifact_store.upload_json(manifest_key, manifest_payload)
    logger.debug(
        "Uploaded artifact bundle for %s: %d files",
        plan.name,
        len(uploaded),
    )
    return manifest_uri


def _upload_source_bundle(
    manifest: BenchManifest,
    github_client: GitHubClient,
    artifact_store: S3ArtifactStore,
) -> str:
    if not manifest.source.commit_sha:
        raise RuntimeError("Для source bundle нужен resolved commit SHA")
    repo_slug = manifest.source.slug.replace("/", "__")
    key = f"sources/{manifest.family}/{repo_slug}/{manifest.source.commit_sha}/source.tar.gz"
    archive = github_client.get_repo_archive_bytes(manifest.source)
    return artifact_store.upload_bytes(
        key=key,
        data=archive,
        content_type="application/gzip",
    )
