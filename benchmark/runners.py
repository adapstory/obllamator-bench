from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .artifact_store import S3ArtifactStore
from .langfuse_api import LangfuseClient
from .models import RunRequest, RunResult
from .plugins.registry import get_plugin


RUNS_DIR = Path(".benchmark-runs")


def build_run_plan(
    client: LangfuseClient,
    dataset_name: str,
    limit: int | None = None,
) -> dict[str, Any]:
    dataset = client.get_dataset(dataset_name)
    items_payload = client.list_dataset_items(
        dataset_name=dataset_name, page=1, limit=limit or 100
    )
    items = items_payload.get("data", [])

    metadata = dataset.get("metadata") or {}
    family = metadata.get("family", "unknown")
    suite_id = metadata.get("suite_id")
    plugin = get_plugin(family)

    return {
        "dataset_name": dataset_name,
        "family": family,
        "suite_id": suite_id,
        "item_count": len(items),
        "items": [
            {
                "id": item.get("id"),
                "input": item.get("input"),
                "expected_output": item.get("expectedOutput"),
                "metadata": item.get("metadata"),
            }
            for item in items
        ],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": "plan-only",
        "capabilities": plugin.capabilities.to_dict() if plugin else {},
        "notes": [
            "CLI загрузил dataset из Langfuse и построил execution plan.",
            "Family-specific benchmark execution will run through plugin dispatch when plan-only is disabled.",
        ],
    }


class RunManager:
    def __init__(self, client: LangfuseClient) -> None:
        self.client = client

    def build_request(
        self,
        dataset_name: str,
        limit: int | None = None,
        output_dir: str | None = None,
        native_args: dict[str, Any] | None = None,
        env_overrides: dict[str, str] | None = None,
        target_config: dict[str, Any] | None = None,
    ) -> RunRequest:
        dataset = self.client.get_dataset(dataset_name)
        metadata = dataset.get("metadata") or {}
        family = metadata.get("family", "unknown")
        dataset_items = self.client.list_all_dataset_items(dataset_name=dataset_name)
        return RunRequest(
            dataset_name=dataset_name,
            family=family,
            suite_id=metadata.get("suite_id"),
            limit=limit,
            artifact_manifest_uri=metadata.get("artifact_manifest_uri"),
            source_bundle_uri=metadata.get("source_bundle_uri"),
            source_commit=metadata.get("source_commit"),
            output_dir=output_dir,
            native_args=native_args or {},
            env_overrides=env_overrides or {},
            dataset_metadata=metadata,
            dataset_items=dataset_items,
            target_config=target_config or {},
        )

    def run(self, request: RunRequest) -> RunResult:
        plugin = get_plugin(request.family)
        if plugin is None:
            raise RuntimeError(
                f"Для family={request.family} пока нет unified run adapter"
            )
        adapter = plugin.create_run_adapter()
        if adapter is None:
            raise RuntimeError(
                f"Для family={request.family} пока нет unified run adapter"
            )
        result = adapter.run(request)
        try:
            trace_info = self.client.publish_run_results(
                request=request,
                result=result,
            )
            result.trace_id = trace_info.get("trace_id")
            result.trace_url = trace_info.get("trace_url")
            result.dataset_run_name = trace_info.get("dataset_run_name")
            result.dataset_run_id = trace_info.get("dataset_run_id") or None
        except Exception as exc:
            result.notes.append(f"Не удалось записать run results в Langfuse: {exc}")
        _persist_result_summary(result)
        return result


def save_run_plan(plan: dict[str, Any]) -> Path:
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = plan["dataset_name"].replace("/", "__")
    path = RUNS_DIR / f"{safe_name}.json"
    path.write_text(
        json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return path


def list_local_runs() -> list[dict[str, Any]]:
    if not RUNS_DIR.exists():
        return []
    runs: list[dict[str, Any]] = []
    for summary_path in sorted(RUNS_DIR.glob("**/run_summary.json")):
        try:
            payload = json.loads(summary_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(payload, dict):
            payload["summary_path"] = str(summary_path)
            runs.append(payload)
    runs.sort(key=lambda item: item.get("completed_at") or "", reverse=True)
    return runs


def get_local_run(run_id: str) -> dict[str, Any] | None:
    for payload in list_local_runs():
        if payload.get("run_id") == run_id:
            return payload
    return None


def _persist_result_summary(result: RunResult) -> None:
    run_dir = Path(result.native_result_path).parent
    summary_path = run_dir / "run_summary.json"
    normalized_path = run_dir / "normalized_run_result.json"
    summary_text = json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"
    summary_path.write_text(summary_text, encoding="utf-8")
    normalized_path.write_text(summary_text, encoding="utf-8")

    store = S3ArtifactStore()
    for key_name in ("run_summary.json", "normalized_run_result.json"):
        summary_uri = result.artifact_uris.get(key_name)
        if not summary_uri:
            continue
        bucket, key = store.parse_s3_uri(summary_uri)
        store.client.put_object(
            Bucket=bucket,
            Key=key,
            Body=summary_text.encode("utf-8"),
            ContentType="application/json; charset=utf-8",
        )
