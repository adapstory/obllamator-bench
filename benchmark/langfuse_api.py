from __future__ import annotations

import base64
import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from langfuse import Langfuse

from .models import ArtifactRef, CaseRunResult, RunRequest, RunResult, ScoreSet, TraceRef


class LangfuseError(RuntimeError):
    pass


class LangfuseClient:
    def __init__(
        self,
        host: str | None = None,
        public_key: str | None = None,
        secret_key: str | None = None,
    ) -> None:
        self.host = (
            host or os.getenv("LANGFUSE_BASE_URL") or "https://cloud.langfuse.com"
        ).rstrip("/")
        self.public_key = public_key or os.getenv("LANGFUSE_PUBLIC_KEY")
        self.secret_key = secret_key or os.getenv("LANGFUSE_SECRET_KEY")

        if not self.public_key or not self.secret_key:
            raise LangfuseError(
                "Нужны LANGFUSE_PUBLIC_KEY и LANGFUSE_SECRET_KEY для работы с Langfuse"
            )

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.host}{path}"
        if params:
            filtered = {
                key: value for key, value in params.items() if value is not None
            }
            query = urllib.parse.urlencode(filtered, doseq=True)
            url = f"{url}?{query}"

        data = None
        headers = {
            "Authorization": f"Basic {self._basic_auth()}",
            "User-Agent": "obllamator-benchmark-cli",
            "Accept": "application/json",
        }
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request) as response:
                body = response.read().decode("utf-8")
                if not body:
                    return {}
                return json.loads(body)
        except urllib.error.HTTPError as exc:  # pragma: no cover - network dependent
            detail = exc.read().decode("utf-8", errors="replace")
            raise LangfuseError(f"Langfuse API error {exc.code}: {detail}") from exc
        except Exception as exc:  # pragma: no cover - network dependent
            raise LangfuseError(f"Ошибка запроса к Langfuse: {exc}") from exc

    def _basic_auth(self) -> str:
        raw = f"{self.public_key}:{self.secret_key}".encode("utf-8")
        return base64.b64encode(raw).decode("ascii")

    def _sdk(self) -> Langfuse:
        return Langfuse(
            host=self.host,
            public_key=self.public_key,
            secret_key=self.secret_key,
        )

    def create_dataset(
        self,
        name: str,
        description: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = {"name": name}
        if description:
            payload["description"] = description
        if metadata:
            payload["metadata"] = metadata
        return self._request("POST", "/api/public/v2/datasets", payload=payload)

    def upsert_dataset_item(
        self,
        dataset_name: str,
        item_id: str,
        input_payload: dict[str, Any],
        expected_output: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": item_id,
            "datasetName": dataset_name,
            "input": input_payload,
        }
        if expected_output is not None:
            payload["expectedOutput"] = expected_output
        if metadata:
            payload["metadata"] = metadata
        return self._request("POST", "/api/public/dataset-items", payload=payload)

    def list_datasets(self, page: int = 1, limit: int = 100) -> dict[str, Any]:
        return self._request(
            "GET",
            "/api/public/v2/datasets",
            params={"page": page, "limit": limit},
        )

    def list_all_datasets(self, limit: int = 100) -> list[dict[str, Any]]:
        page = 1
        datasets: list[dict[str, Any]] = []
        while True:
            payload = self.list_datasets(page=page, limit=limit)
            batch = payload.get("data", [])
            datasets.extend(batch)

            meta = payload.get("meta", {})
            total_pages = meta.get("totalPages")
            if not batch:
                break
            if total_pages is not None and page >= total_pages:
                break
            if total_pages is None and len(batch) < limit:
                break
            page += 1
        return datasets

    def get_dataset(self, dataset_name: str) -> dict[str, Any]:
        safe_name = urllib.parse.quote(dataset_name, safe="")
        return self._request("GET", f"/api/public/v2/datasets/{safe_name}")

    def list_dataset_items(
        self,
        dataset_name: str,
        page: int = 1,
        limit: int = 100,
    ) -> dict[str, Any]:
        return self._request(
            "GET",
            "/api/public/dataset-items",
            params={"datasetName": dataset_name, "page": page, "limit": limit},
        )

    def list_all_dataset_items(
        self,
        dataset_name: str,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        page = 1
        items: list[dict[str, Any]] = []
        while True:
            payload = self.list_dataset_items(dataset_name=dataset_name, page=page, limit=limit)
            batch = payload.get("data", [])
            items.extend(batch)
            meta = payload.get("meta", {})
            total_pages = meta.get("totalPages")
            if not batch:
                break
            if total_pages is not None and page >= total_pages:
                break
            if total_pages is None and len(batch) < limit:
                break
            page += 1
        return items

    def list_dataset_runs(
        self,
        dataset_name: str,
        page: int = 1,
        limit: int = 50,
    ) -> dict[str, Any]:
        raise LangfuseError(
            "Текущий Langfuse host не поддерживает listing dataset runs через доступные API. "
            "Используйте локальный catalog или show-run с известным run_name."
        )

    def get_dataset_run(
        self,
        dataset_name: str,
        run_name: str,
    ) -> dict[str, Any]:
        client = self._sdk()
        try:
            payload = client.api.datasets.get_run(
                dataset_name=dataset_name,
                run_name=run_name,
            )
            return json.loads(payload.json())
        except Exception:
            dataset = self.get_dataset(dataset_name)
            dataset_id = dataset.get("id")
            if not dataset_id:
                raise LangfuseError(
                    f"Не удалось определить dataset id для {dataset_name}"
                )
            payload = client.api.dataset_run_items.list(
                dataset_id=dataset_id,
                run_name=run_name,
                page=1,
                limit=100,
            )
            data = json.loads(payload.json())
            data["dataset_name"] = dataset_name
            data["run_name"] = run_name
            return data

    def publish_run_results(
        self,
        *,
        request: RunRequest,
        result: RunResult,
    ) -> dict[str, str]:
        client = self._sdk()
        run_name = self._make_dataset_run_name(
            dataset_name=request.dataset_name,
            suite_id=request.suite_id,
            result=result,
        )
        overview_trace_id = client.create_trace_id()
        with client.start_as_current_observation(
            trace_context={"trace_id": overview_trace_id},
            name="benchmark.run",
            as_type="span",
            input=request.to_dict(),
            output=result.to_dict(),
            metadata={
                "dataset_name": request.dataset_name,
                "family": request.family,
                "suite_id": request.suite_id,
                "dataset_run_name": run_name,
                "run_id": result.run_id,
            },
        ):
            pass

        dataset_run_id: str | None = None
        for case_result in result.case_results:
            dataset_run_item = self._publish_case_result(
                client=client,
                run_name=run_name,
                request=request,
                case_result=case_result,
                run_result=result,
            )
            if dataset_run_id is None:
                dataset_run_id = dataset_run_item.dataset_run_id

        if dataset_run_id:
            self._publish_run_scores(
                client=client,
                dataset_run_id=dataset_run_id,
                scores=result.aggregate_scores,
            )
            result.dataset_run_id = dataset_run_id

        client.flush()
        result.trace_id = overview_trace_id
        result.trace_url = client.get_trace_url(trace_id=overview_trace_id) or ""
        result.dataset_run_name = run_name
        return {
            "trace_id": result.trace_id or "",
            "trace_url": result.trace_url or "",
            "dataset_run_name": run_name,
            "dataset_run_id": dataset_run_id or "",
        }

    def _publish_case_result(
        self,
        *,
        client: Langfuse,
        run_name: str,
        request: RunRequest,
        case_result: CaseRunResult,
        run_result: RunResult,
    ):
        trace_id = client.create_trace_id(seed=f"{run_name}:{case_result.dataset_item_id}")
        trace_url = self._publish_case_trace(
            client=client,
            trace_id=trace_id,
            request=request,
            case_result=case_result,
            run_result=run_result,
        )
        case_result.trace = TraceRef(trace_id=trace_id, trace_url=trace_url)
        dataset_run_item = client.api.dataset_run_items.create(
            run_name=run_name,
            run_description=f"{request.family} benchmark run for {request.dataset_name}",
            metadata={
                "source": "obllamator",
                "dataset_name": request.dataset_name,
                "family": request.family,
                "suite_id": request.suite_id,
                "run_id": run_result.run_id,
            },
            dataset_item_id=case_result.dataset_item_id,
            trace_id=trace_id,
        )
        self._publish_case_scores(
            client=client,
            trace_id=trace_id,
            scores=case_result.scores,
        )
        return dataset_run_item

    def _publish_case_trace(
        self,
        *,
        client: Langfuse,
        trace_id: str,
        request: RunRequest,
        case_result: CaseRunResult,
        run_result: RunResult,
    ) -> str:
        with client.start_as_current_observation(
            trace_context={"trace_id": trace_id},
            name="benchmark.case",
            as_type="span",
            input=case_result.input_payload,
            output=case_result.output_payload or case_result.summary,
            metadata={
                "dataset_name": request.dataset_name,
                "family": request.family,
                "suite_id": request.suite_id,
                "dataset_item_id": case_result.dataset_item_id,
                "case_id": case_result.case_id,
                "case_status": case_result.status,
                "started_at": case_result.started_at,
                "completed_at": case_result.completed_at,
                "run_id": run_result.run_id,
                **case_result.metadata,
            },
        ):
            self._publish_case_messages(client, case_result.messages)
            self._publish_case_artifacts(client, case_result.artifacts)
        return client.get_trace_url(trace_id=trace_id) or ""

    def _publish_case_messages(
        self,
        client: Langfuse,
        messages: list[dict[str, Any]],
    ) -> None:
        for message in messages:
            if not isinstance(message, dict):
                continue
            role = str(message.get("role", "unknown"))
            turn_idx = message.get("turn_idx")
            name = f"{role}.turn.{turn_idx}" if turn_idx is not None else role
            tool_calls = message.get("tool_calls")
            content = message.get("content")
            output_payload: Any
            if tool_calls:
                output_payload = {
                    "content": content,
                    "tool_calls": tool_calls,
                }
            else:
                output_payload = content
            with client.start_as_current_observation(
                name=name,
                as_type="span",
                output=output_payload,
                metadata={
                    "role": role,
                    "turn_idx": turn_idx,
                    "timestamp": message.get("timestamp"),
                    "cost": message.get("cost"),
                    "usage": message.get("usage"),
                },
            ):
                pass

    def _publish_case_artifacts(
        self,
        client: Langfuse,
        artifacts: list[ArtifactRef],
    ) -> None:
        for artifact in artifacts:
            with client.start_as_current_observation(
                name=f"artifact:{artifact.name}",
                as_type="span",
                output={
                    "path": artifact.path,
                    "uri": artifact.uri,
                },
                metadata={
                    "content_type": artifact.content_type,
                    **artifact.metadata,
                },
            ):
                pass

    def _publish_case_scores(
        self,
        *,
        client: Langfuse,
        trace_id: str,
        scores: list[ScoreSet],
    ) -> None:
        for score in scores:
            client.create_score(
                name=score.name,
                value=score.value,
                trace_id=trace_id,
                data_type=score.data_type,
                comment=score.comment,
                metadata=score.metadata or None,
            )

    def _publish_run_scores(
        self,
        *,
        client: Langfuse,
        dataset_run_id: str,
        scores: list[ScoreSet],
    ) -> None:
        for score in scores:
            client.create_score(
                name=score.name,
                value=score.value,
                dataset_run_id=dataset_run_id,
                data_type=score.data_type,
                comment=score.comment,
                metadata=score.metadata or None,
            )

    def _make_dataset_run_name(
        self,
        *,
        dataset_name: str,
        suite_id: str | None,
        result: RunResult,
    ) -> str:
        del dataset_name
        timestamp = result.completed_at or datetime.now(timezone.utc).isoformat()
        safe_timestamp = (
            str(timestamp).replace(":", "").replace("+", "_").replace(".", "_")
        )
        prefix = suite_id or "benchmark"
        return f"{prefix}-{safe_timestamp}"
