from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal


ScoreDataType = Literal["NUMERIC", "CATEGORICAL", "BOOLEAN"]


@dataclass
class GitHubSource:
    url: str
    owner: str
    repo: str
    ref: str = "main"
    subpath: str = ""
    commit_sha: str | None = None

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"


@dataclass
class ArtifactFilePlan:
    key: str
    source_path: str
    artifact_type: str
    content_type: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DatasetItemPlan:
    item_id: str
    input: dict[str, Any]
    expected_output: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DatasetPlan:
    name: str
    description: str
    metadata: dict[str, Any] = field(default_factory=dict)
    items: list[DatasetItemPlan] = field(default_factory=list)
    artifacts: list[ArtifactFilePlan] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "metadata": self.metadata,
            "items": [item.to_dict() for item in self.items],
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
        }


@dataclass
class BenchManifest:
    title: str
    family: str
    supported_for_import: bool
    import_mode: str
    runtime: str
    source: GitHubSource
    entrypoints: list[str] = field(default_factory=list)
    inventory: dict[str, Any] = field(default_factory=dict)
    requirements: dict[str, Any] = field(default_factory=dict)
    dataset_plans: list[DatasetPlan] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "family": self.family,
            "supported_for_import": self.supported_for_import,
            "import_mode": self.import_mode,
            "runtime": self.runtime,
            "source": asdict(self.source),
            "entrypoints": self.entrypoints,
            "inventory": self.inventory,
            "requirements": self.requirements,
            "dataset_plans": [plan.to_dict() for plan in self.dataset_plans],
            "notes": self.notes,
        }


@dataclass
class RegistryEntry:
    registry_id: str
    family: str
    source_url: str
    source_repo: str
    source_ref: str
    source_commit: str | None
    dataset_names: list[str]
    import_mode: str
    runtime: str
    imported_at: str
    title: str
    case_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PluginCapabilities:
    supports_inspect: bool = True
    supports_materialize: bool = False
    supports_native_run: bool = False
    supports_normalized_run: bool = False
    supports_agent_gateway: bool = False
    supports_a2a_target: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScoreSet:
    name: str
    value: float | str | bool
    data_type: ScoreDataType = "NUMERIC"
    comment: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ArtifactRef:
    name: str
    path: str | None = None
    uri: str | None = None
    content_type: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TraceRef:
    trace_id: str
    trace_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CaseRunResult:
    dataset_item_id: str
    case_id: str
    status: str
    started_at: str = ""
    completed_at: str = ""
    input_payload: dict[str, Any] | None = None
    output_payload: dict[str, Any] | None = None
    summary: dict[str, Any] = field(default_factory=dict)
    messages: list[dict[str, Any]] = field(default_factory=list)
    scores: list[ScoreSet] = field(default_factory=list)
    artifacts: list[ArtifactRef] = field(default_factory=list)
    trace: TraceRef | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RunRequest:
    dataset_name: str
    family: str
    suite_id: str | None
    limit: int | None = None
    artifact_manifest_uri: str | None = None
    source_bundle_uri: str | None = None
    source_commit: str | None = None
    output_dir: str | None = None
    native_args: dict[str, Any] = field(default_factory=dict)
    env_overrides: dict[str, str] = field(default_factory=dict)
    dataset_metadata: dict[str, Any] = field(default_factory=dict)
    dataset_items: list[dict[str, Any]] = field(default_factory=list)
    target_config: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RunResult:
    dataset_name: str
    family: str
    suite_id: str | None
    status: str
    native_command: list[str]
    native_result_path: str
    summary_metrics: dict[str, Any]
    artifact_uris: dict[str, str] = field(default_factory=dict)
    case_results: list[CaseRunResult] = field(default_factory=list)
    aggregate_scores: list[ScoreSet] = field(default_factory=list)
    started_at: str = ""
    completed_at: str = ""
    notes: list[str] = field(default_factory=list)
    trace_id: str | None = None
    trace_url: str | None = None
    dataset_run_name: str | None = None
    dataset_run_id: str | None = None
    run_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
