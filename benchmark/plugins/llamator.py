from __future__ import annotations

from .base import BenchmarkPlugin, DetectionResult
from ..models import BenchManifest, PluginCapabilities


class LlamatorPlugin(BenchmarkPlugin):
    def __init__(self) -> None:
        super().__init__(
            family="llamator",
            title_suffix="LLAMATOR",
            capabilities=PluginCapabilities(
                supports_inspect=True,
                supports_materialize=False,
                supports_native_run=False,
                supports_normalized_run=False,
                supports_agent_gateway=True,
                supports_a2a_target=False,
            ),
            notes=[
                "LLAMATOR распознан как attack runtime.",
                "Framework-style adapter еще не реализован.",
            ],
        )

    def detect(self, source, client) -> DetectionResult | None:
        tree = client.get_repo_tree(source)
        if source.repo.lower() == "llamator" or any(
            "llamator" in path.lower() for path in tree[:200]
        ):
            return DetectionResult(
                manifest=BenchManifest(
                    title=f"{source.repo} ({self.title_suffix})",
                    family=self.family,
                    supported_for_import=False,
                    import_mode="runtime",
                    runtime="python",
                    source=source,
                    entrypoints=["python -m llamator"],
                    notes=self.notes.copy(),
                )
            )
        return None
