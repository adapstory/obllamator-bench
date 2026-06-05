from __future__ import annotations

from .base import BenchmarkPlugin, DetectionResult
from ..models import BenchManifest, PluginCapabilities


class Tau2Plugin(BenchmarkPlugin):
    def __init__(self) -> None:
        super().__init__(
            family="tau2",
            title_suffix="Tau2",
            capabilities=PluginCapabilities(
                supports_inspect=True,
                supports_materialize=False,
                supports_native_run=False,
                supports_normalized_run=False,
                supports_agent_gateway=True,
                supports_a2a_target=False,
            ),
            notes=[
                "Tau2 family зарегистрирована в plugin registry, но native execution еще не реализован.",
            ],
        )

    def detect(self, source, client) -> DetectionResult | None:
        tree = client.get_repo_tree(source)
        path_set = set(tree)
        if "src/tau2/registry.py" in path_set or source.repo.lower() == "tau2-bench":
            return DetectionResult(
                manifest=BenchManifest(
                    title=f"{source.repo} ({self.title_suffix})",
                    family=self.family,
                    supported_for_import=False,
                    import_mode="structured-python",
                    runtime="python",
                    source=source,
                    entrypoints=["python -m tau2.cli run"],
                    notes=self.notes.copy(),
                )
            )
        return None
