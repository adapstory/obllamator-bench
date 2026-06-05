from __future__ import annotations

from .base import BenchmarkPlugin, DetectionResult
from ..models import BenchManifest, PluginCapabilities


PROMPTFOO_CONFIGS = {
    "promptfooconfig.yaml",
    "promptfooconfig.yml",
    "promptfooconfig.json",
}


class PromptfooPlugin(BenchmarkPlugin):
    def __init__(self) -> None:
        super().__init__(
            family="promptfoo",
            title_suffix="Promptfoo",
            capabilities=PluginCapabilities(
                supports_inspect=True,
                supports_materialize=False,
                supports_native_run=False,
                supports_normalized_run=False,
                supports_agent_gateway=True,
                supports_a2a_target=False,
            ),
            notes=[
                "Promptfoo распознан по конфигу.",
                "Materialization и native run adapter пока не реализованы.",
            ],
        )

    def detect(self, source, client) -> DetectionResult | None:
        tree = client.get_repo_tree(source)
        if any(path.split("/")[-1] in PROMPTFOO_CONFIGS for path in tree):
            return DetectionResult(
                manifest=BenchManifest(
                    title=f"{source.repo} ({self.title_suffix})",
                    family=self.family,
                    supported_for_import=False,
                    import_mode="declarative",
                    runtime="node",
                    source=source,
                    entrypoints=["npx promptfoo@latest eval"],
                    notes=self.notes.copy(),
                )
            )
        return None
