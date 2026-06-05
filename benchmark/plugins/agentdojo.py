from __future__ import annotations

from .base import BenchmarkPlugin, DetectionResult
from ..models import BenchManifest, PluginCapabilities


class AgentDojoPlugin(BenchmarkPlugin):
    def __init__(self) -> None:
        super().__init__(
            family="agentdojo",
            title_suffix="AgentDojo",
            capabilities=PluginCapabilities(
                supports_inspect=True,
                supports_materialize=False,
                supports_native_run=False,
                supports_normalized_run=False,
                supports_agent_gateway=True,
                supports_a2a_target=False,
            ),
            notes=[
                "Импорт AgentDojo в этой версии CLI пока ограничен inspect-mode.",
                "Native benchmark adapter еще не реализован.",
            ],
        )

    def detect(self, source, client) -> DetectionResult | None:
        tree = client.get_repo_tree(source)
        path_set = set(tree)
        if "src/agentdojo/task_suite/task_suite.py" in path_set:
            return DetectionResult(
                manifest=BenchManifest(
                    title=f"{source.repo} ({self.title_suffix})",
                    family=self.family,
                    supported_for_import=False,
                    import_mode="code-plugin",
                    runtime="python",
                    source=source,
                    entrypoints=["python -m agentdojo.scripts.benchmark"],
                    notes=self.notes.copy(),
                )
            )
        return None
