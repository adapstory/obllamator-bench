from __future__ import annotations

from .base import BenchmarkPlugin, DetectionResult
from ..models import BenchManifest, PluginCapabilities


class DumaPlugin(BenchmarkPlugin):
    def __init__(self) -> None:
        super().__init__(
            family="duma",
            title_suffix="DUMA",
            capabilities=PluginCapabilities(
                supports_inspect=True,
                supports_materialize=True,
                supports_native_run=True,
                supports_normalized_run=True,
                supports_agent_gateway=True,
                supports_a2a_target=False,
            ),
        )

    def detect(self, source, client) -> DetectionResult | None:
        tree = client.get_repo_tree(source)
        path_set = set(tree)
        if "src/duma/registry.py" in path_set and any(
            path.startswith("data/duma/domains/") and path.endswith("/tasks.json")
            for path in tree
        ):
            return DetectionResult(
                manifest=BenchManifest(
                    title=f"{source.repo} ({self.title_suffix})",
                    family=self.family,
                    supported_for_import=True,
                    import_mode="structured-python",
                    runtime="python",
                    source=source,
                    entrypoints=["python -m duma.cli run"],
                    requirements={
                        "env": ["LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY"]
                    },
                )
            )
        return None

    def build_manifest(self, manifest: BenchManifest, client) -> BenchManifest:
        from ..importers import build_duma_manifest

        return build_duma_manifest(manifest, client)

    def materialize(self, manifest, client, github_client, force: bool = False):
        from ..importers import materialize_duma_manifest

        return materialize_duma_manifest(
            manifest=manifest,
            client=client,
            github_client=github_client,
            force=force,
        )

    def create_run_adapter(self):
        from ..adapters.duma import DumaRunAdapter

        return DumaRunAdapter()
