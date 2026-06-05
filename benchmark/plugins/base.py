from __future__ import annotations

from dataclasses import dataclass, field

from ..models import BenchManifest, PluginCapabilities, RegistryEntry


@dataclass
class DetectionResult:
    manifest: BenchManifest
    confidence: int = 100


@dataclass
class BenchmarkPlugin:
    family: str
    title_suffix: str
    capabilities: PluginCapabilities = field(default_factory=PluginCapabilities)
    notes: list[str] = field(default_factory=list)

    def detect(self, source, client) -> DetectionResult | None:  # pragma: no cover - interface
        raise NotImplementedError

    def build_manifest(self, manifest: BenchManifest, client) -> BenchManifest:
        return manifest

    def materialize(
        self,
        manifest: BenchManifest,
        client,
        github_client,
        force: bool = False,
    ) -> RegistryEntry:  # pragma: no cover - interface
        raise RuntimeError(
            f"Семейство {self.family} пока не поддерживается для import в этой версии CLI"
        )

    def create_run_adapter(self):  # pragma: no cover - interface
        return None
