from __future__ import annotations

from .logging_utils import get_logger
from .models import BenchManifest, GitHubSource
from .plugins.registry import plugin_registry


def detect_family(source: GitHubSource, client) -> BenchManifest:
    logger = get_logger()
    logger.debug("Detecting benchmark family for %s", source.slug)
    manifest = plugin_registry.detect(source, client)
    if manifest is not None:
        logger.debug("Detected family: %s", manifest.family)
        return manifest
    logger.debug("Detected family: unknown")
    return BenchManifest(
        title=source.repo,
        family="unknown",
        supported_for_import=False,
        import_mode="unknown",
        runtime="unknown",
        source=source,
        notes=["Не удалось распознать поддерживаемое семейство benchmark'а."],
    )
