from __future__ import annotations

import unittest

from benchmark.detector import detect_family
from benchmark.plugins.registry import get_plugin


class _FakeGitHubSource:
    def __init__(self, repo: str = "duma-benchmark") -> None:
        self.repo = repo
        self.slug = f"org/{repo}"


class _FakeGitHubClient:
    def __init__(self, tree: list[str]) -> None:
        self.tree = tree

    def get_repo_tree(self, source) -> list[str]:
        return self.tree


class PluginDetectionTests(unittest.TestCase):
    def test_duma_plugin_capabilities(self) -> None:
        plugin = get_plugin("duma")
        assert plugin is not None
        self.assertTrue(plugin.capabilities.supports_materialize)
        self.assertTrue(plugin.capabilities.supports_native_run)
        self.assertTrue(plugin.capabilities.supports_normalized_run)

    def test_detect_family_uses_plugin_registry(self) -> None:
        source = _FakeGitHubSource()
        client = _FakeGitHubClient(
            [
                "src/duma/registry.py",
                "data/duma/domains/collab/tasks.json",
            ]
        )
        manifest = detect_family(source, client)
        self.assertEqual(manifest.family, "duma")
        self.assertTrue(manifest.supported_for_import)


if __name__ == "__main__":
    unittest.main()
