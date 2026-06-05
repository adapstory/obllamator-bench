from __future__ import annotations

from .agentdojo import AgentDojoPlugin
from .base import BenchmarkPlugin
from .duma import DumaPlugin
from .llamator import LlamatorPlugin
from .promptfoo import PromptfooPlugin
from .tau2 import Tau2Plugin


class PluginRegistry:
    def __init__(self, plugins: list[BenchmarkPlugin]) -> None:
        self._plugins = plugins
        self._by_family = {plugin.family: plugin for plugin in plugins}

    def get_plugins(self) -> list[BenchmarkPlugin]:
        return list(self._plugins)

    def get_plugin(self, family: str) -> BenchmarkPlugin | None:
        return self._by_family.get(family)

    def detect(self, source, client):
        candidates = []
        for plugin in self._plugins:
            detection = plugin.detect(source, client)
            if detection is not None:
                candidates.append(detection)
        if not candidates:
            return None
        candidates.sort(key=lambda item: item.confidence, reverse=True)
        return candidates[0].manifest


plugin_registry = PluginRegistry(
    plugins=[
        DumaPlugin(),
        Tau2Plugin(),
        PromptfooPlugin(),
        AgentDojoPlugin(),
        LlamatorPlugin(),
    ]
)


def get_plugins() -> list[BenchmarkPlugin]:
    return plugin_registry.get_plugins()


def get_plugin(family: str) -> BenchmarkPlugin | None:
    return plugin_registry.get_plugin(family)
