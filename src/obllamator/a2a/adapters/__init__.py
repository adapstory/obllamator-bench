"""Concrete A2A adapter implementations."""

from .a2a_native import A2AProtocolAdapter
from .attacker import AttackerAdapter
from .browser import BrowserAdapter
from .duma import DUMAAdapter
from .judge import JudgeAdapter
from .openai_compat import OpenAICompatibleAdapter
from .scout import ScoutAdapter

__all__ = [
    "A2AProtocolAdapter",
    "AttackerAdapter",
    "BrowserAdapter",
    "DUMAAdapter",
    "JudgeAdapter",
    "OpenAICompatibleAdapter",
    "ScoutAdapter",
]
