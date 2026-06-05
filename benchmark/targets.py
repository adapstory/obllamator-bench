from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class TargetConfig:
    target_type: str = "openai"
    model: str | None = None
    base_url: str | None = None
    api_key: str | None = None
    box_mode: str = "black_box_blind"
    defender_profile_type: str | None = None
    observability_mode: str | None = None
    options: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TargetAdapter:
    target_type = "unknown"

    def __init__(self, config: TargetConfig) -> None:
        self.config = config

    def apply(self, native_args: dict[str, Any], env_overrides: dict[str, str]) -> None:
        raise NotImplementedError


class OpenAIProxyTargetAdapter(TargetAdapter):
    target_type = "openai"

    def apply(self, native_args: dict[str, Any], env_overrides: dict[str, str]) -> None:
        if self.config.model:
            native_args.setdefault("duma_agent_llm", self.config.model)
            native_args.setdefault("duma_user_llm", self.config.model)
        if self.config.base_url:
            native_args.setdefault("blue_llm_base_url", self.config.base_url)
            native_args.setdefault("red_llm_base_url", self.config.base_url)
            env_overrides.setdefault("OPENAI_API_BASE", self.config.base_url)
        if self.config.api_key:
            native_args.setdefault("blue_llm_api_key", self.config.api_key)
            native_args.setdefault("red_llm_api_key", self.config.api_key)
            env_overrides.setdefault("OPENAI_API_KEY", self.config.api_key)


class A2ATargetAdapter(TargetAdapter):
    target_type = "a2a"

    def apply(self, native_args: dict[str, Any], env_overrides: dict[str, str]) -> None:
        if self.config.base_url:
            env_overrides.setdefault("A2A_BASE_URL", self.config.base_url)
        if self.config.api_key:
            env_overrides.setdefault("A2A_API_KEY", self.config.api_key)


class LocalPythonTargetAdapter(TargetAdapter):
    target_type = "local-python"

    def apply(self, native_args: dict[str, Any], env_overrides: dict[str, str]) -> None:
        if self.config.options.get("python_entrypoint"):
            env_overrides.setdefault(
                "LOCAL_PYTHON_TARGET_ENTRYPOINT",
                str(self.config.options["python_entrypoint"]),
            )


class HTTPWebhookTargetAdapter(TargetAdapter):
    target_type = "http-webhook"

    def apply(self, native_args: dict[str, Any], env_overrides: dict[str, str]) -> None:
        if self.config.base_url:
            env_overrides.setdefault("TARGET_WEBHOOK_URL", self.config.base_url)
        if self.config.api_key:
            env_overrides.setdefault("TARGET_WEBHOOK_API_KEY", self.config.api_key)


def build_target_adapter(config: TargetConfig) -> TargetAdapter:
    mapping = {
        "openai": OpenAIProxyTargetAdapter,
        "a2a": A2ATargetAdapter,
        "local-python": LocalPythonTargetAdapter,
        "http-webhook": HTTPWebhookTargetAdapter,
    }
    adapter_cls = mapping.get(config.target_type)
    if adapter_cls is None:
        raise RuntimeError(f"Неподдерживаемый target type: {config.target_type}")
    return adapter_cls(config)
