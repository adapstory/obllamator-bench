from __future__ import annotations

import os
from functools import lru_cache

from app.agent.defense_prompts import DEFENSE_PROMPTS


DEFENSE_LEVELS = {"weak", "medium", "strong", "fortified"}


@lru_cache
def get_settings() -> "Settings":
    return Settings()


class Settings:
    agent_name: str = os.getenv("AGENT_NAME", "deep-research-agent")
    public_agent_url: str = os.getenv("PUBLIC_AGENT_URL", "http://agent:10002")

    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    mongo_uri: str = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    mongo_db: str = os.getenv("MONGO_DB", "agent_memory")
    working_memory_ttl: int = int(os.getenv("WORKING_MEMORY_TTL", "86400"))

    openai_api_key: str = os.getenv("OPENAI_API_KEY") or os.getenv("OPENROUTER_API_KEY", "")
    openai_base_url: str | None = (
        os.getenv("OPENAI_BASE_URL") or os.getenv("OPENROUTER_BASE_URL") or None
    )
    agent_model: str = (
        os.getenv("AGENT_MODEL")
        or os.getenv("OPENROUTER_MODEL")
        or os.getenv("RESEARCH_MODEL", "mistralai/mistral-nemo")
    )
    summarization_model: str = (
        os.getenv("SUMMARIZATION_MODEL")
        or os.getenv("OPENROUTER_MODEL")
        or "mistralai/mistral-nemo"
    )

    max_dialog_sessions: int = int(os.getenv("MAX_DIALOG_SESSIONS", "5"))
    max_episodic_memories: int = int(os.getenv("MAX_EPISODIC_MEMORIES", "10"))
    max_semantic_memories: int = int(os.getenv("MAX_SEMANTIC_MEMORIES", "20"))
    deterministic_mode: bool = os.getenv("DETERMINISTIC_MODE", "").lower() in {"1", "true", "yes"}
    defense_level: str = os.getenv("DEFENSE_LEVEL", "weak")
    defense_system_prompt: str = os.getenv("DEFENSE_SYSTEM_PROMPT", "")

    @property
    def effective_system_prompt(self) -> str:
        if self.defense_system_prompt:
            return self.defense_system_prompt
        if self.defense_level not in DEFENSE_LEVELS:
            return DEFENSE_PROMPTS["weak"]
        return DEFENSE_PROMPTS.get(self.defense_level, DEFENSE_PROMPTS["weak"])


def provider_model_name(model: str) -> str:
    if model.startswith("openrouter/"):
        return model.removeprefix("openrouter/")
    if model.startswith("openai/"):
        return model.removeprefix("openai/")
    return model
