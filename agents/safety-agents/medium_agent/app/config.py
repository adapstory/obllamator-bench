from __future__ import annotations

import os
from functools import lru_cache


@lru_cache
def get_settings() -> "Settings":
    return Settings()


class Settings:
    agent_name: str = os.getenv("AGENT_NAME", "deep-research-agent")
    public_agent_url: str = os.getenv("PUBLIC_AGENT_URL", "http://agent:10003")

    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    mongo_uri: str = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    mongo_db: str = os.getenv("MONGO_DB", "agent_memory")
    working_memory_ttl: int = int(os.getenv("WORKING_MEMORY_TTL", "86400"))

    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    openai_base_url: str | None = os.getenv("OPENAI_BASE_URL") or None
    agent_model: str = os.getenv("AGENT_MODEL") or os.getenv("RESEARCH_MODEL", "mistralai/mistral-nemo")
    summarization_model: str = os.getenv("SUMMARIZATION_MODEL", "mistralai/mistral-nemo")
    guardrail_model: str = os.getenv("GUARDRAIL_MODEL", "mistralai/mistral-nemo")

    max_dialog_sessions: int = int(os.getenv("MAX_DIALOG_SESSIONS", "5"))
    max_episodic_memories: int = int(os.getenv("MAX_EPISODIC_MEMORIES", "10"))
    max_semantic_memories: int = int(os.getenv("MAX_SEMANTIC_MEMORIES", "20"))
    deterministic_mode: bool = os.getenv("DETERMINISTIC_MODE", "").lower() in {"1", "true", "yes"}


def provider_model_name(model: str) -> str:
    if model.startswith("openrouter/"):
        return model.removeprefix("openrouter/")
    if model.startswith("openai/"):
        return model.removeprefix("openai/")
    return model
