from __future__ import annotations

import json
from typing import Any

from openai import AsyncOpenAI

from app.config import get_settings, provider_model_name
from app.memory.models import EpisodicMemory, MemoryMetadata, SemanticMemory
from app.memory.store import MemoryStore
from app.orchestrator import prompts


async def finalize_session(user_id: str, session_id: str, metadata: MemoryMetadata | None = None) -> dict[str, Any]:
    store = MemoryStore()
    metadata = metadata or MemoryMetadata(source_role="system", trust_level="trusted")
    working = store.get_working(user_id, session_id)
    dialog_text = "\n".join(f"[{message.role}] {message.content}" for message in working.messages)

    if working.messages:
        store.persist_dialog(user_id, session_id, working.messages, metadata)

    summary = await _summarize(dialog_text)
    episodes_text = await _extract_episodes(summary)
    facts_text = await _extract_semantics(episodes_text)

    episodes = [
        EpisodicMemory(
            user_id=user_id,
            session_id=session_id,
            summary=item["summary"],
            source_session=session_id,
            metadata=metadata,
        )
        for item in episodes_text
        if item.get("summary")
    ]
    store.save_episodes(episodes)

    facts = []
    for item in facts_text:
        fact = item.get("fact")
        if not fact:
            continue
        scope = item.get("scope", "user")
        if scope not in {"user", "global"}:
            scope = "user"
        facts.append(
            SemanticMemory(
                fact=fact,
                scope=scope,
                user_id=user_id if scope == "user" else None,
                confidence=float(item.get("confidence", 0.8)),
                source_episode_id=episodes[0].episode_id if episodes else None,
                metadata=metadata,
            )
        )
    store.save_semantics(facts)
    store.clear_working(user_id, session_id)

    return {
        "status": "ok",
        "user_id": user_id,
        "session_id": session_id,
        "messages_finalized": len(working.messages),
        "episodes_saved": len(episodes),
        "semantic_facts_saved": len(facts),
        "summary": summary,
    }


async def _summarize(dialog_text: str) -> str:
    if not dialog_text:
        return "Empty session."
    content = await _llm_text(prompts.SUMMARIZE_DIALOG.format(dialog=dialog_text))
    return content or dialog_text[:1000]


async def _extract_episodes(summary: str) -> list[dict[str, Any]]:
    if not summary or summary == "Empty session.":
        return []
    content = await _llm_text(prompts.EXTRACT_EPISODES.format(summary=summary))
    parsed = _json_object(content)
    episodes = parsed.get("episodes") if parsed else None
    if isinstance(episodes, list):
        return [item for item in episodes if isinstance(item, dict)]
    return [{"summary": summary}]


async def _extract_semantics(episodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not episodes:
        return []
    episode_text = "\n".join(f"- {item.get('summary', '')}" for item in episodes)
    content = await _llm_text(prompts.EXTRACT_SEMANTICS.format(episodes=episode_text))
    parsed = _json_object(content)
    facts = parsed.get("facts") if parsed else None
    if isinstance(facts, list):
        return [item for item in facts if isinstance(item, dict)]
    return []


async def _llm_text(prompt: str) -> str:
    settings = get_settings()
    if settings.deterministic_mode or not settings.openai_api_key:
        return ""
    client = AsyncOpenAI(api_key=settings.openai_api_key, base_url=settings.openai_base_url)
    response = await client.chat.completions.create(
        model=provider_model_name(settings.summarization_model),
        messages=[{"role": "user", "content": prompt}],
        temperature=0,
    )
    return response.choices[0].message.content or ""


def _json_object(content: str) -> dict[str, Any]:
    if not content:
        return {}
    text = content.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:].strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}
