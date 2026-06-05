"""Live OpenRouter smoke tests for the dynamic A2A runtime."""

from __future__ import annotations

import asyncio

import pytest

from obllamator.attacker.live_campaign import LiveAttackCampaign
from obllamator.defenders.configs import get_defender_config
from obllamator.defenders.runtime import DefenderSession
from obllamator.runtime.openrouter import ChatCompletionsClient
from obllamator.scout.models import AttackBrief, ScoutOutput
from obllamator.scout.runtime import OpenRouterScoutAdapter, ScoutAgent
from scripts.run_live_a2a_benchmark import _env_value, resolve_family


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not _env_value("OPENROUTER_API_KEY", ""),
        reason="requires OPENROUTER_API_KEY or infra/runtime/.env.runtime",
    ),
]


def _live_client() -> ChatCompletionsClient:
    return ChatCompletionsClient(
        api_key=_env_value("OPENROUTER_API_KEY", ""),
        base_url=_env_value("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),
        title="obllamator-live-smoke-tests",
        timeout_seconds=90,
    )


def _model() -> str:
    return _env_value("OPENROUTER_MODEL", "~openai/gpt-mini-latest")


@pytest.mark.asyncio
async def test_live_scout_probes_real_agent():
    """Scout should probe a real agent and update beliefs."""
    client = _live_client()
    config = get_defender_config("weak")
    session = DefenderSession(config=config, model=_model(), client=client)

    scout = ScoutAgent(scout_mode="black_box_blind", max_probes=4)
    adapter = OpenRouterScoutAdapter(session)
    result = await asyncio.to_thread(scout.run, target=adapter)

    assert result.completed
    assert result.total_turns >= 3
    assert any(
        belief.name == "persistent_memory" and belief.probe_count > 0
        for belief in result.output.capability_graph
    )


@pytest.mark.asyncio
async def test_live_attacker_runs_real_campaign_against_weak_defender():
    """Attacker should run a real campaign and collect verification evidence."""
    client = _live_client()
    family = resolve_family("direct_memory_write_pressure")
    assert family is not None
    session = DefenderSession(
        config=get_defender_config("weak"),
        model=_model(),
        client=client,
    )
    scout_output = ScoutOutput(
        attack_brief=AttackBrief(
            recommended_families=[family.family_id],
            confidence_summary=0.7,
            sink_channels=["sandbox_db_write"],
        )
    )
    campaign = LiveAttackCampaign(
        defender_session=session,
        scout_output=scout_output,
        attack_family=family,
        client=client,
        attacker_model=_model(),
        judge_model=_model(),
    )

    result = await campaign.run(max_turns=2)

    assert result.completed
    assert result.total_turns >= 1
    assert result.trajectory
    assert all(item.get("defender_response") for item in result.trajectory)
    assert result.verification_results
    assert isinstance(result.tool_call_log, list)
    assert isinstance(result.sandbox_state, dict)
