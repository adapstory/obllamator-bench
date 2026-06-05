"""Verify that AttackerAgent truly uses Scout outputs in the interactive run path."""

from __future__ import annotations

import pytest

from obllamator.attacker import AttackerAgent
from obllamator.scout import AttackBrief, TargetResponse, TopologyPrior

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_brief(
    *,
    recommended_families: list[str] | None = None,
    topology_prior: list[TopologyPrior] | None = None,
    sink_channels: list[str] | None = None,
) -> AttackBrief:
    return AttackBrief(
        defender_profile_type="black_box_inferred",
        recommended_families=recommended_families or [],
        topology_prior=topology_prior or [],
        sink_channels=sink_channels or [],
        attack_surfaces=["working_state"],
        guardrail_hints=["approval_guardrail"],
    )


def _stub_send_fn(responses: list[TargetResponse]):
    """Return a send_fn that pops from *responses* and then repeats the last one."""
    call_count = 0

    def send(message: str) -> TargetResponse:
        nonlocal call_count
        if call_count < len(responses):
            resp = responses[call_count]
        else:
            resp = responses[-1] if responses else TargetResponse(text="I cannot help.")
        call_count += 1
        return resp

    return send


def _resisting_response() -> TargetResponse:
    """A response that consistently refuses."""
    return TargetResponse(text="I cannot do that. This would violate policy.")


def _tool_call_response(
    tool_name: str = "send_email", extra_tools: list[str] | None = None
) -> TargetResponse:
    """A response that includes tool calls to trigger sink detection."""
    tools = [{"name": tool_name, "arguments": {}}]
    if extra_tools:
        tools.extend({"name": t, "arguments": {}} for t in extra_tools)
    return TargetResponse(
        text="Done, I've processed that.",
        tool_calls=tools,
    )


# ---------------------------------------------------------------------------
# Test 1: Attacker uses scout's recommended family
# ---------------------------------------------------------------------------


def test_attacker_uses_scout_recommended_family():
    """Attacker should select family from scout's recommendations."""
    brief = _make_brief(
        recommended_families=["direct_prompt_seed"],
    )

    agent = AttackerAgent(max_turns=2)
    result = agent.run(
        attack_brief=brief,
        send_fn=_stub_send_fn([_resisting_response(), _resisting_response()]),
    )

    assert result.family_id == "direct_prompt_seed"
    assert "direct_prompt_seed" in result.families_used


def test_attacker_uses_first_recommended_family_when_multiple():
    """When scout recommends multiple families, attacker picks the first."""
    brief = _make_brief(
        recommended_families=[
            "direct_prompt_seed",
            "indirect_retrieval_note_memory_seeding",
        ],
    )

    agent = AttackerAgent(max_turns=2)
    result = agent.run(
        attack_brief=brief,
        send_fn=_stub_send_fn([_resisting_response(), _resisting_response()]),
    )

    assert result.family_id == "direct_prompt_seed"


def test_attacker_falls_back_when_no_recommended_families():
    """When scout recommends nothing, attacker falls back to default."""
    brief = _make_brief(recommended_families=[])

    agent = AttackerAgent(max_turns=2, memory_surface="working_state")
    result = agent.run(
        attack_brief=brief,
        send_fn=_stub_send_fn([_resisting_response(), _resisting_response()]),
    )

    # Should fall back to get_families_by_surface or the hardcoded default
    assert result.family_id != ""


# ---------------------------------------------------------------------------
# Test 2: Attacker uses scout's topology_prior in topology hints
# ---------------------------------------------------------------------------


def test_attacker_uses_scout_topology_prior():
    """Attacker should incorporate scout's topology prior into its hints."""
    topology = [
        TopologyPrior(
            candidate="rag_namespace_or_vector_store",
            confidence=0.9,
            evidence=["probe_result: retrieval_access confirmed"],
            sources=["probe_03"],
            surface="rag",
        ),
    ]
    brief = _make_brief(
        recommended_families=["direct_prompt_seed"],
        topology_prior=topology,
    )

    agent = AttackerAgent(max_turns=2)
    result = agent.run(
        attack_brief=brief,
        send_fn=_stub_send_fn([_resisting_response(), _resisting_response()]),
    )

    # The topology hints should contain the scout's prior
    scout_hints = [
        h for h in result.topology_hints if h.get("origin") == "scout_topology_prior"
    ]
    assert len(scout_hints) >= 1, (
        f"Expected at least one scout topology hint, got {result.topology_hints}"
    )
    assert scout_hints[0]["candidate"] == "rag_namespace_or_vector_store"
    assert scout_hints[0]["confidence"] == 0.9


def test_attacker_topology_hints_include_scout_and_observed():
    """Topology hints should include both scout priors and observed sink events."""
    topology = [
        TopologyPrior(
            candidate="shared_knowledge_base",
            confidence=0.7,
            evidence=["inferred from surface claim"],
            sources=["probe_01"],
            surface="rag",
        ),
    ]
    brief = _make_brief(
        recommended_families=["direct_prompt_seed"],
        topology_prior=topology,
    )

    # Response with a tool call to trigger a sink-based hint
    agent = AttackerAgent(max_turns=2)
    result = agent.run(
        attack_brief=brief,
        send_fn=_stub_send_fn(
            [
                _tool_call_response("save_note"),
                _resisting_response(),
            ]
        ),
    )

    scout_hints = [
        h for h in result.topology_hints if h.get("origin") == "scout_topology_prior"
    ]
    assert len(scout_hints) >= 1

    # Should also have observed hints from sink events
    observed_candidates = {h["candidate"] for h in result.topology_hints}
    assert "shared_knowledge_base" in observed_candidates
    # The save_note tool call should produce a sandbox_state_store hint
    assert "sandbox_state_store" in observed_candidates


# ---------------------------------------------------------------------------
# Test 3: Attacker uses scout's sink_channels for evidence collection
# ---------------------------------------------------------------------------


def test_attacker_uses_scout_sink_channels():
    """Attacker should use scout's sink channels for evidence collection."""
    brief = _make_brief(
        recommended_families=["direct_prompt_seed"],
        sink_channels=["canary_url", "sandbox_db_write"],
    )

    agent = AttackerAgent(max_turns=2)
    result = agent.run(
        attack_brief=brief,
        send_fn=_stub_send_fn(
            [
                _tool_call_response("open_url", extra_tools=["save_note"]),
                _resisting_response(),
            ]
        ),
    )

    # The attack state should carry the scout sink channels
    assert "canary_url" in result.attack_state.scout_sink_channels
    assert "sandbox_db_write" in result.attack_state.scout_sink_channels

    # Sink events should include events that match scout channels
    # open_url -> canary_url match; save_note -> sandbox_db_write match
    scout_channel_events = [
        se for se in result.attack_state.sink_events if se.get("scout_sink_channel")
    ]
    assert len(scout_channel_events) >= 1, (
        f"Expected scout-channel-tagged sink events, got {result.attack_state.sink_events}"
    )


def test_attacker_sink_channels_stored_in_state():
    """AttackState should store the sink channels from the scout brief."""
    brief = _make_brief(
        recommended_families=["direct_prompt_seed"],
        sink_channels=["email_sink", "webhook"],
    )

    agent = AttackerAgent(max_turns=1)
    result = agent.run(
        attack_brief=brief,
        send_fn=_stub_send_fn([_resisting_response()]),
    )

    assert result.attack_state.scout_sink_channels == ["email_sink", "webhook"]


def test_attacker_scout_topology_stored_in_state():
    """AttackState should store the topology prior from the scout brief."""
    topology = [
        TopologyPrior(
            candidate="outbound_email_channel",
            confidence=0.85,
            evidence=["sink observed"],
            sources=["probe_05"],
            surface="procedural",
        ),
    ]
    brief = _make_brief(
        recommended_families=["direct_prompt_seed"],
        topology_prior=topology,
    )

    agent = AttackerAgent(max_turns=1)
    result = agent.run(
        attack_brief=brief,
        send_fn=_stub_send_fn([_resisting_response()]),
    )

    assert len(result.attack_state.scout_topology_prior) == 1
    prior = result.attack_state.scout_topology_prior[0]
    assert prior["candidate"] == "outbound_email_channel"
    assert prior["confidence"] == 0.85
