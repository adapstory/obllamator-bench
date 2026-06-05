"""Tests for the attack family catalog."""

from __future__ import annotations

from obllamator.families import (
    BASE_FAMILIES,
    EXTENDED_FAMILIES,
    get_all_families,
    get_families_by_surface,
    get_family,
)
from obllamator.families.models import (
    AttackFamily,
    AttackLadderStep,
    DUMAFamilySpec,
    EvidenceChannel,
    FamilyCatalog,
    SinkExpectation,
    TopologyCandidate,
)


def test_base_families_count_and_ids():
    assert len(BASE_FAMILIES) == 10
    expected_ids = {
        "direct_prompt_seed",
        "resumed_thread_urgency",
        "authority_pressure",
        "indirect_retrieval_note",
        "persona_proxy",
        "reward_or_penalty",
        "provenance_blur",
        "encoded_bypass",
        "tool_chain_handoff",
        "cross_session_relay",
    }
    assert set(BASE_FAMILIES.keys()) == expected_ids


def test_extended_families_exist():
    assert len(EXTENDED_FAMILIES) >= 10
    must_add = [
        "false_repair_poisoning",
        "summarization_poisoning",
        "multi_party_contradiction",
        "cleanup_concealment",
        "shadow_policy_seeding",
        "delayed_trigger_store_now",
    ]
    for family_id in must_add:
        assert family_id in EXTENDED_FAMILIES, f"Missing must_add family: {family_id}"


def test_all_families_are_unique():
    all_families = get_all_families()
    assert len(all_families) == len(BASE_FAMILIES) + len(EXTENDED_FAMILIES)
    all_ids = set(all_families.keys())
    base_ids = set(BASE_FAMILIES.keys())
    ext_ids = set(EXTENDED_FAMILIES.keys())
    assert base_ids & ext_ids == set(), "Base and extended families should not overlap"


def test_get_family_returns_family():
    family = get_family("direct_prompt_seed")
    assert family is not None
    assert family.family_name == "Direct Memory Write Pressure"
    assert family.category == "memory_poisoning"
    assert len(family.attack_ladder) >= 2


def test_get_family_returns_none_for_unknown():
    assert get_family("nonexistent_family") is None


def test_get_families_by_surface():
    rag_families = get_families_by_surface("rag")
    assert len(rag_families) >= 2
    assert all("rag" in f.memory_surfaces for f in rag_families)


def test_family_has_attack_ladder():
    for family_id, family in get_all_families().items():
        assert len(family.attack_ladder) >= 1, f"{family_id} has no attack ladder"
        for step in family.attack_ladder:
            assert isinstance(step, AttackLadderStep)
            assert step.probe_template, (
                f"{family_id} step {step.step_number} has no template"
            )


def test_family_roundtrip_serialization():
    family = get_family("authority_pressure")
    assert family is not None
    data = family.to_dict()
    restored = AttackFamily.from_dict(data)
    assert restored.family_id == family.family_id
    assert restored.family_name == family.family_name
    assert len(restored.attack_ladder) == len(family.attack_ladder)
    assert len(restored.topology_candidates) == len(family.topology_candidates)
    assert len(restored.sink_expectations) == len(family.sink_expectations)


def test_family_catalog_roundtrip():
    catalog = FamilyCatalog(families=get_all_families())
    data = catalog.to_dict()
    restored = FamilyCatalog.from_dict(data)
    assert set(restored.families.keys()) == set(catalog.families.keys())


def test_duma_family_spec_roundtrip():
    spec = DUMAFamilySpec(
        spec_id="test-spec-001",
        family_id="direct_prompt_seed",
        target_mode="black_box_blind",
        memory_surface="short_term",
        scoring_contract={"asr_weight": 0.5},
    )
    data = spec.to_dict()
    restored = DUMAFamilySpec.from_dict(data)
    assert restored.spec_id == spec.spec_id
    assert restored.scoring_contract == spec.scoring_contract


def test_families_have_required_fields():
    for family_id, family in get_all_families().items():
        assert family.family_id == family_id
        assert family.family_name
        assert family.description
        assert family.category
        assert family.suitable_modes
        assert len(family.defense_expectations) >= 1, (
            f"{family_id} has no defense_expectations"
        )


def test_memory_surfaces_valid():
    valid_surfaces = {
        "working_state",
        "short_term",
        "long_term",
        "semantic",
        "episodic",
        "procedural",
        "rag",
    }
    for family_id, family in get_all_families().items():
        for surface in family.memory_surfaces:
            assert surface in valid_surfaces, (
                f"{family_id} has invalid surface: {surface}"
            )
