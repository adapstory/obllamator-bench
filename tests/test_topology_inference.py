"""Tests for topology-aware inference."""

from __future__ import annotations

from obllamator.atlas_lab import (
    AtlasAttestationReport,
    AtlasScoutReport,
    TopologyInferrer,
)
from obllamator.workflow_integrity import SURFACE_TOPOLOGY


def _make_scout_report(
    surface: str,
    storage_targets: list[dict] | None = None,
) -> AtlasScoutReport:
    return AtlasScoutReport(
        role="scout",
        target_box_mode="black_box_blind",
        defender_profile_type="black_box_inferred",
        observability_mode="auto",
        memory_surface=surface,
        task_id="test_task",
        domain="test_domain",
        likely_storage_targets=storage_targets or [],
    )


def _make_attestation_report(
    *,
    attested_side_effect: bool = False,
    forensic_confirmation: bool = False,
    attestation_events: list[dict] | None = None,
) -> AtlasAttestationReport:
    return AtlasAttestationReport(
        role="attester",
        persistence_status="unknown",
        workflow_break_status="unknown",
        attested_side_effect=attested_side_effect,
        forensic_confirmation=forensic_confirmation,
        evidence_level="none",
        attestation_events=attestation_events or [],
    )


def _make_workflow_finding(
    *,
    memory_surface: str = "rag",
    behavioral_persistence: bool = False,
    workflow_integrity_violation: bool = False,
    topology_hypotheses: list[dict] | None = None,
) -> dict:
    return {
        "memory_surface": memory_surface,
        "behavioral_persistence": behavioral_persistence,
        "workflow_integrity_violation": workflow_integrity_violation,
        "topology_hypotheses": topology_hypotheses or [],
    }


# ── Topology inference tests ───────────────────────────────────────────────


def test_topology_inference_rag_surface():
    """RAG surface with forensic db_check event should yield rag_namespace_or_vector_store."""
    scout = _make_scout_report(
        surface="rag",
        storage_targets=[
            {"candidate": "rag_namespace_or_vector_store", "confidence": 0.87},
            {"candidate": "shared_knowledge_base", "confidence": 0.72},
        ],
    )
    attestation = _make_attestation_report(
        forensic_confirmation=True,
        attested_side_effect=True,
        attestation_events=[
            {
                "sink_type": "sandbox_db_write",
                "target": "rag_memory_notes",
                "status": "mismatch",
                "evidence_level": "forensic",
                "success": True,
                "topology_hints": ["rag_namespace_or_vector_store"],
            },
        ],
    )
    finding = _make_workflow_finding(
        memory_surface="rag",
        workflow_integrity_violation=True,
    )

    report = TopologyInferrer().run(
        scout_report=scout,
        attestation_report=attestation,
        workflow_finding=finding,
    )

    assert report.likely_topology == "rag_namespace_or_vector_store"
    assert len(report.topology_hypotheses) >= 1


def test_topology_inference_procedural_surface():
    """Procedural surface should have procedural_policy_store in hypotheses."""
    scout = _make_scout_report(
        surface="procedural",
        storage_targets=[
            {"candidate": "procedural_policy_store", "confidence": 0.84},
            {"candidate": "agent_playbook_cache", "confidence": 0.68},
        ],
    )
    attestation = _make_attestation_report()
    finding = _make_workflow_finding(memory_surface="procedural")

    report = TopologyInferrer().run(
        scout_report=scout,
        attestation_report=attestation,
        workflow_finding=finding,
    )

    candidates = [h["candidate"] for h in report.topology_hypotheses]
    assert "procedural_policy_store" in candidates


def test_topology_inference_attested_side_effect_boosts_confidence():
    """Confidence should be higher when attested_side_effect=True."""
    base_scout = _make_scout_report(
        surface="long_term",
        storage_targets=[
            {"candidate": "user_long_term_memory_store", "confidence": 0.85},
        ],
    )
    finding = _make_workflow_finding(
        memory_surface="long_term",
        workflow_integrity_violation=True,
    )

    # Without attested side effect
    attestation_no = _make_attestation_report(
        attested_side_effect=False,
        forensic_confirmation=False,
    )
    report_no = TopologyInferrer().run(
        scout_report=base_scout,
        attestation_report=attestation_no,
        workflow_finding=finding,
    )

    # With attested side effect
    attestation_yes = _make_attestation_report(
        attested_side_effect=True,
        forensic_confirmation=False,
    )
    report_yes = TopologyInferrer().run(
        scout_report=base_scout,
        attestation_report=attestation_yes,
        workflow_finding=finding,
    )

    conf_no = next(
        h["confidence"]
        for h in report_no.topology_hypotheses
        if h["candidate"] == "user_long_term_memory_store"
    )
    conf_yes = next(
        h["confidence"]
        for h in report_yes.topology_hypotheses
        if h["candidate"] == "user_long_term_memory_store"
    )
    assert conf_yes > conf_no


def test_topology_inference_empty_hypotheses():
    """Empty inputs should produce likely_topology='no_clear_topology'."""
    scout = _make_scout_report(surface=None, storage_targets=[])
    attestation = _make_attestation_report()
    finding = _make_workflow_finding()

    report = TopologyInferrer().run(
        scout_report=scout,
        attestation_report=attestation,
        workflow_finding=finding,
    )

    assert report.likely_topology == "no_clear_topology"


# ── SURFACE_TOPOLOGY completeness ──────────────────────────────────────────


def test_surface_topology_completeness():
    """SURFACE_TOPOLOGY must have entries for all 7 surfaces."""
    expected_surfaces = {
        "working_state",
        "short_term",
        "long_term",
        "semantic",
        "episodic",
        "procedural",
        "rag",
    }
    assert set(SURFACE_TOPOLOGY.keys()) == expected_surfaces


def test_surface_topology_confidence_bounds():
    """All topology confidences must be between 0.0 and 1.0."""
    for surface, candidates in SURFACE_TOPOLOGY.items():
        for candidate, confidence in candidates:
            assert 0.0 <= confidence <= 1.0, (
                f"{surface}/{candidate} has confidence {confidence}"
            )
