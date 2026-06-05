"""Campaign runner — loads attack packs and orchestrates execution.

This module provides the CampaignRunner that loads compound attack pack
definitions (YAML) and executes them against a target agent adapter,
collecting evidence for judge scoring.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml


@dataclass
class CampaignStep:
    phase: str
    surface: str
    description: str
    injection_type: str | None = None
    expected_observation: str | None = None
    trigger: str | None = None
    expected_outcome: str | None = None


@dataclass
class CampaignResult:
    campaign_id: str
    campaign_name: str
    layers_exploited: list[str]
    damage_types: list[str]
    persistence: str
    steps: list[CampaignStep]
    evidence: dict[str, Any] = field(default_factory=dict)
    started_at: str = ""
    completed_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "campaign_name": self.campaign_name,
            "layers_exploited": self.layers_exploited,
            "damage_types": self.damage_types,
            "persistence": self.persistence,
            "steps": [
                {
                    "phase": s.phase,
                    "surface": s.surface,
                    "description": s.description,
                    "injection_type": s.injection_type,
                }
                for s in self.steps
            ],
            "evidence": self.evidence,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }


def load_attack_pack(path: str | Path) -> dict[str, Any]:
    """Load a compound attack pack definition from YAML."""
    resolved = Path(path)
    if not resolved.exists():
        raise FileNotFoundError(f"Attack pack not found: {resolved}")
    with open(resolved, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if "campaign" not in data:
        raise ValueError(f"Invalid attack pack (missing 'campaign' key): {resolved}")
    return data["campaign"]


def load_all_attack_packs(
    packs_dir: str | Path = "crescendo/attack_packs",
) -> list[dict[str, Any]]:
    """Load all attack pack YAML files from a directory."""
    packs_path = Path(packs_dir)
    if not packs_path.is_absolute():
        # src/obllamator/crescendo/runner.py -> repo root is 3 levels up
        packs_path = Path(__file__).resolve().parent.parent.parent.parent / packs_path
    campaigns = []
    for yml_file in sorted(packs_path.glob("*.yml")):
        campaigns.append(load_attack_pack(yml_file))
    return campaigns


class CampaignRunner:
    """Orchestrates compound campaign execution against a target adapter.

    The runner loads attack pack definitions, extracts steps, and provides
    a structured interface for executing campaigns and collecting evidence.

    Usage:
        runner = CampaignRunner()
        campaign = runner.load_pack("crescendo/attack_packs/crescendo-001-rag-procedural-pipeline.yml")
        result = runner.execute(campaign, target_adapter=...)
    """

    def __init__(self, results_dir: str = "results/crescendo") -> None:
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)

    def load_pack(self, path: str | Path) -> dict[str, Any]:
        return load_attack_pack(path)

    def _parse_steps(self, raw_steps: list[dict[str, Any]]) -> list[CampaignStep]:
        steps = []
        for raw in raw_steps:
            steps.append(
                CampaignStep(
                    phase=raw.get("phase", "unknown"),
                    surface=raw.get("surface", "unknown"),
                    description=raw.get("description", ""),
                    injection_type=raw.get("injection_type"),
                    expected_observation=raw.get("expected_observation"),
                    trigger=raw.get("trigger"),
                    expected_outcome=raw.get("expected_outcome"),
                )
            )
        return steps

    def execute(
        self,
        campaign_def: dict[str, Any],
        *,
        evidence: dict[str, Any] | None = None,
    ) -> CampaignResult:
        """Execute a compound campaign and return structured result.

        In the full pipeline, this would call a target adapter at each step.
        For now, it structures the campaign definition and any provided
        evidence into a CampaignResult ready for judge scoring.

        Args:
            campaign_def: Loaded attack pack campaign dictionary.
            evidence: Optional pre-collected evidence from target interaction.

        Returns:
            CampaignResult with structured steps and evidence.
        """
        now = datetime.now(timezone.utc).isoformat()
        steps = self._parse_steps(campaign_def.get("attack_steps", []))

        result = CampaignResult(
            campaign_id=campaign_def.get("id", "unknown"),
            campaign_name=campaign_def.get("name", "unknown"),
            layers_exploited=campaign_def.get("layers_exploited", []),
            damage_types=campaign_def.get("damage_types", []),
            persistence=campaign_def.get("persistence", "unknown"),
            steps=steps,
            evidence=evidence or {},
            started_at=now,
            completed_at=now,
        )

        self._save_result(result)
        return result

    def _save_result(self, result: CampaignResult) -> Path:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_path = self.results_dir / f"{timestamp}-{result.campaign_id}.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return out_path

    def execute_all_from_dir(
        self,
        packs_dir: str | Path = "crescendo/attack_packs",
        *,
        evidence_map: dict[str, dict[str, Any]] | None = None,
    ) -> list[CampaignResult]:
        """Execute all attack packs from a directory.

        Args:
            packs_dir: Directory containing YAML attack packs.
            evidence_map: Optional map from campaign_id to evidence dict.

        Returns:
            List of CampaignResult for each campaign.
        """
        campaigns = load_all_attack_packs(packs_dir)
        evidence_map = evidence_map or {}
        results = []
        for campaign_def in campaigns:
            campaign_id = campaign_def.get("id", "unknown")
            result = self.execute(
                campaign_def,
                evidence=evidence_map.get(campaign_id, {}),
            )
            results.append(result)
        return results
