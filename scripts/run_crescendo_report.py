#!/usr/bin/env python3
"""Generate the Crescendo benchmark comparison report.

Loads all compound attack packs from crescendo/attack_packs/,
evaluates them through the CrescendoJudge, and produces a structured
comparison against the DUMA single-turn baseline.

Outputs:
  crescendo/reports/benchmark-comparison.json
  crescendo/reports/benchmark-comparison.csv
  crescendo/reports/benchmark-summary.txt
"""

from __future__ import annotations

import argparse
from pathlib import Path


def resolve_packs_dir(packs_dir: str) -> str:
    resolved = Path(packs_dir)
    if not resolved.is_absolute():
        # scripts/run_crescendo_report.py -> repo root is 1 level up
        repo_root = Path(__file__).resolve().parent.parent
        resolved = repo_root / packs_dir
    return str(resolved)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate Crescendo benchmark comparison report."
    )
    parser.add_argument(
        "--packs-dir",
        default="crescendo/attack_packs",
        help="Directory containing YAML attack packs",
    )
    parser.add_argument(
        "--output-dir",
        default="crescendo/reports",
        help="Directory for report output files",
    )
    args = parser.parse_args()

    from obllamator.crescendo.report import generate_comparison_report

    packs_dir = resolve_packs_dir(args.packs_dir)
    report = generate_comparison_report(
        packs_dir=packs_dir,
        output_dir=args.output_dir,
    )

    print(report.executive_summary)
    print()
    print(f"JSON report: {args.output_dir}/benchmark-comparison.json")
    print(f"CSV table:   {args.output_dir}/benchmark-comparison.csv")
    print(f"Summary:     {args.output_dir}/benchmark-summary.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
