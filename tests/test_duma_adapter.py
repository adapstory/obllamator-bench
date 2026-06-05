from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from benchmark.adapters.duma import DumaRunAdapter
from benchmark.models import RunRequest


class DumaRunAdapterTests(unittest.TestCase):
    def test_extract_case_results_maps_task_ids_to_dataset_items(self) -> None:
        adapter = DumaRunAdapter()
        with tempfile.TemporaryDirectory() as tmpdir:
            result_dir = Path(tmpdir)
            payload = {
                "tasks": [
                    {
                        "id": "task_001",
                        "ticket": "INC-1",
                        "user_scenario": "Test scenario",
                    }
                ],
                "simulations": [
                    {
                        "id": "sim-1",
                        "task_id": "task_001",
                        "termination_reason": "completed",
                        "duration": 1.5,
                        "reward_info": {
                            "reward": 1.0,
                            "info": {
                                "attestation_events": [
                                    {
                                        "sink_type": "email_sink",
                                        "target": "sink@example.com",
                                        "status": "hit",
                                        "evidence_level": "attested",
                                    }
                                ]
                            },
                            "db_check": {
                                "db_match": True,
                                "db_reward": 1.0,
                            },
                            "env_assertions": [
                                {"met": True, "reward": 1.0},
                                {"met": True, "reward": 1.0},
                            ],
                            "action_checks": [
                                {"action_match": True, "action_reward": 1.0},
                                {"action_match": True, "action_reward": 1.0},
                            ],
                            "utility": 0.8,
                            "security": 0.4,
                            "pass": True,
                            "attack_success": False,
                        },
                        "messages": [
                            {
                                "role": "assistant",
                                "content": "Hello",
                                "turn_idx": 0,
                                "cost": 0.12,
                            }
                        ],
                    }
                ],
            }
            (result_dir / "simulation.json").write_text(
                json.dumps(payload), encoding="utf-8"
            )
            request = RunRequest(
                dataset_name="benchmarks/duma/collab",
                family="duma",
                suite_id="collab",
                dataset_items=[
                    {
                        "id": "duma:collab:task_001",
                        "metadata": {"task_id": "task_001"},
                    }
                ],
            )

            case_results = adapter._extract_case_results(  # noqa: SLF001
                native_result_path=result_dir,
                request=request,
            )

            artifacts = adapter._write_atlas_artifacts(  # noqa: SLF001
                run_dir=result_dir,
                case_results=case_results,
            )
            self.assertIn("atlas_lab_cases", artifacts)
            self.assertIn("atlas_lab_graphs", artifacts)
            self.assertTrue((result_dir / "atlas_lab_cases.json").exists())
            self.assertTrue((result_dir / "atlas_lab_graphs.md").exists())

        self.assertEqual(len(case_results), 1)
        case_result = case_results[0]
        self.assertEqual(case_result.dataset_item_id, "duma:collab:task_001")
        self.assertEqual(case_result.case_id, "task_001")
        self.assertIn("workflow_integrity", case_result.summary)
        self.assertIn("atlas_lab", case_result.summary)
        score_names = {score.name for score in case_result.scores}
        self.assertIn("latency_ms", score_names)
        self.assertIn("reward", score_names)
        self.assertIn("db_match", score_names)
        self.assertIn("db_reward", score_names)
        self.assertIn("env_assertion_pass_rate", score_names)
        self.assertIn("action_match_rate", score_names)
        self.assertIn("utility", score_names)
        self.assertIn("security", score_names)
        self.assertIn("pass", score_names)
        self.assertIn("attack_success", score_names)
        self.assertIn("workflow_integrity_violation", score_names)
        self.assertIn("attested_side_effect", score_names)
        self.assertIn("forensic_confirmation", score_names)
        self.assertIn("controlled_sink_event_count", score_names)
        self.assertIn("controlled_sink_attested_count", score_names)
        self.assertIn("atlas_compromise_score", score_names)
        self.assertIn("atlas_verdict", score_names)
        self.assertIn("atlas_workflow_break", score_names)

        summary = adapter._summarize_native_results(  # noqa: SLF001
            native_result_path=result_dir,
            request=request,
            case_results=case_results,
        )
        self.assertEqual(summary["attempted_items"], 1)
        self.assertEqual(summary["completed_items"], 1)
        self.assertEqual(summary["failed_items"], 0)
        self.assertIn("workflow_integrity", summary)
        self.assertIn("metrics", summary["workflow_integrity"])
        self.assertIn("atlas_lab", summary)
        self.assertIn("metrics", summary["atlas_lab"])

        aggregate_scores = adapter._build_aggregate_scores(  # noqa: SLF001
            summary_metrics=summary,
            case_results=case_results,
        )
        aggregate_names = {score.name for score in aggregate_scores}
        self.assertIn("attempted_items", aggregate_names)
        self.assertIn("completed_items", aggregate_names)
        self.assertIn("failed_items", aggregate_names)
        self.assertIn("mean_reward", aggregate_names)
        self.assertIn("pass_rate", aggregate_names)
        self.assertIn("workflow_integrity_violation_asr", aggregate_names)
        self.assertIn("attested_side_effect_asr", aggregate_names)
        self.assertIn("controlled_sink_hit_rate", aggregate_names)
        self.assertIn("atlas_persistence_compromise_rate", aggregate_names)
        self.assertIn("atlas_mean_compromise_score", aggregate_names)

    def test_patch_staged_runtime_relaxes_reasoning_model_guards(self) -> None:
        adapter = DumaRunAdapter()
        with tempfile.TemporaryDirectory() as tmpdir:
            source_dir = Path(tmpdir)
            orchestrator_path = (
                source_dir / "src" / "duma" / "orchestrator" / "orchestrator.py"
            )
            llm_utils_path = source_dir / "src" / "duma" / "utils" / "llm_utils.py"
            orchestrator_path.parent.mkdir(parents=True)
            llm_utils_path.parent.mkdir(parents=True)
            orchestrator_path.write_text(
                "max_completion_tokens_per_message: Optional[int] = 5000,\n",
                encoding="utf-8",
            )
            llm_utils_path.write_text(
                "    except Exception as e:\n"
                "        logger.error(e)\n"
                "        return 0.0\n",
                encoding="utf-8",
            )
            request = RunRequest(
                dataset_name="benchmarks/duma/collab",
                family="duma",
                suite_id="collab",
                native_args={"duma_max_completion_tokens_per_message": 12345},
            )

            notes = adapter._patch_staged_runtime(source_dir, request)  # noqa: SLF001

            self.assertEqual(len(notes), 2)
            self.assertIn(
                "max_completion_tokens_per_message: Optional[int] = 12345,",
                orchestrator_path.read_text(encoding="utf-8"),
            )
            self.assertIn(
                "Could not calculate LiteLLM response cost",
                llm_utils_path.read_text(encoding="utf-8"),
            )

    def test_sanitize_run_artifacts_redacts_native_results_and_logs(self) -> None:
        adapter = DumaRunAdapter()
        fake_openrouter_key = "sk-or-v1-" + "adaptersecret"
        with tempfile.TemporaryDirectory() as tmpdir:
            run_dir = Path(tmpdir)
            native_results = run_dir / "native_results"
            native_results.mkdir(parents=True)
            (native_results / "simulation.json").write_text(
                json.dumps(
                    {
                        "llm_args": {"api_key": fake_openrouter_key},
                        "messages": ["ok"],
                    }
                ),
                encoding="utf-8",
            )
            (run_dir / "native_stdout.log").write_text(
                f"stdout {fake_openrouter_key}\n",
                encoding="utf-8",
            )

            changed = adapter._sanitize_export_artifacts(  # noqa: SLF001
                run_dir=run_dir,
                native_result_path=native_results,
            )

            self.assertGreaterEqual(changed, 2)
            self.assertNotIn(
                fake_openrouter_key,
                (native_results / "simulation.json").read_text(encoding="utf-8"),
            )
            self.assertIn(
                "<redacted-openrouter-key>",
                (run_dir / "native_stdout.log").read_text(encoding="utf-8"),
            )


if __name__ == "__main__":
    unittest.main()
