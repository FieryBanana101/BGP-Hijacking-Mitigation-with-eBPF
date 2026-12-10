"""Offline unit tests for extended dataset, prompt strategies, benchmark, and report suite."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import runner
from experiments import benchmark as b
from experiments import generate_dataset as gd
from experiments import report as rep


class ExtendedDatasetAndReportTests(unittest.TestCase):
    def test_generated_dataset_balanced_and_leak_free(self):
        scenarios = gd.build_scenarios()
        self.assertEqual(len(scenarios), 60)
        attacks = [s for s in scenarios if s["expected_attack_detected"]]
        benign = [s for s in scenarios if not s["expected_attack_detected"]]
        self.assertEqual(len(attacks), 30)
        self.assertEqual(len(benign), 30)
        names = [s["name"] for s in scenarios]
        self.assertEqual(len(names), len(set(names)))
        forbidden = ("hijack", "rogue", "unauthorized", "attack", "malicious")
        for s in scenarios:
            text = s["simulated_telemetry"].lower()
            for word in forbidden:
                self.assertNotIn(word, text, f"Leak word '{word}' in {s['name']}")

    def test_prompt_ablation_and_metrics(self):
        scenarios = gd.build_scenarios()[:4]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sc_path = root / "scenarios.json"
            sc_path.write_text(json.dumps(scenarios), encoding="utf-8")
            out_dir = root / "results"
            argv = [
                "benchmark",
                "--models", "mock-a",
                "--strategies", "standard", "policy_aware",
                "--repeats", "1",
                "--warmup", "0",
                "--scenarios", str(sc_path),
                "--output", str(out_dir),
                "--no-charts",
            ]
            attack_resp = {
                "attack_detected": True,
                "attack_type": "sub_prefix_hijack",
                "target_cidr": scenarios[0]["expected_target_prefix"],
                "filter_mode": 1,
            }
            with patch("sys.argv", argv), \
                 patch.object(b.runner, "prompt_qwen_bgp_triage", return_value=attack_resp), \
                 patch.object(b.runner, "prompt_bgp_triage", return_value=attack_resp):
                self.assertEqual(b.main(), 0)

            res_file = next(out_dir.glob("*/results.json"))
            data = json.loads(res_file.read_text(encoding="utf-8"))
            self.assertEqual(len(data["summary"]), 2)
            self.assertIn("f1_score", data["summary"][0])
            self.assertIn("false_positive_rate", data["summary"][0])

    def test_prompt_strategy_validation(self):
        with self.assertRaises(ValueError):
            runner._build_triage_prompt("test", strategy="unknown")
        p1 = runner._build_triage_prompt("test", strategy="standard")
        p2 = runner._build_triage_prompt("test", strategy="policy_aware")
        self.assertNotEqual(p1, p2)
        self.assertIn("authorized_asns", p2)

    def test_report_generates_markdown_and_latex(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            llm_file = root / "llm.json"
            llm_file.write_text(json.dumps({
                "trials": [{
                    "model": "qwen2.5-coder:1.5b",
                    "strategy": "policy_aware",
                    "status": "ok",
                    "subtype": "sub_prefix_hijack",
                    "expected_detected": True,
                    "classification_correct": True,
                    "type_correct": True,
                    "target_correct": True,
                    "confusion": "tp",
                    "latency_s": 1.25,
                }]
            }), encoding="utf-8")
            res_file = root / "research.json"
            res_file.write_text(json.dumps({
                "trials": [{
                    "n_as": 6,
                    "method": "xdp_lpm",
                    "status": "passed",
                    "compile_s": 0.0,
                    "attach_s": 0.04,
                    "map_update_s": 0.003,
                    "deployment_s": 0.003,
                    "convergence_s": 1.4,
                    "blast_radius_pct": 100.0,
                    "baseline_mbps": 95.2,
                    "unaffected_mbps": 94.8,
                }]
            }), encoding="utf-8")
            out_dir = root / "pres"
            argv = [
                "report",
                "--llm-results", str(llm_file),
                "--research-results", str(res_file),
                "--output", str(out_dir),
                "--no-charts",
            ]
            with patch("sys.argv", argv):
                self.assertEqual(rep.main(), 0)
            md = (out_dir / "summary_tables.md").read_text(encoding="utf-8")
            tex = (out_dir / "summary_tables.tex").read_text(encoding="utf-8")
            self.assertIn("qwen2.5-coder:1.5b", md)
            self.assertIn("xdp_lpm", md)
            self.assertIn("\\begin{table}", tex)
            self.assertTrue((out_dir / "presentation_summary.json").exists())
            self.assertTrue((out_dir / "llm_summary.csv").exists())
            self.assertTrue((out_dir / "ebpf_methods.csv").exists())
            self.assertTrue((out_dir / "as_scaling.csv").exists())


if __name__ == "__main__":
    unittest.main()
