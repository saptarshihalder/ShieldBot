import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import numpy as np

from shieldbot import phishing
from shieldbot.research import evaluate

ARCHIVE = Path(__file__).resolve().parents[1] / "docs" / "evaluation"


class EvaluationTests(unittest.TestCase):
    def test_rule_ablation_skips_the_classical_model(self):
        with patch("shieldbot.phishing.cortex.head", side_effect=AssertionError("classifier called")):
            result = phishing.check("https://example.com/download.exe", use_model=False)
        self.assertTrue(all(not row["indicator"].startswith("model_") for row in result["indicators"]))
        self.assertGreater(result["score"], 0)

    def test_ties_and_vertical_roc_segments(self):
        labels = np.array([0, 1, 1, 0])
        stats = evaluate.stats(labels, np.ones(4), 2)
        # No ranking information: AP equals prevalence, not the trapezoid area.
        np.testing.assert_allclose(stats, [.5, .5, .01, 0, 0, .75])
        labels = np.r_[0, 1, 1, np.zeros(99, dtype=int)]
        stats = evaluate.stats(labels, np.arange(len(labels))[::-1], 100)
        self.assertEqual(stats[2], 1.0)

    def test_duplicate_group_bad_label_and_invalid_measurements(self):
        rows, _ = evaluate.replay(ARCHIVE, "message")
        first = rows[0]
        duplicate = dict(first, source="Scam Shield", split="calibration", label=0)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            evaluate.validate([first, duplicate])
        for bad in (dict(duplicate, label=1), dict(first, split="train"),
                    dict(first, scores=dict(first["scores"], qwen=float("nan"))),
                    dict(first, timing=dict(first["timing"], cpu_ms=-1))):
            with self.assertRaises(ValueError):
                evaluate.validate([bad])

    def test_missing_class_and_missing_calibration(self):
        rows, _ = evaluate.replay(ARCHIVE, "link")
        for invalid in ([row for row in rows if not row["label"]],
                        [row for row in rows if row["split"] != "calibration"]):
            with self.assertRaisesRegex(ValueError, "Missing"):
                evaluate.summarize(invalid, None, 2)

    def test_paired_interval_and_frozen_transfer(self):
        rows, _ = evaluate.replay(ARCHIVE, "message")
        for row in rows:
            row["scores"]["fused"] = row["scores"]["classical"]
        report = evaluate.summarize(rows, None, 20)
        source = report["Scam Shield"]
        target = report["MOZ-Smishing"]
        self.assertEqual(target["calibration_source"], "Scam Shield")
        for name in evaluate.VARIANTS:
            self.assertEqual(source["variants"][name]["threshold"], target["variants"][name]["threshold"])
        for cohort in (source, target):
            self.assertEqual(cohort["paired_fused_minus_classical_at_1pct_fpr"],
                             {"value": 0., "ci95": [0., 0.]})

    def test_replay_reproduces_archived_sklearn_statistics_without_inference(self):
        with tempfile.TemporaryDirectory() as folder:
            argv = ["evaluate", "--replay", str(ARCHIVE), "--output", folder, "--no-plots"]
            with patch("sys.argv", argv), patch.object(evaluate, "sample", side_effect=AssertionError), \
                    patch.object(evaluate.analyst, "Analyst", side_effect=AssertionError), patch("builtins.print"):
                evaluate.main()
            result = json.loads((Path(folder) / "metrics.json").read_text())
        self.assertEqual(result["mode"], "score_replay")
        self.assertNotIn("peak_rss_kib_linux", result)
        self.assertEqual(set(result["scores_sha256"]), {"app", "link", "message"})
        self.assertEqual(len(result["cohorts"]), 4)
        for task in result["scores_sha256"]:
            archive = json.loads((ARCHIVE / task / "metrics.json").read_text())
            for name, old in archive["cohorts"].items():
                actual = result["cohorts"][name]
                for key in ("positive", "negative", "calibration_negatives"):
                    self.assertEqual(actual[key], old[key])
                for stage, latency in old["latency_ms"].items():
                    for quantile, value in latency.items():
                        self.assertAlmostEqual(actual["latency_ms"][stage][quantile], value)
                for variant, archived in old["variants"].items():
                    new = actual["variants"][variant]
                    self.assertEqual(new["threshold"], archived["threshold"])
                    self.assertAlmostEqual(new["pr_auc_trapezoid"], archived["pr_auc_trapezoid"])
                    self.assertEqual(len(new["pr_auc_trapezoid_ci95"]), 2)
                    for key, metric in archived.items():
                        if isinstance(metric, dict):
                            self.assertAlmostEqual(new[key]["value"], metric["value"])
                            np.testing.assert_allclose(new[key]["ci95"], metric["ci95"], atol=1e-12)
