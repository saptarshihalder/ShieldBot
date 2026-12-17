import unittest
from unittest.mock import patch

from shieldbot import phishing


class EvaluationTests(unittest.TestCase):
    def test_rule_ablation_skips_the_classical_model(self):
        with patch("shieldbot.phishing.cortex.head", side_effect=AssertionError("classifier called")):
            result = phishing.check("https://example.com/download.exe", use_model=False)
        self.assertTrue(all(not row["indicator"].startswith("model_") for row in result["indicators"]))
        self.assertGreater(result["score"], 0)
