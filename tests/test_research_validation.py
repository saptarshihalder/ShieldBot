import json
import tempfile
import unittest
from pathlib import Path

import numpy as np

from shieldbot.alerts import records
from shieldbot.research.signature_candidates import build_candidates
from shieldbot.research.static_model import calibrate, elf_features, load_corpus, rates


class ResearchTests(unittest.TestCase):
    def test_false_positive_budget_and_packed_slice(self):
        scores = np.array([0.05] * 998 + [0.60, 0.9])
        threshold = calibrate(scores)
        self.assertEqual(int((scores >= threshold).sum()), 1)
        records = [{"label": 0, "packed_clean": index >= 998} for index in range(1000)]
        records.append({"label": 1})
        result = rates(records, np.append(scores, 0.8), threshold)
        self.assertEqual(result["observed_fpr"], 0.001)
        self.assertEqual(result["observed_tpr"], 1)
        self.assertEqual(result["packed_clean_fpr"], 0.5)

    def test_paired_fixtures_do_not_cross_the_split(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "fixtures.jsonl"
            items = [dict(split=split, sha256=str(index) * 64, group="same-package",
                          label=0, features=[1]) for index, split in enumerate(("train", "test"))]
            file.write_text("\n".join(json.dumps(item) for item in items))
            with self.assertRaisesRegex(ValueError, "related files"):
                load_corpus(file)

    @unittest.skipUnless(Path("/usr/bin/true").is_file(), "requires a local ELF fixture")
    def test_elf_features(self):
        values = elf_features(Path("/usr/bin/true").read_bytes())
        self.assertEqual(len(values), 267)
        self.assertAlmostEqual(sum(values[11:]), 1)
        with self.assertRaises(ValueError):
            elf_features(b"ELF")

    def test_metadata_drops_clean_collisions_and_untrusted_names(self):
        document = {"query_status": "ok", "data": [
            {"sha256_hash": "a" * 64},
            {"sha256_hash": "b" * 64, "signature": 'untrusted"rule'},
            {"sha256_hash": "malformed"},
        ]}
        rules, result = build_candidates(document, frozenset({"a" * 64}))
        self.assertEqual(result["clean_collisions_dropped"], 1)
        self.assertEqual(result["hashes"], ["b" * 64])
        self.assertNotIn("untrusted", rules)

    def test_shadow_export_only_has_closed_fields(self):
        line = {"schema": "shieldbot-service-v1", "timestamp": 1, "mode": "shadow",
                "event": "SIGNATURE_MATCH", "decision": "WOULD_BLOCK",
                "hostname": "my-private-host", "path": "some/path", "summary": "untrusted"}
        receipt = next(records([json.dumps(line)]))
        self.assertEqual(receipt["decision"], "WOULD_BLOCK")
        self.assertNotIn("hostname", receipt)
        self.assertNotIn("path", receipt)
        self.assertNotEqual(receipt["summary"], "untrusted")
