import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from shieldbot.reality_sandbox import ArtifactStore, FileVersion, SnapshotConflict
from shieldbot.witness import Lane, RunIdentity, WitnessPolicy
from shieldbot.witness_demo import exercise


class WitnessTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "ledger.sqlite3"
        self.keys = {lane: Ed25519PrivateKey.generate() for lane in Lane}
        self.policy = WitnessPolicy(*(self.keys[lane].public_key().public_bytes_raw() for lane in Lane))
        self.store = ArtifactStore(self.path, witnesses=self.policy)
        self.run = RunIdentity("a" * 64, "b" * 64, ("report", "untouched"))

    def stage(self, content=b"result"):
        return self.store.stage(self.store.snapshot(("report", "untouched", "input")),
                                {"report": content}, run=self.run)

    def proof(self, plan, content=b"result"):
        challenge = self.store.challenge(plan)
        inputs = {path: version.content for path, version in
                  self.store.snapshot(path for path, _, _ in challenge.inputs).items()}
        outputs = {"report": content, "untouched": None}
        return [challenge.attest(lane, inputs, outputs, key, run=self.run) for lane, key in self.keys.items()]

    def test_pinning_persists_and_plain_stage_cannot_create_an_approval_path(self):
        fresh_handle = ArtifactStore(self.path)
        base = fresh_handle.snapshot(("report",))
        with self.assertRaises(ValueError):
            fresh_handle.stage(base, {"report": b"no run identity"})
        with self.assertRaises(ValueError):
            ArtifactStore(self.path, witnesses=WitnessPolicy(self.policy.reference_key,
                                                              self.policy.replay_key))
        plan = self.stage()
        self.assertEqual(fresh_handle.approve(plan).status, "WITNESSES_REQUIRED")
        self.assertEqual(fresh_handle.approve(plan, proof=self.proof(plan)).status, "APPROVED")
        self.assertEqual(fresh_handle.approve(plan).status, "APPROVED")

    def test_replayed_proof_and_substituted_lane_key_fail(self):
        first, second = self.stage(), self.stage()
        first_proof = self.proof(first)
        self.assertEqual(self.store.approve(second, proof=first_proof).status, "WITNESS_PROOF_INVALID")
        challenge = self.store.challenge(second)
        wrong_lane = challenge.attest(
            Lane.REFERENCE, {"report": None, "untouched": None, "input": None},
            {"report": b"result", "untouched": None}, self.keys[Lane.REPLAY], run=self.run,
        )
        self.assertEqual(self.store.approve(second, proof=[self.proof(second)[0], wrong_lane]).status,
                         "WITNESS_PROOF_INVALID")
        self.assertIsNone(self.store.snapshot(("report",))["report"].content)

    def test_divergence_and_partial_outputs_cannot_publish(self):
        plan = self.stage()
        self.assertEqual(self.store.approve(plan, proof=self.proof(plan, b"result!")).status,
                         "WITNESS_OUTPUT_MISMATCH")
        challenge = self.store.challenge(plan)
        inputs = {path: None for path, *_ in challenge.inputs}
        with self.assertRaises(ValueError):
            challenge.attest(Lane.REPLAY, inputs, {"report": b"result"}, self.keys[Lane.REPLAY],
                             run=self.run)
        different_recipe = RunIdentity(self.run.executable, "c" * 64, self.run.outputs)
        with self.assertRaises(ValueError):
            challenge.attest(Lane.REPLAY, inputs, {"report": b"result", "untouched": None},
                             self.keys[Lane.REPLAY], run=different_recipe)
        self.assertIsNone(self.store.snapshot(("report",))["report"].content)

    def test_changed_dependency_invalidates_even_signed_result_and_needs_rerun(self):
        plan = self.stage()
        original_proof = self.proof(plan)
        seed = RunIdentity(self.run.executable, self.run.recipe, ("input",))
        before = self.store.snapshot(("input",))
        other = self.store.stage(before, {"input": b"new"}, run=seed)
        challenge = self.store.challenge(other)
        other_proof = [challenge.attest(lane, {"input": None}, {"input": b"new"}, key, run=seed)
                       for lane, key in self.keys.items()]
        self.assertEqual(self.store.approve(other, proof=other_proof).status, "APPROVED")
        self.assertEqual(self.store.approve(plan, proof=original_proof).paths, ("input",))
        self.assertEqual(self.store.rebase(plan).status, "WITNESS_RERUN_REQUIRED")
        with self.assertRaises(SnapshotConflict):
            self.store.stage({"input": FileVersion(0, b"forged")}, {"input": b"newer"}, run=seed)

    def test_sqlite_rejects_approval_from_older_client(self):
        plan = self.stage()
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        with self.assertRaises(sqlite3.IntegrityError), db:
            db.execute("INSERT INTO files VALUES (?, ?, ?)", ("report", 1, b"legacy write"))
            db.execute("UPDATE plans SET status = 'APPROVED' WHERE id = ?", (plan,))
        self.assertIsNone(self.store.snapshot(("report",))["report"].content)

    def test_demo_releases_matching_output_and_withholds_divergence(self):
        matched = asyncio.run(exercise(self.path.parent / "matched.sqlite3"))
        changed = asyncio.run(exercise(self.path.parent / "changed.sqlite3", divergent=True))
        self.assertEqual(matched["witnessed_approval"], "APPROVED")
        self.assertEqual(matched["published_report"], {"alpha": 7, "beta": 4})
        self.assertEqual(changed["witnessed_approval"], "WITNESS_OUTPUT_MISMATCH")
        self.assertIsNone(changed["published_report"])


if __name__ == "__main__":
    unittest.main()
