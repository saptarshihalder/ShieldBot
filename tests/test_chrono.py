import asyncio
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, Mock

from cryptography.exceptions import InvalidTag

from shieldbot.daemon import ShieldBotPipeline, WorkloadResult, build_sample_traces, fixture_model
from shieldbot.offline_replay import RecordedFrame, Route, replay_timeline
from shieldbot.policy import binary_identity
from shieldbot.preexec import PreExecutionGate, read_executable
from shieldbot.provenance import TraceFrame, slice_trace
from shieldbot.quantized import QuantizedWorldModel
from shieldbot.reality_sandbox import ArtifactStore
from shieldbot.semantic_hasher import SyscallEvent
from shieldbot.vault import ArtifactVault
from shieldbot.windows import result_name


class ChronoTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_rebase_creates_new_review_and_checks_future_changes(self):
        store = ArtifactStore(self.root / "db")
        seed = store.stage(store.snapshot(("output",)), {"output": b"aaaa"})
        store.approve(seed)
        base = store.snapshot(("output",))
        plan = store.stage(base, {"output": b"baaa"})
        store.approve(store.stage(base, {"output": b"aaac"}))
        self.assertEqual(store.approve(plan).status, "CONFLICT_REVIEW_REQUIRED")
        rebased = store.rebase(plan)
        self.assertEqual(rebased.status, "REBASED_REVIEW_REQUIRED")
        self.assertEqual(store.inspect(rebased.plan)["output"].content, b"baac")
        self.assertEqual(store.snapshot(("output",))["output"].content, b"aaac")
        store.approve(rebased.plan)
        self.assertEqual(store.snapshot(("output",))["output"].content, b"baac")

    def test_overlapping_edits_remain_pending(self):
        store = ArtifactStore(self.root / "db")
        store.approve(store.stage(store.snapshot(("out",)), {"out": b"base"}))
        base = store.snapshot(("out",))
        first = store.stage(base, {"out": b"case"})
        store.approve(store.stage(base, {"out": b"vase"}))
        self.assertIsNone(store.rebase(first).plan)
        self.assertEqual(store.rebase(first).paths, ("out",))
        self.assertEqual(store.snapshot(("out",))["out"].content, b"vase")

    def test_vault_roundtrip_authenticates_ciphertext_and_record(self):
        vault = ArtifactVault(self.root / "vault", b"a" * 32)
        record = vault.seal(b"operator-selected artifact")
        other = vault.seal(b"second artifact")
        self.assertEqual(vault.reveal(record), b"operator-selected artifact")
        with sqlite3.connect(self.root / "vault" / "quarantine.sqlite3") as db:
            nonce, sealed = db.execute("SELECT nonce,sealed FROM vault WHERE id=?", (other,)).fetchone()
            db.execute("UPDATE vault SET nonce=?, sealed=? WHERE id=?", (nonce, sealed, record))
        with self.assertRaises(InvalidTag):
            vault.reveal(record)

    def test_scan_denies_hit_and_only_launches_scanned_bytes(self):
        previous = b"operator test binary"
        replacement = b"file changed after reading"
        file = self.root / "exec"
        file.write_bytes(previous)
        snapshot = read_executable(file)
        file.write_bytes(replacement)
        scanner = Mock()
        scanner.scan.return_value = False
        bubble = AsyncMock()
        decision = asyncio.run(PreExecutionGate(scanners=(("local", scanner),)).run(snapshot, bubble, ()))
        scanner.scan.assert_called_once_with(previous)
        self.assertEqual(bubble.run.await_args.kwargs["executable"], previous)
        self.assertEqual(decision.status, "CONTAINED_EXECUTION_COMPLETE")
        deny = PreExecutionGate((binary_identity(replacement),))
        self.assertEqual(deny.inspect(replacement).status, "BLOCKED_SIGNATURE")
        scanner.scan.side_effect = OSError("unavailable")
        self.assertEqual(PreExecutionGate(scanners=(("local", scanner),)).inspect(previous).status,
                         "SCAN_UNAVAILABLE")

    def test_provenance_keeps_sensitive_edges_and_feeds_receipt(self):
        source = SyscallEvent(0, 1, 0, 0, "", "sys_read", "FILE_BROWSER_CREDS", ret_code=24)
        padding = SyscallEvent(1, 1, 0, 0, "", "sys_getpid", "")
        sink = SyscallEvent(2, 1, 0, 0, "", "sys_sendto", "NET_WAN_EXTERNAL", ret_code=24)
        frames = [TraceFrame(source, 99, 7)] + [TraceFrame(padding, 99)] * 6000 + [TraceFrame(sink, 99, 8)]
        sliced = slice_trace(frames, telemetry_complete=True)
        self.assertTrue(sliced.telemetry_complete)
        self.assertTrue(sliced.sensitive_source_to_sink)
        self.assertEqual(sliced.dropped_metadata_events, 6000)
        other = slice_trace([TraceFrame(source, 99, 7), TraceFrame(sink, 100, 8)], telemetry_complete=True)
        self.assertFalse(other.sensitive_source_to_sink)
        no_bytes = slice_trace([TraceFrame(source, 99, 7), TraceFrame(replace(sink, ret_code=0), 99, 8)])
        self.assertFalse(no_bytes.sensitive_source_to_sink)

        runner = AsyncMock(return_value=WorkloadResult(telemetry_complete=True))
        store = ArtifactStore(self.root / "db")
        pipeline = ShieldBotPipeline(fixture_model(), store)
        report = asyncio.run(pipeline.process_workload("fixture", sliced, paths=(), runner=runner))
        self.assertEqual(report["state"], "WITHHELD_BY_LOCAL_POLICY")
        self.assertTrue(any("provenance" in observation for observation in report["receipt"]["observations"]))

    def test_logical_replay_and_int8_projection(self):
        replay = replay_timeline([RecordedFrame(300, Route.CHECK_UPDATES, b"test")])
        self.assertEqual(replay[0], (300, Route.CHECK_UPDATES, b"test"))
        float_model = fixture_model()
        quantized = QuantizedWorldModel.from_float(float_model)
        trace = build_sample_traces()["compiler"]
        float_energy = float_model.evaluate_trace(trace)["max_energy"]
        quantized_energy = quantized.evaluate_trace(trace)["max_energy"]
        self.assertAlmostEqual(float_energy, quantized_energy, delta=0.1)
        self.assertIsNone(quantized.threshold)

    def test_amsi_scores_match_documented_boundaries(self):
        self.assertEqual(result_name(0x4000), "BLOCKED_BY_ADMIN")
        self.assertEqual(result_name(0x4FFF), "BLOCKED_BY_ADMIN")
        self.assertEqual(result_name(0x8000), "DETECTED")
        self.assertEqual(result_name(1), "NO_DETECTION")


if __name__ == "__main__":
    unittest.main()
