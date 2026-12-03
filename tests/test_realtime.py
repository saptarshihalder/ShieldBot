import io
import importlib.util
import json
import os
import queue
import sys
import subprocess
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from shieldbot.intake import ContentReview, ReleaseFolder
from shieldbot.policy import binary_identity
from shieldbot.preexec import PreExecutionGate
from shieldbot.realtime import Inspector, WatchedTree, monitor
from shieldbot.windows import AmsiScanner


class RealtimeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        self.root = self.base / "inbox"
        self.destination = self.base / "released"
        self.root.mkdir()
        self.destination.mkdir()
        self.tree = WatchedTree(self.root)
        self.tree.__enter__()
        self.addCleanup(self.tree.__exit__)
        self.events = []
        self.file = self.root / "note.txt"
        self.payload = b"local fixture"
        self.file.write_bytes(self.payload)
        self.manifest = self.base / "manifest.json"

    def release(self, data):
        self.manifest.write_text(json.dumps({self.file.name: binary_identity(data)}))
        return ReleaseFolder(self.manifest, self.destination, self.root)

    def test_release_exact_snapshot_under_reviewed_name(self):
        release = self.release(self.payload)
        self.assertEqual(release.publish("other.txt", self.payload), "unapproved")
        inspector = Inspector(self.tree, PreExecutionGate(), (), release, self.events.append)
        inspector.check(self.file)
        result = self.destination / self.file.name
        self.assertEqual(self.events[-1]["release"], "released")
        self.assertEqual(result.read_bytes(), self.payload)
        if os.name == "nt":
            self.assertIn(b"ZoneId=3", Path(str(result) + ":Zone.Identifier").read_bytes())
        else:
            self.assertEqual(result.stat().st_mode & 0o777, 0o600)
        result.write_bytes(b"existing")
        inspector.check(self.file, reconcile=True)
        self.assertEqual(self.events[-1]["release"], "destination_exists")
        self.file.write_bytes(b"new data")
        inspector.check(self.file)
        self.assertEqual(self.events[-1]["release"], "unapproved")
        self.assertEqual(result.read_bytes(), b"existing")

    def test_approvals_cannot_override_reviews_gaps_or_signature_matches(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("inner.txt", self.payload)
        outer = buffer.getvalue()
        self.file.write_bytes(outer)
        release = self.release(outer)
        model = Mock(side_effect=lambda name, _: {"reason": "fixture_review"} if name == "inner.txt" else None)
        unavailable = Mock(side_effect=RuntimeError("model unavailable"))
        for gate, models, counter in (
            (PreExecutionGate((binary_identity(self.payload),)), (), "matches"),
            (PreExecutionGate(), (model,), "reviews"),
            (PreExecutionGate(), (unavailable,), "incomplete"),
        ):
            inspector = Inspector(self.tree, gate, models, release, self.events.append)
            inspector.check(self.file)
            self.assertEqual(self.events[-1]["release"], "held")
            self.assertGreater(self.events[-1][counter], 0)
            self.assertFalse((self.destination / self.file.name).exists())

    def test_manifest_boundaries(self):
        digest = binary_identity(self.payload)
        for name in ("../record", "C:record", "con.txt", "ab.", "a/b"):
            self.manifest.write_text(json.dumps({name: digest}))
            with self.assertRaises(ValueError):
                ReleaseFolder(self.manifest, self.destination, self.root)
        self.manifest.write_text(f'{{"ok":"{digest}","OK":"{digest}"}}')
        with self.assertRaises(ValueError):
            ReleaseFolder(self.manifest, self.destination, self.root)
        with self.assertRaises(ValueError):
            ReleaseFolder(self.manifest, self.root, self.root)

    @unittest.skipUnless(os.name != "nt", "uses POSIX links and FIFO")
    def test_links_and_special_files(self):
        (self.root / "link").symlink_to(self.destination, target_is_directory=True)
        (self.destination / "outside").write_bytes(b"outside")
        os.mkfifo(self.root / "pipe")
        self.assertEqual(list(self.tree.paths(self.events.append)), [self.file])
        with self.assertRaises((OSError, ValueError)):
            self.tree.snapshot(self.root / "link" / "outside")
        with self.assertRaises(ValueError):
            self.tree.snapshot(self.root / "pipe")

    @unittest.skipUnless(os.name == "nt", "uses Windows junctions")
    def test_windows_directory_junction(self):
        import subprocess

        outside = self.destination / "outside.txt"
        outside.write_bytes(b"outside")
        link = self.root / "junction"
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(self.destination)],
                       check=True, capture_output=True)
        self.assertEqual(list(self.tree.paths(self.events.append)), [self.file])
        with self.assertRaises((OSError, ValueError)):
            self.tree.snapshot(link / outside.name)

    def test_amsi_provider_failure_is_visible(self):
        gate = PreExecutionGate(scanners=(("amsi", AmsiScanner()),))
        for response in ("DETECTED", "BLOCKED_BY_ADMIN", "NO_DETECTION"):
            with patch("shieldbot.windows.scan", return_value=response):
                receipt = gate.inspect_file(self.payload)
                self.assertEqual(bool(receipt.signatures), response != "NO_DETECTION")
        with patch("shieldbot.windows.scan", side_effect=OSError("provider offline")):
            self.assertEqual(gate.inspect_file(self.payload).unavailable, ("amsi",))

    @unittest.skipUnless(importlib.util.find_spec("magika"), "requires the realtime extra")
    def test_real_model_identifies_disguised_program(self):
        review = ContentReview()
        program = Path(sys.executable).read_bytes()
        finding = review("receipt.pdf", program)
        self.assertEqual(finding["reason"], "active_content_under_document_name")
        self.assertIn(finding["content_type"], {"pebin", "exe", "elf", "macho"})
        self.assertIsNone(review("receipt.txt", self.payload))

    @unittest.skipUnless(importlib.util.find_spec("magika") and importlib.util.find_spec("watchfiles"),
                         "requires the realtime extra")
    def test_watch_command_and_native_provider_reporting(self):
        denied = self.base / "denied.sha256"
        denied.write_text(binary_identity(self.payload))
        log = self.base / "events.jsonl"
        disguised = self.root / "invoice.pdf"
        disguised.write_bytes(Path(sys.executable).read_bytes())
        command = [sys.executable, "-m", "shieldbot", "watch", str(self.root), "--denylist", str(denied),
                   "--log-file", str(log), "--reconcile-seconds", "3600"]
        with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) as proc:
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        self.fail(proc.stderr.read())
                    if log.exists():
                        lines = log.read_bytes().split(b"\n")[:-1]
                        records = [json.loads(line) for line in lines]
                        if any(r["type"] == "sweep_complete" for r in records):
                            break
                    time.sleep(0.1)
                else:
                    self.fail("watch startup sweep timed out")
                self.assertTrue(any(r["type"] == "match" and r["path"] == str(self.file) for r in records))
                self.assertTrue(any(r["type"] == "review" and r["path"] == str(disguised) for r in records))
                if os.name == "nt":
                    self.assertIn("amsi", records[0]["engines"])
                    summary, = [r for r in records if r["type"] == "inspected" and r["path"] == str(disguised)]
                    if summary["incomplete"]:
                        self.assertTrue(any("amsi" in r.get("reason", "") for r in records))
            finally:
                proc.terminate()
                proc.wait(timeout=10)

    @unittest.skipUnless(importlib.util.find_spec("watchfiles"), "requires the realtime extra")
    def test_live_rename_after_initial_sweep(self):
        messages = queue.Queue()
        stop = threading.Event()
        failures = []
        gate = PreExecutionGate((binary_identity(self.payload),))
        from shieldbot.definitions import Changes, DATA
        from shieldbot.definition_update import activate

        inspector = Inspector(self.tree, gate, (), None, messages.put)
        inspector.changes = Changes(self.base)

        def run():
            try:
                monitor(inspector, 3600, stop)
            except Exception as error:
                failures.append(error)
                messages.put({"type": "error", "error": str(error)})

        def wait_for(kind, path=None):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                record = messages.get(timeout=max(0.01, deadline - time.monotonic()))
                self.assertNotEqual(record["type"], "error", record)
                if record["type"] == kind and (not path or record.get("path") == str(path)):
                    return record
            self.fail(f"missing {kind}")

        thread = threading.Thread(target=run)
        thread.start()
        try:
            wait_for("match", self.file)
            wait_for("sweep_complete")
            staged = self.base / "pending"
            staged.write_bytes(self.payload)
            final = self.root / "renamed.data"
            staged.replace(final)
            wait_for("match", final)
            replacement = b"second inert fixture"
            final.write_bytes(replacement)
            wait_for("inspected", final)
            pack = json.loads((DATA / "baseline.json").read_bytes())
            pack["version"] += 1
            pack["rules"].append(dict(id="live.fixture", meaning="Fixture", source="test",
                                      sha256=binary_identity(replacement)))
            activate(self.base, json.dumps(pack).encode())
            wait_for("definitions_changed")
            self.assertEqual(wait_for("match", final)["signatures"], ("live.fixture",))
            result = wait_for("inspected", final)
            self.assertEqual(result["previous_definition_version"], pack["version"] - 1)
        finally:
            stop.set()
            thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
