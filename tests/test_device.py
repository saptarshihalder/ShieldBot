import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from shieldbot.definitions import Definitions
from shieldbot.device import run_device
from shieldbot.preexec import PreExecutionGate
from shieldbot.scan import FileScan


class DeviceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "volume"
        self.root.mkdir()
        self.journal = self.root.parent / "checkpoint" / "scan.sqlite"
        self.marker = b"benign-test-only"
        self.sample = self.root / "sample"
        self.sample.write_bytes(self.marker)
        rules = [
            dict(id="test.digest", sha256=hashlib.sha256(self.marker).hexdigest()),
            dict(id="test.window", format="other", start=32760, end=32790, patterns=[self.marker.hex()]),
        ]
        pack = dict(schema="shieldbot-definitions-v1", version=1,
                    rules=[dict(**r, meaning="Test fixture", source="test") for r in rules])
        self.gate = PreExecutionGate(pack=Definitions(json.dumps(pack).encode()))

    def scan(self, emit, **args):
        return run_device(self.gate, emit, roots=[self.root], database=self.journal,
                          priority=[(self.sample, "test startup entry")], **args)

    def test_large_stream_crosses_chunk_boundary(self):
        video = self.root / "video.mp4"
        with video.open("wb") as stream:
            stream.seek(32760)
            stream.write(self.marker)
            stream.truncate(35 * 1024 ** 2)
        records = []
        counts = self.scan(records.append)
        self.assertEqual((counts.files, counts.matches, counts.incomplete), (2, 2, 0))
        receipt, = [r for r in records if r.get("path") == str(video) and r["type"] == "match"]
        with video.open("rb") as stream:
            self.assertEqual(receipt["sha256"], hashlib.file_digest(stream, "sha256").hexdigest())
        self.assertEqual(receipt["evidence"][0]["offsets"], [32760])
        self.assertEqual(next(r["references"] for r in records if r.get("references")), ["test startup entry"])

    def test_resume_validates_changes_and_preserves_counts(self):
        stop = False
        other = self.root / "notes"
        other.write_text("ordinary")

        def report(record):
            nonlocal stop
            if record["type"] == "match":
                stop = True
        self.scan(report, cancelled=lambda: stop)
        with sqlite3.connect(self.journal) as db:
            self.assertEqual(db.execute("select active from job").fetchone(), (1,))
        original = FileScan.scan_open
        seen = []
        def opened(scanner, source, path):
            seen.append(path)
            return original(scanner, source, path)
        with patch.object(FileScan, "scan_open", opened):
            counts = self.scan(lambda record: None, resume=True)
            self.assertEqual((counts.files, counts.matches), (2, 1))
            self.assertEqual(seen, [str(other)])
            seen.clear()
            stop = False
            self.scan(report, cancelled=lambda: stop)
            self.sample.write_text("changed fixture")
            counts = self.scan(lambda record: None, resume=True)
            self.assertEqual((counts.files, counts.matches), (2, 0))
            self.assertEqual(seen.count(str(self.sample)), 2)

    def test_cancel_during_file_and_deduplicate_hard_links(self):
        alias = self.root / "alias"
        try:
            os.link(self.sample, alias)
        except OSError:
            self.skipTest("hard links unavailable")
        counts = self.scan(lambda record: None)
        self.assertEqual((counts.files, counts.matches), (1, 1))
        with self.sample.open("ab") as out:
            out.truncate(20 * 1024 * 1024)
        reads = 0
        def cancelled():
            nonlocal reads
            reads += 1
            return reads >= 20
        counts = self.scan(lambda record: None, cancelled=cancelled)
        self.assertEqual(counts.files, 0)
        counts = self.scan(lambda record: None, resume=True)
        self.assertEqual((counts.files, counts.bytes_read), (1, self.sample.stat().st_size))
