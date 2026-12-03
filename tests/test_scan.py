import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from shieldbot.preexec import PreExecutionGate
from shieldbot.scan import ArchiveBudget, FileScan


def archive(entries, compression=zipfile.ZIP_DEFLATED):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression=compression) as writer:
        for name, content in entries:
            writer.writestr(name, content)
    return data.getvalue()


@unittest.skipUnless(sys.platform == "linux", "uses Linux descriptor traversal")
class FileScanTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.sample = b"ShieldBot inert signature fixture"
        self.digest = hashlib.sha256(self.sample).hexdigest()
        self.gate = PreExecutionGate((self.digest,))

    def run_scan(self, path, gate=None):
        reports = []
        totals = FileScan(gate or self.gate, reports.append).run(path)
        self.assertEqual(reports[-1]["type"], "summary")
        return totals, reports

    def test_tree_and_nested_members_by_content(self):
        leaf = "../unpacked"
        nested = archive([(leaf, self.sample)])
        (self.root / "download").write_bytes(archive([("inner.data", nested), ("empty", b"")]))
        (self.root / "readme").write_text("hello")
        totals, reports = self.run_scan(self.root)
        self.assertEqual((totals.files, totals.members, totals.matches, totals.incomplete), (2, 3, 1, 0))
        match, = [line for line in reports if line["type"] == "match"]
        self.assertEqual(match["members"], ("inner.data", leaf))
        self.assertEqual(match["sha256"], self.digest)
        self.assertEqual({p.name for p in self.root.iterdir()}, {"download", "readme"})

    def test_skips_symlinks_and_special_files(self):
        visible = self.root / "visible"
        visible.mkdir()
        hidden = self.root / "outside"
        hidden.write_bytes(self.sample)
        (visible / "link").symlink_to(hidden)
        (visible / "folder").symlink_to(self.root)
        os.mkfifo(visible / "pipe")
        totals, _ = self.run_scan(visible)
        self.assertEqual((totals.files, totals.excluded, totals.matches), (0, 3, 0))
        self.assertEqual(self.run_scan(visible / "link")[0].exit_code, 2)
        self.assertEqual(self.run_scan(visible / "missing")[0].exit_code, 2)

    def test_unavailable_engine_is_incomplete_and_keeps_other_hits(self):
        broken = Mock()
        broken.scan.side_effect = RuntimeError("unavailable")
        other = Mock()
        other.scan.return_value = True
        (self.root / "a").write_bytes(b"a")
        totals, reports = self.run_scan(self.root, PreExecutionGate(scanners=(("a", broken), ("b", other))))
        self.assertEqual((totals.matches, totals.incomplete, totals.exit_code), (1, 1, 1))
        self.assertIn("a", reports[1]["reason"])
        totals, _ = self.run_scan(self.root, PreExecutionGate(scanners=(("a", broken),)))
        self.assertEqual(totals.exit_code, 2)

    def test_archive_limits_and_corruption_are_visible(self):
        file = self.root / "archive.zip"
        nested = archive([("a", self.sample)])
        file.write_bytes(archive([("middle", archive([("inner", nested)]))]))
        totals, reports = self.run_scan(file)
        self.assertEqual(totals.exit_code, 2)
        self.assertIn("ZIP nesting limit", [line.get("reason") for line in reports])
        file.write_bytes(nested)
        with patch("shieldbot.scan._MAX_ZIP_READ", 20):
            self.assertEqual(self.run_scan(file)[0].exit_code, 2)
        file.write_bytes(b"truncated")
        self.assertEqual(self.run_scan(file)[0].exit_code, 2)
        file.write_bytes(archive([("wide", b"12345"), ("narrow", b"123")]))
        with patch("shieldbot.scan.ArchiveBudget", return_value=ArchiveBudget(expanded=6)):
            totals, _ = self.run_scan(file)
            self.assertEqual((totals.members, totals.incomplete), (1, 1))
        with patch("shieldbot.scan.ArchiveBudget", return_value=ArchiveBudget(members=1)):
            totals, _ = self.run_scan(file)
            self.assertEqual((totals.members, totals.incomplete), (1, 1))

    def test_unsupported_member_does_not_hide_siblings(self):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as writer:
            writer.writestr("unsupported", b"fixture", compress_type=zipfile.ZIP_BZIP2)
            writer.writestr("target", self.sample)
        file = self.root / "document"
        file.write_bytes(raw.getvalue())
        totals, _ = self.run_scan(file)
        self.assertEqual((totals.matches, totals.incomplete, totals.exit_code), (1, 1, 1))

    def test_cli_emits_parseable_records_and_exit_codes(self):
        file = self.root / "line\nbreak"
        denied = self.root / "hashes"
        denied.write_text(self.digest)
        for content, expected in ((self.sample, 1), (b"", 0)):
            file.write_bytes(content)
            result = subprocess.run([sys.executable, "-m", "shieldbot", "scan", str(file),
                                     "--denylist", str(denied)], capture_output=True, text=True)
            records = [json.loads(line) for line in result.stdout.splitlines()]
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertEqual(records[0]["engines"], ["shieldbot_native", "local_sha256"])
            self.assertEqual(records[-1]["files"], 1)
            self.assertEqual(records[-1]["matches"], expected)
