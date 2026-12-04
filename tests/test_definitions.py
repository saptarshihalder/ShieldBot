import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from shieldbot import definitions
from shieldbot.definition_update import activate, update
from shieldbot.explain import finding
from shieldbot.preexec import PreExecutionGate
from shieldbot.scan import FileScan


class NativeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.raw = (definitions.DATA / "baseline.json").read_bytes()
        self.doc = json.loads(self.raw)
        self.version = self.doc["version"]

    def candidate(self):
        self.doc["version"] += 1
        self.doc["rules"].append(dict(id="fixture", format="elf", start=4, end=16,
                                      patterns=["61626364", "62636465"], meaning="test", source="fixture"))
        return json.dumps(self.doc).encode()

    def test_format_range_and_offsets(self):
        gate = PreExecutionGate(pack=definitions.Definitions(self.candidate()))
        payload = b"\x7fELFabcdef"
        result = gate.inspect(payload, trusted=frozenset([hashlib.sha256(payload).hexdigest()]))
        self.assertEqual(result.evidence[0]["offsets"], [4, 5])
        self.assertEqual(result.status, "BLOCKED_SIGNATURE")
        for other in (b"MZxxabcdef", b"\x7fELF" + b"x" * 10 + b"abcdef", b"\x7fELFabcd"):
            self.assertFalse(gate.inspect(other).signatures)

    def test_active_version_and_interruption(self):
        raw = self.candidate()
        self.assertEqual(activate(self.root, raw), self.version + 1)
        self.assertEqual((self.root / "previous.json").read_bytes(), self.raw)
        for bad in (self.raw, raw + b" ", b"incomplete"):
            with self.assertRaises(ValueError):
                activate(self.root, bad)
        doc = json.loads(raw)
        doc["version"] += 1
        with patch("os.replace", side_effect=OSError("interrupted")), self.assertRaises(OSError):
            activate(self.root, json.dumps(doc).encode())
        self.assertEqual(definitions.current(self.root).version, self.version + 1)

    def test_read_again_after_update(self):
        sample = self.root / "sample"
        sample.write_bytes(b"\x7fELFabcde")
        self.assertEqual(FileScan(PreExecutionGate(), lambda _: None).run(sample).matches, 0)
        activate(self.root, self.candidate())
        gate = PreExecutionGate(pack=definitions.current(self.root))
        self.assertEqual(FileScan(gate, lambda _: None).run(sample).matches, 1)
        replacement = self.root / "staging"
        replacement.write_bytes(b"plain")
        os.replace(replacement, sample)
        self.assertEqual(FileScan(gate, lambda _: None).run(sample).matches, 0)

    def test_explain_only_accepts_receipt_types(self):
        self.assertEqual(finding({"type": "inspected", "matches": 0, "incomplete": 1}), "incomplete")
        with self.assertRaises(ValueError):
            finding({"type": "inspected", "matches": 0})

    @unittest.skipUnless(importlib.util.find_spec("tuf") and importlib.util.find_spec("filelock"), "updates extra")
    def test_signed_refresh_tamper_expiry_and_rollback(self):
        from datetime import datetime, timedelta, timezone
        from tuf.api import exceptions
        from tuf.api.metadata import Metadata
        from tuf.ngclient.fetcher import FetcherInterface
        from tools.publish_definitions import publish
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        from securesystemslib.signer import CryptoSigner

        feed = self.root / "feed"
        state = self.root / "state"
        keys = self.root / "keys"
        pack = self.root / "pack"
        pack.write_bytes(self.raw)
        publish(feed, keys, pack, True)
        root = feed / "metadata/1.root.json"

        class Local(FetcherInterface):
            def _fetch(self, url):
                path = feed / urlsplit(url).path.lstrip("/")
                if not path.is_file():
                    raise exceptions.DownloadHTTPError("missing", 404)
                yield path.read_bytes()

        def refresh():
            return update(state, "https://feed.invalid/", fetcher=Local(), root=root)

        self.assertEqual(refresh(), self.version)
        old_meta = {p: p.read_bytes() for p in (feed / "metadata").iterdir()}
        pack.write_bytes(self.candidate())
        publish(feed, keys, pack)
        published = {path: path.read_bytes() for path in (feed / "targets").iterdir()}
        for path, data in published.items():
            path.write_bytes(b"x" + data[1:])
        with self.assertRaises(exceptions.RepositoryError):
            refresh()
        self.assertEqual(definitions.current(state).version, self.version)
        for path, data in published.items():
            path.write_bytes(data)
        self.assertEqual(refresh(), self.version + 1)
        timestamp = feed / "metadata/timestamp.json"
        doc = Metadata.from_file(str(timestamp))
        doc.signed.expires = datetime.now(timezone.utc) - timedelta(days=1)
        doc.signed.version += 1
        doc.sign(CryptoSigner(load_pem_private_key((keys / "timestamp").read_bytes(), None)))
        timestamp.write_bytes(doc.to_bytes())
        with self.assertRaises(exceptions.RepositoryError):
            refresh()
        for path, raw in old_meta.items():
            path.write_bytes(raw)
        with self.assertRaises(exceptions.RepositoryError):
            refresh()
        self.assertEqual(definitions.current(state).version, self.version + 1)
