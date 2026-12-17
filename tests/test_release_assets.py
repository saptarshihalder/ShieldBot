import hashlib
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from tools import android_signing as signing, release_assets as release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)

    def test_source_versions_match(self):
        tag = "v" + json.loads((release.ROOT / "browser-extension/manifest.json").read_bytes())["version"]
        release.check_version(tag)
        for invalid in ("v", "v1.2.3-rc1", "v99.99.99"):
            with self.assertRaises(ValueError):
                release.check_version(invalid)

    def test_extension_is_reproducible_and_rooted(self):
        output = self.path / release.EXTENSION
        release.extension(output)
        first = output.read_bytes()
        release.extension(output)
        self.assertEqual(first, output.read_bytes())
        with zipfile.ZipFile(output) as bundle:
            self.assertIsNone(bundle.testzip())
            self.assertIn("LICENSE", bundle.namelist())
            self.assertNotIn("phishing.test.mjs", bundle.namelist())
            manifest = json.loads(bundle.read("manifest.json"))
            for filename in [manifest["background"]["service_worker"], manifest["action"]["default_popup"],
                             *manifest["icons"].values(), *manifest["content_scripts"][0]["js"],
                             *manifest["web_accessible_resources"][0]["resources"]]:
                self.assertIn(filename, bundle.namelist())

    def test_release_rejects_missing_extra_duplicate_or_changed_files(self):
        names = release.DOWNLOADS
        hashes = ""
        for name in names:
            (self.path / name).write_bytes(name.encode())
            hashes += hashlib.sha256(name.encode()).hexdigest() + "  " + name + "\n"
        for rows, assets in ((hashes, names[:-1]), (hashes, (*names, "untested.apk")),
                             (hashes + hashes, names), ("", names)):
            with self.assertRaises(ValueError):
                release.verify(self.path, rows, assets)
        release.verify(self.path, hashes, (*names, "SHA256SUMS"))
        self.assertEqual((self.path / "SHA256SUMS").read_text(), hashes)
        (self.path / names[0]).write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "differs"):
            release.verify(self.path, hashes, names)

    def test_credential_bootstrap_does_not_overwrite_keys_or_change_pins(self):
        store = self.path / "release.p12"
        store.touch()
        with self.assertRaises(SystemExit):
            signing.create(store, "unused")
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "a" * 64)) as run:
            with self.assertRaises(SystemExit):
                signing.configure(store, "unused", "b" * 64)
            self.assertEqual(run.call_count, 1)

    def test_only_stdin_for_gh_secret_values(self):
        store = self.path / "release.p12"
        store.write_bytes(b"fixture")
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "a" * 64)) as run:
            with patch("builtins.input", return_value="BACKED UP"):
                signing.configure(store, "not-a-real-password", "a" * 64)
            self.assertEqual(run.call_count, 5)
            for call in run.call_args_list[1:]:
                self.assertNotIn("not-a-real-password", str(call.args))
                self.assertIsInstance(call.kwargs["input"], bytes)
