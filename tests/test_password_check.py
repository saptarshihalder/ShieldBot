import getpass
import hashlib
import io
import sys
import tempfile
import unittest
import warnings
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from shieldbot.password_check import build_index, exposure_count, main, record_count


class PasswordCheckTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "sha1.txt"
        self.index = self.root / "index"
        self.passwords = {"fixture": 37, "另一份": 12, "test space ": 9}
        self.source.write_bytes(b"\r\n".join(sorted(
            f"{hashlib.sha1(text.encode()).hexdigest().upper()}:{count}".encode()
            for text, count in self.passwords.items())))

    def test_exact_lookup_unicode_and_trailing_space(self):
        self.assertEqual(build_index(self.source, self.index), 3)
        with self.index.open("rb") as index:
            rows = record_count(index)
            for password, count in self.passwords.items():
                self.assertEqual(exposure_count(index, rows, password), count)
            self.assertEqual(exposure_count(index, rows, "test space"), 0)
            self.assertEqual(exposure_count(index, rows, ""), 0)

    def test_partial_build_is_never_published(self):
        first = b"0" * 40 + b":1\n"
        for data in (b"", first + b"bad", first * 2, b"F" * 40 + b":2\n" + first,
                     b"0" * 40 + b":18446744073709551616", b"0" * 40 + b":0", b"x" * 5000):
            self.source.write_bytes(data)
            with self.assertRaises(ValueError):
                build_index(self.source, self.index)
            self.assertEqual(list(self.root.iterdir()), [self.source])
        self.index.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            build_index(self.source, self.index)
        self.assertEqual(self.index.read_bytes(), b"original")

    def test_damaged_length_fails_before_prompting(self):
        build_index(self.source, self.index)
        self.index.write_bytes(self.index.read_bytes()[:-1])
        with patch.object(sys, "argv", ["password-check", "check", str(self.index)]), \
             patch("getpass.getpass") as prompt, redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit:
            main()
        self.assertEqual(exit.exception.code, 2)
        prompt.assert_not_called()

    def test_no_echo_fallback_or_password_in_output(self):
        build_index(self.source, self.index)
        with patch.object(sys, "argv", ["password-check", "check", str(self.index)]):
            for password, code in (("fixture", 1), ("private unknown input", 0)):
                with patch("getpass.getpass", return_value=password), redirect_stdout(io.StringIO()) as output, \
                     self.assertRaises(SystemExit) as exit:
                    main()
                self.assertEqual(exit.exception.code, code)
                self.assertNotIn(password, output.getvalue())
                self.assertNotIn(hashlib.sha1(password.encode()).hexdigest(), output.getvalue())
            with patch("getpass.getpass", side_effect=lambda _: warnings.warn("echo", getpass.GetPassWarning)), \
                 redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit:
                main()
            self.assertEqual(exit.exception.code, 2)
