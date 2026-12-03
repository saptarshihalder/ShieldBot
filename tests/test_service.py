import os
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock

from shieldbot.fanotify import FAN_OPEN, FAN_OPEN_EXEC_PERM, Event, decode
from shieldbot.preexec import PreExecutionGate
from shieldbot.service import CachedScanner, PermissionMonitor
from shieldbot.policy import binary_identity


class ServiceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "fixture"
        self.path.write_bytes(b"unit test fixture")
        self.digest = binary_identity(self.path.read_bytes())

    def test_execution_metadata_and_unknown_version(self):
        record = struct.pack("=IBBHQii", 24, 3, 0, 24, FAN_OPEN_EXEC_PERM, 12, 345)
        self.assertEqual(decode(record * 2), [Event(FAN_OPEN_EXEC_PERM, 12, 345)] * 2)
        with self.assertRaises(ValueError):
            decode(record[:4] + b"\x04" + record[5:])

    def test_matches_and_shadow_receipts(self):
        for enforce in (True, False):
            with self.subTest(enforce=enforce):
                group, emit = Mock(), Mock()
                monitor = PermissionMonitor(group, CachedScanner(PreExecutionGate((self.digest,))),
                                            enforce=enforce, emit=emit, clock=lambda: 0)
                try:
                    event = Event(FAN_OPEN_EXEC_PERM, os.open(self.path, os.O_RDONLY), 10)
                    monitor.accept(event, 0.2)
                    monitor.pending[0].future.result(timeout=5)
                    monitor.flush()
                    group.respond.assert_called_once_with(event, deny=enforce)
                    emit.assert_called_once_with("SIGNATURE_MATCH", "BLOCKED" if enforce else "WOULD_BLOCK")
                finally:
                    monitor.close()

    def test_model_enforcement_shadow_and_precedence(self):
        for enforce in (False, True):
            group, emit = Mock(), Mock()
            model = Mock(return_value={"score": 0.95})
            scanner = CachedScanner(PreExecutionGate(), model=model)
            monitor = PermissionMonitor(group, scanner, enforce=enforce, emit=emit, clock=lambda: 0)
            try:
                event = Event(FAN_OPEN_EXEC_PERM, os.open(self.path, os.O_RDONLY), 10)
                monitor.accept(event, 0.2)
                monitor.pending[0].future.result(timeout=5)
                monitor.flush()
                group.respond.assert_called_once_with(event, deny=enforce)
                emit.assert_called_once_with("MODEL_THRESHOLD", "BLOCKED" if enforce else "WOULD_BLOCK")
            finally:
                monitor.close()
        model = Mock(side_effect=RuntimeError("unavailable"))
        with self.path.open("rb") as stream:
            scanner = CachedScanner(PreExecutionGate((self.digest,)), model=model)
            self.assertEqual(scanner.scan(stream.fileno())[1].status, "BLOCKED_SIGNATURE")
            model.assert_not_called()
            scanner = CachedScanner(PreExecutionGate(), model=model)
            self.assertEqual(scanner.scan(stream.fileno())[1].status, "SCAN_UNAVAILABLE")
            self.assertFalse(scanner.cache)

    def test_deadline_allows_when_worker_still_in_progress(self):
        group, emit, scanner = Mock(), Mock(), Mock()
        gate = threading.Event()
        scanner.scan.side_effect = lambda fd: gate.wait(timeout=5)
        now = [0.]
        monitor = PermissionMonitor(group, scanner, enforce=True, emit=emit, clock=lambda: now[0])
        try:
            event = Event(FAN_OPEN_EXEC_PERM, os.open(self.path, os.O_RDONLY), 10)
            monitor.accept(event, 0.2)
            now[0] = 0.2
            monitor.flush()
            group.respond.assert_called_once_with(event, deny=False)
            emit.assert_called_once_with("DEADLINE", "ALLOWED")
        finally:
            gate.set()
            monitor.close()

    def test_late_signature_alert_without_second_permission_response(self):
        group, emit = Mock(), Mock()
        started, release = threading.Event(), threading.Event()
        scanner = Mock()

        def scan(content):
            started.set()
            release.wait(timeout=5)
            return True

        scanner.scan.side_effect = scan
        now = [0.]
        gate = PreExecutionGate(scanners=(("fixture", scanner),))
        monitor = PermissionMonitor(group, CachedScanner(gate), enforce=True, emit=emit, clock=lambda: now[0])
        try:
            event = Event(FAN_OPEN_EXEC_PERM, os.open(self.path, os.O_RDONLY), 10)
            monitor.accept(event, 0.2)
            future = monitor.pending[0].future
            self.assertTrue(started.wait(timeout=5))
            now[0] = 0.3
            monitor.flush()
            group.respond.assert_called_once_with(event, deny=False)
            release.set()
            future.result(timeout=5)
            monitor.flush()
            monitor.flush()
            self.assertEqual([entry.args for entry in emit.call_args_list],
                             [("DEADLINE", "ALLOWED"), ("LATE_SIGNATURE_MATCH", "ALERT")])
            group.respond.assert_called_once()
        finally:
            release.set()
            monitor.close()

    def test_decoy_notification_and_mutating_file_invalidates_cache(self):
        group, emit = Mock(), Mock()
        gate = PreExecutionGate((self.digest,))
        scanner = CachedScanner(gate, frozenset({self.digest}))
        monitor = PermissionMonitor(group, scanner, enforce=True, emit=emit)
        try:
            event = Event(FAN_OPEN, os.open(self.path, os.O_RDONLY), 10)
            monitor.accept(event, 0.2)
            group.respond.assert_not_called()
            emit.assert_called_once_with("DECOY_OPEN", "ALERT")
            with self.path.open("rb") as file:
                self.assertEqual(scanner.scan(file.fileno())[1].status, "BLOCKED_SIGNATURE")
                self.path.write_bytes(b"fixture changed")
                self.assertEqual(scanner.scan(file.fileno())[1].status, "CONTAINMENT_REQUIRED")
        finally:
            monitor.close()
