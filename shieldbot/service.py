"""Bounded Linux execution decisions and local shadow-mode receipts."""
from __future__ import annotations

import argparse
import concurrent.futures
import errno
import json
import os
import queue
import select
import signal
import stat
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, replace
from pathlib import Path

from . import definitions, heuristics
from .intake import ExecutableReview
from .fanotify import FAN_OPEN, FAN_OPEN_EXEC_PERM, FAN_Q_OVERFLOW, Event, Fanotify
from .preexec import (MAX_EXECUTABLE_BYTES, PreExecutionGate,
                      ScanReceipt, YaraX, read_digests)

_DEADLINE = 0.2
_WORKERS = 4
_MAX_PENDING = 32

_BLOCK_REASONS = {"BLOCKED_SIGNATURE": "SIGNATURE_MATCH", "MODEL_THRESHOLD": "MODEL_THRESHOLD",
                  "HEURISTIC_MALICIOUS": "HEURISTIC_MATCH"}

_EXPLANATIONS = {
    "MODEL_THRESHOLD": "The executable reached the configured ELF malware-model threshold.",
    "HEURISTIC_MATCH": "The executable's structure and content scored as malicious.",
    "LATE_HEURISTIC_MATCH": "The scanned snapshot scored as malicious after permission was granted.",
    "LATE_MODEL_THRESHOLD": "The scanned snapshot reached the ELF model threshold after permission was granted.",
    "SIGNATURE_MATCH": "The executable matched a configured local signature.",
    "DEADLINE": "The execution scan exceeded the decision budget and execution was allowed.",
    "LATE_SIGNATURE_MATCH": "The scanned snapshot matched a signature after the execution was allowed.",
    "OVERLOADED": "The scanner was busy and allowed this execution without a verdict.",
    "SCAN_UNAVAILABLE": "The file could not be scanned completely and execution was allowed.",
    "DECOY_OPEN": "A process opened an enrolled ShieldBot decoy. No contents were collected.",
    "TELEMETRY_LOST": "The kernel notification queue overflowed. Some events may be missing.",
}


class _ThreadLocalYara:
    def __init__(self, rules: Path) -> None:
        YaraX(rules)
        self.rules = rules
        self.local = threading.local()

    def scan(self, content: bytes) -> bool:
        if not hasattr(self.local, "scanner"):
            self.local.scanner = YaraX(self.rules)
        return self.local.scanner.scan(content)


@dataclass(frozen=True)
class FileIdentity:
    dev: int
    inode: int
    ctime_ns: int
    mtime_ns: int
    size: int

    @classmethod
    def read(cls, fd: int) -> FileIdentity:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_EXECUTABLE_BYTES:
            raise ValueError("executable is not a bounded regular file")
        return cls(info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size)


class CachedScanner:
    """Cache completed scans by file identity for this process and policy."""

    def __init__(self, gate: PreExecutionGate, trusted: frozenset[str] = frozenset(),
                 model: ExecutableReview | None = None, heuristics: bool = True) -> None:
        self.model = model
        self.heuristics = heuristics
        self.gate = gate
        self.trusted = trusted
        self.cache: OrderedDict[FileIdentity, tuple[float, ScanReceipt]] = OrderedDict()
        self.lock = threading.Lock()

    def scan(self, fd: int) -> tuple[FileIdentity, ScanReceipt]:
        identity = FileIdentity.read(fd)
        with self.lock:
            entry = self.cache.get(identity)
            if entry is not None and time.monotonic() < entry[0]:
                self.cache.move_to_end(identity)
                return identity, entry[1]
        content = os.pread(fd, identity.size + 1, 0)
        if len(content) != identity.size or FileIdentity.read(fd) != identity:
            raise ValueError("file changed during scan")
        receipt = self.gate.inspect(content, trusted=self.trusted)
        if self.heuristics and receipt.status == "CONTAINMENT_REQUIRED":
            if heuristics.analyze("", content).verdict == "malicious":
                receipt = replace(receipt, status="HEURISTIC_MALICIOUS")
        if self.model and receipt.status in {"CONTAINMENT_REQUIRED", "SCAN_UNAVAILABLE"}:
            try:
                if self.model("", content):
                    receipt = replace(receipt, status="MODEL_THRESHOLD")
            except RuntimeError:
                receipt = replace(receipt, status="SCAN_UNAVAILABLE",
                                      unavailable=(*receipt.unavailable, "elf_model"))
        if receipt.status != "SCAN_UNAVAILABLE":
            with self.lock:
                self.cache[identity] = (time.monotonic() + 60, receipt)
                self.cache.move_to_end(identity)
                if len(self.cache) > 4096:
                    self.cache.popitem(last=False)
        return identity, receipt

    def clear(self) -> None:
        with self.lock:
            self.cache.clear()


@dataclass(frozen=True)
class Pending:
    event: Event
    deadline: float
    future: concurrent.futures.Future


class PermissionMonitor:
    def __init__(self, group: Fanotify, scanner: CachedScanner, *, enforce: bool,
                 emit, emit_receipt=None, clock=time.monotonic) -> None:
        self.group = group
        self.scanner = scanner
        self.enforce = enforce
        self.emit = emit
        self.emit_receipt = emit_receipt
        self.clock = clock
        self.pending: list[Pending] = []
        self.running: set[concurrent.futures.Future] = set()
        self.expired: set[concurrent.futures.Future] = set()
        self.workers = concurrent.futures.ThreadPoolExecutor(max_workers=_WORKERS)

    def accept(self, event: Event, deadline: float) -> None:
        if event.fd < 0:
            if event.mask & FAN_Q_OVERFLOW:
                self.scanner.clear()
                self.emit("TELEMETRY_LOST", "ALERT")
            return
        if event.mask & FAN_OPEN:
            self.emit("DECOY_OPEN", "ALERT")
        if not event.mask & FAN_OPEN_EXEC_PERM:
            os.close(event.fd)
            return
        if self.clock() >= deadline or len(self.running) >= _MAX_PENDING:
            self.finish(event, "DEADLINE" if self.clock() >= deadline else "OVERLOADED")
            return
        try:
            duplicate = os.dup(event.fd)
        except OSError:
            self.finish(event, "SCAN_UNAVAILABLE")
            return
        try:
            future = self.workers.submit(self._scan, duplicate)
        except BaseException:
            os.close(duplicate)
            self.finish(event, "SCAN_UNAVAILABLE")
            raise
        # Pending futures own the duplicate even if the permission event expires.
        future.add_done_callback(lambda result: os.close(duplicate) if result.cancelled() else None)
        self.running.add(future)
        self.pending.append(Pending(event, deadline, future))

    def _scan(self, fd: int) -> tuple[FileIdentity, ScanReceipt]:
        try:
            return self.scanner.scan(fd)
        finally:
            os.close(fd)

    def flush(self) -> None:
        self.running = {future for future in self.running if not future.done()}
        pending, self.pending = self.pending, []
        while pending:
            task = pending.pop(0)
            if self.clock() >= task.deadline:
                self.expire(task)
            elif not task.future.done():
                self.pending.append(task)
            else:
                try:
                    identity, receipt = task.future.result()
                    if FileIdentity.read(task.event.fd) != identity:
                        raise ValueError("file changed before verdict")
                except (OSError, ValueError, RuntimeError):
                    self.finish(task.event, "SCAN_UNAVAILABLE")
                    continue
                if self.clock() >= task.deadline:
                    self.expire(task)
                elif receipt.status in _BLOCK_REASONS:
                    self.finish(task.event, _BLOCK_REASONS[receipt.status], receipt)
                elif receipt.status == "SCAN_UNAVAILABLE":
                    self.finish(task.event, "SCAN_UNAVAILABLE", receipt)
                else:
                    self.finish(task.event)

        for future in tuple(self.expired):
            if not future.done():
                continue
            self.expired.remove(future)
            try:
                _, receipt = future.result()
            except (OSError, ValueError, RuntimeError):
                continue
            if receipt.status in _BLOCK_REASONS:
                self.report("LATE_" + _BLOCK_REASONS[receipt.status], "ALERT", receipt)

    def expire(self, task: Pending) -> None:
        self.finish(task.event, "DEADLINE")
        if not task.future.cancel():
            self.expired.add(task.future)

    def report(self, code, decision, receipt):
        if receipt is not None and self.emit_receipt is not None:
            self.emit_receipt(code, decision, receipt)
        else:
            self.emit(code, decision)

    def finish(self, event: Event, code: str | None = None, receipt: ScanReceipt | None = None) -> None:
        actionable = code in _BLOCK_REASONS.values()
        deny = actionable and self.enforce
        try:
            self.group.respond(event, deny=deny)
        except OSError as error:
            if error.errno != errno.ENOENT:
                raise
        finally:
            os.close(event.fd)
        if code is not None:
            decision = "BLOCKED" if deny else "WOULD_BLOCK" if actionable else "ALLOWED"
            self.emit(code, decision)

    def close(self) -> None:
        try:
            self.group.close()
        finally:
            for task in self.pending:
                try:
                    os.close(task.event.fd)
                except OSError:
                    pass
            self.workers.shutdown(wait=False, cancel_futures=True)


def _emit_to_journal(messages: queue.Queue) -> None:
    while True:
        code, decision, mode, receipt = messages.get()
        details = (dict(definition_version=receipt.definition_version, sha256=receipt.digest,
                        signatures=receipt.signatures, evidence=receipt.evidence) if receipt else {})
        print(json.dumps({"schema": "shieldbot-service-v1", "timestamp": time.time(),
                          "event": code, "decision": decision, "mode": mode,
                          "summary": _EXPLANATIONS[code], **details}), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mount", action="append", help="filesystem to monitor, default /")
    parser.add_argument("--mode", choices=("shadow", "enforce"), default="shadow")
    parser.add_argument("--denylist", type=Path)
    parser.add_argument("--trusted-hashes", type=Path)
    parser.add_argument("--use-default-trusted-hashes", action="store_true")
    parser.add_argument("--elf-model", type=Path)
    parser.add_argument("--yara-rules", type=Path)
    parser.add_argument("--decoy", action="append", type=Path, default=[])
    parser.add_argument("--no-heuristics", action="store_true")
    args = parser.parse_args()
    group = None
    monitor = None
    done = threading.Event()
    try:
        if os.geteuid() != 0:
            raise PermissionError("shieldbotd requires root and CAP_SYS_ADMIN for permission events")
        scanners = []
        if args.yara_rules:
            scanners.append(("yara_x", _ThreadLocalYara(args.yara_rules)))
        denied = read_digests(args.denylist)
        gate = PreExecutionGate(denied, scanners)
        model = ExecutableReview(args.elf_model, "elf") if args.elf_model else None
        group = Fanotify()
        for mount in args.mount or ["/"]:
            group.mark(mount, FAN_OPEN_EXEC_PERM, filesystem=True)
        for decoy in args.decoy:
            fd = os.open(decoy, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError("decoys must be regular files")
                group.mark(f"/proc/self/fd/{fd}", FAN_OPEN)
            finally:
                os.close(fd)
        messages: queue.Queue = queue.Queue(maxsize=256)
        threading.Thread(target=_emit_to_journal, args=(messages,), daemon=True).start()
        stopped = False

        def stop(*_):
            nonlocal stopped
            stopped = True

        def emit(code, decision, receipt=None):
            try:
                messages.put_nowait((code, decision, args.mode, receipt))
            except queue.Full:
                pass

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        trusted = args.trusted_hashes
        if trusted is None and args.use_default_trusted_hashes:
            candidate = Path("/var/lib/shieldbot/trusted.sha256")
            if candidate.is_file() and not candidate.is_symlink():
                metadata = candidate.stat()
                if metadata.st_uid != 0 or metadata.st_mode & 0o022:
                    raise PermissionError("packaged trust file must be root-owned and read-only to other users")
                trusted = candidate
        monitor = PermissionMonitor(group, CachedScanner(gate, read_digests(trusted), model,
                                                         not args.no_heuristics),
                                    enforce=args.mode == "enforce", emit=emit, emit_receipt=emit)
        changes = definitions.Changes()

        def reload_definitions():
            while not done.wait(1):
                try:
                    old = monitor.scanner
                    pack = changes.poll(old.gate.pack)
                    if pack:
                        new_gate = PreExecutionGate(denied, scanners, pack=pack)
                        monitor.scanner = CachedScanner(new_gate, old.trusted, old.model, old.heuristics)
                        print(json.dumps(dict(event="DEFINITIONS_CHANGED", definition_version=pack.version)),
                              flush=True)
                except (OSError, ValueError) as error:
                    print(json.dumps(dict(event="DEFINITION_LOAD_ERROR", reason=str(error))), flush=True)

        threading.Thread(target=reload_definitions, daemon=True).start()
        print(f"ShieldBot monitoring started in {args.mode} mode", flush=True)
        poller = select.poll()
        poller.register(group.fd, select.POLLIN)
        while not stopped:
            monitor.flush()
            if poller.poll(5 if monitor.pending else 100):
                batch_deadline = time.monotonic() + _DEADLINE
                for event in group.read():
                    monitor.accept(event, batch_deadline)
                monitor.flush()
    except (OSError, ValueError, ImportError, RuntimeError) as error:
        parser.exit(2, f"shieldbotd: {error}\n")
    finally:
        if monitor is not None:
            done.set()
            monitor.close()
        elif group is not None:
            group.close()


if __name__ == "__main__":
    main()
