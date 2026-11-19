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
import socket
import struct
import stat
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

from .fanotify import FAN_OPEN, FAN_OPEN_EXEC_PERM, FAN_Q_OVERFLOW, Event, Fanotify
from .preexec import MAX_EXECUTABLE_BYTES, PreExecutionGate, ScanReceipt, YaraX
from .semantic_hasher import DIGEST

_DEFAULT_DENY = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
_DEADLINE = 0.2
_WORKERS = 4
_MAX_PENDING = 32

_EXPLANATIONS = {
    "SIGNATURE_MATCH": "The executable matched a configured local signature.",
    "DEADLINE": "The execution scan exceeded the decision budget and execution was allowed.",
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


class ClamdSocket:
    """Scan via a local ClamAV daemon without starting a process in the permission path."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def scan(self, content: bytes) -> bool:
        deadline = time.monotonic() + 0.12
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            def budget():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("ClamAV scan timed out")
                connection.settimeout(remaining)

            budget()
            connection.connect(str(self.path))
            connection.sendall(b"zINSTREAM\0")
            for start in range(0, len(content), 65536):
                budget()
                chunk = content[start:start + 65536]
                connection.sendall(struct.pack("!I", len(chunk)) + chunk)
            budget()
            connection.sendall(struct.pack("!I", 0))
            reply = bytearray()
            while b"\0" not in reply and len(reply) < 4096:
                budget()
                chunk = connection.recv(512)
                if not chunk:
                    break
                reply.extend(chunk)
        result, end, _ = reply.partition(b"\0")
        if not end or len(result) > 4096 or not result.startswith(b"stream: "):
            raise RuntimeError("unexpected ClamAV response")
        if result.endswith(b" FOUND"):
            return True
        if result == b"stream: OK":
            return False
        raise RuntimeError("ClamAV could not complete the scan")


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

    def __init__(self, gate: PreExecutionGate, trusted: frozenset[str] = frozenset()) -> None:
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
                 emit, clock=time.monotonic) -> None:
        self.group = group
        self.scanner = scanner
        self.enforce = enforce
        self.emit = emit
        self.clock = clock
        self.pending: list[Pending] = []
        self.running: set[concurrent.futures.Future] = set()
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
                task.future.cancel()
                self.finish(task.event, "DEADLINE")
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
                    self.finish(task.event, "DEADLINE")
                elif receipt.status == "BLOCKED_SIGNATURE":
                    self.finish(task.event, "SIGNATURE_MATCH")
                elif receipt.status == "SCAN_UNAVAILABLE":
                    self.finish(task.event, "SCAN_UNAVAILABLE")
                else:
                    self.finish(task.event)

    def finish(self, event: Event, code: str | None = None) -> None:
        deny = code == "SIGNATURE_MATCH" and self.enforce
        try:
            self.group.respond(event, deny=deny)
        except OSError as error:
            if error.errno != errno.ENOENT:
                raise
        finally:
            os.close(event.fd)
        if code is not None:
            decision = "BLOCKED" if deny else "WOULD_BLOCK" if code == "SIGNATURE_MATCH" else "ALLOWED"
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
        code, decision, mode = messages.get()
        print(json.dumps({"schema": "shieldbot-service-v1", "timestamp": time.time(),
                          "event": code, "decision": decision, "mode": mode,
                          "summary": _EXPLANATIONS[code]}), flush=True)


def _digests(path: Path | None) -> frozenset[str]:
    values = frozenset(path.read_text(encoding="ascii").split()) if path is not None else frozenset()
    if any(not DIGEST.fullmatch(value) for value in values):
        raise ValueError("hash files must contain exact lowercase SHA-256 digests")
    return values


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mount", action="append", help="filesystem to monitor, default /")
    parser.add_argument("--mode", choices=("shadow", "enforce"), default="shadow")
    parser.add_argument("--denylist", type=Path)
    parser.add_argument("--trusted-hashes", type=Path)
    parser.add_argument("--use-default-trusted-hashes", action="store_true")
    parser.add_argument("--yara-rules", type=Path)
    parser.add_argument("--clamd-socket", type=Path)
    parser.add_argument("--use-default-clamd", action="store_true", help="use the local daemon if its socket exists")
    parser.add_argument("--decoy", action="append", type=Path, default=[])
    args = parser.parse_args()
    group = None
    monitor = None
    try:
        if os.geteuid() != 0:
            raise PermissionError("shieldbotd requires root and CAP_SYS_ADMIN for permission events")
        scanners = []
        if args.yara_rules:
            scanners.append(("yara_x", _ThreadLocalYara(args.yara_rules)))
        clamd = args.clamd_socket
        if clamd is None and args.use_default_clamd:
            candidate = Path("/run/clamav/clamd.ctl")
            if candidate.is_socket():
                clamd = candidate
        if clamd is not None:
            scanners.append(("clamav", ClamdSocket(clamd)))
        gate = PreExecutionGate(tuple(_digests(args.denylist) | {_DEFAULT_DENY}), scanners)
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

        def emit(code, decision):
            try:
                messages.put_nowait((code, decision, args.mode))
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
        monitor = PermissionMonitor(group, CachedScanner(gate, _digests(trusted)),
                                    enforce=args.mode == "enforce", emit=emit)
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
            monitor.close()
        elif group is not None:
            group.close()


if __name__ == "__main__":
    main()
