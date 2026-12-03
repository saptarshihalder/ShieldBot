from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import stat
import struct
import sys
import tempfile
import zipfile
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path

from .definitions import file_format
from .preexec import (MAX_EXECUTABLE_BYTES,
                      PreExecutionGate, YaraX, read_digests)

_MAX_MEMBERS = 1024
_MAX_EXPANDED = 64 * 1024 * 1024
_MAX_ZIP_DEPTH = 2
_MAX_DIRECTORY_DEPTH = 64
_MAX_ENTRIES = 100_000
_MAX_ZIP_READ = 1024 * 1024


class ZipBuffer:
    def __init__(self, source, length):
        self.source = source
        self.length = length
        self.seek = source.seek
        self.tell = source.tell
        self.seekable = source.seekable

    def read(self, size=-1):
        remaining = self.length - self.tell()
        if min(size if size >= 0 else remaining, remaining) > _MAX_ZIP_READ:
            raise ValueError("ZIP metadata exceeds the read limit")
        return self.source.read(size)


@dataclass
class ArchiveBudget:
    members: int = _MAX_MEMBERS
    expanded: int = _MAX_EXPANDED


@dataclass
class Totals:
    bytes_read: int = 0
    files: int = 0
    members: int = 0
    matches: int = 0
    incomplete: int = 0
    excluded: int = 0

    @property
    def exit_code(self):
        return 1 if self.matches else 2 if self.incomplete else 0


class EntryLimit(Exception):
    pass


class ScanCancelled(Exception):
    pass


class FileScan:
    def __init__(self, gate, emit, reviews=(), *, cancelled=None, entry_limit=_MAX_ENTRIES, progress=None):
        self.progress = progress
        self.reviews = reviews
        self.cancelled = cancelled
        self.entry_limit = entry_limit
        self.gate = gate
        self.emit = emit
        self.totals = Totals()
        self.entries = 0
        self.device = None

    def issue(self, path, members, reason):
        self.totals.incomplete += 1
        self.emit(dict(type="incomplete", path=path, members=members, reason=reason,
                       definition_version=self.gate.pack.version))

    def inspect(self, data, path, members, budget):
        self.inspect_stream(io.BytesIO(data), len(data), path, members, budget)

    def check_cancelled(self):
        if self.cancelled and self.cancelled():
            raise ScanCancelled

    def inspect_stream(self, stream, size, path, members, budget):
        digest = hashlib.sha256()
        prefix = bytearray()
        received = 0
        while True:
            self.check_cancelled()
            block = stream.read(32 * 1024)
            if not block:
                break
            digest.update(block)
            if len(prefix) < 65536:
                prefix.extend(block[:65536 - len(prefix)])
            received += len(block)
            if received > size:
                raise ValueError("file changed during scan")
            if self.progress and not members:
                self.progress(path, received)
        if received != size:
            raise ValueError("file changed during scan")
        kind = file_format(prefix)
        if prefix.startswith(b"MZ") and len(prefix) >= 64:
            stream.seek(int.from_bytes(prefix[60:64], "little"))
            if stream.read(4) == b"PE\0\0":
                kind = "pe"
        data = None
        if (self.gate.needs_snapshot or self.reviews) and size <= MAX_EXECUTABLE_BYTES:
            stream.seek(0)
            data = stream.read(size)
        receipt = self.gate.inspect_digest(digest.hexdigest(), prefix, data, kind=kind)
        if members:
            self.totals.members += 1
        else:
            self.totals.files += 1
            self.totals.bytes_read += received
        if receipt.signatures:
            self.totals.matches += 1
            self.emit(dict(type="match", path=path, members=members, sha256=receipt.digest,
                           signatures=receipt.signatures, definition_version=receipt.definition_version,
                           evidence=receipt.evidence))
        if receipt.unavailable:
            self.issue(path, members, "unavailable scanners: " + ", ".join(receipt.unavailable))

        name = members[-1] if members else path
        if self.reviews and data is None:
            self.issue(path, members, "optional content review unavailable")
        for review in self.reviews if data is not None else ():
            try:
                finding = review(name, data)
            except RuntimeError as error:
                self.issue(path, members, str(error))
            else:
                if finding:
                    self.emit(dict(type="review", path=path, members=members, sha256=receipt.digest,
                                   definition_version=receipt.definition_version, **finding))
        source = ZipBuffer(stream, size)
        try:
            if not zipfile.is_zipfile(source):
                if prefix.startswith((b"PK\x03\x04", b"PK\x05\x06")) or name.lower().endswith(".zip"):
                    self.issue(path, members, "invalid ZIP directory")
                return
            if len(members) >= _MAX_ZIP_DEPTH:
                self.issue(path, members, "ZIP nesting limit")
                return
            with zipfile.ZipFile(source) as archive:
                for item in archive.infolist():
                    if budget.members == 0:
                        self.issue(path, members, "ZIP entry limit")
                        break
                    budget.members -= 1
                    self.inspect_member(archive, item, path, members, budget)
        except (ValueError, OSError, RuntimeError, EOFError, struct.error, zipfile.BadZipFile):
            self.issue(path, members, "unreadable or oversized ZIP metadata")

    def inspect_member(self, archive, item, path, members, budget):
        if not item.filename:
            self.issue(path, members, "missing ZIP member name")
            return
        if item.is_dir() and item.file_size == 0:
            return
        child = (*members, item.filename)
        if item.flag_bits & 1:
            self.issue(path, child, "encrypted ZIP member")
            return
        if item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            self.issue(path, child, "unsupported ZIP compression")
            return
        if item.file_size > budget.expanded:
            self.issue(path, child, "ZIP expansion limit")
            return
        budget.expanded -= item.file_size
        try:
            with archive.open(item) as stream, tempfile.SpooledTemporaryFile(max_size=256 * 1024) as output:
                while chunk := stream.read(64 * 1024):
                    self.check_cancelled()
                    if output.tell() + len(chunk) > item.file_size:
                        raise ValueError("inconsistent ZIP member size")
                    output.write(chunk)
                if output.tell() != item.file_size:
                    raise ValueError("inconsistent ZIP member size")
                output.seek(0)
                self.inspect_stream(output, item.file_size, path, child, budget)
        except (ValueError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error):
            self.issue(path, child, "unreadable ZIP member")
            return


    def scan_open(self, source, path):
        for attempt in range(2):
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("expected regular file")
            records = []
            staged = FileScan(self.gate, records.append, self.reviews, cancelled=self.cancelled,
                              progress=self.progress)
            source.seek(0)
            try:
                staged.inspect_stream(source, before.st_size, path, (), ArchiveBudget())
            except ValueError as error:
                if str(error) != "file changed during scan" or attempt:
                    raise
                continue
            after = os.fstat(source.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                for key, count in asdict(staged.totals).items():
                    setattr(self.totals, key, getattr(self.totals, key) + count)
                for record in records:
                    self.emit(record)
                return
        raise ValueError("file changed during scan")

    def visit(self, name, parent_fd, path, ancestors):
        if self.cancelled and self.cancelled():
            raise ScanCancelled
        if self.entry_limit is not None and self.entries >= self.entry_limit:
            raise EntryLimit
        self.entries += 1
        try:
            fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
            try:
                info = os.fstat(fd)
                if parent_fd is None:
                    self.device = info.st_dev
                elif info.st_dev != self.device:
                    self.totals.excluded += 1
                    self.emit(dict(type="excluded", path=path, reason="separate filesystem"))
                    return
                pinned = f"/proc/self/fd/{fd}"
                if stat.S_ISREG(info.st_mode):
                    with open(pinned, "rb") as source:
                        self.scan_open(source, path)
                elif stat.S_ISDIR(info.st_mode):
                    identity = (info.st_dev, info.st_ino)
                    if identity in ancestors or len(ancestors) >= _MAX_DIRECTORY_DEPTH:
                        self.issue(path, (), "directory cycle or depth limit")
                        return
                    directory = os.open(pinned, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                    try:
                        with os.scandir(directory) as entries:
                            for entry in entries:
                                self.visit(entry.name, directory, os.path.join(path, entry.name),
                                           ancestors | {identity})
                    finally:
                        os.close(directory)
                elif parent_fd is None:
                    self.issue(path, (), "target is a symlink or special file")
                else:
                    self.totals.excluded += 1
                    self.emit(dict(type="excluded", path=path, reason="symlink or special file"))
            finally:
                os.close(fd)
        except (OSError, ValueError) as error:
            self.issue(path, (), error.strerror if isinstance(error, OSError) else str(error))

    def run(self, target):
        path = os.fspath(target)
        if os.name == "nt":
            from .realtime import WatchedTree
            from .intake import is_link

            def report_gap(record):
                self.issue(record["path"], (), record["reason"])

            try:
                info = target.lstat()
                if is_link(info):
                    raise ValueError("target is a reparse point")
                folder = stat.S_ISDIR(info.st_mode)
                with WatchedTree(target if folder else target.parent) as tree:
                    paths = tree.paths(report_gap) if folder else (tree.root / target.name,)
                    for count, file in enumerate(paths, 1):
                        if self.cancelled and self.cancelled():
                            raise ScanCancelled
                        if self.entry_limit is not None and count > self.entry_limit:
                            self.issue(path, (), "filesystem entry limit")
                            break
                        try:
                            from .windows import open_snapshot
                            with open_snapshot(file) as source:
                                self.scan_open(source, str(file))
                        except (OSError, ValueError) as error:
                            self.issue(str(file), (), str(error))
            except (OSError, ValueError) as error:
                self.issue(path, (), str(error))
            except ScanCancelled:
                self.issue(path, (), "scan cancelled")
            self.emit(dict(type="summary", path=path, **asdict(self.totals)))
            return self.totals
        try:
            self.visit(path, None, path, frozenset())
        except EntryLimit:
            self.issue(path, (), "filesystem entry limit")
        except ScanCancelled:
            self.issue(path, (), "scan cancelled")
        self.emit(dict(type="summary", path=path, **asdict(self.totals)))
        return self.totals


def main():
    parser = argparse.ArgumentParser(description="Scan a file or directory and emit JSON Lines.")
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("path", type=Path, nargs="?")
    scope.add_argument("--device", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--denylist", type=Path)
    parser.add_argument("--yara-rules", type=Path)
    args = parser.parse_args()
    if args.resume and not args.device:
        parser.error("--resume requires --device")
    if sys.platform not in {"linux", "win32"}:
        parser.error("file scanning requires Windows or Linux")
    try:
        denied = read_digests(args.denylist)
        scanners = []
        if args.yara_rules:
            scanners.append(("yara_x", YaraX(args.yara_rules)))
        gate = PreExecutionGate(denied, scanners)
    except (ImportError, ValueError, OSError, RuntimeError) as error:
        parser.exit(2, f"scan configuration failed: {error}\n")

    def emit(record):
        print(json.dumps(record), flush=True)

    emit(dict(type="configuration", engines=["shieldbot_native", "local_sha256", *(name for name, _ in scanners)],
              deny_digests=len(denied) + len(gate.pack.hashes), definition_version=gate.pack.version))
    if args.device:
        from .device import run_device
        policy = hashlib.sha256("\n".join(sorted(denied)).encode())
        if args.yara_rules:
            policy.update(args.yara_rules.read_bytes())
        try:
            totals = run_device(gate, emit, resume=args.resume, policy=policy.hexdigest() if denied or scanners else "native")
        except (OSError, ValueError) as error:
            parser.exit(2, f"Device scan failed: {error}\n")
        raise SystemExit(totals.exit_code)
    raise SystemExit(FileScan(gate, emit).run(args.path).exit_code)
