from __future__ import annotations

import argparse
import io
import json
import os
import stat
import struct
import sys
import zipfile
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path

from .preexec import (EICAR_SHA256, MAX_EXECUTABLE_BYTES, ClamAV, ClamdSocket,
                      PreExecutionGate, YaraX, read_digests, read_snapshot)

_MAX_MEMBERS = 1024
_MAX_EXPANDED = 64 * 1024 * 1024
_MAX_ZIP_DEPTH = 2
_MAX_DIRECTORY_DEPTH = 64
_MAX_ENTRIES = 100_000
_MAX_ZIP_READ = 1024 * 1024


class ZipBuffer(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.length = len(data)

    def read(self, size=-1):
        remaining = self.length - self.tell()
        if min(size if size >= 0 else remaining, remaining) > _MAX_ZIP_READ:
            raise ValueError("ZIP metadata exceeds the read limit")
        return super().read(size)


@dataclass
class ArchiveBudget:
    members: int = _MAX_MEMBERS
    expanded: int = _MAX_EXPANDED


@dataclass
class Totals:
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


class FileScan:
    def __init__(self, gate, emit, reviews=()):
        self.reviews = reviews
        self.gate = gate
        self.emit = emit
        self.totals = Totals()
        self.entries = 0
        self.device = None

    def issue(self, path, members, reason):
        self.totals.incomplete += 1
        self.emit(dict(type="incomplete", path=path, members=members, reason=reason))

    def inspect(self, data, path, members, budget):
        if members:
            self.totals.members += 1
        else:
            self.totals.files += 1
        receipt = self.gate.inspect_file(data)
        if receipt.signatures:
            self.totals.matches += 1
            self.emit(dict(type="match", path=path, members=members, sha256=receipt.digest,
                           signatures=receipt.signatures))
        if receipt.unavailable:
            self.issue(path, members, "unavailable scanners: " + ", ".join(receipt.unavailable))

        name = members[-1] if members else path
        for review in self.reviews:
            try:
                finding = review(name, data)
            except RuntimeError as error:
                self.issue(path, members, str(error))
            else:
                if finding:
                    self.emit(dict(type="review", path=path, members=members, sha256=receipt.digest,
                                   **finding))
        source = ZipBuffer(data)
        try:
            if not zipfile.is_zipfile(source):
                if data.startswith((b"PK\x03\x04", b"PK\x05\x06")) or name.lower().endswith(".zip"):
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
        if item.file_size > min(budget.expanded, MAX_EXECUTABLE_BYTES):
            self.issue(path, child, "ZIP expansion limit")
            return
        budget.expanded -= item.file_size
        try:
            with archive.open(item) as stream, io.BytesIO() as output:
                while chunk := stream.read(64 * 1024):
                    output.write(chunk)
                content = output.getvalue()
            if len(content) != item.file_size:
                raise ValueError("inconsistent ZIP member size")
        except (ValueError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error):
            self.issue(path, child, "unreadable ZIP member")
            return
        self.inspect(content, path, child, budget)

    def visit(self, name, parent_fd, path, ancestors):
        if self.entries >= _MAX_ENTRIES:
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
                        content = read_snapshot(source, allow_empty=True)
                    self.inspect(content, path, (), ArchiveBudget())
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
        try:
            self.visit(path, None, path, frozenset())
        except EntryLimit:
            self.issue(path, (), "filesystem entry limit")
        self.emit(dict(type="summary", **asdict(self.totals)))
        return self.totals


def main():
    parser = argparse.ArgumentParser(description="Scan a Linux file or directory and emit JSON Lines.")
    parser.add_argument("path", type=Path)
    parser.add_argument("--denylist", type=Path)
    parser.add_argument("--yara-rules", type=Path)
    engines = parser.add_mutually_exclusive_group()
    engines.add_argument("--clamd-socket", type=Path)
    engines.add_argument("--clamav", action="store_true")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("file tree scanning requires Linux with procfs")
    try:
        denied = read_digests(args.denylist)
        scanners = []
        if args.yara_rules:
            scanners.append(("yara_x", YaraX(args.yara_rules)))
        if args.clamd_socket:
            scanners.append(("clamav", ClamdSocket(args.clamd_socket, timeout=10)))
        elif args.clamav:
            scanners.append(("clamav", ClamAV()))
        elif not denied and not scanners:
            socket_path = Path("/run/clamav/clamd.ctl")
            if socket_path.is_socket():
                scanners.append(("clamav", ClamdSocket(socket_path, timeout=10)))
            elif os.access("/usr/bin/clamscan", os.X_OK):
                scanners.append(("clamav", ClamAV()))
            else:
                parser.error("install ClamAV with definitions, or supply --denylist or --yara-rules")
        gate = PreExecutionGate(denied | {EICAR_SHA256}, scanners)
    except (ImportError, ValueError, OSError, RuntimeError) as error:
        parser.exit(2, f"scan configuration failed: {error}\n")

    def emit(record):
        print(json.dumps(record), flush=True)

    emit(dict(type="configuration", engines=["local_sha256", *(name for name, _ in scanners)],
              deny_digests=len(denied | {EICAR_SHA256})))
    raise SystemExit(FileScan(gate, emit).run(args.path).exit_code)
