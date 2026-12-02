from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import struct
import tempfile
import warnings
from pathlib import Path

_MAGIC = b"SBPWIDX1"
_HEADER = struct.Struct(">8sQ")
_RECORD = struct.Struct(">20sQ")
_ROW = re.compile(rb"([0-9A-Fa-f]{40}):([1-9][0-9]{0,19})")


def build_index(corpus: Path, destination: Path) -> int:
    if os.path.lexists(destination):
        raise FileExistsError("choose a new path for the password index")
    output = tempfile.NamedTemporaryFile(dir=destination.parent, delete=False)
    temporary = Path(output.name)
    try:
        with output, corpus.open("rb") as source:
            initial = os.fstat(source.fileno())
            output.write(_HEADER.pack(_MAGIC, 0))
            previous = b""
            rows = 0
            while line := source.readline(64):
                match = _ROW.fullmatch(line.removesuffix(b"\n").removesuffix(b"\r"))
                if match is None:
                    raise ValueError(f"invalid SHA-1:count record on line {rows + 1}")
                digest = bytes.fromhex(match[1].decode("ascii"))
                count = int(match[2])
                if digest <= previous or count >= 1 << 64:
                    raise ValueError(f"out-of-order hash, duplicate or invalid count on line {rows + 1}")
                output.write(_RECORD.pack(digest, count))
                previous = digest
                rows += 1
            final = os.fstat(source.fileno())
            if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (
                    final.st_size, final.st_mtime_ns, final.st_ctime_ns):
                raise ValueError("password corpus changed during indexing")
            if rows == 0:
                raise ValueError("password corpus is empty")
            output.seek(0)
            output.write(_HEADER.pack(_MAGIC, rows))
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    return rows


def record_count(index) -> int:
    header = index.read(_HEADER.size)
    if len(header) != _HEADER.size:
        raise ValueError("incomplete password index")
    magic, rows = _HEADER.unpack(header)
    if (magic != _MAGIC or not rows or
            os.fstat(index.fileno()).st_size != _HEADER.size + rows * _RECORD.size):
        raise ValueError("invalid password index")
    return rows


def exposure_count(index, rows: int, password: str) -> int:
    target = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).digest()
    left, right = 0, rows
    while left < right:
        mid = (left + right) // 2
        index.seek(_HEADER.size + mid * _RECORD.size)
        data = index.read(_RECORD.size)
        if len(data) != _RECORD.size:
            raise ValueError("password index changed during lookup")
        digest, count = _RECORD.unpack(data)
        if digest == target:
            if not count:
                raise ValueError("invalid exposure count")
            return count
        if digest < target:
            left = mid + 1
        else:
            right = mid
    return 0


def main():
    parser = argparse.ArgumentParser(description="Check a password against a local Pwned Passwords index.")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="index a hash-sorted SHA-1:count text corpus")
    build.add_argument("corpus", type=Path)
    build.add_argument("index", type=Path)
    check = commands.add_parser("check", help="read a password from a hidden terminal prompt")
    check.add_argument("index", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "build":
            print(json.dumps({"indexed": build_index(args.corpus, args.index)}))
            return
        with args.index.open("rb") as index:
            rows = record_count(index)
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                password = getpass.getpass("Password to check locally: ")
            count = exposure_count(index, rows, password)
    except (getpass.GetPassWarning, EOFError):
        parser.exit(2, "a terminal with hidden input is required\n")
    except (ValueError, OSError) as error:
        parser.exit(2, f"password check failed: {error}\n")
    print(json.dumps({"status": "exposed" if count else "absent_from_corpus", "count": count}))
    raise SystemExit(1 if count else 0)
