"""Inspect a fixed executable snapshot before a supervised Linux launch."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import stat
import struct
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol, Sequence

from .native import LinuxBubble
from .policy import binary_identity
from .semantic_hasher import DIGEST
from .vault import ArtifactVault

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
MAX_EXECUTABLE_BYTES = 32 * 1024 * 1024


def read_digests(path: Path | None) -> frozenset[str]:
    values = frozenset(path.read_text(encoding="ascii").split()) if path is not None else frozenset()
    if any(not DIGEST.fullmatch(value) for value in values):
        raise ValueError("hash files must contain exact lowercase SHA-256 digests")
    return values


class Scanner(Protocol):
    def scan(self, executable: bytes) -> bool: ...


@dataclass(frozen=True)
class ScanReceipt:
    digest: str
    status: str
    signatures: tuple[str, ...] = ()
    unavailable: tuple[str, ...] = ()


def read_executable(path: Path) -> bytes:
    """Read a bounded regular file through one open descriptor."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        return read_snapshot(source, allow_empty=False)


def read_snapshot(source, *, allow_empty: bool) -> bytes:
    initial = os.fstat(source.fileno())
    minimum = 0 if allow_empty else 1
    if not stat.S_ISREG(initial.st_mode) or not minimum <= initial.st_size <= MAX_EXECUTABLE_BYTES:
        raise ValueError("expected a regular file within the size limit")
    content = source.read(initial.st_size + 1)
    final = os.fstat(source.fileno())
    if (len(content) != initial.st_size or initial.st_size != final.st_size
            or initial.st_mtime_ns != final.st_mtime_ns or initial.st_ctime_ns != final.st_ctime_ns):
        raise ValueError("file changed while it was read")
    return content


class YaraX:
    def __init__(self, rules: Path) -> None:
        import yara_x
        try:
            compiled = yara_x.compile(rules.read_text(encoding="utf-8"))
        except yara_x.CompileError as error:
            raise ValueError(f"invalid YARA-X rules: {error}") from error
        self._scanner = yara_x.Scanner(compiled)
        self._scanner.set_timeout(2)

    def scan(self, executable: bytes) -> bool:
        try:
            return bool(self._scanner.scan(executable).matching_rules)
        except Exception as error:
            # Engine failures must keep the executable on hold.
            raise RuntimeError("YARA-X scan failed") from error


class ClamAV:
    def scan(self, executable: bytes) -> bool:
        result = subprocess.run(
            ["/usr/bin/clamscan", "--no-summary", "-"], input=executable,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
            env={"PATH": "/usr/bin:/bin"}, check=False,
        )
        if result.returncode not in (0, 1):
            raise RuntimeError("ClamAV scan did not complete")
        return result.returncode == 1


class ClamdSocket:
    """Scan via a local ClamAV daemon without starting a process in the permission path."""

    def __init__(self, path: Path, timeout: float = 0.12) -> None:
        self.path = path
        self.timeout = timeout

    def scan(self, content: bytes) -> bool:
        deadline = time.monotonic() + self.timeout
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


class PreExecutionGate:
    def __init__(self, denied_digests: Sequence[str] = (),
                 scanners: Sequence[tuple[str, Scanner]] = ()) -> None:
        if any(type(value) is not str or not DIGEST.fullmatch(value) for value in denied_digests):
            raise ValueError("configure exact lowercase SHA-256 digests")
        self._denied = frozenset(denied_digests)
        self._scanners = tuple(scanners)

    def inspect(self, executable: bytes, *, trusted: frozenset[str] = frozenset()) -> ScanReceipt:
        if type(executable) is not bytes or not 0 < len(executable) <= MAX_EXECUTABLE_BYTES:
            raise ValueError("invalid executable snapshot")
        return self.inspect_file(executable, trusted=trusted)

    def inspect_file(self, executable: bytes, *, trusted: frozenset[str] = frozenset()) -> ScanReceipt:
        if type(executable) is not bytes or len(executable) > MAX_EXECUTABLE_BYTES:
            raise ValueError("invalid file snapshot")
        digest = binary_identity(executable)
        if digest in self._denied:
            return ScanReceipt(digest, "BLOCKED_SIGNATURE", ("local_sha256",))
        if digest in trusted:
            return ScanReceipt(digest, "TRUSTED_HASH")
        hits, unavailable = [], []
        for name, scanner in self._scanners:
            try:
                if scanner.scan(executable):
                    hits.append(name)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                unavailable.append(name)
        status = "BLOCKED_SIGNATURE" if hits else "SCAN_UNAVAILABLE" if unavailable else "CONTAINMENT_REQUIRED"
        return ScanReceipt(digest, status, tuple(hits), tuple(unavailable))

    async def run(self, executable: bytes, bubble: LinuxBubble, args: Sequence[str]) -> ScanReceipt:
        receipt = await asyncio.to_thread(self.inspect, executable)
        if receipt.status == "CONTAINMENT_REQUIRED":
            await bubble.run(("shieldbot-entry", *args), {}, frozenset(), executable=executable)
            return ScanReceipt(receipt.digest, "CONTAINED_EXECUTION_COMPLETE")
        return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--denylist", type=Path, help="file with one SHA-256 digest per line")
    parser.add_argument("--yara-rules", type=Path)
    parser.add_argument("--clamav", action="store_true")
    parser.add_argument("--rootfs", type=Path)
    parser.add_argument("--scratch", type=Path)
    parser.add_argument("--guest-arg", action="append", default=[])
    parser.add_argument("--vault", type=Path, help="seal a blocked sample explicitly")
    parser.add_argument("--vault-key-file", type=Path)
    args = parser.parse_args()
    if bool(args.rootfs) != bool(args.scratch):
        parser.error("provide both --rootfs and --scratch to launch")
    try:
        scanners = []
        if args.yara_rules:
            scanners.append(("yara_x", YaraX(args.yara_rules)))
        if args.clamav:
            scanners.append(("clamav", ClamAV()))
        denied = read_digests(args.denylist)
        gate = PreExecutionGate(denied, scanners)
        executable = read_executable(args.executable)
        if args.rootfs:
            bubble = LinuxBubble(args.rootfs, args.scratch)
            receipt = asyncio.run(gate.run(executable, bubble, args.guest_arg))
        else:
            receipt = gate.inspect(executable)
        report = asdict(receipt)
        if args.vault and receipt.status == "BLOCKED_SIGNATURE":
            vault = (ArtifactVault.from_key_file(args.vault, args.vault_key_file) if args.vault_key_file
                     else ArtifactVault.from_env(args.vault))
            report["vault_record"] = vault.seal(executable)
        print(json.dumps(report, indent=2))
    except (OSError, ImportError, ValueError, RuntimeError, TimeoutError) as error:
        parser.exit(2, f"{error}\n")
    if receipt.status == "BLOCKED_SIGNATURE":
        raise SystemExit(1)
    if receipt.status == "SCAN_UNAVAILABLE":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
