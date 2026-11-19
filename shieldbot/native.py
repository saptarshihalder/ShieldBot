"""Opt-in rootless Linux runner for a dedicated research VM."""
from __future__ import annotations

import asyncio
import os
import shutil
import signal
import stat
import tempfile
from pathlib import Path, PurePosixPath
from typing import Mapping, Sequence

from .reality_sandbox import MAX_FILES, MAX_FILE_BYTES, MAX_PLAN_BYTES, FileVersion, safe_path


ENTRYPOINT = "/run/shieldbot-executable"


class ContainmentError(RuntimeError):
    pass


def _read_output(root: Path, name: str) -> bytes | None:
    """Walk declared paths without following symlinks or opening special files."""
    components = safe_path(name).split("/")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    directory = os.open(root, flags)
    try:
        for component in components[:-1]:
            child = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        filename = components[-1]
        metadata = os.stat(filename, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ContainmentError("declared output must be a regular unlinked artifact")
        if metadata.st_size > MAX_FILE_BYTES:
            raise ContainmentError("declared output exceeds byte limit")
        fd = os.open(filename, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=directory)
        with os.fdopen(fd, "rb") as file:
            opened = os.fstat(file.fileno())
            if ((opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
                    or not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1):
                raise ContainmentError("declared output changed during read")
            content = file.read(MAX_FILE_BYTES + 1)
        if len(content) > MAX_FILE_BYTES:
            raise ContainmentError("declared output exceeds byte limit")
        return content
    except FileNotFoundError:
        return None
    finally:
        os.close(directory)


class LinuxBubble:
    """Launch into private namespaces and collect only declared COW outputs."""

    def __init__(self, rootfs: Path, scratch: Path, *, timeout_seconds: float = 10) -> None:
        self.rootfs = rootfs.resolve(strict=True)
        self.scratch = scratch.resolve(strict=True)
        self.timeout = timeout_seconds
        if os.geteuid() == 0 or not 0 < self.timeout <= 60:
            raise ValueError("run unprivileged with a bounded timeout")
        if (self.rootfs == Path("/") or self.scratch.is_relative_to(self.rootfs)
                or self.rootfs.is_relative_to(self.scratch)):
            raise ValueError("rootfs and scratch must be separate dedicated directories")
        for subdir in ("dev", "proc", "tmp", "work"):
            path = self.rootfs / subdir
            if not path.is_dir() or path.is_symlink():
                raise ValueError(f"rootfs needs a real /{subdir} directory")
        prlimit = self.rootfs / "usr/bin/prlimit"
        if not prlimit.is_file() or not prlimit.resolve().is_relative_to(self.rootfs):
            raise ValueError("rootfs needs /usr/bin/prlimit")
        self.bwrap = shutil.which("bwrap", path="/usr/bin:/bin")
        if self.bwrap is None:
            raise ContainmentError("Bubblewrap with overlay support is required")

    def _command(self, lower: Path, upper: Path, work: Path, argv: Sequence[str],
                 staged: Path | None = None) -> list[str]:
        entry_mount = ["--ro-bind", str(staged), ENTRYPOINT] if staged is not None else []
        return [
            self.bwrap, "--unshare-all", "--unshare-user", "--disable-userns",
            "--cap-drop", "ALL", "--die-with-parent", "--new-session", "--clearenv",
            "--ro-bind", str(self.rootfs), "/", *entry_mount, "--dev", "/dev", "--proc", "/proc",
            "--size", str(32 * 1024 * 1024), "--tmpfs", "/tmp",
            "--overlay-src", str(lower), "--overlay", str(upper), str(work), "/work",
            "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/work",
            "--chdir", "/work", "--", "/usr/bin/prlimit", "--nofile=128:128", "--core=0:0",
            "--fsize=2097152:2097152", "--as=536870912:536870912", "--cpu=10:10", "--", *argv,
        ]

    async def run(self, argv: Sequence[str], base: Mapping[str, FileVersion],
                  outputs: frozenset[str], *, executable: bytes | None = None) -> dict[str, bytes]:
        if (not argv or len(argv) > 64
                or (executable is None and not PurePosixPath(argv[0]).is_absolute())):
            raise ValueError("provide a bounded argument list and an absolute guest executable")
        if len(base) > MAX_FILES or not outputs <= base.keys():
            raise ValueError("output paths must be declared in the launch snapshot")
        if sum(len(file.content or b"") for file in base.values()) > MAX_PLAN_BYTES:
            raise ValueError("workspace input byte budget exceeded")
        with tempfile.TemporaryDirectory(prefix="shieldbot-", dir=self.scratch) as staging:
            root = Path(staging)
            lower, upper, work = (root / name for name in ("lower", "upper", "work"))
            for directory in (lower, upper, work):
                directory.mkdir(mode=0o700)
            for path, version in base.items():
                candidate = lower / safe_path(path)
                candidate.parent.mkdir(parents=True, exist_ok=True)
                if version.content is not None:
                    candidate.write_bytes(version.content)
            staged = None
            if executable is not None:
                slot = self.rootfs / ENTRYPOINT.lstrip("/")
                if slot.parent.is_symlink() or slot.is_symlink() or not slot.is_file():
                    raise ContainmentError(f"rootfs needs a regular placeholder at {ENTRYPOINT}")
                if type(executable) is not bytes or not 0 < len(executable) <= 32 * 1024 * 1024:
                    raise ValueError("invalid executable snapshot")
                staged = root / "entry"
                staged.write_bytes(executable)
                staged.chmod(0o500)
                argv = (ENTRYPOINT, *argv[1:])
            child = await asyncio.create_subprocess_exec(
                *self._command(lower, upper, work, argv, staged), stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                close_fds=True, start_new_session=True, env={"PATH": "/usr/bin:/bin"},
            )
            try:
                async with asyncio.timeout(self.timeout):
                    return_code = await child.wait()
            except (TimeoutError, asyncio.CancelledError):
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await child.wait()
                raise
            if return_code:
                raise ContainmentError(f"Bubblewrap or guest failed with exit status {return_code}")
            collected = {}
            total = 0
            for path in sorted(outputs):
                content = _read_output(upper, path)
                if content is None:
                    continue
                total += len(content)
                if total > MAX_PLAN_BYTES:
                    raise ContainmentError("guest exceeded output byte budget")
                collected[path] = content
            return collected
