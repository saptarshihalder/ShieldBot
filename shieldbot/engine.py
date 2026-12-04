from __future__ import annotations

import hashlib
import io
import os
import stat
import threading
import zipfile
from dataclasses import asdict, dataclass, field

from . import definitions, heuristics
from .reputation import authenticode, internet_zone

HEAD = 32 * 1024 * 1024
MEMBER_LIMIT = 16 * 1024 * 1024
MEMBERS = 512
_EXECUTABLE_KINDS = {"pe", "mz", "elf", "macho", "lnk", "script", "apk"}


@dataclass
class Verdict:
    verdict: str
    score: int
    sha256: str
    size: int
    kind: str = "other"
    reasons: list = field(default_factory=list)
    signatures: list = field(default_factory=list)
    member: str | None = None
    definition_version: int = 0

    @property
    def blocking(self):
        return self.verdict == "malicious"

    def to_dict(self):
        return asdict(self)


def _identity(info):
    return f"{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}"


class Engine:
    def __init__(self, pack=None, reputation=None, scanners=(), model=None):
        self.pack = pack or definitions.current()
        self.reputation = reputation
        self.scanners = tuple(scanners)
        self.model = model
        self.lock = threading.Lock()

    def reload(self, pack):
        with self.lock:
            self.pack = pack

    def _signature(self, data, digest):
        hits = list(self.pack.match(data, digest))
        for name, scanner in self.scanners:
            try:
                if scanner.scan(data):
                    hits.append(dict(rule_id=name, meaning=f"{name} detection", source=name))
            except Exception:
                continue
        return hits

    def evaluate(self, name, data, digest=None, size=None, path=None, member=None):
        digest = digest or hashlib.sha256(data).hexdigest()
        size = len(data) if size is None else size
        pack = self.pack
        trust = None
        history = None
        if self.reputation is not None and member is None:
            history = self.reputation.observe(digest)
            trust = history["trust"]
        if trust == "allowed":
            return Verdict("clean", 0, digest, size, heuristics.detect_kind(data),
                           [dict(indicator="allowed_by_user", weight=0)], definition_version=pack.version)
        hits = self._signature(data, digest)
        analysis = heuristics.analyze(name, data)
        reasons = list(analysis.indicators)
        score = analysis.score
        if trust == "blocked":
            reasons.append(dict(indicator="blocked_by_user", weight=100))
            score += 100
        if self.model is not None and analysis.kind in ("pe", "elf"):
            try:
                finding = self.model(name, data)
            except RuntimeError:
                finding = None
            if finding:
                reasons.append(dict(indicator="offline_model", weight=50, detail=f"{finding['score']:.3f}"))
                score += 50
        if path is not None and member is None and score and analysis.kind in _EXECUTABLE_KINDS | {"zip", "ole"}:
            if internet_zone(path) in (3, 4):
                reasons.append(dict(indicator="downloaded_from_internet", weight=10))
                score += 10
            if analysis.kind == "pe" and authenticode(path) == "valid":
                reasons.append(dict(indicator="valid_authenticode_signature", weight=-40))
                score -= 40
        if history and history["seen"] <= 1 and score > 0 and analysis.kind in _EXECUTABLE_KINDS:
            reasons.append(dict(indicator="first_seen_on_device", weight=5))
            score += 5
        if hits:
            score = max(score, 100)
            level = "malicious"
        else:
            score = max(score, 0)
            level = "malicious" if score >= heuristics.MALICIOUS else "suspicious" if score >= heuristics.SUSPICIOUS else "clean"
        return Verdict(level, score, digest, size, analysis.kind, reasons,
                       [h["rule_id"] for h in hits], member, pack.version)

    def evaluate_archive(self, name, data, verdict, depth=0):
        if depth >= 2 or not data.startswith(b"PK\x03\x04"):
            return verdict
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                budget = 64 * 1024 * 1024
                for item in archive.infolist()[:MEMBERS]:
                    if item.is_dir() or item.flag_bits & 1 or item.file_size > min(MEMBER_LIMIT, budget):
                        continue
                    if item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                        continue
                    budget -= item.file_size
                    content = archive.read(item)
                    child = self.evaluate(item.filename, content, member=f"{verdict.member + ' › ' if verdict.member else ''}{item.filename}")
                    child = self.evaluate_archive(item.filename, content, child, depth + 1)
                    if child.score > verdict.score or (child.blocking and not verdict.blocking):
                        verdict = Verdict(child.verdict, child.score, verdict.sha256, verdict.size, verdict.kind,
                                          child.reasons, child.signatures, child.member, child.definition_version)
                        if verdict.blocking:
                            break
        except (zipfile.BadZipFile, RuntimeError, ValueError, OSError, EOFError, NotImplementedError):
            pass
        return verdict

    def scan_file(self, path, *, use_cache=True, stream=None):
        if stream is not None:
            return self._scan_stream(path, stream, use_cache)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as source:
            return self._scan_stream(path, source, use_cache)

    def _scan_stream(self, path, source, use_cache):
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not a regular file")
        identity = _identity(info)
        if use_cache and self.reputation is not None:
            cached = self.reputation.cached(identity, self.pack.version)
            if cached and self.reputation.trust_of(cached[0]) is None:
                return Verdict(**cached[1])
        digest = hashlib.sha256()
        head = bytearray()
        source.seek(0)
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
            if len(head) < HEAD:
                head += chunk[:HEAD - len(head)]
        final = os.fstat(source.fileno())
        if final.st_mtime_ns != info.st_mtime_ns or final.st_size != info.st_size:
            raise ValueError("file changed while it was read")
        data = bytes(head)
        verdict = self.evaluate(os.fspath(path), data, digest.hexdigest(), info.st_size, path=path)
        if not verdict.blocking:
            verdict = self.evaluate_archive(os.fspath(path), data, verdict)
        if self.reputation is not None:
            self.reputation.remember(identity, verdict.sha256, self.pack.version, verdict.to_dict())
        return verdict


def exclusive(path):
    if os.name != "nt":
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        return os.fdopen(os.open(path, flags), "rb")
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                   wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    handle = kernel.CreateFileW(str(path), 0x80000000, 0, None, 3, 0x00200000 | 0x08000000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(handle)
        raise
    return os.fdopen(fd, "rb")
