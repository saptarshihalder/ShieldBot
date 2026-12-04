from __future__ import annotations

import os
import threading
import time
from collections import deque
from pathlib import Path

from . import procutil
from .backup import personal
from .heuristics import entropy

CANARY_NAMES = ("_shieldbot_canary.docx", "_shieldbot_canary.xlsx")
_MAGIC = {
    ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",), ".png": (b"\x89PNG",), ".gif": (b"GIF8",),
    ".pdf": (b"%PDF",), ".zip": (b"PK",), ".docx": (b"PK",), ".xlsx": (b"PK",), ".pptx": (b"PK",),
    ".odt": (b"PK",), ".ods": (b"PK",), ".epub": (b"PK",), ".7z": (b"7z\xbc\xaf",), ".rar": (b"Rar!",),
    ".gz": (b"\x1f\x8b",), ".bmp": (b"BM",), ".webp": (b"RIFF",), ".wav": (b"RIFF",), ".avi": (b"RIFF",),
    ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"), ".flac": (b"fLaC",), ".ogg": (b"OggS",),
    ".doc": (b"\xd0\xcf\x11\xe0",), ".xls": (b"\xd0\xcf\x11\xe0",), ".ppt": (b"\xd0\xcf\x11\xe0",),
    ".psd": (b"8BPS",), ".tif": (b"II*\x00", b"MM\x00*"), ".tiff": (b"II*\x00", b"MM\x00*"),
    ".sqlite": (b"SQLite format 3",), ".kdbx": (b"\x03\xd9\xa2\x9a",), ".rtf": (b"{\\rtf",),
}
_TEXT = {".txt", ".csv", ".md", ".json", ".xml", ".html", ".css", ".js", ".ts", ".py", ".java", ".c",
         ".cpp", ".h", ".cs", ".go", ".rs", ".php", ".sql", ".svg", ".ipynb"}
_FTYP = {".mp4", ".mov", ".m4a", ".heic", ".3gp"}


def canary_content(name):
    import io
    import zipfile

    buffer = io.BytesIO()
    parts = {
        "[Content_Types].xml": '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        "docProps/core.xml": f"<coreProperties><title>{name}</title></coreProperties>",
        "word/document.xml": "<document><body>Quarterly budget and account summary</body></document>",
    }
    with zipfile.ZipFile(buffer, "w") as archive:
        for part, body in parts.items():
            archive.writestr(zipfile.ZipInfo(part, (2024, 3, 11, 9, 30, 0)), body)
    return buffer.getvalue()


def plant_canaries(folder):
    planted = []
    for name in CANARY_NAMES:
        path = Path(folder) / name
        try:
            expected = canary_content(name)
            if not path.exists() or (path.read_bytes() != expected and _stale_canary(path, name)):
                if os.name == "nt" and path.exists():
                    import ctypes

                    ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x80)
                path.write_bytes(expected)
                if os.name == "nt":
                    import ctypes

                    ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x2 | 0x4)
            planted.append(path)
        except OSError:
            continue
    return planted


def _stale_canary(path, name):
    import zipfile

    try:
        with zipfile.ZipFile(path) as archive:
            return name in archive.read("docProps/core.xml").decode("utf-8", "replace")
    except (OSError, KeyError, zipfile.BadZipFile, RuntimeError):
        return False


def is_canary(path):
    return Path(path).name in CANARY_NAMES


def looks_encrypted(path, head):
    suffix = Path(path).suffix.lower()
    if not head:
        return False
    if len(head) < 512:
        return False
    score = entropy(head[:65536])
    if suffix in _MAGIC:
        return not head.startswith(_MAGIC[suffix]) and score > 7.0
    if suffix in _FTYP:
        return head[4:8] != b"ftyp" and score > 7.0
    if suffix in _TEXT:
        return score > 6.6
    return False


def valid_format(path, head):
    suffix = Path(path).suffix.lower()
    if suffix in _MAGIC:
        return head.startswith(_MAGIC[suffix])
    if suffix in _FTYP:
        return head[4:8] == b"ftyp"
    return True


class RansomwareShield:
    def __init__(self, backup, *, respond=None, journal=None, window=20.0, threshold=6, clock=time.monotonic):
        self.backup = backup
        self.respond = respond
        self.journal = journal
        self.window = window
        self.threshold = threshold
        self.clock = clock
        self.lock = threading.Lock()
        self.damaged = deque()
        self.deleted = {}
        self.counters = {}
        self.counters_at = 0.0
        self.triggered_at = None
        self.recovering_until = 0.0
        self.incidents = []
        self.enabled = True

    def sample_counters(self):
        now = self.clock()
        if now - self.counters_at >= 5:
            self.counters = procutil.write_counters()
            self.counters_at = now

    def baseline(self, path):
        if personal(path) and not is_canary(path) and not self.backup.known(path):
            try:
                with open(path, "rb") as stream:
                    head = stream.read(65536)
                if valid_format(path, head) and not looks_encrypted(path, head):
                    self.backup.capture(path)
            except OSError:
                pass

    def event(self, kind, path, pid=None):
        if not self.enabled:
            return None
        path = Path(path)
        now = self.clock()
        if is_canary(path):
            if kind == "deleted":
                return self._suspect(now, path, pid, weight=2, reason="canary_deleted")
            try:
                if path.read_bytes() == canary_content(path.name):
                    return None
            except FileNotFoundError:
                return self._suspect(now, path, pid, weight=2, reason="canary_deleted")
            except OSError:
                pass
            return self._suspect(now, path, pid, weight=self.threshold, reason="canary_modified")
        if kind == "deleted":
            if self.backup.known(path):
                with self.lock:
                    self.deleted[str(path)] = now
            return None
        try:
            with open(path, "rb") as stream:
                head = stream.read(65536)
        except OSError:
            return None
        if looks_encrypted(path, head):
            if now < self.recovering_until and self.backup.known(path):
                version = self.backup.restore(path)
                if version and self.journal is not None:
                    self.journal.record("ransomware_file_restored", path=str(path))
                return None
            return self._suspect(now, path, pid, reason="content_destroyed")
        original = self._encrypted_copy_of(path, head, now)
        if original:
            return self._suspect(now, path, pid, reason="encrypted_copy", original=original)
        if personal(path) and valid_format(path, head):
            try:
                self.backup.capture(path)
            except OSError:
                pass
        return None

    def _encrypted_copy_of(self, path, head, now):
        if len(head) < 512 or entropy(head) < 7.3:
            return None
        name = path.name
        candidates = []
        if "." in name:
            stem = name.rsplit(".", 1)[0]
            candidates.append(path.with_name(stem))
        with self.lock:
            for deleted, when in list(self.deleted.items()):
                if now - when > self.window:
                    del self.deleted[deleted]
                elif Path(deleted).parent == path.parent and name.startswith(Path(deleted).stem):
                    candidates.append(Path(deleted))
        for candidate in candidates:
            if candidate != path and personal(candidate) and (self.backup.known(candidate) or str(candidate) in self.deleted):
                return str(candidate)
        return None

    def _suspect(self, now, path, pid, weight=1, reason="content_destroyed", original=None):
        with self.lock:
            for _ in range(weight):
                self.damaged.append((now, str(path), pid, reason, original))
            while self.damaged and now - self.damaged[0][0] > self.window:
                self.damaged.popleft()
            count = len(self.damaged)
            folders = {Path(p).parent for _, p, _, _, _ in self.damaged}
            canary = any(r == "canary_modified" for _, _, _, r, _ in self.damaged)
            if self.triggered_at is not None and now - self.triggered_at < 3:
                return None
            if count < self.threshold or (len(folders) < 2 and not canary and count < self.threshold * 2):
                return None
            self.triggered_at = now
            evidence = list(self.damaged)
            self.damaged.clear()
        return self._trigger(evidence)

    def _trigger(self, evidence):
        paths = sorted({p for _, p, _, _, _ in evidence})
        originals = sorted({o for _, _, _, _, o in evidence if o})
        pids = {pid for _, _, pid, _, _ in evidence if pid}
        suspects = self._identify(paths, pids)
        stopped = []
        for pid, image in suspects:
            if procutil.protected(pid):
                continue
            procutil.suspend(pid)
            if procutil.terminate(pid):
                stopped.append(dict(pid=pid, image=image))
        restored, failed = [], []
        for path in dict.fromkeys(paths + originals):
            if is_canary(path) or not self.backup.known(path):
                continue
            if self.backup.restore(path):
                restored.append(path)
            else:
                failed.append(path)
        cutoff = time.time() - 900
        for path in self.backup.all_paths():
            if path in restored or is_canary(path):
                continue
            try:
                if os.stat(path).st_mtime < cutoff:
                    continue
                with open(path, "rb") as stream:
                    head = stream.read(65536)
            except FileNotFoundError:
                head = None
            except OSError:
                continue
            if (head is None or looks_encrypted(path, head)) and self.backup.restore(path):
                restored.append(path)
        self.recovering_until = self.clock() + 120
        for _, path, _, reason, original in evidence:
            if reason == "encrypted_copy" and original in restored:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        incident = dict(time=time.time(), files=paths[:200], stopped=stopped, restored=restored[:500],
                        unrecoverable=failed[:200], reasons=sorted({r for _, _, _, r, _ in evidence}))
        self.incidents.append(incident)
        if self.journal is not None:
            self.journal.record("ransomware_blocked", processes=stopped, files=len(paths),
                                restored=len(restored), unrecoverable=len(failed),
                                reasons=incident["reasons"])
        if self.respond is not None:
            self.respond(incident, [s["image"] for s in stopped if s["image"]])
        return incident

    def _identify(self, paths, pids):
        scores = dict.fromkeys(pids, 10)
        wanted = {os.path.realpath(p) for p in paths}
        for pid, weight in procutil.holders(paths).items():
            scores[pid] = scores.get(pid, 0) + weight
        before = self.counters
        after = procutil.write_counters()
        deltas = sorted(((after[p] - before.get(p, 0), p) for p in after), reverse=True)
        floor = sum(os.path.getsize(p) for p in wanted if os.path.exists(p)) // 2
        for rank, (delta, pid) in enumerate(deltas[:3]):
            if delta > max(floor, 256 * 1024):
                scores[pid] = scores.get(pid, 0) + (3 if rank == 0 else 1)
        ranked = sorted(scores.items(), key=lambda item: -item[1])
        return [(pid, procutil.image(pid)) for pid, score in ranked[:4] if score >= 3 and pid != os.getpid()]
