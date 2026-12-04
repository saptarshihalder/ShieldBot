from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import threading
import time
import zlib
from pathlib import Path

from .reputation import private_directory, state_root

PERSONAL = {".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".odt", ".ods", ".odp",
            ".pdf", ".txt", ".rtf", ".md", ".csv", ".json", ".xml", ".jpg", ".jpeg", ".png", ".gif",
            ".bmp", ".webp", ".heic", ".tif", ".tiff", ".raw", ".cr2", ".nef", ".arw", ".dng", ".psd",
            ".ai", ".svg", ".mp3", ".m4a", ".wav", ".flac", ".ogg", ".mp4", ".mov", ".mkv", ".avi",
            ".zip", ".7z", ".rar", ".tar", ".gz", ".sql", ".sqlite", ".db", ".kdbx", ".key", ".pages",
            ".numbers", ".epub", ".py", ".js", ".ts", ".java", ".c", ".cpp", ".h", ".cs", ".go", ".rs",
            ".php", ".html", ".css", ".ipynb", ".dwg", ".blend", ".indd"}
_COMPRESSED = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".mp3", ".m4a", ".mp4", ".mov", ".mkv",
               ".avi", ".zip", ".7z", ".rar", ".gz", ".docx", ".xlsx", ".pptx", ".flac", ".ogg", ".epub"}


def personal(path):
    return Path(path).suffix.lower() in PERSONAL


class BackupStore:
    def __init__(self, directory=None, quota=4 * 1024 ** 3, file_limit=96 * 1024 * 1024):
        self.directory = private_directory((directory or state_root()) / "backup")
        self.objects = private_directory(self.directory / "objects")
        self.quota = quota
        self.file_limit = file_limit
        self.lock = threading.Lock()
        self.db = sqlite3.connect(self.directory / "index.sqlite3", timeout=10, check_same_thread=False)
        with self.lock, self.db:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("CREATE TABLE IF NOT EXISTS versions(path TEXT, sha256 TEXT, size INTEGER, "
                            "mtime REAL, captured REAL, PRIMARY KEY(path, sha256))")
            self.db.execute("CREATE TABLE IF NOT EXISTS objects(sha256 TEXT PRIMARY KEY, stored INTEGER, "
                            "compressed INTEGER, used REAL)")
            self.db.execute("CREATE INDEX IF NOT EXISTS versions_path ON versions(path, captured)")

    def close(self):
        with self.lock:
            self.db.close()

    def _object(self, digest):
        return self.objects / digest[:2] / digest

    def usage(self):
        with self.lock:
            stored, count = self.db.execute("SELECT COALESCE(SUM(stored), 0), COUNT(*) FROM objects").fetchone()
            files = self.db.execute("SELECT COUNT(DISTINCT path) FROM versions").fetchone()[0]
        return dict(bytes=stored, objects=count, files=files, quota=self.quota)

    def capture(self, path, data=None):
        path = Path(path)
        try:
            info = path.stat()
        except OSError:
            return None
        if info.st_size > self.file_limit:
            return None
        if data is None:
            with open(path, "rb") as stream:
                data = stream.read(self.file_limit + 1)
            if len(data) > self.file_limit:
                return None
        digest = hashlib.sha256(data).hexdigest()
        key = str(path)
        now = time.time()
        with self.lock:
            latest = self.db.execute("SELECT sha256 FROM versions WHERE path = ? ORDER BY captured DESC LIMIT 1",
                                     (key,)).fetchone()
            if latest and latest[0] == digest:
                return digest
            known = self.db.execute("SELECT 1 FROM objects WHERE sha256 = ?", (digest,)).fetchone()
        if not known:
            compress = path.suffix.lower() not in _COMPRESSED
            payload = zlib.compress(data, 6) if compress else data
            target = self._object(digest)
            target.parent.mkdir(mode=0o700, exist_ok=True)
            staged = target.with_suffix(".tmp")
            with open(staged, "wb") as output:
                output.write(payload)
            os.replace(staged, target)
            with self.lock, self.db:
                self.db.execute("INSERT OR REPLACE INTO objects VALUES (?, ?, ?, ?)",
                                (digest, len(payload), int(compress), now))
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO versions VALUES (?, ?, ?, ?, ?)",
                            (key, digest, len(data), info.st_mtime, now))
            self.db.execute("DELETE FROM versions WHERE path = ? AND sha256 NOT IN (SELECT sha256 FROM versions "
                            "WHERE path = ? ORDER BY captured DESC LIMIT 5)", (key, key))
        self.enforce_quota()
        return digest

    def enforce_quota(self):
        with self.lock:
            total = self.db.execute("SELECT COALESCE(SUM(stored), 0) FROM objects").fetchone()[0]
            if total <= self.quota:
                return
            candidates = self.db.execute(
                "SELECT o.sha256, o.stored FROM objects o LEFT JOIN (SELECT sha256, MAX(captured) AS latest FROM "
                "versions GROUP BY sha256) v ON v.sha256 = o.sha256 ORDER BY COALESCE(v.latest, 0) ASC").fetchall()
        for digest, stored in candidates:
            if total <= self.quota * 0.9:
                break
            self._object(digest).unlink(missing_ok=True)
            with self.lock, self.db:
                self.db.execute("DELETE FROM objects WHERE sha256 = ?", (digest,))
                self.db.execute("DELETE FROM versions WHERE sha256 = ?", (digest,))
            total -= stored

    def read(self, digest):
        with self.lock:
            row = self.db.execute("SELECT compressed FROM objects WHERE sha256 = ?", (digest,)).fetchone()
        if row is None:
            raise KeyError(digest)
        payload = self._object(digest).read_bytes()
        data = zlib.decompress(payload) if row[0] else payload
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("backup object failed its integrity check")
        return data

    def versions(self, path):
        with self.lock:
            return [dict(sha256=d, size=s, mtime=m, captured=c) for d, s, m, c in self.db.execute(
                "SELECT sha256, size, mtime, captured FROM versions WHERE path = ? ORDER BY captured DESC", (str(path),))]

    def paths_under(self, folder, limit=20000):
        prefix = str(folder).rstrip("/\\") + os.sep
        with self.lock:
            return [p for p, in self.db.execute("SELECT DISTINCT path FROM versions WHERE substr(path, 1, ?) = ? LIMIT ?",
                                                (len(prefix), prefix, limit))]

    def all_paths(self, limit=200000):
        with self.lock:
            return [p for p, in self.db.execute("SELECT DISTINCT path FROM versions LIMIT ?", (limit,))]

    def known(self, path):
        with self.lock:
            return self.db.execute("SELECT 1 FROM versions WHERE path = ? LIMIT 1", (str(path),)).fetchone() is not None

    def restore(self, path, before=None, destination=None):
        options = self.versions(path)
        if before is not None:
            options = [v for v in options if v["captured"] < before] or options[-1:]
        for version in options:
            try:
                data = self.read(version["sha256"])
            except (KeyError, ValueError, OSError):
                continue
            target = Path(destination or path)
            target.parent.mkdir(parents=True, exist_ok=True)
            staged = target.with_name(f".{target.name}.shieldbot-restore")
            with open(staged, "wb") as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            os.replace(staged, target)
            try:
                os.utime(target, (version["mtime"], version["mtime"]))
            except OSError:
                pass
            return version
        return None

    def purge(self):
        with self.lock, self.db:
            self.db.execute("DELETE FROM versions")
            self.db.execute("DELETE FROM objects")
        shutil.rmtree(self.objects, ignore_errors=True)
        private_directory(self.objects)
