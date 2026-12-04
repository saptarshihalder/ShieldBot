from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import threading
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .journal import device_key, subkey
from .reputation import private_directory, state_root

_CHUNK = 1024 * 1024
_MAGIC = b"SBQ1"


class QuarantineError(Exception):
    pass


class Quarantine:
    def __init__(self, directory=None, key=None, journal=None, reputation=None):
        root = directory or state_root()
        self.directory = private_directory(root / "quarantine")
        self.items = private_directory(self.directory / "items")
        self.cipher = ChaCha20Poly1305(subkey(key or device_key(root), "quarantine"))
        self.journal = journal
        self.reputation = reputation
        self.lock = threading.Lock()
        self.db = sqlite3.connect(self.directory / "index.sqlite3", timeout=10, check_same_thread=False)
        with self.lock, self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY, path TEXT, sha256 TEXT, "
                            "size INTEGER, mode INTEGER, detected REAL, verdict TEXT, status TEXT, updated REAL)")

    def close(self):
        with self.lock:
            self.db.close()

    def _log(self, action, **details):
        if self.journal is not None:
            self.journal.record(action, **details)

    def _seal(self, source, target, record):
        prefix = os.urandom(8)
        digest = hashlib.sha256()
        size = 0
        index = 0
        with open(target, "wb") as output:
            output.write(_MAGIC + prefix)
            chunk = source.read(_CHUNK)
            while True:
                following = source.read(_CHUNK) if chunk else b""
                final = not following
                digest.update(chunk)
                size += len(chunk)
                aad = f"{record}:{index}:{int(final)}".encode()
                sealed = self.cipher.encrypt(prefix + index.to_bytes(4, "big"), chunk, aad)
                output.write(len(sealed).to_bytes(4, "big") + sealed)
                index += 1
                if final:
                    break
                chunk = following
            output.flush()
            os.fsync(output.fileno())
        return digest.hexdigest(), size

    def _open(self, record):
        with open(self.items / f"{record}.bin", "rb") as source:
            header = source.read(12)
            if header[:4] != _MAGIC:
                raise QuarantineError("unrecognized quarantine container")
            prefix = header[4:]
            index = 0
            while True:
                length = int.from_bytes(source.read(4) or b"\0\0\0\0", "big")
                if not length or length > _CHUNK + 16:
                    raise QuarantineError("truncated quarantine container")
                sealed = source.read(length)
                peek = source.read(1)
                final = not peek
                if peek:
                    source.seek(-1, os.SEEK_CUR)
                aad = f"{record}:{index}:{int(final)}".encode()
                yield self.cipher.decrypt(prefix + index.to_bytes(4, "big"), sealed, aad)
                index += 1
                if final:
                    return

    def isolate(self, path, verdict):
        path = Path(path)
        record = uuid.uuid4().hex
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        original_mode = stat.S_IMODE(os.lstat(path).st_mode)
        if os.name != "nt":
            try:
                os.chmod(path, 0o400, follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise QuarantineError("only regular files can be quarantined")
            staged = self.items / f"{record}.tmp"
            digest, size = self._seal(source, staged, record)
        os.replace(staged, self.items / f"{record}.bin")
        removed = self._remove(path)
        now = time.time()
        details = verdict if isinstance(verdict, dict) else verdict.to_dict()
        with self.lock, self.db:
            self.db.execute("INSERT INTO items VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (record, str(path), digest, size, original_mode, now,
                             json.dumps(details), "quarantined" if removed else "locked", now))
        self._log("quarantine", id=record, path=str(path), sha256=digest, size=size,
                  verdict=details.get("verdict"), score=details.get("score"),
                  reasons=[r.get("indicator") for r in details.get("reasons", [])][:12],
                  signatures=details.get("signatures", []), removed=removed)
        return record

    def _remove(self, path):
        for attempt in range(5):
            try:
                os.unlink(path)
                return True
            except FileNotFoundError:
                return True
            except PermissionError:
                if os.name == "nt":
                    try:
                        os.chmod(path, stat.S_IWRITE)
                    except OSError:
                        pass
                time.sleep(0.1 * (attempt + 1))
        if os.name == "nt":
            try:
                neutered = path.with_name(path.name + ".shieldbot-quarantined")
                os.replace(path, neutered)
                return True
            except OSError:
                return False
        return False

    def retry_locked(self):
        with self.lock:
            rows = self.db.execute("SELECT id, path FROM items WHERE status = 'locked'").fetchall()
        for record, path in rows:
            if self._remove(Path(path)):
                self._set(record, "quarantined")
                self._log("quarantine_completed", id=record, path=path)

    def _set(self, record, status):
        with self.lock, self.db:
            self.db.execute("UPDATE items SET status = ?, updated = ? WHERE id = ?", (status, time.time(), record))

    def get(self, record):
        with self.lock:
            row = self.db.execute("SELECT id, path, sha256, size, mode, detected, verdict, status, updated "
                                  "FROM items WHERE id = ?", (record,)).fetchone()
        if row is None:
            raise KeyError(record)
        return self._row(row)

    @staticmethod
    def _row(row):
        record, path, digest, size, mode, detected, verdict, status, updated = row
        return dict(id=record, path=path, sha256=digest, size=size, mode=mode, detected=detected,
                    verdict=json.loads(verdict), status=status, updated=updated)

    def list(self, include_closed=False, limit=500):
        query = ("SELECT id, path, sha256, size, mode, detected, verdict, status, updated FROM items "
                 + ("" if include_closed else "WHERE status IN ('quarantined', 'locked') ")
                 + "ORDER BY detected DESC LIMIT ?")
        with self.lock:
            return [self._row(row) for row in self.db.execute(query, (limit,))]

    def restore(self, record, destination=None, allow=True):
        item = self.get(record)
        if item["status"] not in ("quarantined", "locked"):
            raise QuarantineError("this item is no longer in quarantine")
        target = Path(destination or item["path"])
        if os.path.lexists(target):
            stem, suffix = target.stem, target.suffix
            for count in range(1, 1000):
                candidate = target.with_name(f"{stem} (restored {count}){suffix}")
                if not os.path.lexists(candidate):
                    target = candidate
                    break
        target.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        staged = target.with_name(f".{target.name}.{record[:8]}.restore")
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            with os.fdopen(fd, "wb") as output:
                for chunk in self._open(record):
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            if digest.hexdigest() != item["sha256"]:
                raise QuarantineError("restored content failed its integrity check")
            os.chmod(staged, item["mode"] or 0o600)
            os.replace(staged, target)
        except BaseException:
            try:
                os.unlink(staged)
            except OSError:
                pass
            raise
        if allow and self.reputation is not None:
            self.reputation.trust(item["sha256"], "allowed", "restored from quarantine")
        self._set(record, "restored")
        (self.items / f"{record}.bin").unlink(missing_ok=True)
        self._log("restore", id=record, path=str(target), sha256=item["sha256"], allowed=allow)
        return str(target)

    def delete(self, record):
        item = self.get(record)
        (self.items / f"{record}.bin").unlink(missing_ok=True)
        self._set(record, "deleted")
        self._log("delete", id=record, path=item["path"], sha256=item["sha256"])

    def export_sample(self, record):
        return b"".join(self._open(record))
