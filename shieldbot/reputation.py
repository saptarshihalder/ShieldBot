from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path


def state_root():
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "ShieldBot"
    if os.geteuid() == 0:
        return Path("/var/lib/shieldbot")
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "shieldbot"


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        info = path.lstat()
        if path.is_symlink() or info.st_uid != os.geteuid():
            raise PermissionError(f"{path} must be a private directory owned by this account")
        if info.st_mode & 0o077:
            os.chmod(path, 0o700)
    return path


class Reputation:
    def __init__(self, directory=None):
        self.path = private_directory(directory or state_root()) / "reputation.sqlite3"
        self.lock = threading.Lock()
        self.writes = 0
        self.db = sqlite3.connect(self.path, timeout=10, check_same_thread=False)
        with self.lock, self.db:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("CREATE TABLE IF NOT EXISTS hashes(sha256 TEXT PRIMARY KEY, first_seen REAL, "
                            "last_seen REAL, seen INTEGER, trust TEXT, note TEXT)")
            self.db.execute("CREATE TABLE IF NOT EXISTS verdicts(identity TEXT PRIMARY KEY, sha256 TEXT, "
                            "pack INTEGER, verdict TEXT, stored REAL)")

    def close(self):
        with self.lock:
            self.db.close()

    def observe(self, digest):
        now = time.time()
        with self.lock, self.db:
            self.db.execute("INSERT INTO hashes VALUES (?, ?, ?, 1, NULL, NULL) ON CONFLICT(sha256) DO UPDATE "
                            "SET last_seen = excluded.last_seen, seen = seen + 1", (digest, now, now))
            row = self.db.execute("SELECT first_seen, seen, trust FROM hashes WHERE sha256 = ?", (digest,)).fetchone()
        return dict(first_seen=row[0], seen=row[1], trust=row[2])

    def trust(self, digest, level, note=""):
        if level not in ("allowed", "blocked", None):
            raise ValueError("unknown trust level")
        now = time.time()
        with self.lock, self.db:
            self.db.execute("INSERT INTO hashes VALUES (?, ?, ?, 0, ?, ?) ON CONFLICT(sha256) DO UPDATE "
                            "SET trust = excluded.trust, note = excluded.note", (digest, now, now, level, note))
            self.db.execute("DELETE FROM verdicts WHERE sha256 = ?", (digest,))

    def trust_of(self, digest):
        with self.lock:
            row = self.db.execute("SELECT trust FROM hashes WHERE sha256 = ?", (digest,)).fetchone()
        return row[0] if row else None

    def allowed(self):
        with self.lock:
            return [dict(sha256=d, note=n) for d, n in
                    self.db.execute("SELECT sha256, note FROM hashes WHERE trust = 'allowed' LIMIT 1000")]

    def cached(self, identity, pack):
        with self.lock:
            row = self.db.execute("SELECT sha256, pack, verdict FROM verdicts WHERE identity = ?", (identity,)).fetchone()
        if row and row[1] == pack:
            return row[0], json.loads(row[2])
        return None

    def remember(self, identity, digest, pack, verdict):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO verdicts VALUES (?, ?, ?, ?, ?)",
                            (identity, digest, pack, json.dumps(verdict), time.time()))
            self.writes += 1
            if self.writes % 1024 == 0:
                self.db.execute("DELETE FROM verdicts WHERE identity IN (SELECT identity FROM verdicts "
                                "ORDER BY stored DESC LIMIT -1 OFFSET 200000)")


def internet_zone(path):
    if os.name != "nt":
        return None
    try:
        with open(str(path) + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as stream:
            text = stream.read(4096)
    except OSError:
        return None
    for line in text.splitlines():
        if line.strip().lower().startswith("zoneid="):
            try:
                return int(line.split("=", 1)[1])
            except ValueError:
                return None
    return None


def authenticode(path):
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    class FileInfo(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.c_void_p)]

    class TrustData(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pFile", ctypes.POINTER(FileInfo)), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                    ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    action = GUID(0xAAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    file_info = FileInfo(ctypes.sizeof(FileInfo), str(path), None, None)
    data = TrustData()
    data.cbStruct = ctypes.sizeof(TrustData)
    data.dwUIChoice = 2
    data.fdwRevocationChecks = 0
    data.dwUnionChoice = 1
    data.pFile = ctypes.pointer(file_info)
    data.dwStateAction = 1
    data.dwProvFlags = 0x1000 | 0x80
    try:
        wintrust = ctypes.WinDLL("wintrust", winmode=0x800)
    except OSError:
        return None
    verify = wintrust.WinVerifyTrust
    verify.argtypes = (wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p)
    verify.restype = ctypes.c_long
    status = verify(None, ctypes.byref(action), ctypes.byref(data))
    data.dwStateAction = 2
    verify(None, ctypes.byref(action), ctypes.byref(data))
    if status == 0:
        return "valid"
    if status & 0xFFFFFFFF == 0x800B0100:
        return "unsigned"
    return "invalid"
