from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

from .reputation import private_directory, state_root

_SEGMENT = 4 * 1024 * 1024


def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt = ctypes.WinDLL("crypt32", winmode=0x800)
    kernel = ctypes.WinDLL("kernel32", winmode=0x800)
    source = ctypes.create_string_buffer(data, len(data))
    blob_in = Blob(len(data), ctypes.cast(source, ctypes.POINTER(ctypes.c_char)))
    blob_out = Blob()
    function = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    function.argtypes = (ctypes.POINTER(Blob), wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob))
    function.restype = wintypes.BOOL
    if not function(ctypes.byref(blob_in), "ShieldBot" if protect else None, None, None, None, 1, ctypes.byref(blob_out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel.LocalFree(blob_out.pbData)


def device_key(directory=None):
    folder = private_directory((directory or state_root()) / "keys")
    path = folder / "device.key"
    try:
        with open(path, "rb") as stream:
            stored = stream.read(4096)
        return _dpapi(stored, False) if os.name == "nt" else stored
    except FileNotFoundError:
        pass
    key = os.urandom(32)
    stored = _dpapi(key, True) if os.name == "nt" else key
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(stored)
        stream.flush()
        os.fsync(stream.fileno())
    return key


def subkey(key, purpose):
    return hmac.new(key, b"shieldbot:" + purpose.encode(), hashlib.sha256).digest()


class Journal:
    def __init__(self, directory=None, key=None):
        self.directory = private_directory(directory or state_root())
        self.path = self.directory / "journal.jsonl"
        self.key = subkey(key or device_key(self.directory), "journal")
        self.lock = threading.Lock()
        self.listeners = []
        self.last, self.sequence = self._tail()

    def _tail(self):
        for candidate in (self.path, self.directory / "journal.1.jsonl"):
            try:
                with open(candidate, "rb") as stream:
                    stream.seek(0, os.SEEK_END)
                    size = stream.tell()
                    stream.seek(max(0, size - 65536))
                    lines = stream.read().splitlines()
            except FileNotFoundError:
                continue
            for line in reversed(lines):
                try:
                    entry = json.loads(line)
                    return entry["hash"], entry["seq"]
                except (ValueError, KeyError, TypeError):
                    continue
        return "0" * 64, 0

    def _digest(self, entry):
        body = json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str).encode()
        return hmac.new(self.key, body, hashlib.sha256).hexdigest()

    def record(self, action, **details):
        with self.lock:
            self.sequence += 1
            entry = dict(seq=self.sequence, time=time.time(), action=action, prev=self.last, **details)
            entry["hash"] = self._digest(entry)
            line = json.dumps(entry, separators=(",", ":"), default=str) + "\n"
            try:
                if self.path.stat().st_size > _SEGMENT:
                    os.replace(self.path, self.directory / "journal.1.jsonl")
            except FileNotFoundError:
                pass
            with open(self.path, "a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
            self.last = entry["hash"]
        for listener in tuple(self.listeners):
            try:
                listener(entry)
            except Exception:
                pass
        return entry

    def entries(self, limit=500):
        rows = []
        for candidate in (self.path, self.directory / "journal.1.jsonl"):
            try:
                with open(candidate, encoding="utf-8") as stream:
                    lines = stream.read().splitlines()
            except FileNotFoundError:
                continue
            for line in reversed(lines):
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
                if len(rows) >= limit:
                    return rows
        return rows

    def verify(self):
        entries = []
        for candidate in (self.directory / "journal.1.jsonl", self.path):
            try:
                with open(candidate, encoding="utf-8") as stream:
                    entries.extend(json.loads(line) for line in stream if line.strip())
            except FileNotFoundError:
                continue
            except ValueError:
                return dict(valid=False, entries=len(entries), broken_at=len(entries) + 1)
        previous = entries[0]["prev"] if entries else None
        for index, entry in enumerate(entries):
            claimed = entry.get("hash")
            body = {k: v for k, v in entry.items() if k != "hash"}
            if entry.get("prev") != previous or not hmac.compare_digest(str(claimed), self._digest(body)):
                return dict(valid=False, entries=len(entries), broken_at=entry.get("seq", index + 1))
            previous = claimed
        return dict(valid=True, entries=len(entries), head=previous)
