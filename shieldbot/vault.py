"""Authenticated local storage for explicitly selected quarantine artifacts."""
from __future__ import annotations

import argparse
import os
import re
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

_RECORD = re.compile(r"[0-9a-f]{32}\Z")
_LIMIT = 32 * 1024 * 1024


class ArtifactVault:
    def __init__(self, directory: Path, key: bytes) -> None:
        self._cipher = ChaCha20Poly1305(key)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.is_symlink() or directory.stat().st_mode & 0o077:
            raise PermissionError("vault requires a private directory")
        self._path = directory / "quarantine.sqlite3"
        with closing(self._connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS vault(id TEXT PRIMARY KEY, nonce BLOB, sealed BLOB)")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=5)

    @classmethod
    def from_env(cls, directory: Path) -> ArtifactVault:
        configured = os.environ.get("SHIELDBOT_VAULT_KEY", "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", configured):
            raise ValueError("SHIELDBOT_VAULT_KEY requires a persistent 32-byte key encoded as hex")
        return cls(directory, bytes.fromhex(configured))

    @classmethod
    def from_key_file(cls, directory: Path, path: Path) -> ArtifactVault:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                raise PermissionError("vault key must be a private regular file owned by the operator")
            configured = stream.read(66).strip()
        if not re.fullmatch(rb"[0-9a-fA-F]{64}", configured):
            raise ValueError("vault key file must contain exactly 32 hex-encoded bytes")
        return cls(directory, bytes.fromhex(configured.decode("ascii")))

    def list_records(self) -> list[str]:
        with closing(self._connect()) as db:
            return [record for record, in db.execute("SELECT id FROM vault ORDER BY rowid DESC LIMIT 1000")]

    def seal(self, content: bytes) -> str:
        if type(content) is not bytes or len(content) > _LIMIT:
            raise ValueError("invalid artifact size")
        record, nonce = uuid4().hex, os.urandom(12)
        sealed = self._cipher.encrypt(nonce, content, b"shieldbot-vault-v1:" + record.encode())
        with closing(self._connect()) as db, db:
            db.execute("INSERT INTO vault VALUES (?, ?, ?)", (record, nonce, sealed))
        return record

    def reveal(self, record: str) -> bytes:
        if not _RECORD.fullmatch(record):
            raise ValueError("invalid vault record ID")
        with closing(self._connect()) as db:
            row = db.execute("SELECT nonce, sealed FROM vault WHERE id = ?", (record,)).fetchone()
        if row is None:
            raise KeyError(record)
        return self._cipher.decrypt(*row, b"shieldbot-vault-v1:" + record.encode())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vault", type=Path)
    parser.add_argument("record", nargs="?")
    parser.add_argument("destination", type=Path, nargs="?")
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--list", action="store_true", help="list opaque quarantine record IDs")
    args = parser.parse_args()
    if (args.list and (args.record or args.destination)) or (
        not args.list and (not args.record or not args.destination)
    ):
        parser.error("provide either --list or both record and destination")
    try:
        vault = (ArtifactVault.from_key_file(args.vault, args.key_file) if args.key_file
                 else ArtifactVault.from_env(args.vault))
        if args.list:
            for record in vault.list_records():
                print(record)
            return
        content = vault.reveal(args.record)
        fd = os.open(args.destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as target:
            target.write(content)
    except InvalidTag:
        parser.exit(2, "vault authentication failed\n")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
