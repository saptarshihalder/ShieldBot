"""Versioned artifact store and supervised release of speculative file effects."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Mapping
from uuid import uuid4

from .policy import canonical
from .witness import Challenge, RunIdentity, WitnessPolicy, content_digest

MAX_FILES = 32
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_PLAN_BYTES = 8 * 1024 * 1024
_COMPONENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}\Z")


def safe_path(path: str) -> str:
    if (type(path) is not str or not 1 <= len(path) <= 240
            or not all(_COMPONENT.fullmatch(part) for part in path.split("/"))):
        raise ValueError("invalid artifact path")
    return path


@dataclass(frozen=True)
class FileVersion:
    generation: int
    content: bytes | None


@dataclass(frozen=True)
class ReleaseReport:
    status: str
    paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class RebaseReport:
    status: str
    paths: tuple[str, ...] = ()
    plan: str | None = None


class SnapshotConflict(ValueError):
    """The trusted store changed while a witnessed run was in flight."""


class ArtifactStore:
    """Use a single DB transaction for conflict checking and multi-file publication."""

    def __init__(self, database: Path | str, *, witnesses: WitnessPolicy | None = None) -> None:
        self.database = str(database)
        with closing(self._connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS files (
                    path TEXT PRIMARY KEY, generation INTEGER NOT NULL, content BLOB
                );
                CREATE TABLE IF NOT EXISTS plans (
                    id TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'PENDING'
                );
                CREATE TABLE IF NOT EXISTS plan_baseline (
                    plan TEXT NOT NULL REFERENCES plans(id), path TEXT NOT NULL,
                    generation INTEGER NOT NULL, PRIMARY KEY(plan, path)
                );
                CREATE TABLE IF NOT EXISTS original_outputs (
                    plan TEXT NOT NULL REFERENCES plans(id), path TEXT NOT NULL, content BLOB,
                    PRIMARY KEY(plan, path)
                );
                CREATE TABLE IF NOT EXISTS witness_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1), replay BLOB NOT NULL, reference BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS challenges (
                    plan TEXT PRIMARY KEY REFERENCES plans(id), payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS accepted_witness_proofs (
                    plan TEXT PRIMARY KEY REFERENCES plans(id), payload TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS require_proof_on_witnessed_approval
                BEFORE UPDATE OF status ON plans
                WHEN NEW.status = 'APPROVED' AND EXISTS (SELECT 1 FROM witness_policy)
                    AND NOT EXISTS (SELECT 1 FROM accepted_witness_proofs WHERE plan = NEW.id)
                BEGIN
                    SELECT RAISE(ABORT, 'witnessed approval requires a verified proof');
                END;
                CREATE TABLE IF NOT EXISTS changes (
                    plan TEXT NOT NULL REFERENCES plans(id), path TEXT NOT NULL,
                    base_generation INTEGER NOT NULL, content BLOB,
                    PRIMARY KEY(plan, path)
                );
            """)
            db.execute("BEGIN IMMEDIATE")
            configured = self._witness_policy(db)
            if witnesses is not None and configured != witnesses:
                if (configured is not None or db.execute("SELECT 1 FROM plans LIMIT 1").fetchone()
                        or db.execute("SELECT 1 FROM files LIMIT 1").fetchone()):
                    raise ValueError("witness policy can only be pinned to a fresh artifact database")
                db.execute("INSERT INTO witness_policy VALUES (1, ?, ?)",
                           (witnesses.replay_key, witnesses.reference_key))

    @staticmethod
    def _witness_policy(db: sqlite3.Connection) -> WitnessPolicy | None:
        keys = db.execute("SELECT replay, reference FROM witness_policy").fetchone()
        return WitnessPolicy(*keys) if keys else None

    @property
    def witnesses_required(self) -> bool:
        with closing(self._connect()) as db:
            return self._witness_policy(db) is not None

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.database, timeout=5)

    @staticmethod
    def _read(db: sqlite3.Connection, path: str) -> FileVersion:
        row = db.execute("SELECT generation, content FROM files WHERE path = ?", (path,)).fetchone()
        return FileVersion(*row) if row else FileVersion(0, None)

    def snapshot(self, paths: Iterable[str]) -> dict[str, FileVersion]:
        paths = tuple(dict.fromkeys(safe_path(path) for path in paths))
        if len(paths) > MAX_FILES:
            raise ValueError("too many workspace paths")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            return {path: self._read(db, path) for path in paths}

    def stage(self, base: Mapping[str, FileVersion], writes: Mapping[str, bytes | None], *,
              run: RunIdentity | None = None) -> str | None:
        if len(base) > MAX_FILES or not writes.keys() <= base.keys():
            raise ValueError("writes must target declared artifacts")
        entries = []
        total_size = 0
        for path, content in sorted(writes.items()):
            safe_path(path)
            if content is not None:
                if type(content) is not bytes or len(content) > MAX_FILE_BYTES:
                    raise ValueError("invalid artifact payload")
                total_size += len(content)
            if content != base[path].content:
                entries.append((path, base[path].generation, content))
        if (total_size > MAX_PLAN_BYTES
                or sum(len(base[path].content or b"") for path, _, _ in entries) > MAX_PLAN_BYTES):
            raise ValueError("plan exceeds artifact byte budget")
        if not entries:
            return None
        description = [[path, generation, content_digest(content)]
                       for path, generation, content in entries]
        dependencies = [(safe_path(path), version.generation) for path, version in sorted(base.items())]
        plan = hashlib.sha256(canonical([uuid4().hex, dependencies, description])).hexdigest()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            policy = self._witness_policy(db)
            if policy is not None:
                if not isinstance(run, RunIdentity) or not writes.keys() <= set(run.outputs) <= base.keys():
                    raise ValueError("witnessed release requires declared outputs and an identified run")
                # A caller-provided snapshot must agree with the current trusted ledger.
                if any(self._read(db, path) != version for path, version in base.items()):
                    raise SnapshotConflict("witnessed run snapshot is stale; repeat the run")
            db.execute("INSERT INTO plans(id) VALUES (?)", (plan,))
            if policy is not None:
                challenge = Challenge(
                    plan, RunIdentity(run.executable, run.recipe, tuple(sorted(run.outputs))),
                    tuple((path, generation, content_digest(base[path].content))
                          for path, generation in dependencies),
                )
                db.execute("INSERT INTO challenges VALUES (?, ?)",
                           (plan, canonical(challenge.wire()).decode()))
            db.executemany("INSERT INTO plan_baseline VALUES (?, ?, ?)",
                           [(plan, *dependency) for dependency in dependencies])
            db.executemany("INSERT INTO changes VALUES (?, ?, ?, ?)",
                           [(plan, *entry) for entry in entries])
            db.executemany("INSERT INTO original_outputs VALUES (?, ?, ?)",
                           [(plan, path, base[path].content) for path, _, _ in entries])
        return plan

    def inspect(self, plan: str) -> dict[str, FileVersion]:
        """Return the exact proposed bytes and their base generation for review."""
        with closing(self._connect()) as db:
            return {path: FileVersion(generation, content) for path, generation, content
                    in db.execute("SELECT path, base_generation, content FROM changes WHERE plan = ?",
                                  (plan,))}

    def challenge(self, plan: str) -> Challenge:
        with closing(self._connect()) as db:
            return self._challenge(db, plan)

    @staticmethod
    def _challenge(db: sqlite3.Connection, plan: str) -> Challenge:
        row = db.execute("SELECT payload FROM challenges WHERE plan = ?", (plan,)).fetchone()
        if row is None:
            raise KeyError(plan)
        return Challenge.parse(json.loads(row[0]))

    def approve(self, plan: str, *, proof: object = None) -> ReleaseReport:
        """Publish the reviewed plan, or leave it pending if any target has changed."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            record = db.execute("SELECT status FROM plans WHERE id = ?", (plan,)).fetchone()
            if record is None:
                raise KeyError(plan)
            rows = db.execute("SELECT path, base_generation, content FROM changes WHERE plan = ? "
                              "ORDER BY path", (plan,)).fetchall()
            if record[0] != "PENDING":
                return ReleaseReport(record[0], tuple(path for path, _, _ in rows))
            dependencies = db.execute("SELECT path, generation FROM plan_baseline WHERE plan = ? "
                                      "ORDER BY path", (plan,)).fetchall()
            conflicts = tuple(path for path, generation in dependencies
                              if self._read(db, path).generation != generation)
            if conflicts:
                return ReleaseReport("CONFLICT_REVIEW_REQUIRED", conflicts)
            policy = self._witness_policy(db)
            if policy is not None:
                challenge = self._challenge(db, plan)
                staged = {path: content_digest(content) for path, _, content in rows}
                original = {path: digest for path, _, digest in challenge.inputs}
                expected = {path: staged.get(path, original[path]) for path in challenge.run.outputs}
                problem = policy.assess(challenge, expected, proof)
                if problem is not None:
                    return ReleaseReport(problem)
                db.execute("INSERT INTO accepted_witness_proofs VALUES (?, ?)",
                           (plan, canonical(proof).decode()))
            db.executemany(
                "INSERT INTO files VALUES (?, ?, ?) ON CONFLICT(path) DO UPDATE "
                "SET generation = excluded.generation, content = excluded.content",
                [(path, generation + 1, content) for path, generation, content in rows],
            )
            db.execute("UPDATE plans SET status = 'APPROVED' WHERE id = ?", (plan,))
            return ReleaseReport("APPROVED", tuple(path for path, _, _ in rows))

    def rebase(self, plan: str) -> RebaseReport:
        """Prepare a new review plan after reconciling disjoint equal-size edits."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            status = db.execute("SELECT status FROM plans WHERE id = ?", (plan,)).fetchone()
            if status is None:
                raise KeyError(plan)
            if status[0] != "PENDING":
                return RebaseReport(status[0])
            dependencies = dict(db.execute(
                "SELECT path, generation FROM plan_baseline WHERE plan = ? ORDER BY path", (plan,)))
            outputs = dict(db.execute("SELECT path, content FROM changes WHERE plan = ?", (plan,)))
            originals = dict(db.execute("SELECT path, content FROM original_outputs WHERE plan = ?", (plan,)))
            current = {path: self._read(db, path) for path in dependencies}
            if self._witness_policy(db) is not None:
                changed_paths = tuple(path for path, generation in dependencies.items()
                                      if current[path].generation != generation)
                if changed_paths:
                    return RebaseReport("WITNESS_RERUN_REQUIRED", changed_paths)
                return RebaseReport("UNCHANGED", plan=plan)
        conflicts = []
        changed = []
        for path, generation in dependencies.items():
            present = current[path]
            if present.generation == generation:
                continue
            changed.append(path)
            if path not in outputs or path not in originals:
                conflicts.append(path)
                continue
            before, proposed = originals[path], outputs[path]
            if before == present.content:
                # A generation change with identical bytes can hide an ABA edit.
                conflicts.append(path)
                continue
            if present.content == proposed:
                continue
            if (before is None or present.content is None or proposed is None
                    or len(before) != len(present.content) or len(before) != len(proposed)):
                conflicts.append(path)
                continue
            merged = bytearray(present.content)
            for index, (base_byte, current_byte, proposed_byte) in enumerate(
                zip(before, present.content, proposed, strict=True)
            ):
                if proposed_byte == base_byte:
                    continue
                if current_byte != base_byte and current_byte != proposed_byte:
                    conflicts.append(path)
                    break
                merged[index] = proposed_byte
            else:
                outputs[path] = bytes(merged)
        if conflicts:
            return RebaseReport("CONFLICT_REVIEW_REQUIRED", tuple(conflicts))
        if not changed:
            return RebaseReport("UNCHANGED", plan=plan)
        new_plan = self.stage(current, outputs)
        if new_plan is None:
            return RebaseReport("NO_REMAINING_EFFECTS", tuple(changed))
        return RebaseReport("REBASED_REVIEW_REQUIRED", tuple(changed), new_plan)

    def discard(self, plan: str) -> ReleaseReport:
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            record = db.execute("SELECT status FROM plans WHERE id = ?", (plan,)).fetchone()
            if record is None:
                raise KeyError(plan)
            if record[0] != "PENDING":
                return ReleaseReport(record[0])
            db.execute("DELETE FROM changes WHERE plan = ?", (plan,))
            db.execute("DELETE FROM challenges WHERE plan = ?", (plan,))
            db.execute("DELETE FROM plan_baseline WHERE plan = ?", (plan,))
            db.execute("DELETE FROM original_outputs WHERE plan = ?", (plan,))
            db.execute("UPDATE plans SET status = 'DISCARDED' WHERE id = ?", (plan,))
            return ReleaseReport("DISCARDED")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("action", choices=("init-witnessed", "inspect", "challenge", "approve", "rebase", "discard"))
    parser.add_argument("plan", nargs="?")
    parser.add_argument("--proof", type=Path)
    parser.add_argument("--replay-key", help="replay Ed25519 public key as hex")
    parser.add_argument("--reference-key", help="reference Ed25519 public key as hex")
    args = parser.parse_args()
    if args.action == "init-witnessed":
        try:
            ArtifactStore(args.db, witnesses=WitnessPolicy(
                bytes.fromhex(args.replay_key or ""), bytes.fromhex(args.reference_key or ""),
            ))
        except ValueError as error:
            parser.error(str(error))
        print(json.dumps({"status": "WITNESS_POLICY_PINNED"}))
        return
    if args.plan is None:
        parser.error("provide a plan ID")
    if args.proof and args.action != "approve":
        parser.error("--proof is only valid for approve")
    if not args.db.is_file():
        parser.error("review database does not exist")
    store = ArtifactStore(args.db)
    if args.action == "inspect":
        result = {}
        for path, version in store.inspect(args.plan).items():
            content = version.content
            result[path] = {
                "base_generation": version.generation,
                "delete": content is None,
                "sha256": None if content is None else hashlib.sha256(content).hexdigest(),
                "content_base64": None if content is None else base64.b64encode(content).decode(),
            }
    else:
        try:
            if args.action == "challenge":
                result = store.challenge(args.plan).wire()
            elif args.action == "approve":
                proof = None
                if args.proof:
                    with args.proof.open("rb") as source:
                        raw = source.read(32769)
                    if len(raw) > 32768:
                        raise ValueError("witness proof exceeds 32 KiB")
                    proof = json.loads(raw)
                result = asdict(store.approve(args.plan, proof=proof))
            else:
                result = asdict(getattr(store, args.action)(args.plan))
        except (KeyError, ValueError, OSError, RecursionError) as error:
            parser.error(f"could not {args.action} plan: {error}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
