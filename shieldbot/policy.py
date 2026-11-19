"""Offline signatures for reviewed intent and binary-scoped audit rules."""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .semantic_hasher import DIGEST, Action, Evidence, Tag

MAX_AUDIT_TTL = 24 * 3600
MIN_AUDIT_QUORUM = 3
INTENT_SCHEMA = "shieldbot-intent-v1"
AUDIT_SCHEMA = "shieldbot-audit-v1"


def canonical(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def binary_identity(executable: bytes) -> str:
    return hashlib.sha256(executable).hexdigest()


def _verified(payload: dict, signature: bytes, key: Ed25519PublicKey | None) -> bool:
    if key is None:
        return False
    try:
        key.verify(signature, canonical(payload))
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


@dataclass(frozen=True)
class Intent:
    digest: str
    allowed_tags: tuple[Tag, ...]
    expires_at: int

    def signed_payload(self) -> dict:
        return {"schema": INTENT_SCHEMA, "binary": self.digest,
                "allowed_tags": sorted(tag.value for tag in self.allowed_tags),
                "expires_at": self.expires_at}


class IntentCache:
    def __init__(self, trusted_publishers: Mapping[str, Ed25519PublicKey] | None = None) -> None:
        self._keys = dict(trusted_publishers or {})
        self._intents: dict[str, Intent] = {}

    def install(self, intent: Intent, signer: str, signature: bytes) -> None:
        if (type(intent.digest) is not str or not DIGEST.fullmatch(intent.digest)
                or type(intent.expires_at) is not int
                or type(intent.allowed_tags) is not tuple
                or any(type(tag) is not Tag for tag in intent.allowed_tags)
                or not _verified(intent.signed_payload(), signature, self._keys.get(signer))):
            raise ValueError("intent manifest signature or scope is invalid")
        self._intents[intent.digest] = intent

    def covers(self, digest: str | None, evidence: Evidence, now: float | None = None) -> bool:
        intent = self._intents.get(digest)
        now = time.time() if now is None else now
        return (intent is not None and now < intent.expires_at
                and Tag.INCOMPLETE_TELEMETRY not in evidence.tags
                and set(evidence.tags) <= set(intent.allowed_tags))


@dataclass(frozen=True)
class AuditRule:
    digest: str
    action: Action
    created_at: int
    expires_at: int

    def signed_payload(self) -> dict:
        return {"schema": AUDIT_SCHEMA, "mode": "audit", "binary": self.digest,
                "action": self.action.value, "created_at": self.created_at,
                "expires_at": self.expires_at}

    def __post_init__(self) -> None:
        if (not DIGEST.fullmatch(self.digest) or type(self.action) is not Action
                or self.action is Action.UNKNOWN
                or type(self.created_at) is not int or type(self.expires_at) is not int
                or not 0 < self.expires_at - self.created_at <= MAX_AUDIT_TTL):
            raise ValueError("audit rule requires an exact digest, action and bounded lifetime")

    def would_deny(self, digest: str, action: Action, *, now: float) -> bool:
        return (self.created_at <= now < self.expires_at
                and digest == self.digest and action is self.action)

    def export(self, peer_keys: Mapping[str, Ed25519PublicKey],
               votes: Mapping[str, bytes], *, quorum: int, approved: bool, now: float) -> dict:
        if approved is not True or type(quorum) is not int or quorum < MIN_AUDIT_QUORUM or not self.created_at <= now < self.expires_at:
            raise PermissionError("audit export requires reviewer approval and unexpired peer quorum")
        payload = self.signed_payload()
        accepted = {}
        distinct_keys = set()
        for peer, signature in sorted(votes.items()):
            key = peer_keys.get(peer)
            if key is None or key.public_bytes_raw() in distinct_keys or not _verified(payload, signature, key):
                continue
            distinct_keys.add(key.public_bytes_raw())
            accepted[peer] = signature.hex()
        if len(accepted) < quorum:
            raise PermissionError("insufficient verified peer votes")
        return {"rule": payload, "votes": accepted}
