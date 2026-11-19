"""Independent evidence for a scoped artifact release."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..policy import canonical
from ..semantic_hasher import DIGEST


class Lane(StrEnum):
    REPLAY = "REPLAY"
    REFERENCE = "REFERENCE"


def valid_digest(value: object) -> bool:
    return type(value) is str and DIGEST.fullmatch(value) is not None


def content_digest(content: bytes | None) -> str | None:
    return None if content is None else hashlib.sha256(content).hexdigest()


@dataclass(frozen=True)
class RunIdentity:
    executable: str
    recipe: str
    outputs: tuple[str, ...]

    def __post_init__(self) -> None:
        if (not valid_digest(self.executable) or not valid_digest(self.recipe)
                or type(self.outputs) is not tuple or not self.outputs
                or any(type(path) is not str for path in self.outputs)
                or len(set(self.outputs)) != len(self.outputs)):
            raise ValueError("run identity needs two SHA-256 digests and distinct output paths")


@dataclass(frozen=True)
class Challenge:
    plan: str
    run: RunIdentity
    inputs: tuple[tuple[str, int, str | None], ...]

    def wire(self) -> dict:
        return {
            "schema": "shieldbot-witness-v1", "plan": self.plan,
            "executable": self.run.executable, "recipe": self.run.recipe,
            "outputs": list(self.run.outputs), "snapshot": [list(item) for item in self.inputs],
        }

    @classmethod
    def parse(cls, wire: object) -> Challenge:
        fields = {"schema", "plan", "executable", "recipe", "outputs", "snapshot"}
        if (type(wire) is not dict or wire.keys() != fields
                or wire["schema"] != "shieldbot-witness-v1" or not valid_digest(wire["plan"])
                or type(wire["outputs"]) is not list or type(wire["snapshot"]) is not list):
            raise ValueError("invalid witness challenge")
        inputs = wire["snapshot"]
        if any(type(item) is not list or len(item) != 3 or type(item[0]) is not str
               or type(item[1]) is not int or item[1] < 0
               or (item[2] is not None and not valid_digest(item[2])) for item in inputs):
            raise ValueError("invalid witness snapshot")
        paths = [item[0] for item in inputs]
        run = RunIdentity(wire["executable"], wire["recipe"], tuple(wire["outputs"]))
        if len(paths) != len(set(paths)) or not set(run.outputs) <= set(paths):
            raise ValueError("invalid witness output scope")
        return cls(wire["plan"], run, tuple(tuple(item) for item in inputs))

    def _payload(self, lane: Lane, result: Mapping[str, str | None]) -> dict:
        if type(lane) is not Lane or set(result) != set(self.run.outputs) or any(
            digest is not None and not valid_digest(digest) for digest in result.values()
        ):
            raise ValueError("witness must account for every declared output")
        return {"challenge": self.wire(), "lane": lane.value, "result": dict(result)}

    def attest(self, lane: Lane, original: Mapping[str, bytes | None],
               outputs: Mapping[str, bytes | None], key: Ed25519PrivateKey, *, run: RunIdentity) -> dict:
        """Sign a result against locally identified run metadata and input bytes."""
        if (run.executable != self.run.executable or run.recipe != self.run.recipe
                or set(run.outputs) != set(self.run.outputs)):
            raise ValueError("witness run identity does not match the challenge")
        if set(original) != {path for path, _, _ in self.inputs} or any(
            (original[path] is not None and type(original[path]) is not bytes)
            or content_digest(original[path]) != digest for path, _, digest in self.inputs
        ):
            raise ValueError("witness inputs do not match the challenged snapshot")
        if any(data is not None and type(data) is not bytes for data in outputs.values()):
            raise ValueError("witness outputs require bytes or an explicit absence")
        result = {path: content_digest(data) for path, data in outputs.items()}
        payload = self._payload(lane, result)
        return {"lane": lane.value, "result": result, "signature": key.sign(canonical(payload)).hex()}


@dataclass(frozen=True)
class WitnessPolicy:
    replay_key: bytes
    reference_key: bytes

    def __post_init__(self) -> None:
        if (type(self.replay_key) is not bytes or type(self.reference_key) is not bytes
                or len(self.replay_key) != 32 or len(self.reference_key) != 32
                or self.replay_key == self.reference_key):
            raise ValueError("witness policy requires two distinct Ed25519 public keys")

    def assess(self, challenge: Challenge, expected: dict[str, str | None],
               proof: object) -> str | None:
        if proof is None or (type(proof) is list and not proof):
            return "WITNESSES_REQUIRED"
        if type(proof) is not list or len(proof) != len(Lane):
            return "WITNESS_PROOF_INVALID"
        keys = {Lane.REPLAY: self.replay_key, Lane.REFERENCE: self.reference_key}
        found = {}
        for item in proof:
            if (type(item) is not dict or item.keys() != {"lane", "result", "signature"}
                    or type(item["result"]) is not dict or type(item["signature"]) is not str
                    or len(item["signature"]) != 128):
                return "WITNESS_PROOF_INVALID"
            try:
                lane = Lane(item["lane"])
                if lane in found:
                    return "WITNESS_PROOF_INVALID"
                payload = challenge._payload(lane, item["result"])
                key = Ed25519PublicKey.from_public_bytes(keys[lane])
                key.verify(bytes.fromhex(item["signature"]), canonical(payload))
            except (ValueError, TypeError, InvalidSignature):
                return "WITNESS_PROOF_INVALID"
            found[lane] = item["result"]
        return "WITNESS_OUTPUT_MISMATCH" if any(result != expected for result in found.values()) else None
