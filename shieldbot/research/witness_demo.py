"""Exercise witnessed release with independent calculations of a fixture report."""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..daemon import ShieldBotPipeline, WorkloadResult, build_sample_traces, fixture_model
from ..policy import binary_identity, canonical
from ..reality_sandbox import ArtifactStore
from .witness import Lane, RunIdentity, WitnessPolicy

_INPUT = b"item,value\nalpha,2\nbeta,4\nalpha,5\n"


def _report(data: bytes) -> bytes:
    totals = {}
    for row in csv.DictReader(StringIO(data.decode())):
        item = row["item"]
        totals[item] = totals.get(item, 0) + int(row["value"])
    return canonical(totals)


def _reference(data: bytes) -> bytes:
    pairs = [row.split(",") for row in data.decode().splitlines()[1:]]
    return canonical({item: sum(int(value) for name, value in pairs if name == item)
                      for item, _ in pairs})


async def exercise(database: Path, *, divergent: bool = False) -> dict:
    replay_key = Ed25519PrivateKey.generate()
    reference_key = Ed25519PrivateKey.generate()
    store = ArtifactStore(database, witnesses=WitnessPolicy(
        replay_key.public_key().public_bytes_raw(),
        reference_key.public_key().public_bytes_raw(),
    ))
    seed_run = RunIdentity(binary_identity(b"fixture bootstrap"), binary_identity(_INPUT), ("input.csv",))
    seed = store.stage(store.snapshot(("input.csv",)), {"input.csv": _INPUT}, run=seed_run)
    seed_challenge = store.challenge(seed)
    bootstrap_proof = [
        seed_challenge.attest(lane, {"input.csv": None}, {"input.csv": _INPUT}, key, run=seed_run)
        for lane, key in ((Lane.REPLAY, replay_key), (Lane.REFERENCE, reference_key))
    ]
    if store.approve(seed, proof=bootstrap_proof).status != "APPROVED":
        raise RuntimeError("fixture bootstrap failed")

    run = RunIdentity(binary_identity(Path(__file__).read_bytes()),
                      binary_identity(b"fixture recipe: sum integer values by item, emit canonical JSON"),
                      ("report.json",))
    paths = ("input.csv", "report.json")

    async def candidate(snapshot) -> WorkloadResult:
        report = _report(snapshot["input.csv"].content)
        if divergent:
            report = report.replace(b'"beta":4', b'"beta":5')
        return WorkloadResult({"report.json": report}, telemetry_complete=True)

    pipeline = ShieldBotPipeline(fixture_model(), store)
    report = await pipeline.process_workload("witnessed_report", build_sample_traces()["compiler"],
                                             paths=paths, runner=candidate, telemetry_complete=True, run=run)
    plan = report["plan"]
    challenge = store.challenge(plan)
    inputs = {path: version.content for path, version in store.snapshot(paths).items()}
    votes = [
        challenge.attest(Lane.REPLAY, inputs, {"report.json": _report(inputs["input.csv"])}, replay_key, run=run),
        challenge.attest(Lane.REFERENCE, inputs, {"report.json": _reference(inputs["input.csv"])}, reference_key, run=run),
    ]
    without_witnesses = store.approve(plan)
    decision = store.approve(plan, proof=votes)
    content = store.snapshot(("report.json",))["report.json"].content
    return {
        "source": "synthetic_report_fixture", "receipt": report["receipt"],
        "approval_without_witnesses": without_witnesses.status,
        "witnessed_approval": decision.status, "published_report": json.loads(content) if content else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--divergent", action="store_true", help="change one reported value in the candidate")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="shieldbot-witness-demo-") as folder:
        result = asyncio.run(exercise(Path(folder) / "artifacts.sqlite3", divergent=args.divergent))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
