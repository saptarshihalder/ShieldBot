"""Coordinate speculative effects and advisory review. The CLI uses synthetic traces."""
from __future__ import annotations

import argparse
import asyncio
import json
import time
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from types import MappingProxyType
from tempfile import TemporaryDirectory
from typing import Awaitable, Callable, Mapping, Sequence

from .egress import EgressBroker
from .jepa_world_model import SyscallJEPAWorldModel
from .offline_replay import RecordedFrame, Route, replay
from .openrouter_jury import Decision, Jury, JurySource, JuryVerdict, OfflineJury
from .policy import IntentCache, binary_identity
from .provenance import TraceSlice
from .reality_sandbox import ArtifactStore, FileVersion, SnapshotConflict
from .receipts import attach_receipt
from .semantic_hasher import MAX_EVENTS, Action, SyscallEvent, Tag, build_evidence
from .witness import RunIdentity

# Reviewed files are independent of model output. Changes in these classes
# require a new investigation, even if a provider labels the trace benign.
PROTECTED = frozenset(Tag)


@dataclass(frozen=True)
class WorkloadResult:
    writes: Mapping[str, bytes | None] = field(default_factory=dict)
    late_events: Sequence[SyscallEvent] = ()
    telemetry_complete: bool = False
    network_routes: tuple[Route, ...] = ()


Runner = Callable[[Mapping[str, FileVersion]], Awaitable[WorkloadResult]]


class ShieldBotPipeline:
    def __init__(self, model: SyscallJEPAWorldModel, artifacts: ArtifactStore, *,
                 jury: Jury | None = None, intents: IntentCache | None = None,
                 egress: EgressBroker | None = None, deadline_seconds: float = 20) -> None:
        if not 0 < deadline_seconds <= 60:
            raise ValueError("invalid assessment deadline")
        self.model = model
        self.artifacts = artifacts
        self.jury = jury or OfflineJury()
        self.intents = intents or IntentCache()
        self.egress = egress
        self.deadline = deadline_seconds

    async def process_workload(self, name: str, events: Sequence[SyscallEvent] | TraceSlice, *,
                               paths: Sequence[str], runner: Runner, digest: str | None = None,
                               telemetry_complete: bool = False, run: RunIdentity | None = None) -> dict:
        protected_store = self.artifacts.witnesses_required
        if protected_store and (not isinstance(run, RunIdentity) or not set(run.outputs) <= set(paths)):
            raise ValueError("witnessed work requires an identified run with declared outputs")
        if run is not None:
            if digest is not None and digest != run.executable:
                raise ValueError("executable digest contradicts the identified run")
            digest = run.executable
        started = time.perf_counter()
        provenance = events if isinstance(events, TraceSlice) else None
        if provenance is not None:
            telemetry_complete = provenance.telemetry_complete
            events = provenance.events
        prefix = tuple(islice(events, MAX_EVENTS + 1))
        evidence = build_evidence(prefix, telemetry_complete=telemetry_complete)
        signed_initial = self.intents.covers(digest, evidence)
        local = None if signed_initial else self.model.evaluate_trace(prefix[:MAX_EVENTS])
        if signed_initial:
            gate = "SIGNED_INTENT"
        elif local["is_anomalous"] is not False or evidence.tags:
            gate = "JURY"
        else:
            gate = "LOCAL_REVIEW"
        snapshot = self.artifacts.snapshot(paths)
        report = {"workload": name, "gate": gate, "initial_evidence": evidence.wire(),
                  "local_score": local, "plan": None}
        if provenance is not None:
            report["provenance"] = {
                "omitted_metadata_events": provenance.dropped_metadata_events,
                "sensitive_source_to_sink": provenance.sensitive_source_to_sink,
            }
        running = asyncio.create_task(runner(MappingProxyType(snapshot)))
        jury = asyncio.create_task(self.jury.deliberate(evidence)) if gate == "JURY" else None
        tasks = [running, jury] if jury else [running]
        try:
            async with asyncio.timeout(self.deadline):
                await asyncio.gather(*tasks)
            result = running.result()
        except TimeoutError:
            report["state"] = "DEADLINE_EXPIRED"
            return attach_receipt(report)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            report["decision_time_ms"] = (time.perf_counter() - started) * 1000

        combined = prefix + tuple(islice(result.late_events, MAX_EVENTS + 1 - min(MAX_EVENTS + 1, len(prefix))))
        final = build_evidence(combined, telemetry_complete=telemetry_complete and result.telemetry_complete)
        latest = None if signed_initial else self.model.evaluate_trace(combined[:MAX_EVENTS])
        report["final_evidence"] = final.wire()
        report["final_score"] = latest
        late_risk = False
        if latest is not None and latest["is_anomalous"] is True:
            score, prior_score = latest["max_energy"], local["max_energy"]
            late_risk = prior_score is None or score > prior_score
        verdict = jury.result() if jury else None
        report["jury"] = verdict.wire() if verdict else None

        signed = gate == "SIGNED_INTENT" and self.intents.covers(digest, final)
        benign = verdict is not None and verdict.verdict is Decision.BENIGN and verdict.source in (
            JurySource.RELAY, JurySource.OPENROUTER,
        )
        if PROTECTED.intersection(final.tags) or late_risk or (gate == "SIGNED_INTENT" and not signed):
            report["state"] = "WITHHELD_BY_LOCAL_POLICY"
        elif verdict and verdict.verdict is Decision.MALICIOUS:
            report["state"] = "WITHHELD_BY_JURY"
        elif signed or benign or gate == "LOCAL_REVIEW":
            try:
                plan = self.artifacts.stage(snapshot, result.writes, run=run)
            except SnapshotConflict:
                report["state"] = "SNAPSHOT_RERUN_REQUIRED"
                report["decision_time_ms"] = (time.perf_counter() - started) * 1000
                return attach_receipt(report)
            network_plan = None
            protected_store = protected_store or self.artifacts.witnesses_required
            if protected_store and result.network_routes:
                report["network_state"] = "WITHHELD_BY_WITNESS_POLICY"
            elif benign and self.egress is not None:
                try:
                    network_plan = self.egress.stage(result.network_routes)
                except ValueError:
                    report["network_state"] = "WITHHELD_BY_EGRESS_POLICY"
            report.update(plan=plan, network_plan=network_plan,
                          state="REVIEW_REQUIRED" if plan or network_plan else "NO_EFFECTS")
            if plan and protected_store:
                report["release_proof"] = "TWO_WITNESSES_REQUIRED"
        else:
            report["state"] = "UNRESOLVED"
        report["decision_time_ms"] = (time.perf_counter() - started) * 1000
        return attach_receipt(report)


def _trace(syscalls: Sequence[str], resources: Sequence[str] | None = None) -> list[SyscallEvent]:
    resources = resources if resources is not None else ["FILE_WORKSPACE"] * len(syscalls)
    return [SyscallEvent(i, 10, 1, 1000, "fixture", syscall, resource)
            for i, (syscall, resource) in enumerate(zip(syscalls, resources, strict=True))]


def build_sample_traces() -> dict[str, list[SyscallEvent]]:
    return {
        "compiler": _trace(("sys_openat", "sys_fstat", "sys_read", "sys_write", "sys_close")),
        "updater": _trace(("sys_openat", "sys_read", "sys_write", "sys_renameat2", "sys_close")),
        "document_changes": _trace(
            ("sys_openat", "sys_read", "sys_pwrite64", "sys_renameat2"), ["FILE_USER_DOC"] * 4
        ),
        "browser_credential_access": _trace(
            ("sys_openat", "sys_read", "sys_connect"),
            ("FILE_BROWSER_CREDS", "FILE_BROWSER_CREDS", "NET_WAN_EXTERNAL"),
        ),
    }


def fixture_model(model: SyscallJEPAWorldModel | None = None) -> SyscallJEPAWorldModel:
    model = model if model is not None else SyscallJEPAWorldModel()
    model.fit((
        (Action.OPEN, Action.QUERY, Action.READ, Action.WRITE, Action.CLOSE),
        (Action.OPEN, Action.READ, Action.CLOSE),
        (Action.SPAWN, Action.EXEC, Action.MAP, Action.CLOSE),
    ))
    model.calibrate((
        (Action.OPEN, Action.QUERY, Action.READ, Action.CLOSE),
        (Action.OPEN, Action.READ, Action.WRITE, Action.CLOSE),
    ))
    return model


async def demo(artifact_db: Path | None = None) -> list[dict]:
    async def simulated_run(snapshot) -> WorkloadResult:
        replies = await replay([RecordedFrame(0.02, Route.CHECK_UPDATES, b"fixture only")])
        return WorkloadResult({"report.txt": replies[0][1]}, telemetry_complete=True)

    with TemporaryDirectory(prefix="shieldbot-demo-") as path:
        store = ArtifactStore(artifact_db or Path(path) / "artifacts.sqlite3")
        pipeline = ShieldBotPipeline(fixture_model(), store)
        traces = build_sample_traces()
        return list(await asyncio.gather(*(
            pipeline.process_workload(name, events, paths=("report.txt",), runner=simulated_run,
                                      digest=binary_identity(name.encode()), telemetry_complete=True)
            for name, events in traces.items()
        )))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print the complete fixture reports")
    parser.add_argument("--artifact-db", type=Path, help="keep fixture plans in a local review database")
    args = parser.parse_args()
    reports = asyncio.run(demo(args.artifact_db))
    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for item in reports:
            plan = f" {item['plan']}" if args.artifact_db and item["plan"] else ""
            print(f"{item['workload']:28} {item['gate']:14} {item['state']}{plan}")


if __name__ == "__main__":
    main()
