"""Conservative trace compaction for a trusted, normalized event adapter."""
from __future__ import annotations

from dataclasses import dataclass
from itertools import islice
from typing import Iterable

from .semantic_hasher import MAX_EVENTS, Action, Resource, SyscallEvent

_RAW_LIMIT = 4 * MAX_EVENTS
_METADATA_ONLY = frozenset(("sys_getpid", "sys_gettid", "sys_getppid"))
_SENSITIVE = frozenset((Resource.BROWSER_CREDENTIAL, Resource.SECRET, Resource.DOCUMENT, Resource.DECOY))
_WRITES = frozenset((Action.WRITE, Action.SEND))


@dataclass(frozen=True)
class TraceFrame:
    event: SyscallEvent
    process_instance: int
    object_instance: int | None = None


@dataclass(frozen=True)
class TraceSlice:
    events: tuple[SyscallEvent, ...]
    dropped_metadata_events: int
    sensitive_source_to_sink: bool
    telemetry_complete: bool


def slice_trace(frames: Iterable[TraceFrame], *, telemetry_complete: bool = False) -> TraceSlice:
    """Track coarse process/object lineage without dropping unresolved operations."""
    tainted_processes, tainted_objects = set(), set()
    relevant = []
    omitted = 0
    saw_flow = False
    for index, frame in enumerate(islice(frames, _RAW_LIMIT + 1)):
        if index == _RAW_LIMIT:
            telemetry_complete = False
            break
        event, handle = frame.event, frame.object_instance
        if event.syscall in _METADATA_ONLY and handle is None:
            omitted += 1
            continue
        if len(relevant) >= MAX_EVENTS:
            telemetry_complete = False
            break
        if event.action is Action.UNKNOWN or event.resource is Resource.UNKNOWN:
            telemetry_complete = False
        process = frame.process_instance
        valid = type(process) is int and process >= 0 and (
            handle is None or (type(handle) is int and handle >= 0)
        )
        if not valid:
            telemetry_complete = False
            process, handle = -1 - index, None
        read_observed = ((event.action is Action.READ and event.ret_code > 0)
                         or (event.action is Action.MAP and event.ret_code >= 0))
        if read_observed:
            if event.resource in _SENSITIVE or (handle is not None and handle in tainted_objects):
                tainted_processes.add(process)
        if event.ret_code > 0 and event.action in _WRITES and process in tainted_processes:
            if event.resource is Resource.EXTERNAL:
                saw_flow = True
            if handle is not None:
                tainted_objects.add(handle)
        relevant.append(SyscallEvent(event.timestamp_ns, process, 0, event.uid, "", event.syscall,
                                     event.arg_class, ret_code=event.ret_code))
    return TraceSlice(tuple(relevant), omitted, saw_flow, bool(relevant) and telemetry_complete)
