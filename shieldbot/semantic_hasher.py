"""Project normalized local telemetry onto a small, closed vocabulary."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from typing import Iterable


class Action(StrEnum):
    UNKNOWN = "UNKNOWN"
    OPEN = "OPEN"
    CLOSE = "CLOSE"
    READ = "READ"
    WRITE = "WRITE"
    DELETE = "DELETE"
    RENAME = "RENAME"
    QUERY = "QUERY"
    MAP = "MAP"
    EXEC_MEMORY = "EXEC_MEMORY"
    CREATE_MEMORY_FILE = "CREATE_MEMORY_FILE"
    CONNECT = "CONNECT"
    SEND = "SEND"
    RECEIVE = "RECEIVE"
    SPAWN = "SPAWN"
    EXEC = "EXEC"
    PROCESS_CONTROL = "PROCESS_CONTROL"
    PRIVILEGE_CHANGE = "PRIVILEGE_CHANGE"
    WAIT = "WAIT"


class Resource(StrEnum):
    UNKNOWN = "UNKNOWN"
    DOCUMENT = "FILE_USER_DOC"
    BROWSER_CREDENTIAL = "FILE_BROWSER_CREDS"
    SECRET = "FILE_SECRET"
    DECOY = "FILE_DECOY"
    WORKSPACE = "FILE_WORKSPACE"
    TEMP = "FILE_TMP_SHM"
    ANONYMOUS = "MEM_ANON_RW"
    EXEC_MEMORY = "MEM_ANON_RWX"
    MEMORY_FILE = "MEM_MEMFD_EXEC"
    EXTERNAL = "NET_WAN_EXTERNAL"
    LOCAL = "NET_LOCAL"


class Tag(StrEnum):
    WRITES_USER_DOCS = "WRITES_USER_DOCS"
    READS_BROWSER_CREDS = "READS_BROWSER_CREDS"
    READS_SECRET = "READS_SECRET"
    TOUCHES_DECOY = "TOUCHES_DECOY"
    EXTERNAL_NETWORK = "EXTERNAL_NETWORK"
    EXECUTABLE_MEMORY = "EXECUTABLE_MEMORY"
    PROCESS_CONTROL = "PROCESS_CONTROL"
    PRIVILEGE_CHANGE = "PRIVILEGE_CHANGE"
    INCOMPLETE_TELEMETRY = "INCOMPLETE_TELEMETRY"


_SYSCALLS = {
    Action.OPEN: ("sys_openat", "sys_openat2"),
    Action.CLOSE: ("sys_close",),
    Action.READ: ("sys_read", "sys_pread64", "sys_readv"),
    Action.WRITE: ("sys_write", "sys_pwrite64", "sys_writev"),
    Action.DELETE: ("sys_unlink", "sys_unlinkat"),
    Action.RENAME: ("sys_rename", "sys_renameat2"),
    Action.QUERY: ("sys_fstat", "sys_stat", "sys_getrandom"),
    Action.MAP: ("sys_mmap_ro", "sys_mmap_rw", "sys_munmap", "sys_brk"),
    Action.EXEC_MEMORY: ("sys_mmap_rwx", "sys_mprotect_rx", "sys_mprotect_rwx"),
    Action.CREATE_MEMORY_FILE: ("sys_memfd_create",),
    Action.CONNECT: ("sys_socket", "sys_connect", "sys_accept", "sys_bind", "sys_listen"),
    Action.SEND: ("sys_sendto", "sys_sendmsg"),
    Action.RECEIVE: ("sys_recvfrom", "sys_recvmsg"),
    Action.SPAWN: ("sys_clone", "sys_clone3", "sys_fork", "sys_vfork"),
    Action.EXEC: ("sys_execve", "sys_execveat"),
    Action.PROCESS_CONTROL: ("sys_kill", "sys_ptrace", "sys_process_vm_writev"),
    Action.PRIVILEGE_CHANGE: ("sys_setuid", "sys_setgid", "sys_capset", "sys_mount", "sys_bpf"),
    Action.WAIT: ("sys_poll", "sys_epoll_wait", "sys_nanosleep", "sys_futex", "sys_wait4"),
}
SYSCALL_ACTIONS = {name: action for action, names in _SYSCALLS.items() for name in names}
_RESOURCES = {resource.value: resource for resource in Resource}
MAX_EVENTS = 4096
MAX_TRANSITIONS = 32
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class SyscallEvent:
    timestamp_ns: int
    pid: int
    ppid: int
    uid: int
    comm: str
    syscall: str
    arg_class: str
    entropy_delta: float = 0.0
    ret_code: int = 0

    @property
    def action(self) -> Action:
        return SYSCALL_ACTIONS.get(self.syscall, Action.UNKNOWN)

    @property
    def resource(self) -> Resource:
        return _RESOURCES.get(self.arg_class, Resource.UNKNOWN)


def _tags(action: Action, resource: Resource) -> set[Tag]:
    tags = set()
    if resource is Resource.DECOY:
        tags.add(Tag.TOUCHES_DECOY)
    if resource is Resource.DOCUMENT and action in (Action.WRITE, Action.DELETE, Action.RENAME):
        tags.add(Tag.WRITES_USER_DOCS)
    if action in (Action.OPEN, Action.READ, Action.MAP):
        if resource is Resource.BROWSER_CREDENTIAL:
            tags.add(Tag.READS_BROWSER_CREDS)
        if resource is Resource.SECRET:
            tags.add(Tag.READS_SECRET)
    if resource is Resource.EXTERNAL:
        tags.add(Tag.EXTERNAL_NETWORK)
    if action is Action.EXEC_MEMORY or (action is Action.EXEC and resource is Resource.MEMORY_FILE):
        tags.add(Tag.EXECUTABLE_MEMORY)
    if action is Action.PROCESS_CONTROL:
        tags.add(Tag.PROCESS_CONTROL)
    if action is Action.PRIVILEGE_CHANGE:
        tags.add(Tag.PRIVILEGE_CHANGE)
    return tags


@dataclass(frozen=True)
class Evidence:
    tags: tuple[Tag, ...]
    transitions: tuple[tuple[Action, Action, int], ...]
    event_count: int

    def __post_init__(self) -> None:
        if (type(self.event_count) is not int or not 0 <= self.event_count <= MAX_EVENTS
                or type(self.tags) is not tuple or type(self.transitions) is not tuple
                or len(self.transitions) > MAX_TRANSITIONS
                or any(type(edge) is not tuple or len(edge) != 3 for edge in self.transitions)
                or any(type(tag) is not Tag for tag in self.tags)
                or len(set(self.tags)) != len(self.tags)
                or any(type(a) is not Action or type(b) is not Action or
                       type(n) is not int or not 1 <= n <= self.event_count
                       for a, b, n in self.transitions)
                or len({(a, b) for a, b, _ in self.transitions}) != len(self.transitions)
                or sum(n for _, _, n in self.transitions) > max(0, self.event_count - 1)
                or (not self.event_count and Tag.INCOMPLETE_TELEMETRY not in self.tags)):
            raise ValueError("invalid semantic evidence")

    def wire(self) -> dict:
        return {
            "tags": sorted(tag.value for tag in self.tags),
            "transitions": sorted([a.value, b.value, n] for a, b, n in self.transitions),
            "event_count": self.event_count,
        }

    @classmethod
    def from_wire(cls, wire: dict) -> Evidence:
        if type(wire) is not dict or set(wire) != {"tags", "transitions", "event_count"}:
            raise ValueError("invalid evidence schema")
        tags, edges = wire["tags"], wire["transitions"]
        if (type(tags) is not list or len(tags) > len(Tag)
                or type(edges) is not list or len(edges) > MAX_TRANSITIONS
                or any(type(edge) is not list or len(edge) != 3 for edge in edges)):
            raise ValueError("invalid evidence dimensions")
        return cls(tuple(Tag(tag) for tag in tags),
                   tuple((Action(a), Action(b), n) for a, b, n in edges),
                   wire["event_count"])


def build_evidence(events: Iterable[SyscallEvent], *, telemetry_complete: bool = True) -> Evidence:
    edges: Counter[tuple[Action, Action]] = Counter()
    tags = set()
    previous: dict[tuple[int, int], Action] = {}
    count = 0
    for event in events:
        if count == MAX_EVENTS:
            telemetry_complete = False
            break
        count += 1
        action, resource = event.action, event.resource
        tags.update(_tags(action, resource))
        if action is Action.UNKNOWN or resource is Resource.UNKNOWN:
            telemetry_complete = False
        process = (event.pid, event.ppid)
        if process in previous:
            edges[previous[process], action] += 1
        previous[process] = action
    if not count or not telemetry_complete:
        tags.add(Tag.INCOMPLETE_TELEMETRY)
    top = sorted(edges.items(), key=lambda entry: (-entry[1], entry[0]))[:MAX_TRANSITIONS]
    return Evidence(tuple(sorted(tags)), tuple((a, b, n) for (a, b), n in top), count)
