"""Linux fanotify descriptor I/O for execution permission monitoring."""
from __future__ import annotations

import ctypes
import os
import struct
import sys
from dataclasses import dataclass

FAN_OPEN = 0x00000020
FAN_Q_OVERFLOW = 0x00004000
FAN_OPEN_EXEC_PERM = 0x00040000
_MARK_ADD = 0x00000001
_MARK_FILESYSTEM = 0x00000100
_AT_FDCWD = -100
_VERSION = 3
_METADATA = struct.Struct("=IBBHQii")
_RESPONSE = struct.Struct("=iI")


@dataclass(frozen=True)
class Event:
    mask: int
    fd: int
    pid: int


def decode(buffer: bytes) -> list[Event]:
    events = []
    offset = 0
    while offset < len(buffer):
        if len(buffer) - offset < _METADATA.size:
            raise ValueError("truncated fanotify event metadata")
        size, version, _, metadata_size, mask, fd, pid = _METADATA.unpack_from(buffer, offset)
        if (version != _VERSION or not _METADATA.size <= metadata_size <= size
                or size > len(buffer) - offset):
            raise ValueError("unsupported fanotify event metadata")
        events.append(Event(mask, fd, pid))
        offset += size
    return events


class Fanotify:
    def __init__(self) -> None:
        if sys.platform != "linux":
            raise OSError("execution monitoring requires Linux")
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fanotify_init.argtypes = (ctypes.c_uint, ctypes.c_uint)
        libc.fanotify_init.restype = ctypes.c_int
        self._mark = libc.fanotify_mark
        self._mark.argtypes = (ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p)
        self._mark.restype = ctypes.c_int
        # FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_PRE_CONTENT.
        self.fd = libc.fanotify_init(0x1 | 0x2 | 0x8,
                                     os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_LARGEFILE", 0))
        if self.fd < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))

    def mark(self, path: str, mask: int, *, filesystem: bool = False) -> None:
        flags = _MARK_ADD | (_MARK_FILESYSTEM if filesystem else 0)
        if self._mark(self.fd, flags, mask, _AT_FDCWD, os.fsencode(path)) < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), path)

    def read(self) -> list[Event]:
        try:
            return decode(os.read(self.fd, 8192))
        except BlockingIOError:
            return []

    def respond(self, event: Event, *, deny: bool) -> None:
        if os.write(self.fd, _RESPONSE.pack(event.fd, 0x02 if deny else 0x01)) != _RESPONSE.size:
            raise OSError("incomplete fanotify permission response")

    def close(self) -> None:
        os.close(self.fd)
