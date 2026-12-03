"""Scan an explicitly selected file using the configured Windows AMSI provider."""
from __future__ import annotations

import argparse
import ctypes
import os
from contextlib import contextmanager
from pathlib import Path

MAX_SCAN_BYTES = 32 * 1024 * 1024


def result_name(result: int) -> str:
    if 0x4000 <= result <= 0x4FFF:
        return "BLOCKED_BY_ADMIN"
    if result >= 0x8000:
        return "DETECTED"
    if result == 0:
        return "CLEAN"
    if result == 1:
        return "NO_DETECTION"
    return "PROVIDER_SCORE"


def scan(data: bytes) -> str:
    if os.name != "nt":
        raise OSError("Windows AMSI is required")
    if not 0 < len(data) <= MAX_SCAN_BYTES:
        raise ValueError("invalid scan size")
    api = ctypes.WinDLL("amsi.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    pointer = ctypes.c_void_p
    hresult = ctypes.c_int32
    api.AmsiInitialize.argtypes = (ctypes.c_wchar_p, ctypes.POINTER(pointer))
    api.AmsiInitialize.restype = hresult
    api.AmsiScanBuffer.argtypes = (
        pointer, pointer, ctypes.c_uint32, ctypes.c_wchar_p, pointer, ctypes.POINTER(ctypes.c_int32),
    )
    api.AmsiScanBuffer.restype = hresult
    api.AmsiUninitialize.argtypes = (pointer,)
    api.AmsiUninitialize.restype = None
    context = pointer()
    status = api.AmsiInitialize("ShieldBot", ctypes.byref(context))
    if status < 0 or not context:
        raise OSError(f"AMSI initialization failed ({status})")
    try:
        buffer = ctypes.create_string_buffer(data)
        result = ctypes.c_int32()
        status = api.AmsiScanBuffer(context, buffer, len(data), "ShieldBot buffer",
                                    None, ctypes.byref(result))
        if status < 0:
            raise OSError(f"AMSI scan failed ({status})")
        return result_name(result.value)
    finally:
        api.AmsiUninitialize(context)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        if os.name != "nt":
            raise OSError("Windows AMSI is required")
        with args.file.open("rb") as source:
            content = source.read(MAX_SCAN_BYTES + 1)
        result = scan(content)
    except (OSError, ValueError) as error:
        parser.exit(2, f"{error}\n")
    print(result)
    if result in ("BLOCKED_BY_ADMIN", "DETECTED"):
        raise SystemExit(1)


class AmsiScanner:
    def scan(self, data: bytes) -> bool:
        return bool(data) and scan(data) in {"DETECTED", "BLOCKED_BY_ADMIN"}


def _open_handle(path: Path, *, directory: bool):
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    final_name = kernel.GetFinalPathNameByHandleW
    final_name.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    final_name.restype = wintypes.DWORD
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    attributes = kernel.GetFileInformationByHandleEx
    attributes.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    attributes.restype = wintypes.BOOL
    flags = 0x00200000 | (0x02000000 if directory else 0)
    handle = create(str(path), 0x80 if directory else 0x80000000, 3 if directory else 5, None, 3, flags, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        tag = (wintypes.DWORD * 2)()
        if not attributes(handle, 9, ctypes.byref(tag), ctypes.sizeof(tag)):
            raise ctypes.WinError(ctypes.get_last_error())
        if tag[0] & 0x400 or bool(tag[0] & 0x10) != directory:
            raise ValueError("unexpected Windows file type or reparse point")
        name = ctypes.create_unicode_buffer(32768)
        guid = str(path).lower().startswith("\\\\?\\volume{")
        size = final_name(handle, name, len(name), 1 if guid else 0)
        if not 0 < size < len(name):
            raise OSError("cannot resolve opened Windows file")
        expected = str(path)
        if guid:
            pass
        elif expected.startswith("\\\\"):
            expected = "\\\\?\\UNC\\" + expected[2:]
        else:
            expected = "\\\\?\\" + expected
        if os.path.normcase(name.value).rstrip("\\") != os.path.normcase(expected).rstrip("\\"):
            raise ValueError("opened file resolves outside its expected path")
        return handle
    except BaseException:
        close(handle)
        raise


@contextmanager
def directory_guard(path):
    from _winapi import CloseHandle

    handle = _open_handle(path, directory=True)
    try:
        yield path
    finally:
        CloseHandle(handle)


def open_snapshot(path):
    import msvcrt
    from _winapi import CloseHandle

    handle = _open_handle(path, directory=False)
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        CloseHandle(handle)
        raise
    return os.fdopen(fd, "rb")


if __name__ == "__main__":
    main()
