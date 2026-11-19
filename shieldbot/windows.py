"""Scan an explicitly selected file using the configured Windows AMSI provider."""
from __future__ import annotations

import argparse
import ctypes
import os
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


if __name__ == "__main__":
    main()
