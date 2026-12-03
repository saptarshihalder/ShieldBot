import os
import re
from pathlib import Path


def local_volumes():
    if os.name == "nt":
        from ctypes import WinDLL, wintypes

        kernel = WinDLL("kernel32", use_last_error=True)
        kernel.GetLogicalDrives.restype = wintypes.DWORD
        kernel.GetDriveTypeW.argtypes = (wintypes.LPCWSTR,)
        mask = kernel.GetLogicalDrives()
        return [Path(root) for bit in range(26) if mask & (1 << bit)
                if kernel.GetDriveTypeW(root := f"{chr(65 + bit)}:\\") in (2, 3)]

    mounts = [Path("/")]
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as stream:
        for line in stream:
            fields, filesystem = line.split(" - ", 1)
            source = filesystem.split()[1]
            if source.startswith("/dev/"):
                mount = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields.split()[4])
                mounts.append(Path(mount))
    return list(dict.fromkeys(mounts))
