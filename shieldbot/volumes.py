import os
import re
import shlex
import shutil
import struct
from pathlib import Path


def local_volumes():
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.FindFirstVolumeW.restype = wintypes.HANDLE
        kernel.FindNextVolumeW.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD)
        kernel.FindVolumeClose.argtypes = (wintypes.HANDLE,)
        kernel.GetDriveTypeW.argtypes = (wintypes.LPCWSTR,)
        name = ctypes.create_unicode_buffer(1024)
        handle = kernel.FindFirstVolumeW(name, len(name))
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        roots = []
        try:
            while True:
                if kernel.GetDriveTypeW(name.value) in (2, 3):
                    length = wintypes.DWORD()
                    kernel.GetVolumePathNamesForVolumeNameW(name.value, None, 0, ctypes.byref(length))
                    paths = ctypes.create_unicode_buffer(max(1, length.value))
                    if kernel.GetVolumePathNamesForVolumeNameW(name.value, paths, len(paths), ctypes.byref(length)):
                        mounted = [p for p in paths[:].split("\0") if p]
                        if mounted:
                            letters = [p for p in mounted if len(p) == 3]
                            roots.append(Path(letters[0] if letters else name.value))
                if not kernel.FindNextVolumeW(handle, name, len(name)):
                    if ctypes.get_last_error() != 18:
                        raise ctypes.WinError(ctypes.get_last_error())
                    break
        finally:
            kernel.FindVolumeClose(handle)
        return roots

    mounts = [Path("/")]
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as stream:
        for line in stream:
            fields, filesystem = line.split(" - ", 1)
            kind, source, *_ = filesystem.split()
            if source.startswith("/dev/") or kind in {"zfs", "bcachefs", "btrfs", "fuseblk"}:
                mount = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields.split()[4])
                mounts.append(Path(mount))
    return list(dict.fromkeys(mounts))


def shortcut_target(path):
    with path.open("rb") as source:
        data = source.read(65536)
    if len(data) < 80 or int.from_bytes(data[:4], "little") != 76:
        return None
    flags, = struct.unpack_from("<I", data, 20)
    pos = 76
    if flags & 1:
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    if not flags & 2 or pos + 28 > len(data):
        return None
    size, header, flags, _, base = struct.unpack_from("<5I", data, pos)
    if not flags & 1 or size < header or pos + size > len(data):
        return None
    if header >= 36:
        offset, = struct.unpack_from("<I", data, pos + 28)
        if header <= offset < size:
            return data[pos + offset:pos + size].decode("utf-16-le", "ignore").split("\0")[0]
    if header <= base < size:
        return data[pos + base:pos + size].split(b"\0")[0].decode("mbcs", "replace")
    return None


def priority_paths():
    if os.name == "nt":
        import winreg
        for env in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            if env in os.environ:
                path = Path(os.environ[env])
                yield path / "Programs" if env == "LOCALAPPDATA" else path, "Installed programs"
        for hive, name in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
                for section in ("Run", "RunOnce"):
                    try:
                        with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion" + "\\" + section,
                                            0, winreg.KEY_READ | view) as key:
                            for index in range(winreg.QueryInfoKey(key)[1]):
                                label, value, _ = winreg.EnumValue(key, index)
                                if isinstance(value, str):
                                    match = re.match(r'^\s*(?:"([^"]+)"|(.+?\.exe)(?:\s|$))',
                                                     os.path.expandvars(value), re.I)
                                    if match:
                                        yield Path(match[1] or match[2]), f"{name} {section} / {label}"
                    except OSError:
                        continue
        for env in ("APPDATA", "PROGRAMDATA"):
            if env not in os.environ:
                continue
            directory = Path(os.environ[env]) / "Microsoft/Windows/Start Menu/Programs/Startup"
            if directory.is_dir():
                for file in directory.glob("*"):
                    yield file, str(directory)
                    if file.suffix.lower() == ".lnk":
                        try:
                            target = shortcut_target(file)
                            if target:
                                yield Path(target), str(file)
                        except (OSError, ValueError, struct.error):
                            continue
        return
    for directory in ("/usr/bin", "/usr/sbin", "/usr/local/bin", "/opt"):
        yield Path(directory), "Installed software"
    for directory in (Path("/etc/xdg/autostart"), Path.home() / ".config/autostart",
                      Path("/etc/systemd/system"), Path("/usr/lib/systemd/system"),
                      Path.home() / ".config/systemd/user"):
        for pattern in ("*.desktop", "*.service"):
            for file in directory.glob(pattern):
                try:
                    with file.open(encoding="utf-8", errors="replace") as source:
                        for line in source:
                            key, sep, value = line.strip().partition("=")
                            if sep and key in ("Exec", "ExecStart", "ExecStartPre", "ExecStartPost"):
                                parts = shlex.split(value.lstrip("-+!:@"))
                                if parts:
                                    exe = parts[0]
                                    target = exe if os.path.isabs(exe) else shutil.which(exe, path="/usr/local/bin:/usr/bin:/usr/sbin")
                                    if target:
                                        yield Path(target).resolve(), str(file)
                except (OSError, ValueError, RuntimeError):
                    continue
