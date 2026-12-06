from __future__ import annotations

import os
import platform
import signal
import sys
from pathlib import Path

_PROTECTED_NAMES = {"system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
                    "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "systemd", "init", "kthreadd",
                    "Xorg", "gnome-shell", "plasmashell", "sshd", "dbus-daemon"}


def _win():
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    ntdll = ctypes.WinDLL("ntdll", winmode=0x800)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
    kernel.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                  ctypes.POINTER(wintypes.DWORD))
    kernel.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
    ntdll.NtSuspendProcess.argtypes = (wintypes.HANDLE,)
    ntdll.NtResumeProcess.argtypes = (wintypes.HANDLE,)
    return ctypes, wintypes, kernel, ntdll


def processes():
    if os.name == "nt":
        ctypes, wintypes, kernel, _ = _win()

        class Entry(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                        ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

        kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(Entry))
        kernel.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(Entry))
        snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
        if snapshot == ctypes.c_void_p(-1).value:
            return {}
        result = {}
        try:
            entry = Entry()
            entry.dwSize = ctypes.sizeof(Entry)
            more = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
            while more:
                result[entry.th32ProcessID] = (entry.szExeFile, entry.th32ParentProcessID)
                more = kernel.Process32NextW(snapshot, ctypes.byref(entry))
        finally:
            kernel.CloseHandle(snapshot)
        return result
    result = {}
    for entry in os.scandir("/proc"):
        if entry.name.isdigit():
            try:
                with open(f"/proc/{entry.name}/stat", "rb") as stream:
                    raw = stream.read(1024)
                name = raw[raw.index(b"(") + 1:raw.rindex(b")")].decode("utf-8", "replace")
                parent = int(raw[raw.rindex(b")") + 2:].split()[1])
                result[int(entry.name)] = (name, parent)
            except (OSError, ValueError, IndexError):
                continue
    return result


def pids():
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", winmode=0x800)
        size = 4096
        while True:
            array = (wintypes.DWORD * size)()
            needed = wintypes.DWORD()
            if not kernel.K32EnumProcesses(array, ctypes.sizeof(array), ctypes.byref(needed)):
                return set()
            if needed.value < ctypes.sizeof(array):
                return set(array[:needed.value // 4])
            size *= 2
    return {int(name) for name in os.listdir("/proc") if name.isdigit()}


def name(pid):
    if os.name == "nt":
        path = image(pid)
        return os.path.basename(path) if path else ""
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as stream:
            return stream.read().strip()
    except OSError:
        return ""


def start_time(pid):
    if os.name == "nt":
        ctypes, wintypes, kernel, _ = _win()
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return None
        try:
            times = [wintypes.FILETIME() for _ in range(4)]
            if not kernel.GetProcessTimes(handle, *map(ctypes.byref, times)):
                return None
            return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        finally:
            kernel.CloseHandle(handle)
    try:
        with open(f"/proc/{pid}/stat", "rb") as stream:
            raw = stream.read(1024)
        return int(raw[raw.rindex(b")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def image(pid):
    if os.name == "nt":
        ctypes, wintypes, kernel, _ = _win()
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return None
        try:
            buffer = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(buffer))
            if kernel.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
                return buffer.value
            return None
        finally:
            kernel.CloseHandle(handle)
    try:
        target = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None
    return target[:-10] if target.endswith(" (deleted)") else target


_SHELLS = {"bash", "zsh", "fish", "sh", "dash", "ksh", "mksh", "tcsh", "csh", "nu", "xonsh"}


def parent(pid):
    if os.name == "nt":
        return None
    try:
        with open(f"/proc/{pid}/stat", "rb") as stream:
            return int(stream.read().rsplit(b")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def pausable(pid):
    if os.name == "nt":
        return True
    owner = parent(pid)
    return owner is None or name(owner) not in _SHELLS


def ancestors(pid):
    found = []
    current = parent(pid)
    while current and current not in found and len(found) < 64:
        found.append(current)
        current = parent(current)
    return found


def protected(pid):
    if pid in (0, 1, 4, os.getpid(), os.getppid()) or pid in ancestors(os.getpid()):
        return True
    label = name(pid)
    if os.name == "nt":
        path = (image(pid) or "").lower()
        windows = os.environ.get("SystemRoot", r"C:\Windows").lower()
        return path.startswith(windows + "\\system32\\") and label.lower() in _PROTECTED_NAMES
    return label in _PROTECTED_NAMES


def suspend(pid):
    if os.name == "nt":
        _, _, kernel, ntdll = _win()
        handle = kernel.OpenProcess(0x0800, False, pid)
        if not handle:
            return False
        try:
            return ntdll.NtSuspendProcess(handle) >= 0
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, signal.SIGSTOP)
        return True
    except OSError:
        return False


def resume(pid):
    if os.name == "nt":
        _, _, kernel, ntdll = _win()
        handle = kernel.OpenProcess(0x0800, False, pid)
        if not handle:
            return False
        try:
            return ntdll.NtResumeProcess(handle) >= 0
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, signal.SIGCONT)
        return True
    except OSError:
        return False


def terminate(pid):
    if os.name == "nt":
        _, _, kernel, _ = _win()
        handle = kernel.OpenProcess(0x0001, False, pid)
        if not handle:
            return False
        try:
            return bool(kernel.TerminateProcess(handle, 0xC0000022))
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, signal.SIGKILL)
        return True
    except OSError:
        return False


def write_counters():
    counters = {}
    if os.name == "nt":
        ctypes, wintypes, kernel, _ = _win()

        class Io(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in
                        ("ReadOps", "WriteOps", "OtherOps", "ReadBytes", "WriteBytes", "OtherBytes")]

        kernel.GetProcessIoCounters.argtypes = (wintypes.HANDLE, ctypes.POINTER(Io))
        for pid in pids():
            handle = kernel.OpenProcess(0x1000, False, pid)
            if not handle:
                continue
            try:
                io = Io()
                if kernel.GetProcessIoCounters(handle, ctypes.byref(io)):
                    counters[pid] = io.WriteBytes
            finally:
                kernel.CloseHandle(handle)
        return counters
    for entry in os.scandir("/proc"):
        if entry.name.isdigit():
            try:
                with open(f"/proc/{entry.name}/io", "rb") as stream:
                    for line in stream:
                        if line.startswith(b"wchar:"):
                            counters[int(entry.name)] = int(line.split()[1])
                            break
            except (OSError, ValueError):
                continue
    return counters


def holders(paths):
    wanted = {os.path.realpath(p) for p in paths}
    found = {}
    if os.name == "nt":
        return _restart_manager(list(wanted))
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            for fd in os.scandir(f"/proc/{pid}/fd"):
                try:
                    target = os.readlink(fd.path)
                except OSError:
                    continue
                if target in wanted:
                    found[pid] = found.get(pid, 0) + 2
        except OSError:
            continue
    return found


def _restart_manager(paths):
    import ctypes
    from ctypes import wintypes

    class Unique(ctypes.Structure):
        _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", wintypes.FILETIME)]

    class Info(ctypes.Structure):
        _fields_ = [("Process", Unique), ("strAppName", wintypes.WCHAR * 256),
                    ("strServiceShortName", wintypes.WCHAR * 64), ("ApplicationType", ctypes.c_int),
                    ("AppStatus", wintypes.ULONG), ("TSSessionId", wintypes.DWORD), ("bRestartable", wintypes.BOOL)]

    try:
        rm = ctypes.WinDLL("rstrtmgr", winmode=0x800)
    except OSError:
        return {}
    session = wintypes.DWORD()
    key = ctypes.create_unicode_buffer(64)
    if rm.RmStartSession(ctypes.byref(session), 0, key) != 0:
        return {}
    found = {}
    try:
        for start in range(0, len(paths), 64):
            batch = paths[start:start + 64]
            array = (wintypes.LPCWSTR * len(batch))(*batch)
            if rm.RmRegisterResources(session, len(batch), array, 0, None, 0, None) != 0:
                continue
            needed = wintypes.UINT()
            count = wintypes.UINT(64)
            infos = (Info * 64)()
            reasons = wintypes.DWORD()
            if rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), infos, ctypes.byref(reasons)) == 0:
                for info in infos[:count.value]:
                    found[info.Process.dwProcessId] = found.get(info.Process.dwProcessId, 0) + 2
    finally:
        rm.RmEndSession(session)
    return found


def lower_priority():
    try:
        if os.name == "nt":
            import ctypes

            kernel = ctypes.WinDLL("kernel32", winmode=0x800)
            kernel.SetPriorityClass(kernel.GetCurrentProcess(), 0x4000)
        else:
            os.nice(5)
            if sys.platform == "linux" and platform.machine() == "x86_64":
                import ctypes

                libc = ctypes.CDLL(None, use_errno=True)
                libc.syscall(251, 1, 0, (2 << 13) | 7)
    except (OSError, AttributeError):
        pass


def on_battery():
    if os.name == "nt":
        import ctypes

        class Status(ctypes.Structure):
            _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                        ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                        ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]

        status = Status()
        if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
            return status.ACLineStatus == 0
        return False
    root = Path("/sys/class/power_supply")
    try:
        supplies = list(root.iterdir())
    except OSError:
        return False
    for supply in supplies:
        try:
            if (supply / "type").read_text().strip() == "Mains" and (supply / "online").read_text().strip() == "1":
                return False
        except OSError:
            continue
    return any((s / "type").exists() and (s / "type").read_text().strip() == "Battery" for s in supplies)
