from __future__ import annotations

import argparse
import json
import os
import queue
import signal
import stat
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path

from . import __version__, definitions, procutil
from .backup import BackupStore, personal
from .engine import Engine, exclusive
from .journal import Journal
from .quarantine import Quarantine, QuarantineError
from .ransomware import RansomwareShield, is_canary, plant_canaries
from .reputation import Reputation, private_directory, state_root

DEFAULTS = dict(realtime=True, ransomware=True, process_gate=True, auto_update=True, canaries=True,
                update_hours=6, protected=[])
_SCAN_EXT = {".exe", ".dll", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
             ".wsf", ".hta", ".lnk", ".jar", ".zip", ".rar", ".7z", ".iso", ".img", ".apk", ".sh", ".run",
             ".bin", ".elf", ".appimage", ".py", ".pl", ".doc", ".docm", ".docx", ".xls", ".xlsm", ".xlsx",
             ".ppt", ".pptm", ".pptx", ".pdf", ".rtf", ".one", ".cpl", ".sys", ".so", ".deb", ".rpm"}


def default_folders():
    home = Path.home()
    names = ("Downloads", "Desktop", "Documents", "Pictures", "Videos", "Music")
    folders = [home / name for name in names]
    if os.name == "nt":
        folders.append(Path(os.environ.get("TEMP", home / "AppData/Local/Temp")))
        folders.append(home / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup")
    else:
        folders.append(home / ".config/autostart")
        folders.append(Path("/tmp"))
    return [str(folder) for folder in folders if folder.is_dir()]


def should_scan(path, info):
    suffix = path.suffix.lower()
    if suffix in _SCAN_EXT:
        return True
    if os.name != "nt" and info.st_mode & 0o111:
        return True
    try:
        with open(path, "rb") as stream:
            magic = stream.read(4)
    except OSError:
        return False
    return magic[:2] == b"MZ" or magic == b"\x7fELF" or magic[:2] == b"#!" or magic == b"PK\x03\x04"


class Settings:
    def __init__(self, directory):
        self.path = directory / "guard.json"
        self.lock = threading.Lock()
        try:
            stored = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            stored = {}
        self.values = {**DEFAULTS, **{k: v for k, v in stored.items() if k in DEFAULTS}}
        if not self.values["protected"]:
            self.values["protected"] = default_folders()

    def __getitem__(self, key):
        with self.lock:
            return self.values[key]

    def update(self, changes):
        with self.lock:
            for key, value in changes.items():
                if key not in DEFAULTS:
                    raise ValueError(f"unknown setting {key}")
                if key == "protected":
                    if not isinstance(value, list) or len(value) > 64 or not all(isinstance(v, str) and v for v in value):
                        raise ValueError("protected folders must be a list of paths")
                    value = [str(Path(v).expanduser()) for v in value]
                elif key == "update_hours":
                    if type(value) is not int or not 1 <= value <= 168:
                        raise ValueError("choose an update interval between 1 and 168 hours")
                elif type(value) is not bool:
                    raise ValueError(f"{key} must be on or off")
                self.values[key] = value
            staged = self.path.with_suffix(".tmp")
            staged.write_text(json.dumps(self.values, indent=2), encoding="utf-8")
            os.replace(staged, self.path)
            return dict(self.values)

    def snapshot(self):
        with self.lock:
            return dict(self.values)


class Guard:
    def __init__(self, directory=None, *, process_gate=None):
        self.directory = private_directory(directory or state_root())
        self.settings = Settings(self.directory)
        self.journal = Journal(self.directory)
        self.reputation = Reputation(self.directory)
        self.quarantine = Quarantine(self.directory, journal=self.journal, reputation=self.reputation)
        self.backup = BackupStore(self.directory)
        self.engine = Engine(definitions.current(), self.reputation)
        self.shield = RansomwareShield(self.backup, respond=self._ransomware_response, journal=self.journal)
        self.events = deque(maxlen=300)
        self.alerts = deque(maxlen=50)
        self.queue = queue.Queue(maxsize=8192)
        self.stop = threading.Event()
        self.threads = []
        self.gate = None
        self.gate_requested = process_gate
        self.started = time.time()
        self.counters = dict(scanned=0, blocked=0, quarantined=0, suspicious=0, restored=0)
        self.state = dict(sweep="idle", last_update=None, last_update_error=None, watching=[])
        self.journal.listeners.append(self._journal_event)

    def _journal_event(self, entry):
        self.events.appendleft(entry)

    def notify(self, title, body, level="alert"):
        self.alerts.appendleft(dict(time=time.time(), title=title, body=body, level=level))
        try:
            if os.name == "nt":
                if level == "alert":
                    import ctypes

                    threading.Thread(target=ctypes.windll.user32.MessageBoxW,
                                     args=(None, body, "ShieldBot · " + title, 0x30 | 0x40000 | 0x10000),
                                     daemon=True).start()
            elif os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
                subprocess.Popen(["notify-send", "-u", "critical" if level == "alert" else "normal",
                                  "-a", "ShieldBot", title, body],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, AttributeError):
            pass

    def start(self):
        procutil.lower_priority()
        self.journal.record("protection_started", version=__version__, definition_version=self.engine.pack.version)
        for target in (self._worker, self._worker, self._watch, self._sweep, self._maintenance):
            thread = threading.Thread(target=target, name=target.__name__.strip("_"), daemon=True)
            thread.start()
            self.threads.append(thread)
        self._configure_gate()

    def _configure_gate(self):
        wanted = self.settings["process_gate"] if self.gate_requested is None else self.gate_requested
        if wanted and self.gate is None and sys.platform in ("win32", "linux"):
            from .procguard import ProcessGate

            self.gate = ProcessGate(self.engine, on_block=self._isolate_image, journal=self.journal)
            self.gate.start()
        elif not wanted and self.gate is not None:
            self.gate.close()
            self.gate = None

    def close(self):
        self.stop.set()
        if self.gate is not None:
            self.gate.close()
        self.journal.record("protection_stopped")

    def configure(self, changes):
        values = self.settings.update(changes)
        self.shield.enabled = values["ransomware"]
        self._configure_gate()
        if "protected" in changes:
            self.state["restart_watch"] = True
        self.journal.record("settings_changed", changes=sorted(changes))
        return values

    def submit(self, path, kind):
        try:
            self.queue.put_nowait((kind, Path(path)))
        except queue.Full:
            self.state["sweep"] = "pending"

    def _worker(self):
        while not self.stop.is_set():
            try:
                kind, path = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.process(path, kind)
            except Exception as error:
                self.events.appendleft(dict(time=time.time(), action="error", path=str(path), reason=str(error)))

    def process(self, path, kind):
        if self.settings["ransomware"]:
            self.shield.event(kind, path)
        if kind == "deleted" or is_canary(path):
            return None
        try:
            info = path.lstat()
        except OSError:
            return None
        if not stat.S_ISREG(info.st_mode) or not info.st_size or path.is_relative_to(self.directory):
            return None
        if not self.settings["realtime"] or not should_scan(path, info):
            return None
        return self.inspect(path, info)

    def inspect(self, path, info=None):
        info = info or path.lstat()
        restore_mode = None
        if os.name != "nt" and info.st_mode & 0o111 and time.time() - info.st_mtime < 120:
            try:
                restore_mode = stat.S_IMODE(info.st_mode)
                os.chmod(path, restore_mode & ~0o111)
            except OSError:
                restore_mode = None
        try:
            try:
                with exclusive(path) as stream:
                    verdict = self.engine.scan_file(path, stream=stream)
            except PermissionError:
                verdict = self.engine.scan_file(path)
        except (OSError, ValueError):
            if restore_mode is not None:
                os.chmod(path, restore_mode)
            return None
        self.counters["scanned"] += 1
        if verdict.blocking:
            self._isolate(path, verdict)
            return verdict
        if restore_mode is not None:
            try:
                os.chmod(path, restore_mode)
            except OSError:
                pass
        if verdict.verdict == "suspicious":
            self.counters["suspicious"] += 1
            reasons = ", ".join(r["indicator"].replace("_", " ") for r in verdict.reasons[:3])
            self.journal.record("suspicious", path=str(path), sha256=verdict.sha256, score=verdict.score,
                                reasons=[r["indicator"] for r in verdict.reasons][:12])
            self.notify("Suspicious file", f"{path.name}: {reasons}", "warning")
        return verdict

    def _isolate(self, path, verdict):
        try:
            record = self.quarantine.isolate(path, verdict)
        except (OSError, QuarantineError) as error:
            self.journal.record("quarantine_failed", path=str(path), reason=str(error))
            self.notify("Threat could not be isolated", f"{Path(path).name}: {error}")
            return None
        self.counters["quarantined"] += 1
        name = verdict.signatures[0] if verdict.signatures else verdict.reasons[0]["indicator"] if verdict.reasons else "threat"
        self.notify("Threat blocked", f"{Path(path).name} was moved to quarantine ({name})")
        return record

    def _isolate_image(self, path, verdict):
        self.counters["blocked"] += 1
        if os.path.exists(path):
            self._isolate(Path(path), verdict)

    def _ransomware_response(self, incident, images):
        self.counters["restored"] += len(incident["restored"])
        for image in images:
            try:
                verdict = self.engine.scan_file(image, use_cache=False)
                verdict.verdict = "malicious"
                verdict.reasons.append(dict(indicator="ransomware_behavior", weight=100))
                self._isolate(Path(image), verdict)
            except (OSError, ValueError):
                continue
        self.notify("Ransomware stopped",
                    f"Stopped {len(incident['stopped'])} process(es) and restored {len(incident['restored'])} file(s)")

    def _folders(self):
        result = []
        for folder in self.settings["protected"]:
            path = Path(folder)
            if path.is_dir() and not path.is_relative_to(self.directory):
                result.append(path)
        return result

    def _watch(self):
        try:
            from watchfiles import Change, watch
        except ImportError:
            self.state["watching"] = []
            self.state["realtime_error"] = "install the realtime extra for filesystem notifications"
            return
        kinds = {Change.added: "added", Change.modified: "modified", Change.deleted: "deleted"}
        while not self.stop.is_set():
            folders = self._folders()
            self.state["watching"] = [str(f) for f in folders]
            self.state.pop("restart_watch", None)
            if not folders:
                self.stop.wait(5)
                continue
            try:
                for batch in watch(*folders, watch_filter=None, debounce=60, step=20, rust_timeout=500,
                                   yield_on_timeout=True, stop_event=self.stop, ignore_permission_denied=True,
                                   recursive=True):
                    for change, name in batch:
                        self.submit(name, kinds.get(change, "modified"))
                    if self.stop.is_set() or self.state.get("restart_watch"):
                        break
                self.state.pop("realtime_error", None)
            except Exception as error:
                self.state["realtime_error"] = str(error)
                self.stop.wait(10)

    def _sweep(self):
        self.stop.wait(15)
        while not self.stop.is_set():
            self.state["sweep"] = "running"
            if self.settings["canaries"] and self.settings["ransomware"]:
                for folder in self._folders()[:6]:
                    if Path(folder).name in ("Documents", "Pictures", "Desktop"):
                        plant_canaries(folder)
            for folder in self._folders():
                for root, directories, files in os.walk(folder):
                    if self.stop.is_set():
                        return
                    directories[:] = [d for d in directories if not d.startswith(".")][:500]
                    for name in files:
                        path = Path(root) / name
                        try:
                            if self.settings["ransomware"] and personal(path):
                                self.shield.baseline(path)
                            info = path.lstat()
                            if (self.settings["realtime"] and stat.S_ISREG(info.st_mode) and info.st_size
                                    and should_scan(path, info)):
                                self.inspect(path, info)
                        except (OSError, ValueError):
                            continue
                        self.shield.sample_counters()
                        self.stop.wait(0.05 if procutil.on_battery() else 0.005)
            self.state["sweep"] = "idle"
            self.state["last_sweep"] = time.time()
            self.stop.wait(6 * 3600)

    def update_definitions(self):
        from .definition_update import update

        before = self.engine.pack.version
        try:
            version = update(definitions.state_dir())
        except ImportError:
            self.state["last_update_error"] = "install the updates extra for signed downloads"
            return None
        except Exception as error:
            self.state["last_update_error"] = str(error)
            return None
        self.state["last_update"] = time.time()
        self.state["last_update_error"] = None
        if version != before:
            self.engine.reload(definitions.current())
            self.journal.record("definitions_updated", previous=before, definition_version=version)
        return version

    def _maintenance(self):
        changes = definitions.Changes()
        next_update = time.time() + 60
        while not self.stop.wait(2):
            try:
                pack = changes.poll(self.engine.pack)
                if pack:
                    previous = self.engine.pack.version
                    self.engine.reload(pack)
                    self.journal.record("definitions_loaded", previous=previous, definition_version=pack.version)
            except (OSError, ValueError) as error:
                self.state["last_update_error"] = str(error)
            self.shield.sample_counters()
            self.quarantine.retry_locked()
            if self.settings["auto_update"] and time.time() >= next_update:
                self.update_definitions()
                next_update = time.time() + self.settings["update_hours"] * 3600

    def status(self):
        from .definition_update import latency

        settings = self.settings.snapshot()
        threats = len(self.quarantine.list())
        healthy = settings["realtime"] and not self.state.get("realtime_error") and bool(self.state["watching"])
        return dict(version=__version__, platform=sys.platform, uptime=time.time() - self.started,
                    protected=healthy and settings["ransomware"], settings=settings, state=dict(self.state),
                    counters=dict(self.counters), definition_version=self.engine.pack.version,
                    signatures=len(self.engine.pack.hashes), quarantine=threats,
                    process_gate=dict(active=self.gate is not None, checked=self.gate.checked if self.gate else 0,
                                      blocked=self.gate.blocked if self.gate else 0),
                    backup=self.backup.usage(), incidents=self.shield.incidents[-5:],
                    alerts=list(self.alerts)[:10], latency=latency(definitions.state_dir()))


def harden_process():
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        advapi = ctypes.WinDLL("advapi32", winmode=0x800)
        kernel = ctypes.WinDLL("kernel32", winmode=0x800)
        descriptor = ctypes.c_void_p()
        convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
        convert.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
        if convert("D:P(D;;0x0001;;;WD)(A;;0x1FFFFE;;;SY)(A;;0x00101000;;;WD)(A;;0x1FFFFE;;;BA)",
                   1, ctypes.byref(descriptor), None):
            advapi.SetKernelObjectSecurity.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p)
            advapi.SetKernelObjectSecurity(kernel.GetCurrentProcess(), 4, descriptor)
            kernel.LocalFree(descriptor)
        return
    if sys.platform == "linux":
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(4, 0, 0, 0, 0)


def detach_console():
    if os.name == "nt" and getattr(sys, "frozen", False):
        import ctypes

        ctypes.windll.kernel32.FreeConsole()


def launcher():
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "shieldbot"]


def stop_marker(directory):
    return directory / "stopped"


def supervise(directory, pid, respawn, stop):
    backoff = 1
    while not stop.wait(1):
        if stop_marker(directory).exists():
            return
        if pid and _alive(pid):
            backoff = 1
            continue
        if stop_marker(directory).exists():
            return
        pid = respawn()
        stop.wait(backoff)
        backoff = min(backoff * 2, 60)


def _alive(pid):
    if os.name == "nt":
        import ctypes

        kernel = ctypes.WinDLL("kernel32", winmode=0x800)
        handle = kernel.OpenProcess(0x00100000 | 0x1000, False, pid)
        if not handle:
            return False
        try:
            return kernel.WaitForSingleObject(handle, 0) == 0x102
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        with open(f"/proc/{pid}/stat", "rb") as stream:
            return stream.read().split(b") ")[1][:1] != b"Z"
    except (OSError, IndexError):
        return True


def spawn(args):
    options = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
    if os.name == "nt":
        options["creationflags"] = 0x00000008 | 0x00000200 | 0x08000000
    else:
        options["start_new_session"] = True
    return subprocess.Popen(launcher() + args, **options).pid


def sentinel_main():
    parser = argparse.ArgumentParser(description="Restart ShieldBot protection if it stops unexpectedly.")
    parser.add_argument("--guard", type=int, required=True)
    args = parser.parse_args()
    directory = private_directory(state_root())
    if os.name != "nt":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    harden_process()
    me = str(os.getpid())
    supervise(directory, args.guard, lambda: spawn(["guard", "--background", "--sentinel", me]), threading.Event())


def start_sentinel(directory, existing, stop):
    me = str(os.getpid())
    pid = existing or spawn(["sentinel", "--guard", me])
    thread = threading.Thread(target=supervise, args=(directory, pid, lambda: spawn(["sentinel", "--guard", me]), stop),
                              name="sentinel-watch", daemon=True)
    thread.start()
    return thread


def main():
    from .gui import serve

    parser = argparse.ArgumentParser(description="Run ShieldBot real-time protection.")
    parser.add_argument("--background", action="store_true", help="run without opening the dashboard")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--no-sentinel", action="store_true")
    parser.add_argument("--sentinel", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform not in ("linux", "win32"):
        parser.error("protection supports Windows and Linux")
    if args.background:
        detach_console()
    serve(background=args.background or args.no_browser,
          sentinel=None if args.no_sentinel else (args.sentinel or 0))
