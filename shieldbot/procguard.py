from __future__ import annotations

import concurrent.futures
import os
import threading
import time

from . import procutil


class ProcessGate:
    def __init__(self, engine, *, on_block, interval=0.03, deadline=1.5, journal=None):
        self.engine = engine
        self.on_block = on_block
        self.interval = interval
        self.deadline = deadline
        self.journal = journal
        self.stop = threading.Event()
        self.known = {}
        self.recent = {}
        self.verdicts = {}
        self.workers = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="process-gate")
        self.blocked = 0
        self.checked = 0
        self.thread = None

    def start(self):
        self.known = {pid: procutil.start_time(pid) for pid in procutil.pids()}
        self.thread = threading.Thread(target=self.run, name="process-gate", daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=2)
        self.workers.shutdown(wait=False, cancel_futures=True)

    def _key(self, path):
        try:
            info = os.stat(path)
        except OSError:
            return None
        return (path, info.st_size, info.st_mtime_ns, self.engine.pack.version)

    def run(self):
        while not self.stop.wait(self.interval):
            try:
                current = procutil.pids()
            except OSError:
                continue
            fresh = [pid for pid in current if pid not in self.known]
            for pid in list(self.known):
                if pid not in current:
                    del self.known[pid]
                    self.recent.pop(pid, None)
            now = time.monotonic()
            for pid, (path, until) in list(self.recent.items()):
                if now > until:
                    del self.recent[pid]
                    continue
                latest = procutil.image(pid)
                if latest and latest != path:
                    self.recent[pid] = (latest, until)
                    self.inspect(pid, latest)
            for pid in fresh:
                self.known[pid] = procutil.start_time(pid)
                self.recent[pid] = (procutil.image(pid), now + 2)
                self.inspect(pid, self.recent[pid][0])

    def inspect(self, pid, path=None):
        if procutil.protected(pid):
            return
        path = path or procutil.image(pid)
        if not path:
            return
        key = self._key(path)
        if key is None:
            return
        cached = self.verdicts.get(key)
        if cached is not None:
            if cached:
                self._block(pid, path, None)
            return
        suspended = procutil.pausable(pid) and procutil.suspend(pid)
        future = self.workers.submit(self.engine.scan_file, path)
        try:
            verdict = future.result(timeout=self.deadline)
        except concurrent.futures.TimeoutError:
            if suspended:
                procutil.resume(pid)
            future.add_done_callback(lambda done: self._late(pid, path, key, done))
            return
        except Exception:
            if suspended:
                procutil.resume(pid)
            return
        self.checked += 1
        self._remember(key, verdict.blocking)
        if verdict.blocking:
            self._block(pid, path, verdict)
        elif suspended:
            procutil.resume(pid)

    def _remember(self, key, blocking):
        self.verdicts[key] = blocking
        if len(self.verdicts) > 8192:
            self.verdicts.pop(next(iter(self.verdicts)))

    def _late(self, pid, path, key, future):
        try:
            verdict = future.result()
        except Exception:
            return
        self._remember(key, verdict.blocking)
        if verdict.blocking and self.known.get(pid) is not None and procutil.image(pid) == path:
            self._block(pid, path, verdict, late=True)

    def _block(self, pid, path, verdict, late=False):
        procutil.terminate(pid)
        self.blocked += 1
        if self.journal is not None:
            self.journal.record("process_blocked", pid=pid, path=path, late=late,
                                verdict=verdict.verdict if verdict else "malicious",
                                signatures=verdict.signatures if verdict else [])
        if verdict is not None:
            self.on_block(path, verdict)
