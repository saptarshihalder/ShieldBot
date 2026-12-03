"""Start ShieldBot's local dashboard."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import secrets
import sys
import threading
import time
import webbrowser
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, definitions
from .preexec import PreExecutionGate
from .realtime import Inspector, WatchedTree, monitor
from .scan import FileScan
from .volumes import local_volumes
from .device import run_device, resumable

ASSETS = Path(__file__).with_name("dashboard")
ROUTES = {"/": "index.html", "/app.css": "app.css", "/app.js": "app.js",
          **{f"/{name}.woff2": f"{name}.woff2" for name in ("bitcount", "geist", "plex")}}

CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8", ".woff2": "font/woff2"}


class Dashboard:
    def __init__(self, default):
        self.default = str(default)
        self.lock = threading.Lock()
        self.pack = definitions.current()
        self.watch_available = importlib.util.find_spec("watchfiles") is not None
        self.jobs = {}
        self.counts = Counter()
        self.events = deque(maxlen=200)
        self.matches = deque(maxlen=200)
        self.sequence = 0
        self.interrupted_counts = {}
        self.active_scan_counts = Counter()
        self.stop = threading.Event()
        self.cancel = threading.Event()

    def state(self):
        with self.lock:
            return dict(version=__version__, default_path=self.default, platform=sys.platform,
                        definitions=self.pack.version, signatures=len(self.pack.hashes),
                        watch_available=self.watch_available, jobs=self.jobs.copy(),
                        resumable=resumable(), counts=dict(self.counts), events=sorted({e["id"]: e for e in (*self.matches, *self.events)}.values(), key=lambda e: -e["id"]))

    def record(self, job, record):
        with self.lock:
            kind = record["type"]
            if kind == "progress":
                self.jobs[job] = {**self.jobs[job], **record}
                return
            if kind == "summary":
                if job == "scan":
                    self.active_scan_counts.update({key: record[key] for key in ("files", "members")})
                    if record.get("path") == "Device":
                        self.interrupted_counts = self.active_scan_counts.copy() if record.get("interrupted") else {}
                self.counts.update({key: record[key] for key in ("files", "members")})
            if kind == "inspected":
                self.counts.update(files=1, members=record["archive_members"])
                return
            if kind == "ready" and not self.stop.is_set():
                self.jobs[job] = {**self.jobs[job], "status": "running"}
            if kind in {"match", "incomplete", "review"}:
                key = {"match": "matches", "incomplete": "incomplete", "review": "reviews"}[kind]
                self.counts[key] += record.get("count", 1)
                if job == "scan":
                    self.active_scan_counts[key] += record.get("count", 1)
            self.sequence += 1
            self.events.appendleft({**record, "id": self.sequence, "job": job, "time": time.time()})

            if kind == "match":
                self.matches.appendleft(self.events[0])

    def start(self, job, value, *, full=False, resume=False):
        if not full and (not isinstance(value, str) or not value or len(value) > 4096 or "\0" in value):
            raise ValueError("Enter a file or folder path.")
        path = None if full else Path(os.path.abspath(Path(value).expanduser()))
        with self.lock:
            if job in self.jobs:
                raise ValueError("This task is already running.")
            if job == "watch" and not self.watch_available:
                raise ValueError("Install ShieldBot with the realtime extra to watch folders.")
            self.jobs[job] = dict(path=str(path) if path else "Local drives", full=full, status="starting" if job == "watch" else "running")
            if job == "watch":
                self.stop.clear()
            else:
                self.cancel.clear()
                self.active_scan_counts.clear()
                if resume:
                    self.counts.subtract(self.interrupted_counts)
                    self.interrupted_counts.clear()
        threading.Thread(target=self.run, args=(job, path, resume), daemon=True).start()

    def run(self, job, path, resume=False):
        def report(record):
            self.record(job, record)

        try:
            pack = definitions.current()
            with self.lock:
                if pack.version >= self.pack.version:
                    self.pack = pack
            gate = PreExecutionGate(pack=pack)
            if job == "scan":
                report(dict(type="started", path=str(path) if path else "Device"))
                if path is None:
                    run_device(gate, report, roots=local_volumes(), cancelled=self.cancel.is_set, resume=resume)
                else:
                    FileScan(gate, report, cancelled=self.cancel.is_set).run(path)
                    if self.cancel.is_set():
                        report(dict(type="cancelled"))
            else:
                from .intake import is_link

                if is_link(path.lstat()):
                    raise ValueError("Choose a directory rather than a link.")
                with WatchedTree(path) as tree:
                    inspector = Inspector(tree, gate, (), None, report)

                    def report_watch(record):
                        if record["type"] == "definitions_changed":
                            with self.lock:
                                self.pack = inspector.gate.pack
                        report(record)

                    inspector.emit = report_watch
                    monitor(inspector, 300, self.stop)
                report(dict(type="stopped", path=str(path)))
        except (OSError, ValueError, RuntimeError, ImportError) as error:
            report(dict(type="error", path=str(path), reason=str(error)))
        finally:
            with self.lock:
                del self.jobs[job]

    def cancel_scan(self):
        with self.lock:
            if "scan" not in self.jobs:
                raise ValueError("There is no active scan.")
            self.jobs["scan"] = {**self.jobs["scan"], "status": "stopping"}
            self.cancel.set()

    def stop_watch(self):
        with self.lock:
            if "watch" not in self.jobs:
                raise ValueError("There is no active folder watch.")
            self.jobs["watch"] = {**self.jobs["watch"], "status": "stopping"}
            self.stop.set()


class DashboardServer(ThreadingHTTPServer):
    def __init__(self, dashboard, port=0):
        self.dashboard = dashboard
        self.token = secrets.token_urlsafe(24)
        super().__init__(("127.0.0.1", port), Handler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.authority}"


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def send_content(self, body, content_type, status=200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                         "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def send_data(self, data, status=200):
        self.send_content(json.dumps(data).encode(), "application/json", status)

    def allowed(self):
        return (self.headers.get("Host") == self.server.authority and
                self.headers.get("Sec-Fetch-Site") not in {"cross-site", "same-site"})

    def do_GET(self):
        if not self.allowed():
            self.send_error(403)
            return
        name = ROUTES.get(self.path)
        if name:
            body = (ASSETS / name).read_bytes()
            self.send_content(body, CONTENT_TYPES[Path(name).suffix])
        elif self.path == "/api/state" and self.authorized():
            self.send_data(self.server.dashboard.state())
        else:
            self.send_error(404)

    def authorized(self):
        return secrets.compare_digest(self.headers.get("X-ShieldBot-Session", "").encode(),
                                      self.server.token.encode())

    def do_POST(self):
        if (not self.allowed() or not self.authorized() or
                self.headers.get("Origin") != self.server.origin):
            self.send_error(403)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 20000 or self.headers.get_content_type() != "application/json":
                raise ValueError("Invalid dashboard request.")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError("Invalid dashboard request.")
            dashboard = self.server.dashboard
            if self.path == "/api/stop":
                dashboard.stop_watch()
            elif self.path == "/api/cancel":
                dashboard.cancel_scan()
            elif self.path in {"/api/full", "/api/resume"}:
                dashboard.start("scan", None, full=True, resume=self.path == "/api/resume")
            elif self.path in {"/api/scan", "/api/watch"}:
                dashboard.start(self.path.split("/")[-1], data.get("path"))
            else:
                self.send_error(404)
                return
            self.send_data({"ok": True}, 202)
        except (OSError, ValueError, RuntimeError) as error:
            self.send_data({"error": str(error)}, 400)

    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", type=Path, default=Path.home() / "Downloads")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    if sys.platform not in {"linux", "win32"}:
        parser.error("the dashboard supports Windows and Linux")
    with DashboardServer(Dashboard(args.path.expanduser().absolute())) as server:
        url = server.origin + "/#session=" + server.token
        print(f"ShieldBot dashboard: {url}", flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.dashboard.stop.set()
