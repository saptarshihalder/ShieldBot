from __future__ import annotations

import argparse
import importlib.util
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__, definitions, heuristics
from .preexec import PreExecutionGate
from .realtime import Inspector, WatchedTree, monitor
from .scan import FileScan
from .volumes import local_volumes

ASSETS = Path(__file__).with_name("dashboard")
ROUTES = {"/": "index.html", "/app.css": "app.css", "/app.js": "app.js", "/icon.svg": "icon.svg",
          **{f"/{name}.woff2": f"{name}.woff2" for name in ("bitcount", "geist", "plex")}}

CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8", ".woff2": "font/woff2", ".svg": "image/svg+xml"}


def heuristic_review(name, data):
    result = heuristics.analyze(name, data)
    if result.verdict == "clean":
        return None
    return {"reason": "heuristic_" + result.verdict, "engine": "shieldbot_heuristics", "score": result.score,
            "indicators": [item["indicator"] for item in result.indicators][:10]}


class Dashboard:
    def __init__(self, default, guard=None):
        self.guard = guard
        self.quit = threading.Event()
        self.default = str(default)
        self.lock = threading.Lock()
        self.pack = definitions.current()
        self.watch_available = importlib.util.find_spec("watchfiles") is not None
        self.jobs = {}
        self.counts = Counter()
        self.events = deque(maxlen=200)
        self.sequence = 0
        self.stop = threading.Event()
        self.cancel = threading.Event()

    def state(self):
        with self.lock:
            result = dict(version=__version__, default_path=self.default, platform=sys.platform,
                          definitions=self.pack.version, signatures=len(self.pack.hashes),
                          watch_available=self.watch_available, jobs=self.jobs.copy(),
                          counts=dict(self.counts), events=list(self.events))
        result["ai"] = self.ai_status()
        if self.guard is not None:
            result["guard"] = self.guard.status()
            result["journal"] = list(self.guard.events)[:60]
        return result

    def ai_status(self):
        from . import analyst

        now = time.monotonic()
        if now - getattr(self, "_ai_checked", -60) > 30:
            self._ai_checked = now
            self._ai = analyst.status()
            analyst.release()
        return self._ai

    def require_guard(self):
        if self.guard is None:
            raise ValueError("Real-time protection is not running in this session.")
        return self.guard

    def action(self, endpoint, data):
        if endpoint == "ask":
            from .ensemble import judge

            value = data.get("text")
            if not isinstance(value, str) or not 0 < len(value.strip()) <= 8000:
                raise ValueError("Paste a link or a message to check.")
            result = judge(value)
            if self.guard is not None and result["verdict"] != "safe":
                self.guard.journal.record("message_flagged" if result.get("kind") == "message" else "link_flagged",
                                          host=result.get("host"), verdict=result["verdict"], impersonates=result.get("impersonates"))
            return result
        if endpoint == "link":
            from .phishing import check

            url = data.get("url")
            if not isinstance(url, str) or not 0 < len(url) <= 4096:
                raise ValueError("Enter a link to check.")
            result = check(url)
            if self.guard is not None and result["verdict"] != "safe":
                self.guard.journal.record("link_flagged", host=result["host"], verdict=result["verdict"],
                                          impersonates=result["impersonates"])
            return result
        guard = self.require_guard()
        record = data.get("id")
        if endpoint == "quarantine":
            return dict(items=guard.quarantine.list(include_closed=bool(data.get("all"))))
        if endpoint in ("restore", "delete") and (not isinstance(record, str) or len(record) != 32):
            raise ValueError("Choose a quarantined item.")
        if endpoint == "restore":
            return dict(path=guard.quarantine.restore(record, allow=data.get("allow", True) is not False))
        if endpoint == "delete":
            guard.quarantine.delete(record)
            return dict(ok=True)
        if endpoint == "isolate":
            path = data.get("path")
            if not isinstance(path, str) or not path:
                raise ValueError("Choose a file to quarantine.")
            verdict = guard.engine.scan_file(path, use_cache=False)
            details = verdict.to_dict()
            details["reasons"] = details["reasons"] + [dict(indicator="quarantined_by_user", weight=0)]
            return dict(id=guard.quarantine.isolate(path, details))
        if endpoint == "journal":
            return dict(entries=guard.journal.entries(int(data.get("limit", 300)) if str(data.get("limit", "")).isdigit() else 300),
                        integrity=guard.journal.verify())
        if endpoint == "settings":
            changes = data.get("changes")
            if not isinstance(changes, dict):
                raise ValueError("Invalid settings.")
            return guard.configure(changes)
        if endpoint == "update":
            version = guard.update_definitions()
            if version is None:
                raise ValueError(guard.state.get("last_update_error") or "Update failed.")
            return dict(definition_version=version)
        if endpoint == "rollback":
            from .definition_update import rollback

            faulty, restored = rollback(definitions.state_dir())
            guard.engine.reload(definitions.current())
            guard.journal.record("definitions_rolled_back", rolled_back=faulty, definition_version=restored)
            return dict(rolled_back=faulty, definition_version=restored)
        if endpoint == "trust":
            digest = data.get("sha256")
            if not isinstance(digest, str) or len(digest) != 64:
                raise ValueError("Choose a file hash.")
            guard.reputation.trust(digest, None)
            guard.journal.record("trust_removed", sha256=digest)
            return dict(ok=True)
        if endpoint == "allowed":
            return dict(items=guard.reputation.allowed())
        if endpoint == "autostart":
            from . import autostart

            if "enabled" in data:
                result = autostart.enable() if data["enabled"] else autostart.disable()
                guard.journal.record("autostart_changed", enabled=bool(data["enabled"]))
                return result
            return autostart.status()
        if endpoint == "quit":
            guard.journal.record("shutdown_requested")
            from .guard import stop_marker

            stop_marker(guard.directory).write_text(str(time.time()))
            self.quit.set()
            return dict(ok=True)
        raise LookupError(endpoint)

    def record(self, job, record):
        with self.lock:
            kind = record["type"]
            if kind == "summary":
                self.counts.update({key: record[key] for key in ("files", "members")})
            if kind == "inspected":
                self.counts.update(files=1, members=record["archive_members"])
                return
            if kind == "ready" and not self.stop.is_set():
                self.jobs[job] = {**self.jobs[job], "status": "running"}
            if kind in {"match", "incomplete", "review"}:
                key = {"match": "matches", "incomplete": "incomplete", "review": "reviews"}[kind]
                self.counts[key] += 1
            self.sequence += 1
            self.events.appendleft({**record, "id": self.sequence, "job": job, "time": time.time()})

    def start(self, job, value, *, full=False):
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
        threading.Thread(target=self.run, args=(job, path), daemon=True).start()

    def run(self, job, path):
        def report(record):
            self.record(job, record)

        try:
            pack = definitions.current()
            with self.lock:
                if pack.version >= self.pack.version:
                    self.pack = pack
            gate = PreExecutionGate(pack=pack)
            if job == "scan":
                targets = [path] if path is not None else local_volumes()
                if not targets:
                    raise ValueError("No local drives were found.")
                report(dict(type="started", path=str(path) if path else "Local drives"))
                for target in targets:
                    if self.cancel.is_set():
                        break
                    with self.lock:
                        self.jobs[job] = {**self.jobs[job], "path": str(target)}
                    scanner = FileScan(gate, report, (heuristic_review,), cancelled=self.cancel.is_set,
                                       entry_limit=100_000 if path else None)
                    scanner.run(target)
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
                         "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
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
        route = urlsplit(self.path).path
        name = ROUTES.get(route)
        if name:
            body = (ASSETS / name).read_bytes()
            self.send_content(body, CONTENT_TYPES[Path(name).suffix])
        elif route == "/api/state" and self.authorized():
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
            elif self.path == "/api/full":
                dashboard.start("scan", None, full=True)
            elif self.path in {"/api/scan", "/api/watch"}:
                dashboard.start(self.path.split("/")[-1], data.get("path"))
            elif self.path.startswith("/api/"):
                try:
                    result = dashboard.action(self.path[5:], data)
                except LookupError:
                    self.send_error(404)
                    return
                self.send_data(result, 200)
                return
            else:
                self.send_error(404)
                return
            self.send_data({"ok": True}, 202)
        except (OSError, ValueError, RuntimeError) as error:
            self.send_data({"error": str(error)}, 400)

    def log_message(self, *_):
        pass


def app_window(url, directory):
    candidates = []
    if os.name == "nt":
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
            if base:
                candidates += [Path(base) / "Microsoft/Edge/Application/msedge.exe",
                               Path(base) / "Google/Chrome/Application/chrome.exe",
                               Path(base) / "BraveSoftware/Brave-Browser/Application/brave.exe"]
    else:
        for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge",
                     "microsoft-edge-stable", "brave-browser"):
            found = shutil.which(name)
            if found:
                candidates.append(Path(found))
    for browser in candidates:
        if browser.is_file():
            profile = directory / "window"
            try:
                subprocess.Popen([str(browser), f"--app={url}", f"--user-data-dir={profile}", "--window-size=1320,880",
                                  "--no-first-run", "--no-default-browser-check", "--disable-extensions"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
                return True
            except OSError:
                continue
    return webbrowser.open(url)


def running_instance(directory):
    try:
        info = json.loads((directory / "instance.json").read_text(encoding="utf-8"))
        with socket.create_connection(("127.0.0.1", int(info["port"])), timeout=1):
            return info
    except (OSError, ValueError, KeyError, TypeError):
        return None


def adopt_model(guard=None):
    from . import analyst, model_store

    if analyst.locate() is not None:
        return
    places = [Path(sys.executable).resolve().parent] if getattr(sys, "frozen", False) else []
    places.append(Path.home() / "Downloads")
    for place in places:
        pack = place / "ShieldBot-AI-Model.zip"
        if pack.is_file():
            try:
                result = model_store.install(pack)
            except (OSError, ValueError):
                continue
            if guard is not None:
                guard.journal.record("ai_model_installed", path=result["installed"])
            return


def serve(*, background=False, sentinel=0, default=None):
    from .guard import Guard, harden_process, start_sentinel, stop_marker
    from .reputation import private_directory, state_root

    directory = private_directory(state_root())
    existing = running_instance(directory)
    if existing:
        url = f"http://127.0.0.1:{existing['port']}/#session={existing['token']}"
        if not background:
            app_window(url, directory)
        print(f"ShieldBot is already running: http://127.0.0.1:{existing['port']}/", flush=True)
        return
    stop_marker(directory).unlink(missing_ok=True)
    guard = Guard(directory)
    guard.start()
    threading.Thread(target=adopt_model, args=(guard,), daemon=True).start()
    dashboard = Dashboard(Path(default or Path.home() / "Downloads").expanduser().absolute(), guard)
    stop = threading.Event()
    with DashboardServer(dashboard) as server:
        url = server.origin + "/#session=" + server.token
        record = directory / "instance.json"
        fd = os.open(record.with_suffix(".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(dict(pid=os.getpid(), port=server.server_port, token=server.token), stream)
        os.replace(record.with_suffix(".tmp"), record)
        harden_process()
        if sentinel is not None:
            start_sentinel(directory, sentinel, stop)
        if os.name != "nt" and not os.environ.get("INVOCATION_ID"):
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            if background:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
        print(f"ShieldBot protection is running. Dashboard: {server.origin}/", flush=True)
        if not background:
            app_window(url, directory)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            while not dashboard.quit.wait(0.5):
                pass
        except KeyboardInterrupt:
            stop_marker(directory).write_text(str(time.time()))
        finally:
            stop.set()
            dashboard.stop.set()
            dashboard.cancel.set()
            guard.close()
            server.shutdown()
            record.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Open the ShieldBot protection console.")
    parser.add_argument("path", nargs="?", type=Path, default=Path.home() / "Downloads")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--no-protection", action="store_true", help="open the scanner without real-time protection")
    args = parser.parse_args()
    if sys.platform not in {"linux", "win32"}:
        parser.error("the dashboard supports Windows and Linux")
    if not args.no_protection:
        if not args.no_browser:
            from .guard import detach_console

            detach_console()
        serve(background=args.no_browser, default=args.path)
        return
    with DashboardServer(Dashboard(args.path.expanduser().absolute())) as server:
        url = server.origin + "/#session=" + server.token
        print(f"ShieldBot dashboard: {url}", flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.dashboard.stop.set()
