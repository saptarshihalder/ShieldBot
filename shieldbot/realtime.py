from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import stat
import sys
import threading
import time
from contextlib import contextmanager
from collections import OrderedDict
from logging.handlers import RotatingFileHandler
from pathlib import Path

from . import definitions
from .intake import ContentReview, ExecutableReview, ReleaseFolder, is_link
from .policy import binary_identity
from .preexec import LargeSnapshot, PreExecutionGate, YaraX, read_digests, read_snapshot
from .scan import FileScan
from .windows import AmsiScanner, directory_guard, open_snapshot


class WatchedTree:
    def __init__(self, root):
        self.root = root.resolve(strict=True)
        self.info = self.root.stat()
        if not stat.S_ISDIR(self.info.st_mode):
            raise ValueError("watch requires a directory")
        self.fd = None

    def __enter__(self):
        if os.name != "nt":
            self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            if not os.path.samestat(os.fstat(self.fd), self.info):
                os.close(self.fd)
                raise OSError("watched root changed at startup")
        return self

    def __exit__(self, *_):
        if self.fd is not None:
            os.close(self.fd)

    @contextmanager
    def directory(self, path):
        if os.name == "nt":
            with directory_guard(path) as opened:
                yield opened
            return
        fd = os.dup(self.fd)
        try:
            for part in path.relative_to(self.root).parts:
                if part == "..":
                    raise ValueError("directory lies outside watch scope")
                child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=fd)
                os.close(fd)
                fd = child
            if os.fstat(fd).st_dev != self.info.st_dev:
                raise ValueError("separate filesystem")
            yield fd
        finally:
            os.close(fd)

    def paths(self, emit, directory=None, depth=0):
        directory = directory or self.root
        try:
            with self.directory(directory) as pinned, os.scandir(pinned) as entries:
                for entry in entries:
                    path = directory / entry.name
                    try:
                        info = path.lstat() if os.name == "nt" else entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    except OSError as error:
                        emit(dict(type="incomplete", path=str(path), reason=str(error)))
                        continue
                    if is_link(info) or info.st_dev != self.info.st_dev:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        if depth >= 63:
                            emit(dict(type="incomplete", path=str(path), reason="directory depth limit"))
                        else:
                            yield from self.paths(emit, path, depth + 1)
                    elif stat.S_ISREG(info.st_mode):
                        yield path
        except FileNotFoundError:
            return
        except (OSError, ValueError) as error:
            emit(dict(type="incomplete", path=str(directory), reason=str(error)))

    def snapshot(self, path, *, stream_large=False):
        parts = path.relative_to(self.root).parts
        if not parts or ".." in parts or len(parts) > 64:
            raise ValueError("file lies outside watch scope")
        if os.name == "nt":
            if any(":" in part for part in parts):
                raise ValueError("alternate streams are outside watch scope")
            with open_snapshot(path) as source:
                info = os.fstat(source.fileno())
                if is_link(info) or info.st_dev != self.info.st_dev:
                    raise ValueError("reparse point or separate filesystem")
                return read_snapshot(source, allow_empty=True, stream_large=stream_large)
        with self.directory(path.parent) as directory:
            fd = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_dev != self.info.st_dev:
                    raise ValueError("expected a regular file on the watched filesystem")
                with open(f"/proc/self/fd/{fd}", "rb") as source:
                    return read_snapshot(source, allow_empty=True, stream_large=stream_large)
            finally:
                os.close(fd)


class Inspector:
    def __init__(self, tree, gate, reviews, release, emit):
        self.tree = tree
        self.gate = gate
        self.reviews = reviews
        self.release = release
        self.emit = emit
        self.recent = OrderedDict()
        self.changes = definitions.Changes()

    def check(self, path, *, reconcile=False):
        try:
            content = self.tree.snapshot(path, stream_large=True)
        except FileNotFoundError:
            self.recent.pop(path, None)
            return False
        except (OSError, ValueError) as error:
            self.recent.pop(path, None)
            self.emit(dict(type="incomplete", path=str(path), reason=str(error)))
            return True
        try:
            large = isinstance(content, LargeSnapshot)
            digest = content.digest if large else binary_identity(content)
            prior = self.recent.get(path)
            if not reconcile and prior and prior[0] == digest and prior[2] == self.gate.pack.version:
                return
            reviews = 0

            def report(record):
                nonlocal reviews
                if record["type"] == "review":
                    reviews += 1
                self.emit(record)

            scan = FileScan(self.gate, report, self.reviews)
            scan.snapshot(content, str(path))
            totals = scan.totals
            result = {"type": "inspected", "path": str(path), "sha256": digest,
                      "definition_version": self.gate.pack.version, "matches": totals.matches, "incomplete": totals.incomplete,
                      "reviews": reviews, "archive_members": totals.members}
            if prior and prior[2] != self.gate.pack.version:
                result["previous_definition_version"] = prior[2]
            if self.release:
                result["release"] = "held"
                if not (totals.matches or totals.incomplete or reviews or large):
                    result["release"] = self.release.publish(path.name, content)
            self.emit(result)
            if not totals.incomplete:
                self.recent[path] = (digest, definitions.file_format(content.head if large else content),
                                     self.gate.pack.version)
                self.recent.move_to_end(path)
                if len(self.recent) > 2048:
                    self.recent.popitem(last=False)
            else:
                self.recent.pop(path, None)
            return bool(totals.incomplete)
        except (OSError, ValueError) as error:
            self.recent.pop(path, None)
            self.emit(dict(type="incomplete", path=str(path), reason=str(error)))
            return True


def monitor(inspector, interval, stop):
    from watchfiles import Change, watch

    tree = inspector.tree
    events = queue.Queue(maxsize=512)
    overflow = threading.Event()
    started = threading.Event()
    errors = []

    def listen():
        try:
            for batch in watch(tree.root, watch_filter=None, stop_event=stop, debounce=150,
                               step=40, rust_timeout=250, yield_on_timeout=True, force_polling=False,
                               ignore_permission_denied=False):
                started.set()
                for change, name in batch:
                    if change == Change.deleted:
                        continue
                    try:
                        events.put_nowait((change, Path(name)))
                    except queue.Full:
                        overflow.set()
                        break
        except Exception as error:
            errors.append(error)
        finally:
            started.set()
            stop.set()

    listener = threading.Thread(target=listen, name="filesystem-watch", daemon=True)
    listener.start()
    sweep = None
    priority = []
    retries = {}
    delays = (0.3, 1, 4)

    def inspect(path, *, force=False, attempt=0):
        retry = inspector.check(path, reconcile=force)
        retries.pop(path, None)
        if retry and attempt < len(delays) and len(retries) < 512:
            retries[path] = (time.monotonic() + delays[attempt], attempt + 1)

    try:
        started.wait()
        rescan = True
        due = 0
        if not stop.is_set():
            inspector.emit(dict(type="ready", root=str(tree.root), reconcile_seconds=interval))
        while not stop.is_set():
            try:
                candidate = inspector.changes.poll(inspector.gate.pack)
            except (ValueError, OSError) as error:
                candidate = None
                inspector.emit(dict(type="definition_load_error", reason=str(error)))
            if candidate:
                old = inspector.gate.pack.version
                inspector.gate.pack = candidate
                formats = {fmt for fmt, _, _ in candidate.groups}
                priority = [path for path, (digest, fmt, _) in inspector.recent.items()
                            if digest in candidate.hashes or fmt == "zip" or fmt in formats]
                if sweep is not None:
                    sweep.close()
                    sweep = None
                rescan = True
                inspector.emit(dict(type="definitions_changed", previous_definition_version=old,
                                    definition_version=candidate.version, priority_files=len(priority)))
            if priority:
                inspect(priority.pop(), force=True)
            if overflow.is_set():
                overflow.clear()
                rescan = True
                inspector.emit(dict(type="coverage_gap", reason="notification backlog", action="rescan"))
            if sweep is None and (rescan or time.monotonic() >= due):
                if not os.path.samestat(tree.info, tree.root.stat()):
                    raise OSError("watched directory was replaced")
                sweep = tree.paths(inspector.emit)
                rescan = False
            try:
                change, path = events.get(timeout=0 if sweep is not None else 0.2)
            except queue.Empty:
                pass
            else:
                try:
                    info = path.lstat()
                except FileNotFoundError:
                    inspector.recent.pop(path, None)
                except OSError as error:
                    inspector.emit(dict(type="incomplete", path=str(path), reason=str(error)))
                else:
                    if not is_link(info) and info.st_dev == tree.info.st_dev:
                        if stat.S_ISDIR(info.st_mode):
                            if change == Change.added:
                                rescan = True
                        elif stat.S_ISREG(info.st_mode):
                            inspect(path, force=change == Change.added)
            now = time.monotonic()
            for retry_path, (when, attempt) in retries.items():
                if when <= now:
                    inspect(retry_path, force=True, attempt=attempt)
                    break
            if sweep is not None:
                path = next(sweep, None)
                if path is None:
                    sweep = None
                    due = time.monotonic() + interval
                    inspector.emit(dict(type="sweep_complete", root=str(tree.root)))
                else:
                    inspect(path, force=True)
    finally:
        stop.set()
        listener.join()
        if sweep is not None:
            sweep.close()
    if errors:
        raise RuntimeError(f"filesystem notifications stopped: {errors[0]}") from errors[0]


class EventLog(RotatingFileHandler):
    def handleError(self, record):
        raise


def main():
    parser = argparse.ArgumentParser(description="Continuously inspect a local directory on Windows or Linux.")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--log-file", type=Path)
    parser.add_argument("--denylist", type=Path)
    parser.add_argument("--yara-rules", type=Path)
    parser.add_argument("--no-amsi", action="store_true")
    parser.add_argument("--no-filetype-model", action="store_true")
    parser.add_argument("--pe-model", type=Path)
    parser.add_argument("--elf-model", type=Path)
    parser.add_argument("--release-manifest", type=Path)
    parser.add_argument("--release-to", type=Path)
    parser.add_argument("--reconcile-seconds", type=int, default=300)
    args = parser.parse_args()
    if sys.platform not in {"linux", "win32"}:
        parser.error("watch supports Windows and Linux")
    if not 1 <= args.reconcile_seconds <= 86400:
        parser.error("choose a reconciliation interval between 1 and 86400 seconds")
    if bool(args.release_manifest) != bool(args.release_to):
        parser.error("use --release-to and --release-manifest together")

    log = None

    def emit(record):
        line = json.dumps(record)
        if log is None:
            print(line, flush=True)
        else:
            log.emit(logging.LogRecord("shieldbot.watch", logging.INFO, "", 0, line, (), None))

    try:
        with WatchedTree(args.directory) as tree:
            release = (ReleaseFolder(args.release_manifest, args.release_to, tree.root)
                       if args.release_to else None)
            if args.log_file:
                logfile = args.log_file.resolve()
                if logfile.is_relative_to(tree.root) or (release and logfile.is_relative_to(release.directory)):
                    raise ValueError("keep the event log outside intake and release directories")
                log = EventLog(logfile, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
            reviews = [] if args.no_filetype_model else [ContentReview()]
            models = {}
            for kind, path in (("pe", args.pe_model), ("elf", args.elf_model)):
                if path:
                    model = ExecutableReview(path, kind)
                    reviews.append(model)
                    models[kind] = model.digest
            scanners = [("amsi", AmsiScanner())] if os.name == "nt" and not args.no_amsi else []
            if args.yara_rules:
                scanners.append(("yara_x", YaraX(args.yara_rules)))
            denied = read_digests(args.denylist)
            gate = PreExecutionGate(denied, scanners)
            emit(dict(type="configuration", engines=["shieldbot_native", "local_sha256", *([] if args.no_filetype_model else ["magika"]), *(n for n, _ in scanners)],
                      executable_models=models, definition_version=gate.pack.version, deny_digests=len(denied) + len(gate.pack.hashes), release_enabled=bool(release)))
            monitor(Inspector(tree, gate, reviews, release, emit), args.reconcile_seconds, threading.Event())
    except KeyboardInterrupt:
        return
    except ImportError as error:
        parser.exit(2, f"install shieldbot[realtime] and any configured optional scanner: {error}\n")
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(2, f"watch stopped: {error}\n")
    finally:
        if log is not None:
            log.close()
