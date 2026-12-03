import json
import os
import sqlite3
import stat
import time
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from . import definitions
from .intake import is_link
from .scan import FileScan, ScanCancelled, Totals
from .volumes import local_volumes, priority_paths


def journal_path():
    return definitions.state_dir().parent / "device" / "scan.sqlite"


def resumable():
    path = journal_path()
    if not path.is_file():
        return False
    try:
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.1)
        try:
            return db.execute("select active from job").fetchone() == (1,)
        finally:
            db.close()
    except sqlite3.Error:
        return False


@contextmanager
def session(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise ValueError("Another device scan is running") from error
        db = sqlite3.connect(path)
        try:
            db.executescript("""
                create table if not exists job(active integer, policy text);
                create table if not exists files(id text primary key, stamp text, counts text, records text, seen integer);
                create table if not exists dirs(path blob primary key, root blob, done integer);
                create table if not exists gaps(location blob, reason text, sample blob, count integer,
                                                primary key(location,reason));
            """)
            yield db
        finally:
            db.close()


@contextmanager
def pinned(path, root, directory):
    if os.name == "nt":
        from .windows import directory_guard, open_snapshot
        with (directory_guard(path) if directory else open_snapshot(path)) as opened:
            yield opened
        return
    fd = os.open(root, os.O_PATH | os.O_NOFOLLOW)
    try:
        for part in path.relative_to(root).parts:
            child = os.open(part, os.O_PATH | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        mode = os.fstat(fd).st_mode
        if directory and stat.S_ISDIR(mode):
            reader = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_DIRECTORY)
            try:
                yield reader
            finally:
                os.close(reader)
        elif not directory and stat.S_ISREG(mode):
            with open(f"/proc/self/fd/{fd}", "rb") as source:
                yield source
        else:
            raise ValueError("file type changed during scan")
    finally:
        os.close(fd)


def run_device(gate, emit, *, roots=None, resume=False, cancelled=lambda: False,
               database=None, priority=None, policy="native"):
    database = database or journal_path()
    roots = list(local_volumes() if roots is None else roots)
    if not roots:
        raise ValueError("No mounted local volumes found")
    totals = Totals()
    policy = f"{gate.pack.version}/{policy}"
    with session(database) as db:
        if resume and db.execute("select active,policy from job").fetchone() != (1, policy):
            raise ValueError("Start a fresh scan with the current definitions and settings")
        if not resume:
            db.execute("delete from files")
        db.execute("update files set seen=0")
        db.execute("delete from dirs")
        db.execute("delete from gaps")
        db.execute("delete from job")
        db.execute("insert into job values(1,?)", (policy,))
        db.commit()
        last_update = last_commit = time.monotonic()
        seen_dirs = set()
        references = {}
        root_devs = {}
        active_root = ""

        def progress(path, size=0, force=False):
            nonlocal last_update, last_commit
            now = time.monotonic()
            if force or now - last_update >= .3:
                emit(dict(type="progress", path=str(path), volume=str(active_root), **{**asdict(totals),
                          "bytes_read": totals.bytes_read + size}))
                last_update = now
            if now - last_commit >= 1:
                db.commit()
                last_commit = now

        def gap(path, reason):
            totals.incomplete += 1
            db.execute("""insert into gaps values(?,?,?,1) on conflict(location,reason)
                          do update set count=count+1""",
                       (os.fsencode(path.parent), reason, os.fsencode(path)))

        def examine(path, root):
            nonlocal active_root
            active_root = root
            if cancelled():
                raise ScanCancelled
            progress(path)
            try:
                if path.is_relative_to(database.parent):
                    return
                info = path.lstat()
                if is_link(info) or info.st_dev != root_devs[root]:
                    totals.excluded += 1
                    return
                ident = f"{info.st_dev}:{info.st_ino}" if info.st_ino else os.path.normcase(str(path))
                if stat.S_ISDIR(info.st_mode):
                    if ident not in seen_dirs:
                        seen_dirs.add(ident)
                        db.execute("insert or ignore into dirs values(?,?,0)", (os.fsencode(path), os.fsencode(root)))
                    return
                if not stat.S_ISREG(info.st_mode):
                    totals.excluded += 1
                    return
                stamp = f"{info.st_size}/{info.st_mtime_ns}/{info.st_ctime_ns}"
                cached = db.execute("select stamp,counts,records,seen from files where id=?", (ident,)).fetchone()
                if cached and cached[3]:
                    return
                if cached and cached[0] == stamp and not json.loads(cached[1])["incomplete"]:
                    counts, records = json.loads(cached[1]), json.loads(cached[2])
                    db.execute("update files set seen=1 where id=?", (ident,))
                else:
                    records = []
                    scanner = FileScan(gate, records.append, cancelled=cancelled, progress=progress)
                    with pinned(path, root, False) as source:
                        opened = os.fstat(source.fileno())
                        if not os.path.samestat(info, opened):
                            raise ValueError("file identity changed during scan")
                        scanner.scan_open(source, str(path))
                    counts = asdict(scanner.totals)
                    db.execute("insert or replace into files values(?,?,?,?,1)",
                               (ident, stamp, json.dumps(counts), json.dumps(records)))
                for key, value in counts.items():
                    if key != "incomplete":
                        setattr(totals, key, getattr(totals, key) + value)
                for record in records:
                    details = {**record, "path": str(path)}
                    if path in references:
                        details["references"] = sorted(references[path])
                    if record["type"] == "incomplete":
                        reason = record["reason"]
                        if record["members"]:
                            reason += " · " + " → ".join(record["members"])
                        gap(path, reason)
                    else:
                        emit(details)
            except (ValueError, OSError) as error:
                gap(path, getattr(error, "strerror", None) or str(error))

        try:
            roots.sort(key=lambda p: len(p.parts), reverse=True)
            for root in roots:
                try:
                    root_devs[root] = root.stat().st_dev
                except OSError as error:
                    gap(root, error.strerror)
            targets = []
            for path, label in priority_paths() if priority is None else priority:
                root = next((r for r in root_devs if path.is_relative_to(r)), None)
                if root and path.exists():
                    references.setdefault(path, set()).add(label)
                    targets.append((path, root))
            for path, root in dict.fromkeys(targets):
                examine(path, root)
            for root in root_devs:
                examine(root, root)
            db.execute("create index if not exists pending on dirs(done)")
            while row := db.execute("select path,root from dirs where done=0 limit 1").fetchone():
                folder, root = (Path(os.fsdecode(x)) for x in row)
                try:
                    with pinned(folder, root, True) as opened, os.scandir(opened) as entries:
                        for entry in entries:
                            examine(folder / entry.name, root)
                except (ValueError, OSError) as error:
                    gap(folder, getattr(error, "strerror", None) or str(error))
                if cancelled():
                    raise ScanCancelled
                db.execute("update dirs set done=1 where path=?", (row[0],))
            db.execute("delete from files where seen=0")
            db.execute("update job set active=0")
        except ScanCancelled:
            emit(dict(type="cancelled", path="Device"))
        finally:
            db.commit()
        for location, reason, sample, count in db.execute("select * from gaps order by count desc"):
            emit(dict(type="incomplete", path=os.fsdecode(sample), location=os.fsdecode(location),
                      reason=reason, count=count))
        emit(dict(type="summary", path="Device", **asdict(totals), interrupted=cancelled()))
    return totals
