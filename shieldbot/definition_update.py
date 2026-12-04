"""Fetch and activate ShieldBot's signed definition pack."""
import argparse
import json
import os
import tempfile
import time
from pathlib import Path

from . import definitions
from .updates import _https

FEED = "https://raw.githubusercontent.com/saptarshihalder/ShieldBot/main/definition-feed/"


def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        staged = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            f.close()
            os.replace(staged, path)
            if os.name == "posix":
                fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        finally:
            staged.unlink(missing_ok=True)


def held(directory):
    try:
        return set(json.loads((directory / "held.json").read_text()))
    except (FileNotFoundError, ValueError):
        return set()


def activate(directory, raw):
    candidate = definitions.Definitions(raw)
    if candidate.version in held(directory):
        raise ValueError(f"definition version {candidate.version} was rolled back on this device")
    baseline = (definitions.DATA / "baseline.json").read_bytes()
    active = directory / "active.json"
    prior = active.read_bytes() if active.exists() else baseline
    for installed in (prior, baseline):
        version = definitions.Definitions(installed).version
        if candidate.version < version or (candidate.version == version and raw != installed):
            raise ValueError("refusing a rollback or conflicting definition version")
    if raw != prior:
        replace(directory / "previous.json", prior)
        record_latency(directory, definitions.Definitions(prior), candidate)
    replace(active, raw)
    return candidate.version


def record_latency(directory, before, after):
    now = time.time()
    fresh = [(rule, published) for rule, published in after.published.items()
             if rule not in before.published and rule not in after.revoked]
    if not fresh:
        return
    with open(directory / "latency.jsonl", "a", encoding="utf-8") as stream:
        for rule, published in fresh:
            stream.write(json.dumps(dict(rule=rule, version=after.version, published=published,
                                         installed=now, seconds=max(0, round(now - published, 1)))) + "\n")


def latency(directory):
    try:
        with open(directory / "latency.jsonl", encoding="utf-8") as stream:
            values = sorted(json.loads(line)["seconds"] for line in stream if line.strip())
    except (FileNotFoundError, ValueError, KeyError):
        values = []
    if not values:
        return dict(rules=0)
    return dict(rules=len(values), median_seconds=values[len(values) // 2],
                p90_seconds=values[min(len(values) - 1, int(len(values) * 0.9))], worst_seconds=values[-1])


def rollback(directory):
    active = directory / "active.json"
    previous = directory / "previous.json"
    if not active.exists() or not previous.exists():
        raise ValueError("there is no earlier definition version to roll back to")
    faulty = definitions.Definitions(active.read_bytes())
    restored = definitions.Definitions(previous.read_bytes())
    blocked = held(directory) | {faulty.version}
    replace(directory / f"rolled-back-{faulty.version}.json", active.read_bytes())
    replace(directory / "held.json", json.dumps(sorted(blocked)).encode())
    replace(active, previous.read_bytes())
    previous.unlink()
    return faulty.version, restored.version


def update(directory, feed=FEED, *, fetcher=None, root=None):
    from filelock import FileLock
    from tuf.ngclient import Updater

    class Client(Updater):
        def _update_root_symlink(self):
            version = self._trusted_set.root.version
            history = cache / "root_history" / f"{version}.root.json"
            replace(cache / "root.json", history.read_bytes())

    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with FileLock(str(directory / "update.lock"), timeout=10):
        feed = _https(feed)
        cache = directory / "metadata"
        cache.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=directory) as temp:
            updater = Client(str(cache), feed + "metadata/", temp, feed + "targets/",
                             bootstrap=None if (cache / "root.json").exists() else
                             (root or definitions.DATA / "root.json").read_bytes(), fetcher=fetcher)
            updater.refresh()
            installed = (directory / "active.json")
            base_raw = installed.read_bytes() if installed.exists() else (definitions.DATA / "baseline.json").read_bytes()
            base_version = definitions.Definitions(base_raw).version
            delta = updater.get_targetinfo(f"delta-{base_version}.json")
            if delta is not None and delta.length <= definitions.LIMIT:
                try:
                    raw, _ = definitions.apply_delta(base_raw, Path(updater.download_target(delta)).read_bytes())
                    return activate(directory, raw)
                except (ValueError, KeyError, TypeError):
                    pass
            target = updater.get_targetinfo("pack.json")
            if target is None or target.length > definitions.LIMIT:
                raise ValueError("missing or oversized definition pack")
            raw = Path(updater.download_target(target)).read_bytes()
            if definitions.Definitions(raw).version == base_version and json.loads(raw) == json.loads(base_raw):
                return base_version
            return activate(directory, raw)


def offline_repository(directory):
    from tuf.api.exceptions import DownloadHTTPError
    from tuf.ngclient.fetcher import FetcherInterface
    from urllib.parse import urlsplit

    location = directory.resolve(strict=True)

    class Local(FetcherInterface):
        def _fetch(self, url):
            target = (location / urlsplit(url).path.lstrip("/")).resolve()
            if not target.is_relative_to(location) or not target.is_file():
                raise DownloadHTTPError("missing local metadata or target", 404)
            with target.open("rb") as source:
                while chunk := source.read(65536):
                    yield chunk

    return Local()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "update", "rollback", "latency"))
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--from-directory", type=Path, help="verify and install an offline definition feed")
    source.add_argument("--feed", help="HTTPS mirror of the signed ShieldBot feed")
    args = parser.parse_args()
    directory = definitions.state_dir()
    try:
        if args.action == "rollback":
            faulty, restored = rollback(directory)
            print(json.dumps(dict(rolled_back=faulty, definition_version=restored)))
            return
        if args.action == "latency":
            print(json.dumps(latency(directory)))
            return
        if args.action == "update":
            if args.from_directory:
                update(directory, "https://offline.invalid/", fetcher=offline_repository(args.from_directory))
            else:
                update(directory, args.feed or FEED)
        pack = definitions.current(directory)
        print(json.dumps(dict(definition_version=pack.version, exact_hashes=len(pack.hashes),
                              content_rules=sum(len(rules) for _, rules in pack.groups.values()))))
    except ImportError as error:
        parser.exit(2, f"install shieldbot[updates] for signed downloads: {error}\n")
    except Exception as error:
        parser.exit(2, f"definitions: {error}\n")
