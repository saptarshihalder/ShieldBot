"""Fetch and activate ShieldBot's signed definition pack."""
import argparse
import json
import os
import tempfile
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


def activate(directory, raw):
    candidate = definitions.Definitions(raw)
    baseline = (definitions.DATA / "baseline.json").read_bytes()
    active = directory / "active.json"
    prior = active.read_bytes() if active.exists() else baseline
    for installed in (prior, baseline):
        version = definitions.Definitions(installed).version
        if candidate.version < version or (candidate.version == version and raw != installed):
            raise ValueError("refusing a rollback or conflicting definition version")
    if raw != prior:
        replace(directory / "previous.json", prior)
    replace(active, raw)
    return candidate.version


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
            target = updater.get_targetinfo("pack.json")
            if target is None or target.length > definitions.LIMIT:
                raise ValueError("missing or oversized definition pack")
            return activate(directory, Path(updater.download_target(target)).read_bytes())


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
    parser.add_argument("action", choices=("status", "update"))
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--from-directory", type=Path, help="verify and install an offline definition feed")
    source.add_argument("--feed", help="HTTPS mirror of the signed ShieldBot feed")
    args = parser.parse_args()
    directory = definitions.state_dir()
    try:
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
