"""Generate executable digest pins from authenticated APT package archives."""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from .semantic_hasher import DIGEST

_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9][a-z0-9-]{0,31})?\Z")


def collect_files(archive: Path) -> set[str]:
    """Read executable members as bytes. Extract no files and run no package scripts."""
    digests = set()
    with subprocess.Popen(["/usr/bin/dpkg-deb", "--fsys-tarfile", archive],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            with tarfile.open(fileobj=process.stdout, mode="r|*") as members:
                for member in members:
                    if not member.isfile() or not member.mode & 0o111 or not 0 < member.size <= 32 * 1024 * 1024:
                        continue
                    with members.extractfile(member) as content:
                        digests.add(hashlib.file_digest(content, "sha256").hexdigest())
            if process.wait() != 0:
                raise ValueError("could not read package data archive")
        except BaseException:
            process.kill()
            raise
    return digests


def collect_packages(names: list[str], origins: frozenset[str]) -> set[str]:
    import apt

    if not origins or not names or len(names) > 32 or any(not _NAME.fullmatch(name) for name in names):
        raise ValueError("specify trusted origins and 1–32 package names")
    cache = apt.Cache()
    digests = set()
    for name in names:
        version = cache[name].installed
        if version is None or not version.downloadable:
            raise ValueError(f"installed version of {name} is unavailable in configured package indices")
        if not any(origin.trusted and origin.origin in origins for origin in version.origins):
            raise ValueError(f"installed version of {name} lacks an approved APT origin")
        expected = version.sha256
        if type(expected) is not str or not DIGEST.fullmatch(expected):
            raise ValueError(f"missing SHA-256 package digest for {name}")
        with TemporaryDirectory(prefix="shieldbot-apt-") as folder:
            archive = Path(version.fetch_binary(folder, allow_unauthenticated=False))
            with archive.open("rb") as content:
                actual = hashlib.file_digest(content, "sha256").hexdigest()
            if actual != expected:
                raise ValueError(f"package archive digest mismatch for {name}")
            digests.update(collect_files(archive))
    return digests


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", action="append", required=True, help="approved APT origin, e.g. Ubuntu")
    parser.add_argument("packages", nargs="+")
    args = parser.parse_args()
    try:
        for digest in sorted(collect_packages(args.packages, frozenset(args.origin))):
            print(digest)
    except (ImportError, OSError, ValueError, KeyError, tarfile.TarError) as error:
        parser.exit(2, f"distro trust: {error}\n")


if __name__ == "__main__":
    main()
