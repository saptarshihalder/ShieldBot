"""Download verified ShieldBot update artifacts for manual review."""
from __future__ import annotations

import argparse
from pathlib import Path
from urllib.parse import urlsplit


def _https(url: str) -> str:
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment):
        raise ValueError("use an operator-approved HTTPS repository base URL")
    return url.rstrip("/") + "/"


def fetch_review_target(cache: Path, target_directory: Path, metadata_url: str,
                        targets_url: str, target_path: str) -> Path:
    from tuf.ngclient import Updater
    from .reality_sandbox import safe_path

    target_path = safe_path(target_path)
    if not (cache / "root.json").is_file() and not (cache / "root_history").is_dir():
        raise ValueError("bootstrap the metadata cache with the operator's trusted TUF root")
    target_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    updater = Updater(metadata_dir=str(cache), metadata_base_url=_https(metadata_url),
                      target_dir=str(target_directory), target_base_url=_https(targets_url))
    updater.refresh()
    target = updater.get_targetinfo(target_path)
    if target is None:
        raise LookupError("target is absent from verified metadata")
    if target.length > 128 * 1024 * 1024:
        raise ValueError("target exceeds the review download limit")
    return Path(updater.find_cached_target(target) or updater.download_target(target))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--metadata-url", required=True)
    parser.add_argument("--targets-url", required=True)
    parser.add_argument("target")
    args = parser.parse_args()
    try:
        print(fetch_review_target(args.cache, args.destination, args.metadata_url,
                                  args.targets_url, args.target))
    except ImportError:
        parser.error("install the optional tuf package to fetch updates")


if __name__ == "__main__":
    main()
