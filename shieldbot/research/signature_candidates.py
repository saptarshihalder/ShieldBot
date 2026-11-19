"""Prepare reviewed signature candidates from validated metadata and clean hashes."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from urllib import parse, request

from ..semantic_hasher import DIGEST

_ENDPOINT = "https://mb-api.abuse.ch/api/v1/"
_LIMIT = 2 * 1024 * 1024


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_recent(key: str) -> dict:
    if not key:
        raise ValueError("MalwareBazaar metadata access requires an Auth-Key")
    body = parse.urlencode({"query": "get_recent", "selector": "100"}).encode("ascii")
    query = request.Request(_ENDPOINT, data=body, headers={"Auth-Key": key, "Accept": "application/json"})
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect)
    with opener.open(query, timeout=20) as response:
        raw = response.read(_LIMIT + 1)
    if len(raw) > _LIMIT:
        raise ValueError("metadata response exceeded the limit")
    return json.loads(raw)


def build_candidates(document: dict, clean: frozenset[str]) -> tuple[str, dict]:
    if not clean or any(not DIGEST.fullmatch(digest) for digest in clean):
        raise ValueError("provide a nonempty clean SHA-256 corpus")
    if (type(document) is not dict or document.get("query_status") != "ok"
            or type(document.get("data")) is not list or len(document["data"]) > 200):
        raise ValueError("metadata source returned an unexpected shape or status")
    accepted, collisions = set(), set()
    for entry in document["data"]:
        if type(entry) is not dict:
            continue
        digest = entry.get("sha256_hash")
        if type(digest) is not str or not DIGEST.fullmatch(digest):
            continue
        (collisions if digest in clean else accepted).add(digest)
    if not accepted:
        raise ValueError("no valid non-colliding candidates")
    lines = ['import "hash"', ""]
    for digest in sorted(accepted):
        lines += [f"rule candidate_{digest} {{",
                  f'    condition: hash.sha256(0, filesize) == "{digest}"', "}", ""]
    return "\n".join(lines), {
        "status": "UNSIGNED_CANDIDATES", "rule_type": "exact_sha256",
        "clean_hash_count": len(clean), "clean_collisions_dropped": len(collisions),
        "candidate_count": len(accepted), "hashes": sorted(accepted),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, help="bounded local fixture instead of network metadata")
    parser.add_argument("--clean", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    try:
        clean = frozenset(args.clean.read_text(encoding="ascii").split())
        if args.metadata:
            with args.metadata.open("rb") as stream:
                raw = stream.read(_LIMIT + 1)
            if len(raw) > _LIMIT:
                raise ValueError("metadata exceeds the limit")
            metadata = json.loads(raw)
        else:
            metadata = fetch_recent(os.environ.get("ABUSE_CH_AUTH_KEY", ""))
        rules, manifest = build_candidates(metadata, clean)
        args.output.mkdir(mode=0o700)
        (args.output / "candidates.yar").write_text(rules, encoding="ascii")
        (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="ascii")
    except (OSError, ValueError, RecursionError) as error:
        parser.exit(2, f"candidate generation: {error}\n")


if __name__ == "__main__":
    main()
