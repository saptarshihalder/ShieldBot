"""Submit one explicitly consented SHA-256 prefix to a ShieldBot Worker."""
from __future__ import annotations

import argparse
import json
import os
from urllib import parse, request

from .research.signature_candidates import NoRedirect
from .semantic_hasher import DIGEST


def submit(endpoint: str, digest: str, token: str) -> dict:
    url = parse.urlsplit(endpoint)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.path != "/v1/report" or url.query or url.fragment):
        raise ValueError("supply an operator-approved HTTPS /v1/report endpoint")
    if not DIGEST.fullmatch(digest) or not 32 <= len(token) <= 256:
        raise ValueError("a lowercase SHA-256 and a configured bearer token are required")
    query = request.Request(endpoint, data=json.dumps({"prefix": digest[:12]}).encode("ascii"),
                            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect)
    with opener.open(query, timeout=10) as result:
        response = json.loads(result.read(1025))
    if response != {"recorded": True}:
        raise ValueError("Worker did not confirm the report")
    return response


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("endpoint")
    parser.add_argument("sha256")
    parser.add_argument("--consent", action="store_true",
                        help="send 12 hex digits of the digest to this deployment")
    args = parser.parse_args()
    if not args.consent:
        parser.error("a report requires explicit --consent")
    try:
        print(json.dumps(submit(args.endpoint, args.sha256, os.environ.get("SHIELDBOT_REPORT_TOKEN", ""))))
    except (OSError, ValueError, RecursionError) as error:
        parser.exit(2, f"prevalence report failed: {error}\n")


if __name__ == "__main__":
    main()
