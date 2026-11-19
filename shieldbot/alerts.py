"""Export allowlisted local alert fields for review and shadow-mode measurement."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from .service import _EXPLANATIONS


def records(lines):
    for line in lines:
        if len(line) > 8192:
            continue
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if type(entry) is not dict or entry.get("schema") != "shieldbot-service-v1":
            continue
        event, mode, decision, timestamp = (entry.get(key) for key in ("event", "mode", "decision", "timestamp"))
        if (type(event) is not str or event not in _EXPLANATIONS or mode not in ("shadow", "enforce")
                or decision not in ("ALERT", "ALLOWED", "BLOCKED", "WOULD_BLOCK")
                or type(timestamp) not in (float, int) or not 0 <= timestamp <= 4_102_444_800):
            continue
        yield {"schema": "shieldbot-service-v1", "timestamp": timestamp, "mode": mode,
               "event": event, "decision": decision, "summary": _EXPLANATIONS[event]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--counts", action="store_true")
    args = parser.parse_args()
    if args.counts:
        counts = Counter((entry["mode"], entry["event"], entry["decision"]) for entry in records(sys.stdin))
        print(json.dumps([dict(mode=mode, event=event, decision=decision, count=count)
                          for (mode, event, decision), count in sorted(counts.items())], indent=2))
    else:
        output = []
        for entry in records(sys.stdin):
            output.append(entry)
            if len(output) == 1000:
                break
        print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
