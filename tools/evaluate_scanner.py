"""Score native file scans against an independently labeled JSON Lines manifest."""
import argparse
import hashlib
import json
import math
import time
from collections import Counter
from datetime import date
from pathlib import Path

from shieldbot.preexec import PreExecutionGate
from shieldbot.realtime import WatchedTree
from shieldbot.scan import ArchiveBudget, FileScan


def evaluate(root, manifest):
    gate = PreExecutionGate()
    groups = {}
    totals = Counter()
    timings = []
    seen = set()
    with WatchedTree(root) as tree, manifest.open(encoding="utf-8") as rows:
        for line in rows:
            item = json.loads(line)
            label, family, stamp = (item[k] for k in ("label", "family", "date"))
            if label not in {"benign", "malicious"} or not isinstance(family, str) or not family:
                raise ValueError("each row needs a label and a family or source package")
            month = date.fromisoformat(stamp).strftime("%Y-%m")
            path = tree.root / item["path"]
            path.relative_to(tree.root)
            expected = item["sha256"]
            if expected in seen:
                raise ValueError("duplicate corpus digest")
            seen.add(expected)
            started = time.perf_counter_ns()
            data = tree.snapshot(path)
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError("corpus file differs from the labeled digest")
            scanner = FileScan(gate, lambda _: None)
            scanner.inspect(data, str(path), (), ArchiveBudget())
            timings.append((time.perf_counter_ns() - started) / 1e6)
            group = groups.setdefault((family, month), Counter())
            result = ("tp" if label == "malicious" else "fp") if scanner.totals.matches else (
                "incomplete" if scanner.totals.incomplete else "fn" if label == "malicious" else "tn")
            for counter in (group, totals):
                counter[result] += 1
                if scanner.totals.incomplete:
                    counter["with_gaps"] += 1
    if not timings:
        raise ValueError("empty manifest")
    timings.sort()
    return dict(definition_version=gate.pack.version, samples=len(timings), counts=dict(totals),
                latency_ms={str(q): round(timings[math.ceil(q / 100 * len(timings)) - 1], 3) for q in (50, 95, 99)},
                cohorts=[dict(family=f, month=m, counts=dict(v)) for (f, m), v in sorted(groups.items())])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.root, args.manifest), indent=2))
