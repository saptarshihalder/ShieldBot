"""Measure anomaly gates on authorized labeled syscall traces."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from .daemon import build_sample_traces, fixture_model
from .jepa_world_model import SyscallJEPAWorldModel
from .quantized import QuantizedWorldModel
from .semantic_hasher import MAX_EVENTS, Tag, SyscallEvent, build_evidence


def load_traces(path: Path) -> dict[str, tuple[str, bool, list[SyscallEvent]]]:
    result = {}
    with path.open(encoding="utf-8") as source:
        for line in source:
            row = json.loads(line)
            name, group = row["name"], row["group"]
            label, events = row["malicious"], row["events"]
            if (type(name) is not str or name in result or type(group) is not str
                    or not group or type(label) is not bool or type(events) is not list
                    or not 2 <= len(events) <= MAX_EVENTS):
                raise ValueError("invalid unique trace name, group, label or event count")
            result[name] = (group, label, [SyscallEvent(**event) for event in events])
    if not result:
        raise ValueError("a trace split is empty")
    return result


def train(train_set: dict, calibration_set: dict, evaluation_set: dict, *,
          int8: bool = False) -> SyscallJEPAWorldModel:
    groups = [{row[0] for row in split.values()} for split in
              (train_set, calibration_set, evaluation_set)]
    if any(groups[i] & groups[j] for i, j in ((0, 1), (0, 2), (1, 2))):
        raise ValueError("training, calibration and evaluation groups must be disjoint")
    splits = []
    for split in (train_set, calibration_set):
        if any(label for _, label, _ in split.values()):
            raise ValueError("training and calibration require normal traces")
        sequences = []
        for _, _, events in split.values():
            processes = {}
            for event in events:
                processes.setdefault((event.pid, event.ppid), []).append(event.action)
            sequences.extend(sequence for sequence in processes.values() if len(sequence) > 1)
        splits.append(sequences)
    model = QuantizedWorldModel() if int8 else SyscallJEPAWorldModel()
    model.fit(splits[0])
    model.calibrate(splits[1])
    return model


def measure(model: SyscallJEPAWorldModel, evaluation: dict) -> dict:
    results = []
    for _, label, events in evaluation.values():
        metric = model.evaluate_trace(events)
        evidence = build_evidence(events)
        metric["semantic_intervention"] = bool(set(evidence.tags) - {Tag.INCOMPLETE_TELEMETRY})
        results.append((label, metric))
    output = {"trace_count": len(results), "scoring_time_ms": {
        str(q): float(np.percentile([result["inference_time_ms"] for _, result in results], q))
        for q in (50, 95, 99)
    }}
    for name, key in (("predictive_embedding", "is_anomalous"),
                      ("transition_baseline", "transition_baseline_alert"),
                      ("semantic_policy", "semantic_intervention")):
        benign = [result[key] for label, result in results if not label and result[key] is not None]
        malicious = [result[key] for label, result in results if label and result[key] is not None]
        output[name] = {
            "benign_alerted": sum(benign), "benign_scored": len(benign),
            "malicious_alerted": sum(malicious), "malicious_scored": len(malicious),
            "unscored": len(results) - len(benign) - len(malicious),
            "false_positive_rate": sum(benign) / len(benign) if benign else None,
            "true_positive_rate": sum(malicious) / len(malicious) if malicious else None,
        }
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("train", "calibration", "evaluation"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--int8", action="store_true", help="calibrate and score the integer projection")
    args = parser.parse_args()
    if args.train and args.calibration and args.evaluation:
        train_set, calibration, evaluation = map(load_traces, (args.train, args.calibration, args.evaluation))
        model, source = train(train_set, calibration, evaluation, int8=args.int8), "user_supplied_traces"
    elif args.train or args.calibration or args.evaluation:
        parser.error("provide all three split files")
    else:
        evaluation = {name: (name, name in ("document_changes", "browser_credential_access"), events)
                      for name, events in build_sample_traces().items()}
        model, source = fixture_model(QuantizedWorldModel() if args.int8 else None), "synthetic_smoke_test"
    print(json.dumps({"source": source, "certification": None, "int8_projection": args.int8,
                      **measure(model, evaluation)}, indent=2))


if __name__ == "__main__":
    main()
