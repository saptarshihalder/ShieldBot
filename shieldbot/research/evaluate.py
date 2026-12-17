"""Evaluate released security heads on pinned, labeled text and permission data."""
import argparse
import hashlib
import json
from importlib.metadata import version
import platform
import time
from pathlib import Path

import numpy as np

from .. import analyst, cortex, ensemble, phishing
from .evaluation_data import sample

SEED = 801
VARIANTS = ("rules", "classical", "qwen", "fused", "rules_and_fusion")
TIMINGS = ("rules_ms", "classical_ms", "qwen_ms", "all_ms", "cpu_ms")
SOURCES = {"message": "Scam Shield", "link": "PhiUSIIL", "app": "NATICUSdroid"}
EXTERNAL = {"message": "MOZ-Smishing"}


def rule_score(task, item):
    if task == "app":
        permissions = set(item)
        sms = bool({"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"} & permissions)
        return (35 if "android.permission.INTERNET" in permissions else 20) * sms + 10 * (
            "android.permission.REQUEST_INSTALL_PACKAGES" in permissions)
    links = [item] if task == "link" else ensemble._LINKS.findall(item)[:5]
    return max((phishing.check(link.rstrip(".,;:!?)"), use_model=False)["score"] for link in links), default=0)


def evaluate_one(task, item, model):
    head = cortex.head("host" if task == "link" else task)
    start = time.perf_counter()
    rules = rule_score(task, item)
    after_rules = time.perf_counter()
    fast = head.evaluate(item)["raw"] * head.scale
    after_fast = time.perf_counter()
    deep = model.assess(task, item)["margin"]
    fusion = ensemble.fusion()[task]
    fused = fusion["bias"] + fast * fusion["reflex"] + deep * fusion["analyst"]
    end = time.perf_counter()
    return {"rules": rules, "classical": fast, "qwen": deep, "fused": fused,
            "rules_and_fusion": max(rules / 100, 1 / (1 + np.exp(-np.clip(fused, -40, 40))))}, {
        "rules_ms": (after_rules-start)*1000, "classical_ms": (after_fast-after_rules)*1000,
        "qwen_ms": (end-after_fast)*1000, "all_ms": (end-start)*1000}


def curves(labels, scores):
    """One operating point per distinct score; never break ties by row or label."""
    order = np.argsort(scores)[::-1]
    ranked = scores[order]
    ends = np.flatnonzero(np.r_[ranked[1:] != ranked[:-1], True])
    tp = labels[order].cumsum()[ends]
    fp = ends + 1 - tp
    return np.r_[0., fp / fp[-1]], np.r_[0., tp / tp[-1]], np.r_[1., tp / (ends + 1)]


def stats(labels, scores, cut):
    fpr, recall, precision = curves(labels, scores)
    roc_area = np.diff(fpr) @ ((recall[:-1] + recall[1:]) / 2)
    ap = np.diff(recall) @ precision[1:]
    pr_area = np.diff(recall) @ ((precision[:-1] + precision[1:]) / 2)
    # Take the top of a vertical ROC segment when 1% is attainable exactly.
    right = np.searchsorted(fpr, .01, side="right")
    matched = np.interp(.01, fpr[right-1:right+1], recall[right-1:right+1])
    flagged = scores >= cut
    return [roc_area, ap, matched, flagged[labels == 1].mean(), flagged[labels == 0].mean(), pr_area]


def validate(rows):
    seen = set()
    if not rows:
        raise ValueError("No scores to evaluate")
    for row in rows:
        task, source, split = row["task"], row["source"], row["split"]
        expected = EXTERNAL if split == "external" else SOURCES
        if split not in ("test", "external", "calibration") or task not in expected or source != expected[task]:
            raise ValueError("Unexpected task, cohort or split")
        label = row["label"]
        if type(label) is not int or label not in (0, 1) or (split == "calibration" and label != 0):
            raise ValueError("Expected binary labels and benign-only calibration")
        key = task, row["id"]
        if not isinstance(row["id"], str) or not row["id"] or key in seen:
            raise ValueError(f"Missing or duplicate evaluation group in {task}")
        seen.add(key)
        for field, keys in (("scores", VARIANTS), ("timing", TIMINGS)):
            values = row[field]
            if set(values) != set(keys) or not all(isinstance(v, (float, int)) and np.isfinite(v)
                                                  and (field != "timing" or v >= 0) for v in values.values()):
                raise ValueError(f"Invalid {field} for {source}")


def plot(output, source, task, lines):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(9, 4), layout="constrained")
    for variant, (fpr, recall, precision) in lines.items():
        axes[0].plot(fpr, recall, label=variant)
        axes[1].step(recall, precision, where="pre", label=variant)
    for axis, x, y in zip(axes, ["False-positive rate", "Recall"], ["True-positive rate", "Precision"]):
        axis.set(xlabel=x, ylabel=y, xlim=(0, 1), ylim=(0, 1.02))
    axes[0].legend(fontsize=7)
    fig.suptitle(source + " · " + task)
    fig.savefig(output / (source.lower().replace(" ", "-") + ".png"), dpi=140)
    plt.close(fig)


def summarize(rows, output, repeats):
    validate(rows)
    summary = {}
    names = ["roc_auc", "average_precision", "tpr_at_exact_1pct_fpr", "calibrated_tpr", "calibrated_fpr"]
    cohorts = {(r["task"], r["source"], r["split"]) for r in rows if r["split"] != "calibration"}
    if not cohorts:
        raise ValueError("Missing test cohorts")
    for task, source, split in sorted(cohorts):
        cohort = [r for r in rows if r["source"] == source and r["split"] == split]
        calibration = [r for r in rows if r["task"] == task and r["split"] == "calibration"]
        labels = np.array([r["label"] for r in cohort])
        pos, neg = np.flatnonzero(labels), np.flatnonzero(labels == 0)
        if not len(pos) or not len(neg) or not calibration:
            raise ValueError(f"Missing evaluation class or calibration data for {source}")
        rng = np.random.default_rng(SEED)
        draws = [np.r_[rng.choice(pos, len(pos)), rng.choice(neg, len(neg))] for _ in range(repeats)]
        report = dict(positive=len(pos), negative=len(neg), calibration_negatives=len(calibration),
                      split=split, calibration_source=SOURCES[task], variants={})
        lines, matched = {}, {}
        for variant in VARIANTS:
            scores = np.array([r["scores"][variant] for r in cohort], dtype=float)
            benign = sorted((r["scores"][variant] for r in calibration), reverse=True)
            cut = float(np.nextafter(float(benign[len(benign) // 100]), np.inf))
            metrics = stats(labels, scores, cut)
            samples = np.array([stats(labels[i], scores[i], cut) for i in draws])
            intervals = np.percentile(samples, [2.5, 97.5], axis=0).T
            scorecard = {k: dict(value=float(v), ci95=i.tolist()) for k, v, i in zip(names, metrics, intervals)}
            report["variants"][variant] = dict(threshold=cut, pr_auc_trapezoid=metrics[-1],
                                               pr_auc_trapezoid_ci95=intervals[-1].tolist(), **scorecard)
            matched[variant] = np.r_[metrics[2], samples[:, 2]]
            if output is not None:
                lines[variant] = curves(labels, scores)
        delta = matched["fused"] - matched["classical"]
        report["paired_fused_minus_classical_at_1pct_fpr"] = dict(
            value=float(delta[0]), ci95=np.percentile(delta[1:], [2.5, 97.5]).tolist())
        if output is not None:
            plot(output, source, task, lines)
        report["latency_ms"] = {k: dict(zip(("p50", "p95"), np.percentile(
            [r["timing"][k] for r in cohort], [50, 95]))) for k in TIMINGS}
        summary[source] = report
    return summary


def replay(folder, task=None):
    rows, digests = [], {}
    for name in (task,) if task else SOURCES:
        data = (folder / name / "scores.jsonl").read_bytes()
        digests[name] = hashlib.sha256(data).hexdigest()
        batch = [json.loads(line) for line in data.splitlines()]
        expected = {"calibration", "test"} | ({"external"} if name in EXTERNAL else set())
        if any(r["task"] != name for r in batch) or {r["split"] for r in batch} != expected:
            raise ValueError(f"Missing or misfiled cohorts for {name}")
        rows.extend(batch)
    return rows, dict(mode="score_replay", scores_sha256=digests, numpy=version("numpy"))


def measure(args):
    import resource

    samples = [row for row in sample(args.data, args.per_class) if args.task in (None, row[0])]
    model = analyst.Analyst(args.model, threads=args.threads)
    rows = []
    warmed = set()
    for index, (task, source, split, label, identity, item) in enumerate(samples):
        if task not in warmed:
            evaluate_one(task, item, model)
            warmed.add(task)
        cpu = time.process_time()
        scores, timing = evaluate_one(task, item, model)
        timing["cpu_ms"] = (time.process_time() - cpu) * 1000
        rows.append(dict(task=task, source=source, split=split, label=label, id=identity, scores=scores, timing=timing))
        if index % 50 == 0:
            print(f"{index+1}/{len(samples)}", flush=True)
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    (args.output / "scores.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    cpu_model = next((line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                      if line.startswith("model name")), platform.machine())
    return rows, dict(mode="inference", platform=platform.platform(), machine=platform.machine(),
                      cpu=cpu_model, threads=args.threads, warmup_per_task=1,
                      versions={name: version(name) for name in ("numpy", "onnxruntime", "tokenizers")},
                      peak_rss_kib_linux=rss, per_class=args.per_class)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path)
    parser.add_argument("--data", type=Path)
    parser.add_argument("--replay", type=Path, help="Recompute from <dir>/<task>/scores.jsonl without inference")
    parser.add_argument("--no-plots", action="store_true", help="Compute metrics without Matplotlib")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--per-class", default=100, type=int)
    parser.add_argument("--task", choices=tuple(SOURCES))
    parser.add_argument("--threads", default=2, type=int)
    parser.add_argument("--bootstrap", default=500, type=int)
    args = parser.parse_args()
    if min(args.per_class, args.threads, args.bootstrap) < 1:
        parser.error("sample, thread and bootstrap counts must be positive")
    if args.replay:
        if args.model or args.data:
            parser.error("--replay cannot be used with --data or --model")
        if args.output.resolve().is_relative_to(args.replay.resolve()):
            parser.error("write replay output outside the evidence directory")
    elif not (args.model and args.data):
        parser.error("provide both --model and --data, or specify --replay")
    args.output.mkdir(parents=True, exist_ok=True)
    rows, result = replay(args.replay, args.task) if args.replay else measure(args)
    result.update(bootstrap_replicates=args.bootstrap, bootstrap_seed=SEED,
                  cohorts=summarize(rows, None if args.no_plots else args.output, args.bootstrap))
    (args.output / "metrics.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    for source, report in result["cohorts"].items():
        change = report["paired_fused_minus_classical_at_1pct_fpr"]
        low, high = change["ci95"]
        print(f"{source}: recall change at 1% FPR (fusion minus classical) "
              f"{change['value'] * 100:+.1f} pp [95% CI {100 * low:+.1f}, {100 * high:+.1f}]")


if __name__ == "__main__":
    main()
