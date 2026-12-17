"""Evaluate released security heads on pinned, labeled text and permission data."""
import argparse
import json
from importlib.metadata import version
import platform
import resource
import time
from pathlib import Path

import numpy as np
from sklearn.metrics import auc, average_precision_score, precision_recall_curve, roc_auc_score, roc_curve

from .. import analyst, cortex, ensemble, phishing
from .evaluation_data import sample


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


def stats(labels, scores, cut):
    fpr, tpr, _ = roc_curve(labels, scores, drop_intermediate=False)
    flagged = scores >= cut
    return [roc_auc_score(labels, scores), average_precision_score(labels, scores),
            float(np.interp(.01, fpr, tpr)), flagged[labels == 1].mean(), flagged[labels == 0].mean()]


def summarize(rows, output, repeats):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    summary = {}
    for task, source, split in sorted({(r['task'], r['source'], r['split']) for r in rows if r['split'] != 'calibration'}):
        cohort = [r for r in rows if (r['task'], r['source'], r['split']) == (task, source, split)]
        calibration = [r for r in rows if r['task'] == task and r['split'] == 'calibration' and not r['label']]
        labels = np.array([r['label'] for r in cohort])
        pos, neg = np.flatnonzero(labels), np.flatnonzero(labels == 0)
        if not len(pos) or not len(neg) or not calibration:
            raise ValueError(f"Missing evaluation class or calibration data for {source}")
        rng = np.random.default_rng(801)
        draws = [np.r_[rng.choice(pos, len(pos)), rng.choice(neg, len(neg))] for _ in range(repeats)]
        report = dict(positive=len(pos), negative=len(neg), calibration_negatives=len(calibration), variants={})
        fig, axes = plt.subplots(1, 2, figsize=(9, 4), layout="constrained")
        for variant in cohort[0]['scores']:
            scores = np.array([r['scores'][variant] for r in cohort])
            benign = sorted((r['scores'][variant] for r in calibration), reverse=True)
            cut = float(np.nextafter(benign[int(len(benign)*.01)], np.inf))
            metrics = stats(labels, scores, cut)
            intervals = np.percentile([stats(labels[i], scores[i], cut) for i in draws], [2.5, 97.5], axis=0)
            names = ["roc_auc", "average_precision", "tpr_at_exact_1pct_fpr", "calibrated_tpr", "calibrated_fpr"]
            scorecard = {k: dict(value=float(v), ci95=list(i)) for k,v,i in zip(names, metrics, intervals.T)}
            fpr, tpr, _ = roc_curve(labels, scores)
            precision, recall, _ = precision_recall_curve(labels, scores)
            report['variants'][variant] = dict(threshold=cut, pr_auc_trapezoid=auc(recall, precision), **scorecard)
            axes[0].plot(fpr, tpr, label=variant)
            axes[1].step(recall[::-1], precision[::-1], where="pre", label=variant)
        for axis, x, y in zip(axes, ["False-positive rate", "Recall"], ["True-positive rate", "Precision"]):
            axis.set(xlabel=x, ylabel=y, xlim=(0,1), ylim=(0,1.02))
        axes[0].legend(fontsize=7)
        fig.suptitle(source + " · " + task)
        fig.savefig(output / (source.lower().replace(" ", "-") + ".png"), dpi=140)
        plt.close(fig)
        report["latency_ms"] = {k: dict(zip(("p50","p95"), np.percentile([r["timing"][k] for r in cohort], [50,95])))
                                for k in cohort[0]["timing"]}
        summary[source] = report
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--per-class", default=100, type=int)
    parser.add_argument("--task", choices=("message", "link", "app"))
    parser.add_argument("--threads", default=2, type=int)
    parser.add_argument("--bootstrap", default=500, type=int)
    args = parser.parse_args()
    if min(args.per_class, args.threads, args.bootstrap) < 1:
        parser.error("sample, thread and bootstrap counts must be positive")
    args.output.mkdir(parents=True, exist_ok=True)
    samples = [row for row in sample(args.data, args.per_class) if args.task in (None, row[0])]
    model = analyst.Analyst(args.model, threads=args.threads)
    rows = []
    for index, (task, source, split, label, identity, item) in enumerate(samples):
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
    result = dict(platform=platform.platform(), machine=platform.machine(), cpu=cpu_model, threads=args.threads,
                  versions={name: version(name) for name in ("numpy", "scikit-learn", "onnxruntime", "tokenizers")},
                  peak_rss_kib_linux=rss, bootstrap_replicates=args.bootstrap, per_class=args.per_class,
                  cohorts=summarize(rows, args.output, args.bootstrap))
    (args.output / "metrics.json").write_text(json.dumps(result, indent=2) + "\n")

if __name__ == "__main__":
    main()
