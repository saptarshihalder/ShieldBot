from __future__ import annotations

import argparse
import base64
import json
import random
import time
from pathlib import Path

import numpy as np

from .. import analyst as runtime
from .. import cortex
from .cortex_train import app_rows, host_rows, measure, message_rows, split_of


def sample(rows, limit, seed=11):
    if limit and len(rows) > limit:
        rows = random.Random(seed).sample(rows, limit)
    return sorted(rows, key=lambda row: str(row[2]))


def extract(model, kind, rows, output):
    done = {}
    if output.exists():
        stored = np.load(output, allow_pickle=False)
        done = {key: (vector, label) for key, vector, label in zip(stored["keys"], stored["vectors"], stored["labels"])}
    started, fresh = time.time(), 0
    keys, vectors, labels = list(done), [done[k][0] for k in done], [done[k][1] for k in done]
    for item, label, group in rows:
        key = json.dumps([item if kind != "app" else sorted(item), group])
        if key in done:
            continue
        keys.append(key)
        vectors.append(model.features(kind, item).astype(np.float16))
        labels.append(label)
        fresh += 1
        if fresh % 200 == 0:
            np.savez(output, keys=np.asarray(keys), vectors=np.asarray(vectors), labels=np.asarray(labels))
            rate = (time.time() - started) / fresh
            print(kind, len(keys), "of", len(rows), round(rate, 3), "s each", flush=True)
    np.savez(output, keys=np.asarray(keys), vectors=np.asarray(vectors), labels=np.asarray(labels))


def fit_head(path, kind, warn_fpr=0.01, block_fpr=0.001):
    from sklearn.linear_model import LogisticRegression

    stored = np.load(path, allow_pickle=False)
    groups = [json.loads(key)[1] for key in stored["keys"]]
    vectors = stored["vectors"].astype(np.float32)
    labels = stored["labels"].astype(int)
    parts = np.asarray([split_of(str(group)) for group in groups])
    train, calibration, test = (parts == "train"), (parts == "calibration"), (parts == "test")
    mean = vectors[train].mean(axis=0)
    scale = vectors[train].std(axis=0) + 1e-3
    standard = (vectors - mean) / scale
    best = None
    for strength in (0.001, 0.003, 0.01, 0.03, 0.1):
        model = LogisticRegression(C=strength, max_iter=3000, class_weight="balanced")
        model.fit(standard[train], labels[train])
        margins = standard[calibration] @ model.coef_[0] + model.intercept_[0]
        cut = threshold_float(margins[labels[calibration] == 0], warn_fpr)
        recall = measure(margins, labels[calibration], cut)["detected"]
        print(path.stem, "C", strength, "recall", recall, flush=True)
        if best is None or recall > best[0]:
            best = (recall, strength, model, margins)
    _, strength, model, margins = best
    benign = margins[labels[calibration] == 0]
    warn, block = threshold_float(benign, warn_fpr), threshold_float(benign, block_fpr)
    block = max(block, warn + 1e-3)
    tested = standard[test] @ model.coef_[0] + model.intercept_[0]
    metrics = dict(rows=int(len(labels)), train=int(train.sum()), regularization=strength,
                   warn=measure(tested, labels[test], warn), block=measure(tested, labels[test], block))
    print(path.stem, json.dumps(metrics), flush=True)
    encode = lambda array: base64.b64encode(np.asarray(array, dtype=np.float32).tobytes()).decode("ascii")
    head = dict(mean=encode(mean), scale=encode(scale), weights=encode(model.coef_[0]), bias=float(model.intercept_[0]),
                warn=float(warn), block=float(block), metrics=metrics)
    deep = standard @ model.coef_[0] + model.intercept_[0]
    head["fusion"] = fuse(kind, [json.loads(key)[0] for key in stored["keys"]], deep, labels, calibration, test, warn_fpr, block_fpr)
    return head


def fuse(kind, items, deep, labels, calibration, test, warn_fpr, block_fpr):
    from sklearn.linear_model import LogisticRegression

    reflex_head = cortex.head("host" if kind == "link" else kind)
    reflex = np.asarray([reflex_head.evaluate(item)["raw"] * reflex_head.scale for item in items])
    pair = np.stack([reflex, deep], axis=1)
    stacker = LogisticRegression(C=1.0, class_weight="balanced").fit(pair[calibration], labels[calibration])
    fused = pair @ stacker.coef_[0] + stacker.intercept_[0]
    benign = fused[calibration & (labels == 0)]
    warn, block = threshold_float(benign, warn_fpr), threshold_float(benign, block_fpr)
    block = max(block, warn + 1e-3)
    reflex_warn = threshold_float(reflex[calibration & (labels == 0)], warn_fpr)
    metrics = dict(warn=measure(fused[test], labels[test], warn), block=measure(fused[test], labels[test], block),
                   reflex_only=measure(reflex[test], labels[test], reflex_warn))
    print(kind, "fusion", json.dumps(metrics), flush=True)
    return dict(reflex=float(stacker.coef_[0][0]), analyst=float(stacker.coef_[0][1]), bias=float(stacker.intercept_[0]),
                warn=float(warn), block=float(block), metrics=metrics)


def threshold_float(benign, fpr):
    ordered = np.sort(benign)[::-1]
    allowed = int(np.floor(len(ordered) * fpr))
    return float(np.nextafter(ordered[min(allowed, len(ordered) - 1)], np.inf))


def main():
    parser = argparse.ArgumentParser(description="Train security heads on the on-device language model.")
    commands = parser.add_subparsers(dest="action", required=True)
    pull = commands.add_parser("extract")
    pull.add_argument("--model", type=Path, required=True)
    pull.add_argument("--phiusiil", type=Path, required=True)
    pull.add_argument("--tranco", type=Path, required=True)
    pull.add_argument("--messages", type=Path, required=True)
    pull.add_argument("--naticusdroid", type=Path, required=True)
    pull.add_argument("--links", type=int, default=10000)
    pull.add_argument("--train-messages", type=int, default=5000)
    pull.add_argument("--eval-messages", type=int, default=0)
    pull.add_argument("--apps", type=int, default=3000)
    pull.add_argument("--threads", type=int, default=4)
    pull.add_argument("cache", type=Path)
    build = commands.add_parser("fit")
    build.add_argument("cache", type=Path)
    build.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.action == "extract":
        args.cache.mkdir(parents=True, exist_ok=True)
        model = runtime.Analyst(args.model, threads=args.threads)
        extract(model, "message", message_rows(args.messages, args.train_messages, args.eval_messages), args.cache / "message.npz")
        extract(model, "link", sample(host_rows(args.phiusiil, args.tranco, 150000), args.links), args.cache / "link.npz")
        extract(model, "app", sample(app_rows(args.naticusdroid)[0], args.apps), args.cache / "app.npz")
        return
    heads = {}
    for kind in ("message", "link", "app"):
        path = args.cache / (kind + ".npz")
        if path.exists():
            heads[kind] = fit_head(path, kind, warn_fpr=0.02 if kind == "message" else 0.01)
    sources = dict(message="Scam Shield (CC BY 4.0): IMC 2025 smishing reports, Mishra and Soni, NCSU, Nazario and Enron-Spam",
                   link="PhiUSIIL Phishing URL Dataset (UCI, CC BY 4.0) and the Tranco list",
                   app="NATICUSdroid Android Permissions Dataset (UCI, CC BY 4.0)")
    for kind, head in heads.items():
        head["source"] = sources[kind]
    spec = dict(version=1, model=runtime.PACK, features="last hidden, layer 16 last, layer 16 mean", heads=heads)
    args.output.write_text(json.dumps(spec, separators=(",", ":")), encoding="utf-8")


if __name__ == "__main__":
    main()
