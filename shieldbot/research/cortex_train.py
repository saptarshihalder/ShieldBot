from __future__ import annotations

import argparse
import base64
import csv
import json
import math
import random
import re
from pathlib import Path

import numpy as np

from .. import cortex
from ..phishing import registrable

_SUBDOMAINS = ("mail", "shop", "blog", "app", "my", "portal", "docs", "news", "store", "support", "m", "api",
               "careers", "help", "admin", "login", "account", "secure", "pay", "web")
_IP = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def split_of(group):
    if group.startswith("@"):
        return group[1:].split("|", 1)[0]
    slot = cortex.fnv("split:" + group) % 10
    return "train" if slot < 6 else "calibration" if slot < 8 else "test"


def host_rows(phiusiil, tranco, popular):
    rows = {}
    with open(phiusiil, encoding="utf-8-sig", errors="replace", newline="") as stream:
        reader = csv.DictReader(stream)
        for record in reader:
            url = record["URL"].strip()
            host = re.sub(r"^[a-z]+://", "", url.lower()).split("/")[0].split("?")[0].split(":")[0].strip(".")
            if host.startswith("www."):
                host = host[4:]
            if not host or _IP.match(host) or "." not in host:
                continue
            label = 1 if record["label"] == "0" else 0
            rows[host] = max(rows.get(host, 0), label)
    with open(tranco, encoding="utf-8") as stream:
        for line in stream:
            rank, _, host = line.strip().partition(",")
            if int(rank) > popular:
                break
            rows.setdefault(host.lower(), 0)
    shuffle = random.Random(7)
    for host, label in list(rows.items()):
        if label == 0 and host.count(".") == 1 and shuffle.random() < 0.3:
            rows.setdefault(shuffle.choice(_SUBDOMAINS) + "." + host, 0)
    return [(host, label, registrable(host)) for host, label in sorted(rows.items())]


def message_rows(folder, train_limit=None, eval_limit=None):
    rows = []
    for name, split in (("train.csv", "train"), ("val.csv", "calibration"), ("test.csv", "test")):
        with open(Path(folder) / name, encoding="utf-8", newline="") as stream:
            part = [(record["text"], 1 if record["label"] == "scam" else 0, "@" + split + "|" + record["family"] + "|" + str(index))
                    for index, record in enumerate(csv.DictReader(stream)) if record["text"].strip()]
        limit = train_limit if split == "train" else eval_limit
        if limit and len(part) > limit:
            part = random.Random(5).sample(part, limit)
        rows.extend(part)
    return rows


def app_rows(path):
    with open(path, encoding="utf-8", newline="") as stream:
        reader = csv.reader(stream)
        header = next(reader)
        names = header[:-1]
        rows = []
        for record in reader:
            permissions = tuple(name for name, value in zip(names, record) if value.strip() == "1")
            rows.append((permissions, int(record[-1]), "app:" + ",".join(permissions)))
    return rows, names


def matrix(items, name, dim, vocabulary=()):
    from scipy.sparse import csr_matrix

    indptr, indices = [0], []
    for item in items:
        if name == "host":
            tokens = cortex.host_tokens(item)
        elif name == "message":
            tokens = cortex.message_tokens(item)
        else:
            tokens = cortex.app_tokens(item, vocabulary)
        buckets = sorted({cortex.fnv(token) % dim for token in tokens})
        indices.extend(buckets)
        indptr.append(len(indices))
    data = np.ones(len(indices), dtype=np.float32)
    return csr_matrix((data, np.asarray(indices, dtype=np.int64), np.asarray(indptr, dtype=np.int64)), shape=(len(items), dim))


def quantize(model):
    weights = model.coef_[0]
    peak = float(np.max(np.abs(weights)))
    scale = peak / 127 if peak else 1.0
    quantized = np.clip(np.rint(weights / scale), -127, 127).astype(np.int8)
    bias = int(round(float(model.intercept_[0]) / scale))
    return quantized, bias, scale


def raw_scores(x, quantized, bias):
    return np.asarray(x @ quantized.astype(np.int64), dtype=np.int64).ravel() + bias


def threshold(benign, fpr):
    ordered = np.sort(benign)[::-1]
    allowed = int(math.floor(len(ordered) * fpr))
    return int(ordered[min(allowed, len(ordered) - 1)]) + 1


def measure(scores, labels, cut):
    labels = np.asarray(labels, dtype=bool)
    flagged = scores >= cut
    benign, malicious = int((~labels).sum()), int(labels.sum())
    return dict(detected=round(float((flagged & labels).sum() / malicious), 4),
                false_alarms=round(float((flagged & ~labels).sum() / benign), 5),
                benign=benign, malicious=malicious)


def fit(name, rows, dim, vocabulary=(), strengths=(0.25, 1.0, 4.0), warn_fpr=0.01, block_fpr=0.001):
    from sklearn.linear_model import LogisticRegression

    parts = {split: [row for row in rows if split_of(row[2]) == split] for split in ("train", "calibration", "test")}
    x = {split: matrix([row[0] for row in part], name, dim, vocabulary) for split, part in parts.items()}
    y = {split: np.asarray([row[1] for row in part]) for split, part in parts.items()}
    best = None
    for strength in strengths:
        model = LogisticRegression(C=strength, solver="liblinear", max_iter=400, class_weight="balanced")
        model.fit(x["train"], y["train"])
        quantized, bias, scale = quantize(model)
        calibration = raw_scores(x["calibration"], quantized, bias)
        cut = threshold(calibration[y["calibration"] == 0], warn_fpr)
        recall = measure(calibration, y["calibration"], cut)["detected"]
        print(name, "C", strength, "recall at", warn_fpr, recall, flush=True)
        if best is None or recall > best[0]:
            best = (recall, strength, quantized, bias, scale, calibration)
    _, strength, quantized, bias, scale, calibration = best
    benign = calibration[y["calibration"] == 0]
    warn, block = threshold(benign, warn_fpr), threshold(benign, block_fpr)
    block = max(block, warn + 1)
    test = raw_scores(x["test"], quantized, bias)
    metrics = dict(rows=len(rows), train=len(parts["train"]), regularization=strength,
                   warn=measure(test, y["test"], warn), block=measure(test, y["test"], block))
    print(name, json.dumps(metrics), flush=True)
    spec = dict(name=name, dim=dim, bias=bias, scale=round(scale, 8), warn=warn, block=block,
                weights=base64.b64encode(quantized.tobytes()).decode("ascii"), metrics=metrics)
    if vocabulary:
        spec["vocabulary"] = sorted(vocabulary)
    return spec


def main():
    parser = argparse.ArgumentParser(description="Train the offline link, message and app models.")
    parser.add_argument("--phiusiil", type=Path, required=True)
    parser.add_argument("--tranco", type=Path, required=True)
    parser.add_argument("--messages", type=Path, required=True)
    parser.add_argument("--naticusdroid", type=Path, required=True)
    parser.add_argument("--popular", type=int, default=150000)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    apps, vocabulary = app_rows(args.naticusdroid)
    heads = [
        fit("host", host_rows(args.phiusiil, args.tranco, args.popular), 1 << 17),
        fit("message", message_rows(args.messages), 1 << 16, strengths=(0.5, 2.0, 8.0)),
        fit("app", apps, 1 << 14, vocabulary=vocabulary, strengths=(0.1, 0.5, 2.0)),
    ]
    sources = dict(
        host="PhiUSIIL Phishing URL Dataset (UCI, CC BY 4.0) and the Tranco top sites list",
        message="Scam Shield (CC BY 4.0): IMC 2025 smishing reports, Mishra and Soni, NCSU, Nazario and Enron-Spam",
        app="NATICUSdroid Android Permissions Dataset (UCI, CC BY 4.0)",
    )
    for head in heads:
        head["source"] = sources[head["name"]]
    args.output.write_text(json.dumps(dict(version=1, heads=heads), separators=(",", ":")), encoding="utf-8")


if __name__ == "__main__":
    main()
