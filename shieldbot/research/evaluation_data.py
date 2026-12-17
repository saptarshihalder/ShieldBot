import csv
import hashlib
import io
import json
import re
import shutil
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path

from ..phishing import registrable
from .cortex_train import split_of


def key(value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()


def fetch(directory):
    directory.mkdir(parents=True, exist_ok=True)
    sources = json.loads(Path(__file__).with_name("evaluation_sources.json").read_text())
    for name, spec in sources.items():
        path = directory / name
        if not path.exists():
            with urllib.request.urlopen(spec["url"], timeout=90) as source, path.with_suffix(".part").open("wb") as out:
                shutil.copyfileobj(source, out)
            path.with_suffix(".part").replace(path)
        with path.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != spec["sha256"]:
                raise ValueError(f"Dataset checksum mismatch for {name}")


def candidates(directory):
    known = set()
    for filename, source, split in (("train.csv", "Scam Shield", "train"), ("val.csv", "Scam Shield", "calibration"),
                                     ("test.csv", "Scam Shield", "test"), ("moz.csv", "MOZ-Smishing", "external")):
        with (directory / filename).open(encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream):
                item = row["text"].strip()
                identity = key(" ".join(item.casefold().split()))
                if not item or identity in known:
                    continue
                known.add(identity)
                if split != "train":
                    yield "message", source, split, int(row["label"] in {"scam", "Smishing"}), identity, item

    for filename, task, source in (("phi.zip", "link", "PhiUSIIL"), ("naticus.zip", "app", "NATICUSdroid")):
        groups = {}
        with zipfile.ZipFile(directory / filename) as archive:
            with archive.open(archive.namelist()[0]) as raw, io.TextIOWrapper(raw, encoding="utf-8-sig", newline="") as stream:
                for row in csv.DictReader(stream):
                    if task == "link":
                        host = re.sub(r"^[a-z]+://", "", row["URL"].lower()).split("/")[0].split("?")[0].split(":")[0].strip(".")
                        host = host.removeprefix("www.")
                        if not host or "." not in host or re.fullmatch(r"[\d.]+", host):
                            continue
                        group, item, label = registrable(host), host, int(row["label"] == "0")
                    else:
                        label_key = next(reversed(row))
                        item = [k for k, v in row.items() if k != label_key and v.strip() == "1"]
                        group, label = "app:" + ",".join(item), int(row[label_key])
                    split = split_of(group)
                    if split == "train":
                        continue
                    previous = groups.get(group)
                    if previous is None:
                        groups[group] = (label, item)
                    elif previous[0] != label:
                        groups[group] = (-1, item)
                    elif item < previous[1]:
                        groups[group] = (label, item)
        for group, (label, item) in groups.items():
            if label >= 0:
                yield task, source, split_of(group), label, key(group), item


def sample(directory, per_class):
    fetch(directory)
    pools = defaultdict(list)
    for task, source, split, label, identity, item in candidates(directory):
        if split != "calibration" or label == 0:
            pools[task, source, split, label].append((identity, item))
    for (task, source, split, label), rows in sorted(pools.items()):
        for identity, item in sorted(rows)[:per_class]:
            yield task, source, split, label, identity, item
