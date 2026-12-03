"""Train a static classifier and measure it at a held-out false-positive budget."""
from __future__ import annotations

import argparse
import json
import math
import struct
import shutil
import subprocess
from pathlib import Path

import numpy as np

from ..semantic_hasher import DIGEST

_FPR = 0.001
_MIN_NEGATIVES = 1000


def distribution(blob: bytes) -> list[float]:
    frequencies = np.zeros(256, dtype=np.int64)
    values = np.frombuffer(blob, dtype=np.uint8)
    for start in range(0, len(blob), 262144):
        frequencies += np.bincount(values[start:start + 262144], minlength=256)
    counts = frequencies / len(blob)
    present = counts[counts > 0]
    return [float(-np.dot(present, np.log2(present))), *counts.tolist()]


def pe_features(blob: bytes) -> list[float]:
    if len(blob) < 64 or blob[:2] != b"MZ":
        raise ValueError("not a supported PE header")
    offset, = struct.unpack_from("<I", blob, 60)
    if offset < 64 or offset + 24 > len(blob) or blob[offset:offset + 4] != b"PE\0\0":
        raise ValueError("invalid PE signature")
    machine, sections, _, _, _, size, flags = struct.unpack_from("<HHIIIHH", blob, offset + 4)
    optional = offset + 24
    if size < 72 or optional + size > len(blob):
        raise ValueError("truncated PE optional header")
    magic, major, minor, code, initialized = struct.unpack_from("<HBBII", blob, optional)
    if magic not in (0x10B, 0x20B):
        raise ValueError("unsupported PE optional header")
    image_size, = struct.unpack_from("<I", blob, optional + 56)
    subsystem, dll_flags = struct.unpack_from("<HH", blob, optional + 68)
    return [math.log2(len(blob)), machine, sections, flags, magic, major, minor, math.log2(1 + code),
            math.log2(1 + initialized), math.log2(1 + image_size), subsystem, dll_flags, *distribution(blob)]


def elf_features(blob: bytes) -> list[float]:
    """Describe ELF headers and byte distribution without interpreting code."""
    if len(blob) < 52 or blob[:4] != b"\x7fELF" or blob[4] not in (1, 2) or blob[5] not in (1, 2):
        raise ValueError("not a supported ELF header")
    endian = "<" if blob[5] == 1 else ">"
    bits = blob[4]
    fmt = endian + ("HHIIIIIHHHHHH" if bits == 1 else "HHIQQQIHHHHHH")
    if len(blob) < 16 + struct.calcsize(fmt):
        raise ValueError("truncated ELF header")
    kind, machine, _, _, program_offset, section_offset, flags, _, _, programs, _, sections, _ = (
        struct.unpack_from(fmt, blob, 16)
    )
    return [math.log2(len(blob)), float(bits), float(blob[5]), float(kind), float(machine),
            math.log2(1 + program_offset), math.log2(1 + section_offset),
            float(flags), float(programs), float(sections), *distribution(blob)]


def load_corpus(path: Path) -> dict[str, list[dict]]:
    splits = {split: [] for split in ("train", "calibration", "test")}
    known_groups, digests = {}, set()
    dimension = None
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            item = json.loads(line)
            split, digest, group = item["split"], item["sha256"], item["group"]
            features, label, packed = item["features"], item["label"], item.get("packed_clean", False)
            if (split not in splits or not DIGEST.fullmatch(digest) or digest in digests
                    or type(group) is not str or not group
                    or type(label) is not int or label not in (0, 1)
                    or type(packed) is not bool or (packed and label != 0)
                    or type(features) is not list or not 1 <= len(features) <= 8192
                    or any(type(value) not in (int, float) or not math.isfinite(value) for value in features)):
                raise ValueError("invalid or duplicate corpus record")
            if known_groups.setdefault(group, split) != split:
                raise ValueError("related files cannot cross train, calibration, and test splits")
            if dimension is None:
                dimension = len(features)
            if len(features) != dimension:
                raise ValueError("inconsistent feature dimension; train PE and ELF separately")
            digests.add(digest)
            splits[split].append(item)
    if any(not items for items in splits.values()):
        raise ValueError("all splits need labeled records")
    return splits


def calibrate(benign_scores: np.ndarray) -> float:
    if len(benign_scores) < _MIN_NEGATIVES or not np.isfinite(benign_scores).all():
        raise ValueError("calibration needs at least 1,000 finite clean scores")
    allowed = math.floor(len(benign_scores) * _FPR)
    boundary = np.sort(benign_scores)[-1 - allowed]
    return float(np.nextafter(boundary, np.inf))


def rates(records: list[dict], scores: np.ndarray, threshold: float) -> dict:
    if len(records) != len(scores) or not np.isfinite(scores).all():
        raise ValueError("invalid test scores")
    predicted = scores >= threshold
    labels = np.asarray([row["label"] for row in records], dtype=bool)
    packed = np.asarray([row.get("packed_clean", False) for row in records], dtype=bool)
    benign = int((~labels).sum())
    malicious = int(labels.sum())
    if benign < _MIN_NEGATIVES or malicious == 0:
        raise ValueError("test needs at least 1,000 clean records and at least one malicious record")
    fp, tp = int((predicted & ~labels).sum()), int((predicted & labels).sum())
    packed_count, packed_fp = int(packed.sum()), int((predicted & packed).sum())
    return {"fpr_target": _FPR, "threshold": threshold, "benign": benign, "malicious": malicious,
            "false_positives": fp, "true_positives": tp, "observed_fpr": fp / benign,
            "observed_tpr": tp / malicious, "packed_clean": packed_count,
            "packed_clean_false_positives": packed_fp,
            "packed_clean_fpr": packed_fp / packed_count if packed_count else None}


WATCH_FEATURES = {"elf": (267, elf_features), "pe": (269, pe_features)}


def train(corpus: Path, output: Path, watch_format: str | None = None) -> dict:
    from lightgbm import LGBMClassifier
    from onnxmltools import convert_lightgbm
    from onnxmltools.convert.common.data_types import FloatTensorType
    from onnx import checker

    splits = load_corpus(corpus)
    x, y = np.asarray([row["features"] for row in splits["train"]], dtype=np.float32), [
        row["label"] for row in splits["train"]
    ]
    if set(y) != {0, 1}:
        raise ValueError("training needs both classes")
    if watch_format and x.shape[1] != WATCH_FEATURES[watch_format][0]:
        raise ValueError("training vectors do not match the selected watch feature schema")
    model = LGBMClassifier(n_estimators=300, random_state=3, n_jobs=2, verbosity=-1)
    model.fit(x, y)

    def predict(split):
        values = np.asarray([row["features"] for row in split], dtype=np.float32)
        return model.booster_.predict(values)

    calibration = [row for row in splits["calibration"] if row["label"] == 0]
    if len(calibration) < _MIN_NEGATIVES:
        raise ValueError("calibration needs at least 1,000 clean records")
    converted = convert_lightgbm(model, initial_types=[("features", FloatTensorType([None, x.shape[1]]))],
                                 zipmap=False)
    for tensor in converted.graph.output:
        tensor.type.tensor_type.shape.dim[0].dim_param = "batch"
    if watch_format:
        from onnxruntime import InferenceSession

        session = InferenceSession(converted.SerializeToString(), providers=["CPUExecutionProvider"])

        def exported_scores(records):
            features = np.asarray([row["features"] for row in records], dtype=np.float32)
            probabilities = session.run(None, {"features": features})[1]
            return probabilities[:, 1].astype(np.float64)

        threshold = calibrate(exported_scores(calibration))
        scores = exported_scores(splits["test"])
        converted.metadata_props.add(key="shieldbot.schema", value=f"{watch_format}-v1")
        converted.metadata_props.add(key="shieldbot.threshold", value=repr(threshold))
    else:
        threshold = calibrate(predict(calibration))
        scores = predict(splits["test"])
    result = rates(splits["test"], scores, threshold)
    checker.check_model(converted)
    with output.open("xb") as stream:
        stream.write(converted.SerializeToString())
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in WATCH_FEATURES:
        commands.add_parser(f"{name}-features").add_argument("file", type=Path)
    packer = commands.add_parser("pack-clean-fixture")
    packer.add_argument("file", type=Path)
    packer.add_argument("output", type=Path)
    packer.add_argument("--trusted-sha256", required=True)
    training = commands.add_parser("train")
    training.add_argument("corpus", type=Path)
    training.add_argument("output", type=Path)
    training.add_argument("--watch-format", choices=tuple(WATCH_FEATURES))
    args = parser.parse_args()
    try:
        if args.action == "train":
            result = train(args.corpus, args.output, args.watch_format)
        else:
            with args.file.open("rb") as stream:
                content = stream.read(32 * 1024 * 1024 + 1)
            if len(content) > 32 * 1024 * 1024:
                raise ValueError("feature input exceeds 32 MiB")
            if args.action.endswith("-features"):
                result = WATCH_FEATURES[args.action.removesuffix("-features")][1](content)
            else:
                import hashlib
                from tempfile import TemporaryDirectory

                elf_features(content)
                if hashlib.sha256(content).hexdigest() != args.trusted_sha256:
                    raise ValueError("clean input does not match its independently supplied digest")
                upx = shutil.which("upx", path="/usr/bin:/bin")
                if upx is None:
                    raise ValueError("UPX is required for clean packed fixtures")
                with TemporaryDirectory() as folder:
                    saved, packed = Path(folder) / "original", Path(folder) / "packed"
                    saved.write_bytes(content)
                    subprocess.run([upx, "-o", packed, saved], check=True, timeout=30,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    packed_bytes = packed.read_bytes()
                    if len(packed_bytes) > 32 * 1024 * 1024:
                        raise ValueError("packed fixture exceeds 32 MiB")
                    features = elf_features(packed_bytes)
                    with args.output.open("xb") as stream:
                        stream.write(packed_bytes)
                result = {"sha256": hashlib.sha256(packed_bytes).hexdigest(), "label": 0,
                          "packed_clean": True, "features": features}
    except (ValueError, OSError, ImportError, subprocess.SubprocessError) as error:
        parser.exit(2, f"static model: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
