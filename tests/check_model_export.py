"""Run an optional training/export smoke test with synthetic feature vectors."""
import hashlib
import json
import tempfile
from pathlib import Path

import numpy as np
from onnxruntime import InferenceSession

from shieldbot.research.static_model import train


def corpus(path):
    rng = np.random.default_rng(42)
    with path.open("w", encoding="ascii") as stream:
        for split, sample_count in (("train", 200), ("calibration", 2000), ("test", 2000)):
            for index in range(sample_count):
                label = index % 2
                identity = f"{split}/{index}"
                item = {"split": split, "group": identity, "label": label,
                        "sha256": hashlib.sha256(identity.encode("ascii")).hexdigest(),
                        "features": [float(label), *rng.normal(0, 1, 4).tolist()],
                        "packed_clean": label == 0 and index % 4 == 0}
                stream.write(json.dumps(item) + "\n")


def main():
    with tempfile.TemporaryDirectory() as folder:
        data, output = Path(folder) / "vectors.jsonl", Path(folder) / "model.onnx"
        corpus(data)
        result = train(data, output)
        model = InferenceSession(str(output), providers=["CPUExecutionProvider"])
        predictions = model.run(None, {"features": np.asarray(
            [[0, 0, 0, 0, 0], [1, 0, 0, 0, 0]], dtype=np.float32
        )})
        assert predictions[0].tolist() == [0, 1]
        assert result["benign"] == result["malicious"] == 1000
        print("Synthetic LightGBM training, held-out evaluation, and ONNX Runtime inference passed")


if __name__ == "__main__":
    main()
