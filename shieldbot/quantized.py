"""Integer inference and optional ONNX export for a fitted JEPA projection."""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np

from .jepa_world_model import SyscallJEPAWorldModel

_ACTIVATION_SCALE = np.float32(1 / 127)


class QuantizedProjection:
    def __init__(self, weights: np.ndarray) -> None:
        if weights.ndim != 2 or not weights.size or weights.shape[0] > 10000 or not np.isfinite(weights).all():
            raise ValueError("invalid projection dimensions or weights")
        peak = float(np.max(np.abs(weights)))
        self.scale = np.float32(peak / 127 if peak else 1)
        if not np.isfinite(self.scale) or self.scale <= 0:
            raise ValueError("projection scale is outside float32 range")
        self.weight = np.rint(weights / self.scale).clip(-127, 127).astype(np.int8)

    def __call__(self, features: np.ndarray) -> np.ndarray:
        activation = np.rint(features / _ACTIVATION_SCALE).clip(-127, 127).astype(np.int32)
        return (activation @ self.weight.astype(np.int32)) * np.float32(self.scale * _ACTIVATION_SCALE)

    def export_onnx(self, output: Path) -> None:
        from onnx import TensorProto, checker, helper, numpy_helper, save

        input_dim, output_dim = self.weight.shape
        initializers = [
            numpy_helper.from_array(self.weight, "weight"),
            numpy_helper.from_array(np.asarray(_ACTIVATION_SCALE), "input_scale"),
            numpy_helper.from_array(np.array(128, dtype=np.uint8), "input_zero"),
            numpy_helper.from_array(np.array(0, dtype=np.int8), "weight_zero"),
            numpy_helper.from_array(np.asarray(self.scale * _ACTIVATION_SCALE), "scale"),
        ]
        nodes = [
            helper.make_node("QuantizeLinear", ["features", "input_scale", "input_zero"], ["input_q"]),
            helper.make_node("MatMulInteger", ["input_q", "weight", "input_zero", "weight_zero"], ["accum"]),
            helper.make_node("Cast", ["accum"], ["accum_f"], to=TensorProto.FLOAT),
            helper.make_node("Mul", ["accum_f", "scale"], ["prediction"]),
        ]
        graph = helper.make_graph(
            nodes, "shieldbot_projection",
            [helper.make_tensor_value_info("features", TensorProto.FLOAT, [None, input_dim])],
            [helper.make_tensor_value_info("prediction", TensorProto.FLOAT, [None, output_dim])],
            initializer=initializers,
        )
        model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)], ir_version=8)
        checker.check_model(model)
        with output.open("xb") as destination:
            save(model, destination)


class QuantizedWorldModel(SyscallJEPAWorldModel):
    def _predict(self, features: np.ndarray) -> np.ndarray:
        return self.projection(features)

    def fit(self, traces) -> None:
        super().fit(traces)
        self.projection = QuantizedProjection(self.predictor)

    @classmethod
    def from_float(cls, model: SyscallJEPAWorldModel) -> QuantizedWorldModel:
        if model.predictor is None or model.transition_nll is None:
            raise ValueError("fit the predictor before quantizing")
        result = cls(model.config)
        result.target = model.target.copy()
        result.predictor = model.predictor.copy()
        result.transition_nll = model.transition_nll.copy()
        result.projection = QuantizedProjection(result.predictor)
        return result


def main() -> None:
    from .benchmark import load_traces, train

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", required=True, type=Path)
    parser.add_argument("--calibration", required=True, type=Path)
    parser.add_argument("--evaluation", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    model = train(*(load_traces(path) for path in (args.train, args.calibration, args.evaluation)))
    try:
        QuantizedProjection(model.predictor).export_onnx(args.output)
    except ImportError:
        parser.error("install the optional onnx package to export the projection")


if __name__ == "__main__":
    main()
