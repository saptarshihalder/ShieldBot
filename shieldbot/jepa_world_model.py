"""A small predictive-embedding baseline for closed syscall action sequences."""
from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Sequence

import numpy as np

from .semantic_hasher import Action, SyscallEvent

_ACTIONS = tuple(Action)
_ACTION_ID = {action: index for index, action in enumerate(_ACTIONS)}


@dataclass(frozen=True)
class JEPAConfig:
    context_window: int = 4
    latent_dim: int = 12
    ridge: float = 0.2
    seed: int = 42


class SyscallJEPAWorldModel:
    """Fit a causal predictor against fixed, non-collapsing target embeddings."""

    def __init__(self, config: JEPAConfig = JEPAConfig()) -> None:
        if config.context_window < 1 or config.latent_dim < 2 or config.ridge <= 0:
            raise ValueError("invalid predictor configuration")
        self.config = config
        rng = np.random.default_rng(config.seed)
        target = rng.normal(size=(len(_ACTIONS), config.latent_dim))
        self.target = target / np.linalg.norm(target, axis=1, keepdims=True)
        self.predictor: np.ndarray | None = None
        self.transition_nll: np.ndarray | None = None
        self.threshold: float | None = None
        self.transition_threshold: float | None = None

    def _examples(self, actions: Sequence[Action]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        ids = [_ACTION_ID[action] for action in actions]
        features = np.zeros((max(0, len(ids) - 1), self.config.context_window,
                             self.config.latent_dim))
        for index in range(1, len(ids)):
            window = ids[max(0, index - self.config.context_window):index]
            features[index - 1, -len(window):] = self.target[window]
        dimensions = self.config.context_window * self.config.latent_dim
        flat = features.reshape(len(features), dimensions)
        return (np.column_stack((flat, np.ones(len(flat)))),
                np.asarray(ids[:-1], dtype=int), np.asarray(ids[1:], dtype=int))

    def fit(self, traces: Iterable[Sequence[Action]]) -> None:
        """Learn from trusted normal traces. Fit and calibration are separate."""
        examples = [self._examples(trace) for trace in traces if len(trace) >= 2]
        if not examples:
            raise ValueError("training needs at least one transition")
        features = np.concatenate([x for x, _, _ in examples])
        previous = np.concatenate([p for _, p, _ in examples])
        next_ids = np.concatenate([y for _, _, y in examples])
        regularizer = self.config.ridge * np.eye(features.shape[1])
        self.predictor = np.linalg.solve(
            features.T @ features + regularizer, features.T @ self.target[next_ids]
        )
        counts = np.full((len(_ACTIONS), len(_ACTIONS)), 0.5)
        np.add.at(counts, (previous, next_ids), 1)
        self.transition_nll = -np.log(counts / counts.sum(axis=1, keepdims=True))
        self.threshold = None
        self.transition_threshold = None

    def _predict(self, features: np.ndarray) -> np.ndarray:
        return features @ self.predictor

    def _score(self, sequences: Iterable[Sequence[Action]]) -> tuple[float | None, float | None]:
        if self.predictor is None or self.transition_nll is None:
            return None, None
        latent_scores = []
        static_scores = []
        for sequence in sequences:
            features, previous, next_ids = self._examples(sequence)
            if not next_ids.size:
                continue
            scores = np.sum((self._predict(features) - self.target[next_ids]) ** 2, axis=1)
            latent_scores.append(float(np.max(scores)))
            static_scores.append(float(np.max(self.transition_nll[previous, next_ids])))
        return (max(latent_scores, default=None), max(static_scores, default=None))

    def calibrate(self, held_out: Iterable[Sequence[Action]], quantile: float = 0.99) -> float:
        if not 0 < quantile <= 1:
            raise ValueError("quantile must be in (0, 1]")
        scores = [self._score((trace,)) for trace in held_out]
        scores = [(latent, static) for latent, static in scores if latent is not None]
        if not scores:
            raise ValueError("fit the model and provide held-out normal transitions")
        latent, static = zip(*scores)
        self.threshold = float(np.quantile(latent, quantile, method="higher"))
        self.transition_threshold = float(np.quantile(static, quantile, method="higher"))
        return self.threshold

    def evaluate_trace(self, events: Iterable[SyscallEvent]) -> dict:
        start = time.perf_counter()
        sequences: dict[tuple[int, int], list[Action]] = defaultdict(list)
        for event in events:
            sequences[(event.pid, event.ppid)].append(event.action)
        score, static = self._score(sequences.values())
        return {
            "max_energy": score,
            "threshold": self.threshold,
            "is_anomalous": None if score is None or self.threshold is None else score > self.threshold,
            "transition_baseline_score": static,
            "transition_baseline_alert": (
                None if static is None or self.transition_threshold is None
                else static > self.transition_threshold
            ),
            "inference_time_ms": (time.perf_counter() - start) * 1000.0,
        }
