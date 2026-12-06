"""UNSW-NB15 preprocessing. Everything is FITTED ON TRAINING FLOWS ONLY and merely APPLIED to test / inference flows.

Pipeline (per flow):
  numeric (37):   non-finite -> training median; clip at 0 (all raw values are >= 0); log1p; standardise with training mean / std
  categorical:    proto -> top-K training protocols + "__other__"; service, state -> training vocabulary + "__other__"
                  (unseen test values, e.g. states ACC / CLO that never occur in training, fall into "__other__")
Never used as inputs: id, label, attack_cat (labels), stcpb, dtcpb (raw TCP sequence numbers; excluded a priori).
"""
from __future__ import annotations

from collections import Counter

import numpy as np

from .unsw import CATEGORICAL, NUMERIC, Flows

OTHER = "__other__"
PROTO_TOP_K = 12


class UnswPreprocessor:
    def __init__(self, proto_top_k: int = PROTO_TOP_K):
        self.proto_top_k = proto_top_k
        self.fitted = False
        self.vocab: dict[str, list[str]] = {}
        self.median: np.ndarray | None = None
        self.mean: np.ndarray | None = None
        self.std: np.ndarray | None = None
        self.nonfinite_seen = 0

    # ---- fit (training flows only)
    def fit(self, flows: Flows) -> "UnswPreprocessor":
        X = flows.numeric.astype(float)
        finite = np.isfinite(X)
        self.median = np.array([np.median(X[finite[:, j], j]) if finite[:, j].any() else 0.0 for j in range(X.shape[1])])
        L = self._log(self._fill(X))
        self.mean, self.std = L.mean(0), L.std(0) + 1e-9
        for k, c in enumerate(CATEGORICAL):
            cnt = Counter(flows.categorical[:, k])
            ranked = [v for v, _ in sorted(cnt.items(), key=lambda kv: (-kv[1], kv[0]))]
            self.vocab[c] = sorted(ranked[: self.proto_top_k]) if c == "proto" else sorted(ranked)
        self.fitted = True
        return self

    # ---- apply
    def _fill(self, X: np.ndarray) -> np.ndarray:
        bad = ~np.isfinite(X)
        if bad.any():
            self.nonfinite_seen += int(bad.sum())
            X = np.where(bad, self.median[None, :], X)
        return X

    @staticmethod
    def _log(X: np.ndarray) -> np.ndarray:
        return np.log1p(np.clip(X, 0, None))

    @property
    def feature_names(self) -> list[str]:
        names = list(NUMERIC)
        for c in CATEGORICAL:
            names += [f"{c}={v}" for v in self.vocab[c]] + [f"{c}={OTHER}"]
        return names

    def transform(self, flows: Flows) -> np.ndarray:
        if not self.fitted:
            raise RuntimeError("preprocessor is not fitted")
        if flows.numeric.shape[1] != len(NUMERIC):
            raise ValueError(f"expected {len(NUMERIC)} numeric columns, got {flows.numeric.shape[1]}")
        Z = (self._log(self._fill(flows.numeric.astype(float))) - self.mean) / self.std
        blocks = [Z]
        for k, c in enumerate(CATEGORICAL):
            voc = self.vocab[c] + [OTHER]
            pos = {v: i for i, v in enumerate(voc)}
            oh = np.zeros((len(flows), len(voc)))
            idx = np.array([pos.get(v, pos[OTHER]) for v in flows.categorical[:, k]], dtype=int)
            oh[np.arange(len(flows)), idx] = 1.0
            blocks.append(oh)
        return np.hstack(blocks).astype(np.float32)

    def describe(self) -> dict:
        return {"numeric_features": len(NUMERIC), "numeric_names": list(NUMERIC),
                "categorical": {c: {"vocabulary_size": len(self.vocab[c]), "vocabulary": self.vocab[c]} for c in CATEGORICAL},
                "encoded_feature_count": len(self.feature_names), "proto_top_k": self.proto_top_k,
                "transforms": ["non-finite -> training median", "clip at 0", "log1p", "z-score (training mean/std)", "one-hot (+ __other__)"]}
