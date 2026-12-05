"""Shared API state: base dataset, SBOM-merged graph bundle (cached by SBOM-store revision), result store."""
from __future__ import annotations

from collections import OrderedDict
from functools import lru_cache

from impactgraph.adapters import load_dataset
from impactgraph.graph import build_graph
from impactgraph.sbom import merged_dataset, revision

_cache: dict = {"rev": None, "bundle": None}
RESULTS: "OrderedDict[str, dict]" = OrderedDict()  # in-memory simulation results (bounded)
MAX_STORED = 100


@lru_cache
def base_dataset():
    return load_dataset("synthetic_campus")


def _bundle():
    """Graph bundle = synthetic dataset + all persisted SBOM imports (rebuilt when the store changes)."""
    rev = revision()
    if _cache["rev"] != rev or _cache["bundle"] is None:
        _cache["bundle"] = build_graph(merged_dataset(base_dataset()))
        _cache["rev"] = rev
    return _cache["bundle"]
