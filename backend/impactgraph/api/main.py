"""Minimal FastAPI foundation: dataset/graph inspection and continuity checks only.

No simulation endpoints yet (next milestone)."""
from __future__ import annotations

from functools import lru_cache

from fastapi import FastAPI, HTTPException

from impactgraph import __version__
from impactgraph.adapters import load_dataset
from impactgraph.continuity import check_continuity
from impactgraph.graph import build_graph, summarize

app = FastAPI(title="ImpactGraph API", version=__version__)


@lru_cache
def _bundle(adapter: str = "synthetic_campus"):
    return build_graph(load_dataset(adapter))


@app.get("/health")
def health():
    return {"status": "ok", "version": __version__}


@app.get("/api/dataset")
def dataset():
    b = _bundle()
    return {"metadata": b.dataset.metadata, "summary": summarize(b.graph), "warnings": b.report.warnings}


@app.get("/api/graph")
def graph():
    b = _bundle()
    g = b.graph
    return {
        "nodes": [{"id": n, **d} for n, d in g.nodes(data=True)],
        "edges": [{"id": k, "source": u, "target": v, **d} for u, v, k, d in g.edges(keys=True, data=True)],
        "zones": list(g.graph["zones"].values()),
    }


@app.get("/api/nodes/{node_id}")
def node(node_id: str):
    g = _bundle().graph
    if node_id not in g:
        raise HTTPException(404, f"Unknown node {node_id}")
    return {"id": node_id, **g.nodes[node_id]}


@app.get("/api/continuity")
def continuity():
    b = _bundle()
    return [r.__dict__ for r in check_continuity(b.graph, b.dataset.continuity_rules)]
