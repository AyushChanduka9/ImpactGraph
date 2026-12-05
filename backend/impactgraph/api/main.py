"""Minimal FastAPI foundation: dataset/graph inspection and continuity checks only.

No simulation endpoints yet (next milestone)."""
from __future__ import annotations

from collections import OrderedDict
from functools import lru_cache
from typing import Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from impactgraph import __version__
from impactgraph.adapters import load_dataset
from impactgraph.continuity import check_continuity
from impactgraph.graph import build_graph, summarize
from impactgraph.simulation import (MAX_TRIALS, SimulationConfig, compare, default_variants, get_scenario,
                                    run_simulation)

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


# ---------------------------------------------------------------- scenarios & simulation
_RESULTS: "OrderedDict[str, dict]" = OrderedDict()  # in-memory store (bounded); results are deterministic per (dataset, config)
_MAX_STORED = 100


def _scenario_or_404(sid: str):
    try:
        return get_scenario(_bundle().dataset, sid)
    except KeyError:
        raise HTTPException(404, f"Unknown scenario {sid}")


@app.get("/api/scenarios")
def scenarios():
    return [{"id": s.id, "name": s.name, "category": s.category, "description": s.description,
             "entry_points": [e.model_dump() for e in s.entry_points], "target_assets": s.target_assets,
             "mitre_techniques": s.mitre_techniques, "potential_impact": s.potential_impact,
             "relevant_control_types": [str(t) for t in s.relevant_control_types]}
            for s in _bundle().dataset.scenarios]


@app.get("/api/scenarios/{scenario_id}")
def scenario(scenario_id: str):
    return _scenario_or_404(scenario_id).model_dump(mode="json")


@app.get("/api/controls")
def controls():
    return list(_bundle().graph.graph["controls"].values())


@app.post("/api/simulations/run")
def run(cfg: SimulationConfig):
    sc = _scenario_or_404(cfg.scenario_id)
    try:
        res = run_simulation(_bundle().graph, sc, cfg).model_dump(mode="json")
    except ValueError as e:
        raise HTTPException(422, str(e))
    _RESULTS[res["simulation_id"]] = res
    _RESULTS.move_to_end(res["simulation_id"])
    while len(_RESULTS) > _MAX_STORED:
        _RESULTS.popitem(last=False)
    return res


@app.get("/api/simulations/{simulation_id}")
def get_simulation(simulation_id: str):
    if simulation_id not in _RESULTS:
        raise HTTPException(404, "Simulation not found (results are kept in memory for this server process)")
    return _RESULTS[simulation_id]


class CompareRequest(BaseModel):
    scenario_id: str
    trials: int = Field(2000, ge=1, le=MAX_TRIALS)
    seed: int = Field(42, ge=0)
    variants: Optional[dict[str, dict]] = Field(None, description="name -> {control_set, extra_controls, blocked_relationships}; first is the reference")
    include_results: bool = False


@app.post("/api/simulations/compare")
def compare_runs(req: CompareRequest):
    sc = _scenario_or_404(req.scenario_id)
    g = _bundle().graph
    base = SimulationConfig(scenario_id=req.scenario_id, trials=req.trials, seed=req.seed)
    try:
        out = compare(g, sc, base, req.variants or default_variants(g, sc))
    except ValueError as e:
        raise HTTPException(422, str(e))
    if not req.include_results:
        out.pop("results")
    return out
