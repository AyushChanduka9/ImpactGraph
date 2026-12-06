"""Public-dataset ML API (UNSW-NB15). Separate namespace from the synthetic-campus ML API; trigger requires explicit analyst choices."""
from __future__ import annotations

from typing import Optional

import numpy as np
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from impactgraph.ml_public import alerts as A
from impactgraph.ml_public import models as M
from impactgraph.ml_public import unsw
from impactgraph.simulation import SimulationConfig, get_scenario, run_simulation
from impactgraph.simulation.reactive import ReactiveConfig
from impactgraph.simulation.schemas import EntryPoint
from .state import MAX_STORED, RESULTS, _bundle

router = APIRouter(prefix="/api/ml/public", tags=["ml-public"])
MAX_SCORE_FLOWS = 1000
_test_cache: dict = {"key": None, "flows": None}


def _test_flows():
    p = unsw.data_dir() / unsw.FILES["test"]
    key = (str(p), p.stat().st_mtime_ns) if p.exists() else None
    if key is None or _test_cache["key"] != key:
        try:
            flows = unsw.load_split("test")
        except unsw.DataError as e:
            raise HTTPException(409, str(e))
        _test_cache.update(key=key, flows=flows)
    return _test_cache["flows"]


def _models():
    b = M.load_models()
    if b is None:
        raise HTTPException(409, "UNSW-NB15 models are not trained yet: POST /api/ml/public/train (needs the dataset files, see docs/PUBLIC_DATASET_UNSW_NB15.md)")
    return b


class TrainRequest(BaseModel):
    contamination: float = Field(M.DEFAULT_CONTAMINATION, gt=0, le=0.5)
    seed: int = Field(1234, ge=0)


class ScoreRequest(BaseModel):
    flows: list[dict] = Field(..., min_length=1, max_length=MAX_SCORE_FLOWS)


class ReplayRequest(BaseModel):
    n_flows: int = Field(200, ge=1, le=500)
    seed: int = Field(7, ge=0)
    attack_fraction: Optional[float] = Field(None, ge=0, le=1, description="share of attack flows in the sample; null = the test set's natural mix")
    min_confidence: float = Field(A.DEFAULT_MIN_CONFIDENCE, ge=0, le=1)


class TriggerRequest(BaseModel):
    confirm: bool = Field(False, description="must be true")
    scenario_id: str = Field(..., description="campus scenario chosen by the analyst (never inferred from the public attack category)")
    entry_node: str = Field(..., description="campus component chosen by the analyst as the entry point")
    trials: int = Field(2000, ge=1, le=10000)
    seed: int = Field(42, ge=0)
    control_set: str = Field("baseline", pattern="^(none|baseline)$")
    extra_controls: list[str] = Field(default_factory=list)
    reactive: Optional[ReactiveConfig] = None


@router.get("/status")
def status():
    return M.status()


@router.post("/train")
def train(req: TrainRequest):
    """Train both models on the official UNSW-NB15 training partition and evaluate on the official testing partition (~30 s)."""
    try:
        meta = M.train_models(seed=req.seed, contamination=req.contamination)
    except unsw.DataError as e:
        raise HTTPException(409, str(e))
    return {"trained": True, "timing_seconds": meta["timing_seconds"], "metrics": meta["metrics"], "dataset": meta["dataset"]}


@router.post("/score")
def score(req: ScoreRequest):
    """Score caller-supplied flows (exactly the 42 UNSW feature names; label fields are rejected)."""
    b = _models()
    try:
        flows = unsw.flows_from_records(req.flows)
    except unsw.DataError as e:
        raise HTTPException(422, str(e))
    res = M.score(b, flows)
    return {"models": "IsolationForest + RandomForest (UNSW-NB15 trained)", "count": len(res), "flagged": sum(r["anomaly_flag"] for r in res), "results": res}


@router.post("/alerts/generate")
def alerts_generate(req: ReplayRequest):
    """Replay a seeded sample of HELD-OUT UNSW-NB15 test flows through the models and store alerts for flagged / attack-classified flows."""
    b = _models()
    te = _test_flows()
    rng = np.random.default_rng(req.seed)
    if req.attack_fraction is None:
        idx = rng.choice(len(te), size=min(req.n_flows, len(te)), replace=False)
    else:
        att, nor = np.nonzero(te.label == 1)[0], np.nonzero(te.label == 0)[0]
        k = int(round(req.n_flows * req.attack_fraction))
        if k > len(att) or req.n_flows - k > len(nor):
            raise HTTPException(422, f"Cannot draw {k} attack and {req.n_flows - k} normal flows: the test set has {len(att)} attack and {len(nor)} normal flows")
        idx = np.concatenate([rng.choice(att, size=k, replace=False), rng.choice(nor, size=req.n_flows - k, replace=False)])
        rng.shuffle(idx)
    sub = te.subset(np.sort(idx))
    res = M.score(b, sub)
    out = []
    for i, r in enumerate(res):
        if r["anomaly_flag"] or r["predicted_category"] != unsw.NORMAL:
            out.append(A.store(A.build_alert(sub, i, r, req.min_confidence)))
    out.sort(key=lambda a: -a["anomaly_score"])
    truth_attack = int((sub.label == 1).sum())
    return {"flows_replayed": len(sub), "true_attack_flows_in_sample": truth_attack, "alerts_created": len(out),
            "alerts_correct_category": sum(1 for a in out if a["correct"]), "alerts": out,
            "note": "Replay of labelled held-out test flows; ground truth is shown for evaluation only."}


@router.get("/alerts")
def alerts_list():
    return list(reversed(A.ALERTS.values()))


@router.delete("/alerts")
def alerts_clear(confirm: bool = False):
    if not confirm:
        raise HTTPException(400, "This clears all stored public-dataset alerts. Repeat with ?confirm=true to proceed.")
    n = len(A.ALERTS)
    A.ALERTS.clear()
    return {"cleared": n}


@router.post("/alerts/{alert_id}/trigger")
def alert_trigger(alert_id: str, req: TriggerRequest):
    """User-confirmed trigger of an EXISTING campus scenario. The analyst supplies scenario and entry component; the public attack label
    is not mapped to them, and the entry probability is the scenario's own value (never the ML confidence)."""
    al = A.ALERTS.get(alert_id)
    if al is None:
        raise HTTPException(404, "Alert not found")
    if not req.confirm:
        raise HTTPException(400, "Explicit confirmation required: resend with confirm=true after reviewing the alert")
    if not al["trigger_eligible"]:
        raise HTTPException(409, f"This alert cannot start a simulation: {al['trigger_reason']}")
    b = _bundle()
    try:
        sc = get_scenario(b.dataset, req.scenario_id)
    except KeyError:
        raise HTTPException(404, f"Unknown scenario '{req.scenario_id}'")
    if req.entry_node not in b.graph:
        raise HTTPException(422, f"Unknown campus component '{req.entry_node}'")
    p = {e.node: e.initial_probability for e in sc.entry_points}
    p0 = p.get(req.entry_node, sum(p.values()) / len(p))
    cfg = SimulationConfig(scenario_id=sc.id, trials=req.trials, seed=req.seed, control_set=req.control_set, extra_controls=req.extra_controls,
                           reactive=req.reactive,
                           entry_override=[EntryPoint(node=req.entry_node, initial_probability=p0,
                                                      rationale=f"Public-dataset alert {alert_id} (user-confirmed, analyst-chosen scenario/entry); probability from scenario definition, not ML confidence")])
    try:
        res = run_simulation(b.graph, sc, cfg).model_dump(mode="json")
    except ValueError as e:
        raise HTTPException(422, str(e))
    RESULTS[res["simulation_id"]] = res
    RESULTS.move_to_end(res["simulation_id"])
    while len(RESULTS) > MAX_STORED:
        RESULTS.popitem(last=False)
    al["status"], al["simulation_id"] = "confirmed_simulated", res["simulation_id"]
    al["campus_mapping"] = {"scenario_id": sc.id, "entry_node": req.entry_node, "chosen_by": "analyst", "initial_probability": p0}
    s = res["summary"]
    return {"alert": al, "simulation_id": res["simulation_id"], "scenario_id": sc.id, "entry_point": {"node": req.entry_node, "initial_probability": p0},
            "summary": {k: s[k] for k in ("expected_compromised_components", "probability_reach_critical_asset", "expected_impact_score")}}
