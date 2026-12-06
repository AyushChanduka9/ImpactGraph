"""Regenerate every number used in the paper from the current ImpactGraph code.

Run from the repository root:  python paper/scripts/generate_results.py
Writes paper/results/results.json. SBOM imports and ML models go to a temporary directory, so the
backend's own data_store / model_store are never modified.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TMP = Path(tempfile.mkdtemp(prefix="ig_paper_"))
os.environ["IMPACTGRAPH_DATA_DIR"] = str(TMP / "data")
os.environ["IMPACTGRAPH_MODEL_DIR"] = str(TMP / "models")
os.environ["IMPACTGRAPH_PUBLIC_MODEL_DIR"] = str(TMP / "models_unsw")
sys.path.insert(0, str(ROOT / "backend"))

import numpy as np  # noqa: E402

from impactgraph.adapters import load_dataset  # noqa: E402
from impactgraph.graph import build_graph, summarize as graph_summary  # noqa: E402
from impactgraph.sbom import import_sbom, merged_dataset  # noqa: E402
from impactgraph.simulation import (ReactiveConfig, SimulationConfig, compare_strategies, get_scenario,  # noqa: E402
                                    rank_controls, run_simulation)

OUT = ROOT / "paper" / "results"
OUT.mkdir(parents=True, exist_ok=True)
SEED, TRIALS = 42, 2000


def bundle():
    return build_graph(merged_dataset(load_dataset("synthetic_campus")))


def brief(r):
    s, b = r.summary, r.blast_radius
    return {
        "p_any_entry": s["probability_any_entry_compromised"],
        "expected_compromised": s["expected_compromised_components"],
        "expected_devices": s["expected_devices_affected"],
        "p_critical": s["probability_reach_critical_asset"],
        "expected_impact": s["expected_impact_score"],
        "max_impact": s["max_possible_impact_score"],
        "impact_fraction": s["expected_impact_fraction"],
        "blast": b["components_per_trial"],
        "blast_given_entry": b["components_per_trial_given_entry_compromised"],
        "zones_reached": b["zones_reached_per_trial"],
        "max_hop_depth": b["max_hop_depth"],
        "histogram": b["histogram_components"],
        "top_nodes": [{"id": n.id, "name": n.name, "type": n.type, "zone": n.zone, "criticality": n.criticality,
                       "p": n.compromise_probability, "lo": n.ci95_low, "hi": n.ci95_high, "risk": n.risk_contribution}
                      for n in sorted(r.nodes, key=lambda n: -n.compromise_probability)[:10]],
        "top_paths": [{"p": p.probability, "target": p.target, "nodes": p.nodes, "hops": p.hops} for p in r.top_paths[:5]],
        "zones": sorted(r.zones, key=lambda z: -z["probability_any_compromised"]),
        "availability": {k: r.availability[k] for k in ("expected_services_potentially_affected",
                                                         "expected_essential_services_potentially_affected",
                                                         "probability_any_essential_service_affected")},
        "timing": r.timing,
    }


def main():
    res: dict = {"generated_at": time.strftime("%Y-%m-%d %H:%M"), "seed": SEED, "trials": TRIALS}
    b = bundle()
    g, ds = b.graph, b.dataset
    res["dataset"] = graph_summary(g)
    res["zones"] = {zid: z["name"] for zid, z in g.graph["zones"].items()}
    res["continuity_rules"] = len(ds.continuity_rules)
    res["controls"] = [{"id": c.id, "name": c.name, "type": str(c.type), "category": str(c.category),
                        "deployed": c.deployed, "effectiveness": c.assumed_effectiveness}
                       for c in ds.controls]
    res["scenarios"] = [{"id": s.id, "name": s.name, "category": s.category, "mitre": s.mitre_techniques, "targets": s.target_assets,
                         "entries": [{"node": e.node, "p0": e.initial_probability} for e in s.entry_points],
                         "rules": [{"rel": str(t.relationship_type), "dir": str(t.direction)} for t in s.transition_rules]}
                        for s in ds.scenarios]

    # 1. baseline run per scenario
    res["runs"] = {}
    for s in ds.scenarios:
        r = run_simulation(g, s, SimulationConfig(scenario_id=s.id, trials=TRIALS, seed=SEED))
        res["runs"][s.id] = brief(r)
        print("run", s.id, round(r.summary["expected_compromised_components"], 2))

    # 2. five-strategy mitigation comparison per scenario
    res["mitigation"] = {}
    for s in ds.scenarios:
        out = compare_strategies(g, s, SimulationConfig(scenario_id=s.id, trials=TRIALS, seed=SEED), ReactiveConfig())
        res["mitigation"][s.id] = {
            "strategies": [{"strategy": x["strategy"], **x["metrics"], "cost": x["implementation_cost_units"],
                            "ops": x["operational_impact_index"], "rrr": x["relative_risk_reduction_vs_no_mitigation"],
                            "rules": x["essential_service_continuity"]["hard_rules_satisfied"],
                            "paired_vs_none": x["paired_vs_no_mitigation"],
                            "preventive_added": x["preventive_controls_added"], "reactive_actions": x["reactive_actions"]}
                           for x in out["strategies"]],
            "ranking": out["ranking"], "inadmissible": out["inadmissible_strategies"]}
        print("mitigation", s.id)

    # 3. single-control marginal value (student device)
    sd = get_scenario(ds, "sc-student-device")
    res["rank_controls"] = rank_controls(g, sd, SimulationConfig(scenario_id=sd.id, trials=TRIALS, seed=SEED), ReactiveConfig())

    # 4. convergence: estimate vs number of trials, and seed-to-seed spread at 2,000 trials
    conv = []
    for n in (100, 250, 500, 1000, 2000, 5000, 10000):
        r = run_simulation(g, sd, SimulationConfig(scenario_id=sd.id, trials=n, seed=SEED, record_trials=0))
        bl = r.blast_radius["components_per_trial"]
        conv.append({"trials": n, "mean": bl["mean"], "se": bl["std"] / np.sqrt(n), "p_critical": r.summary["probability_reach_critical_asset"]})
    seeds = []
    for sd_ in range(1, 11):
        r = run_simulation(g, sd, SimulationConfig(scenario_id=sd.id, trials=TRIALS, seed=sd_, record_trials=0))
        seeds.append({"seed": sd_, "mean": r.summary["expected_compromised_components"], "p_critical": r.summary["probability_reach_critical_asset"]})
    res["convergence"] = {"by_trials": conv, "by_seed": seeds}

    # 5. sensitivity: detection delay and containment effectiveness (reactive containment, student device)
    sens_delay = []
    for d in range(0, 7):
        r = run_simulation(g, sd, SimulationConfig(scenario_id=sd.id, trials=TRIALS, seed=SEED, record_trials=0,
                                                   reactive=ReactiveConfig(detection_delay=d)))
        sens_delay.append({"detection_delay": d, "expected_compromised": r.summary["expected_compromised_components"],
                           "expected_impact": r.summary["expected_impact_score"], "p_critical": r.summary["probability_reach_critical_asset"]})
    sens_eff = []
    for e in (0.0, 0.2, 0.4, 0.6, 0.8, 1.0):
        r = run_simulation(g, sd, SimulationConfig(scenario_id=sd.id, trials=TRIALS, seed=SEED, record_trials=0,
                                                   reactive=ReactiveConfig(containment_effectiveness=e)))
        sens_eff.append({"effectiveness": e, "expected_compromised": r.summary["expected_compromised_components"],
                         "expected_impact": r.summary["expected_impact_score"]})
    res["sensitivity"] = {"detection_delay": sens_delay, "containment_effectiveness": sens_eff}

    # 6. benchmark (best of 5)
    bench = []
    for s in ds.scenarios:
        for n in (2000, 10000):
            best = None
            for _ in range(5):
                t = run_simulation(g, s, SimulationConfig(scenario_id=s.id, trials=n, seed=SEED, record_trials=0)).timing
                best = t if best is None or t["total_seconds"] < best["total_seconds"] else best
            bench.append({"scenario": s.id, "trials": n, **best})
    res["benchmark"] = bench

    # 7. SBOM case study (temporary data dir)
    sample = ROOT / "backend" / "impactgraph" / "data" / "sboms" / "sample_nodejs_student_portal.cdx.json"
    rec, _ = import_sbom(load_dataset("synthetic_campus"), json.loads(sample.read_text(encoding="utf-8")), "app-student-portal", sample.name)
    b2 = bundle()
    g2 = b2.graph
    s2 = get_scenario(b2.dataset, "sc-dependency-compromise")
    from impactgraph.models import EntryPoint
    r = run_simulation(g2, s2, SimulationConfig(scenario_id=s2.id, trials=TRIALS, seed=SEED,
                                                entry_override=[EntryPoint(node="pkg-npm-qs-6-7-0", initial_probability=1.0)]))
    probs = {n.id: n.compromise_probability for n in r.nodes}
    res["sbom"] = {"summary": rec.summary.model_dump(), "nodes_after": g2.number_of_nodes(), "edges_after": g2.number_of_edges(),
                   "entry": "pkg-npm-qs-6-7-0", "run": brief(r),
                   "selected": {k: probs.get(k) for k in ("pkg-express", "pkg-npm-body-parser-1-19-0", "app-student-portal", "app-faculty-portal", "db-student-records")}}
    print("sbom done")

    # 8. ML detection: campus telemetry models and UNSW-NB15 benchmark models (temporary model dirs)
    from impactgraph.ml.models import train_models as train_campus
    meta = train_campus(g)
    res["ml_campus"] = {k: meta[k] for k in ("n_train", "n_test", "n_estimators", "contamination", "features", "classes",
                                             "train_class_counts", "test_class_counts", "metrics", "train_seconds")}
    from impactgraph.ml_public.models import train_models as train_unsw
    res["ml_unsw"] = train_unsw(save=True)
    print("ml done")

    (OUT / "results.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
    print("wrote", OUT / "results.json", "tmp", TMP)


if __name__ == "__main__":
    main()
