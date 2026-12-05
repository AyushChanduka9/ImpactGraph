"""Before/after comparison with common random numbers (same seed, same trial layout)."""
from __future__ import annotations

import numpy as np

from impactgraph.models import AttackScenario

from .engine import simulate_raw, summarize
from .schemas import SimulationConfig

KEYS = ["expected_compromised_components", "expected_devices_affected", "probability_reach_critical_asset",
        "expected_critical_assets_compromised", "expected_impact_score", "expected_impact_fraction"]


def candidate_preventive_ids(g, sc: AttackScenario) -> list[str]:
    rel = {str(t) for t in sc.relevant_control_types}
    return sorted(c["id"] for c in g.graph["controls"].values()
                  if not c["deployed"] and c["category"] == "preventive" and c["type"] in rel)


def default_variants(g, sc: AttackScenario) -> dict[str, dict]:
    return {"no_controls": {"control_set": "none"},
            "baseline": {"control_set": "baseline"},
            "baseline_plus_candidate_preventive": {"control_set": "baseline", "extra_controls": candidate_preventive_ids(g, sc)}}


def compare(g, sc: AttackScenario, base: SimulationConfig, variants: dict[str, dict]) -> dict:
    runs = {}
    for name, over in variants.items():
        cfg = SimulationConfig.model_validate({**base.model_dump(), **over, "scenario_id": sc.id})
        runs[name] = simulate_raw(g, sc, cfg)
    results = {n: summarize(r) for n, r in runs.items()}
    names = list(runs)
    ref = names[0]
    out = {"scenario_id": sc.id, "trials": base.trials, "seed": base.seed, "reference": ref, "variants": [], "paired": {}}
    for n in names:
        s = results[n].summary
        row = {"name": n, "controls_applied": [c["id"] for c in results[n].controls["applied"]],
               "metrics": {k: s[k] for k in KEYS}, "blast_radius_p95": results[n].blast_radius["components_per_trial"]["p95"]}
        if n != ref:
            r0 = results[ref].summary
            row["delta_vs_reference"] = {k: s[k] - r0[k] for k in KEYS}
            row["relative_change_vs_reference"] = {k: (s[k] - r0[k]) / r0[k] if r0[k] else None for k in KEYS}
            a, b = runs[ref].comp.sum(1), runs[n].comp.sum(1)
            out["paired"][n] = {"trials_smaller_blast": int((b < a).sum()), "trials_equal": int((b == a).sum()),
                                "trials_larger_blast": int((b > a).sum()),
                                "note": "same seed => common random numbers; stronger controls cannot enlarge a trial's compromise set"}
            p0 = {x.id: x.compromise_probability for x in results[ref].nodes}
            red = sorted(((x.id, p0[x.id] - x.compromise_probability) for x in results[n].nodes), key=lambda t: (-t[1], t[0]))
            row["largest_node_probability_reductions"] = [{"node": i, "reduction": d} for i, d in red[:10] if d > 0]
        out["variants"].append(row)
    out["results"] = {n: results[n].model_dump(mode="json") for n in names}
    return out
