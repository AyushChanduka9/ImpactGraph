"""Mitigation strategy comparison (paired seeds) with transparent ranking.

Strategies (each evaluated with the SAME seed/trials => common random numbers):
  no_mitigation         no controls
  baseline_controls     deployed baseline controls
  candidate_preventive  baseline + candidate preventive controls (relevant to the scenario)
  reactive_containment  baseline + time-based reactive containment
  combined              baseline + candidate preventive + reactive containment

Ranking (no composite/opaque score):
  1. strategies whose containment cut-set violates a hard continuity rule are marked inadmissible and excluded;
  2. admissible strategies are sorted by residual expected impact (lower is better), ties by lower cost;
  3. cost (relative effort units), operational impact index and risk reduction are shown next to every rank;
  4. Pareto-efficient strategies on (impact, cost, operational impact) are flagged;
  5. a second list orders strategies by impact reduction (vs baseline) per cost unit.
Cost and operational-impact numbers are HYPOTHETICAL.
"""
from __future__ import annotations

import numpy as np

from impactgraph.models import AttackScenario

from .compare import candidate_preventive_ids
from .engine import simulate_raw, summarize
from .reactive import ReactiveConfig, default_action_ids
from .schemas import DEFAULT_IMPACT_WEIGHTS, SimulationConfig

STRATEGIES = ["no_mitigation", "baseline_controls", "candidate_preventive", "reactive_containment", "combined"]
DESCRIPTIONS = {
    "no_mitigation": "No security controls at all (reference worst case).",
    "baseline_controls": "Currently deployed baseline controls only.",
    "candidate_preventive": "Baseline plus all candidate preventive controls relevant to the scenario.",
    "reactive_containment": "Baseline plus time-based reactive containment (detection -> response -> isolation).",
    "combined": "Baseline plus candidate preventive controls plus reactive containment.",
}


def _cost_ops(g, preventive_ids, actions):
    ctl = g.graph["controls"]
    costs = [ctl[c]["implementation_cost"] for c in preventive_ids] + [a.cost for a in actions]
    ops = [ctl[c]["operational_impact"] for c in preventive_ids] + [a.ops for a in actions]
    resid = 1.0
    for o in ops:
        resid *= 1 - o
    return float(sum(costs)), float(1 - resid)


def strategy_configs(g, sc: AttackScenario, base: SimulationConfig, reactive: ReactiveConfig | None = None,
                     preventive: list[str] | None = None) -> dict[str, SimulationConfig]:
    rc = reactive or ReactiveConfig()
    prev = preventive if preventive is not None else candidate_preventive_ids(g, sc)
    b = base.model_copy(update={"scenario_id": sc.id, "reactive": None, "extra_controls": []})
    return {
        "no_mitigation": b.model_copy(update={"control_set": "none"}),
        "baseline_controls": b.model_copy(update={"control_set": "baseline"}),
        "candidate_preventive": b.model_copy(update={"control_set": "baseline", "extra_controls": prev}),
        "reactive_containment": b.model_copy(update={"control_set": "baseline", "reactive": rc}),
        "combined": b.model_copy(update={"control_set": "baseline", "extra_controls": prev, "reactive": rc}),
    }


def _row(name, raw, res):
    g = raw.g
    s, br, av = res.summary, res.blast_radius["components_per_trial"], res.availability
    st = (res.reactive or {}).get("statistics") if res.reactive else None
    prev_added = [c["id"] for c in res.controls["applied"] if not g.graph["controls"][c["id"]]["deployed"]]
    cost, ops = _cost_ops(g, prev_added, raw.actions)
    cont = av["continuity"]
    return {
        "strategy": name, "description": DESCRIPTIONS[name],
        "preventive_controls_added": prev_added, "reactive_actions": [a.id for a in raw.actions],
        "implementation_cost_units": cost, "operational_impact_index": ops,
        "metrics": {
            "expected_compromised_components": s["expected_compromised_components"],
            "probability_reach_critical_asset": s["probability_reach_critical_asset"],
            "expected_impact_score": s["expected_impact_score"], "expected_impact_fraction": s["expected_impact_fraction"],
            "blast_radius_mean": br["mean"], "blast_radius_p95": br["p95"],
            "detection_step_mean": st["detection_step"]["mean"] if st and st["detection_step"] else None,
            "containment_effective_step_mean": st["containment_effective_step"]["mean"] if st and st["containment_effective_step"] else None,
            "components_compromised_before_containment_mean": st["components_compromised_before_containment"]["mean"] if st and st["components_compromised_before_containment"] else None,
            "probability_detected": st["probability_detected"] if st else None,
        },
        "service_availability": {
            "expected_services_potentially_affected": av["expected_services_potentially_affected"],
            "expected_essential_services_potentially_affected": av["expected_essential_services_potentially_affected"],
            "probability_any_essential_service_affected": av["probability_any_essential_service_affected"],
            "expected_critical_dependencies_disrupted": av["expected_critical_dependencies_disrupted"]},
        "essential_service_continuity": {
            "admissible": cont["admissible"], "hard_rules_satisfied": f"{cont['hard_rules_satisfied']}/{cont['hard_rules_total']}",
            "legitimate_paths_preserved_fraction": cont["legitimate_paths_preserved"] / cont["legitimate_paths_total"] if cont["legitimate_paths_total"] else 1.0,
            "relationships_cut": cont["cut_relationships"], "explanation": cont["explanation"]},
    }


def _pareto(rows):
    pts = {r["strategy"]: (r["metrics"]["expected_impact_score"], r["implementation_cost_units"], r["operational_impact_index"]) for r in rows}
    out = set()
    for a, pa in pts.items():
        if not any(all(pb[i] <= pa[i] for i in range(3)) and any(pb[i] < pa[i] for i in range(3)) for b, pb in pts.items() if b != a):
            out.add(a)
    return out


def compare_strategies(g, sc: AttackScenario, base: SimulationConfig, reactive: ReactiveConfig | None = None,
                       preventive: list[str] | None = None) -> dict:
    cfgs = strategy_configs(g, sc, base, reactive, preventive)
    raws = {n: simulate_raw(g, sc, c) for n, c in cfgs.items()}
    res = {n: summarize(r) for n, r in raws.items()}
    rows = {n: _row(n, raws[n], res[n]) for n in STRATEGIES}
    i0, ib = rows["no_mitigation"]["metrics"]["expected_impact_score"], rows["baseline_controls"]["metrics"]["expected_impact_score"]
    c0 = raws["no_mitigation"].comp.sum(1)
    cb = raws["baseline_controls"].comp.sum(1)
    for n, r in rows.items():
        i = r["metrics"]["expected_impact_score"]
        r["relative_risk_reduction_vs_no_mitigation"] = (i0 - i) / i0 if i0 else 0.0
        r["relative_risk_reduction_vs_baseline"] = (ib - i) / ib if ib else 0.0
        r["impact_reduction_vs_baseline"] = ib - i
        k = raws[n].comp.sum(1)
        r["paired_vs_no_mitigation"] = {"trials_smaller_blast": int((k < c0).sum()), "trials_equal": int((k == c0).sum()), "trials_larger_blast": int((k > c0).sum())}
        r["paired_vs_baseline"] = {"trials_smaller_blast": int((k < cb).sum()), "trials_equal": int((k == cb).sum()), "trials_larger_blast": int((k > cb).sum())}
    admissible = [r for r in rows.values() if r["essential_service_continuity"]["admissible"]]
    inadmissible = [r["strategy"] for r in rows.values() if not r["essential_service_continuity"]["admissible"]]
    pareto = _pareto(admissible)
    ranked = sorted(admissible, key=lambda r: (r["metrics"]["expected_impact_score"], r["implementation_cost_units"], r["strategy"]))
    ranking = [{"rank": i + 1, "strategy": r["strategy"], "residual_expected_impact": r["metrics"]["expected_impact_score"],
                "relative_risk_reduction_vs_no_mitigation": r["relative_risk_reduction_vs_no_mitigation"],
                "implementation_cost_units": r["implementation_cost_units"], "operational_impact_index": r["operational_impact_index"],
                "pareto_efficient": r["strategy"] in pareto} for i, r in enumerate(ranked)]
    value = sorted([r for r in admissible if r["implementation_cost_units"] > 0 and r["impact_reduction_vs_baseline"] > 0],
                   key=lambda r: (-r["impact_reduction_vs_baseline"] / r["implementation_cost_units"], r["strategy"]))
    value_rank = [{"rank": i + 1, "strategy": r["strategy"], "impact_reduction_vs_baseline": r["impact_reduction_vs_baseline"],
                   "cost_units": r["implementation_cost_units"],
                   "impact_reduction_per_cost_unit": r["impact_reduction_vs_baseline"] / r["implementation_cost_units"]} for i, r in enumerate(value)]
    return {
        "scenario_id": sc.id, "trials": base.trials, "seed": base.seed, "strategies": [rows[n] for n in STRATEGIES],
        "ranking": ranking, "ranking_by_value_for_cost": value_rank, "inadmissible_strategies": inadmissible,
        "ranking_method": ["Inadmissible strategies (hard continuity violated) are excluded and listed.",
                           "Admissible strategies sorted by residual expected impact score (ascending); ties by lower cost, then name.",
                           "Cost and operational-impact columns are shown, not folded into a score; Pareto-efficient strategies on (impact, cost, ops) are flagged.",
                           "ranking_by_value_for_cost orders strategies by impact reduction vs baseline per cost unit."],
        "assumptions": ["All probabilities, effectiveness, delay, cost and operational-impact values are HYPOTHETICAL assumptions.",
                        "Same seed and trial layout for every strategy (common random numbers): stronger controls never enlarge a trial's compromise set.",
                        "Operational impact index combines per-control burden as 1 - prod(1 - burden_i).",
                        "Expected impact = sum of criticality-weighted compromised components (weights doubling per level)."],
        "continuity_note": "Reactive actions never cut essential relationships and are filtered so every hard continuity rule still holds.",
    }


def rank_controls(g, sc: AttackScenario, base: SimulationConfig, reactive: ReactiveConfig | None = None) -> list[dict]:
    """Marginal value of each single control on top of the baseline (one-at-a-time, paired seeds)."""
    weights = base.impact_weights or DEFAULT_IMPACT_WEIGHTS
    nd = [g.nodes[n] for n in sorted(g.nodes)]
    w = np.array([weights.get(d["criticality"], DEFAULT_IMPACT_WEIGHTS[d["criticality"]]) for d in nd])
    crit = np.array([d["criticality"] >= base.critical_threshold for d in nd])

    def quick(cfg):
        raw = simulate_raw(g, sc, cfg)
        return float((raw.comp @ w).mean()), float(raw.comp[:, crit].any(1).mean()), float(raw.comp.sum(1).mean()), raw
    b = base.model_copy(update={"scenario_id": sc.id, "reactive": None, "extra_controls": [], "control_set": "baseline"})
    i0, p0, n0, _ = quick(b)
    out = []
    for cid in candidate_preventive_ids(g, sc):
        i, p, n, _ = quick(b.model_copy(update={"extra_controls": [cid]}))
        c = g.graph["controls"][cid]
        out.append({"control": cid, "name": c["name"], "type": c["type"], "category": "preventive", "impact_reduction": i0 - i,
                    "critical_probability_reduction": p0 - p, "compromised_components_reduction": n0 - n,
                    "cost_units": c["implementation_cost"], "operational_impact": c["operational_impact"], "admissible": True})
    rc = reactive or ReactiveConfig()
    for aid in default_action_ids(g):
        i, p, n, raw = quick(b.model_copy(update={"reactive": rc.model_copy(update={"controls": [aid]})}))
        a = raw.actions[0]
        out.append({"control": aid, "name": a.name, "type": a.kind, "category": "reactive", "impact_reduction": i0 - i,
                    "critical_probability_reduction": p0 - p, "compromised_components_reduction": n0 - n,
                    "cost_units": a.cost, "operational_impact": a.ops, "admissible": True})
    for r in out:
        r["impact_reduction_per_cost_unit"] = r["impact_reduction"] / r["cost_units"] if r["cost_units"] else None
    return sorted(out, key=lambda r: (-r["impact_reduction"], r["control"]))
