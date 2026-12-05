"""Service-availability / continuity analysis and reactive-containment reporting.

Kept separate from the cybersecurity metrics: compromise probability, impact and risk live in ``summary``;
service availability and continuity live here.  'Potentially affected' means the service or one of its essential
dependencies is compromised in a trial (integrity/availability at risk); it is not a measured outage.
"""
from __future__ import annotations

import numpy as np

from impactgraph.continuity import evaluate_cut

ESSENTIAL_DEP_TYPES = {"data_access", "authentication", "service_dependency", "api_integration"}


def _stats(a):
    a = np.asarray(a, dtype=float)
    if a.size == 0:
        return None
    return {"mean": float(a.mean()), "median": float(np.median(a)), "min": float(a.min()), "max": float(a.max())}


def cut_set(raw) -> set[str]:
    cut = set(raw.cfg.blocked_relationships)
    for a in raw.actions:
        cut |= set(a.cut_edges)
    return cut


def availability_analysis(raw, essential_threshold: int = 4) -> dict:
    g, comp = raw.g, raw.comp
    T = comp.shape[0]
    idx = raw.nidx
    apps = [n for n in raw.node_ids if g.nodes[n]["type"] == "application"]
    deps: dict[str, set[str]] = {}
    for a in apps:
        d = {v for _, v, _, e in g.out_edges(a, keys=True, data=True) if e["essential"] and e["type"] in ESSENTIAL_DEP_TYPES}
        d |= {v for _, v, e in g.out_edges(a, data=True) if e["type"] == "hosted_on"}
        deps[a] = d
    per, aff_matrix = [], []
    for a in apps:
        self_c = comp[:, idx[a]]
        dep_c = comp[:, [idx[x] for x in deps[a]]].any(1) if deps[a] else np.zeros(T, bool)
        aff = self_c | dep_c
        aff_matrix.append(aff)
        per.append({"id": a, "name": g.nodes[a]["name"], "criticality": g.nodes[a]["criticality"],
                    "p_self_compromised": float(self_c.mean()), "p_dependency_compromised": float(dep_c.mean()),
                    "p_potentially_affected": float(aff.mean()), "essential_dependencies": sorted(deps[a])})
    aff = np.stack(aff_matrix, 1) if aff_matrix else np.zeros((T, 0), bool)
    ess = [i for i, a in enumerate(apps) if g.nodes[a]["criticality"] >= essential_threshold]
    ess_dep_nodes = sorted({x for i in ess for x in deps[apps[i]]})
    dep_comp = comp[:, [idx[x] for x in ess_dep_nodes]].sum(1) if ess_dep_nodes else np.zeros(T)
    cuts = cut_set(raw)
    verdict = evaluate_cut(g, g.graph.get("continuity_rules", []), cuts)
    return {
        "definition": "service potentially affected = the application or any essential dependency (essential data/auth/service/API edges, hosting platform) is compromised",
        "services_considered": len(apps), "essential_service_threshold": essential_threshold,
        "essential_services": [apps[i] for i in ess],
        "expected_services_potentially_affected": float(aff.sum(1).mean()),
        "expected_essential_services_potentially_affected": float(aff[:, ess].sum(1).mean()) if ess else 0.0,
        "expected_essential_services_available_fraction": float(1 - aff[:, ess].mean()) if ess else 1.0,
        "probability_any_essential_service_affected": float(aff[:, ess].any(1).mean()) if ess else 0.0,
        "expected_critical_dependencies_disrupted": float(dep_comp.mean()),
        "critical_dependency_nodes": ess_dep_nodes,
        "per_service": sorted(per, key=lambda x: (-x["p_potentially_affected"], x["id"])),
        "continuity": {"cut_relationships": len(cuts), "admissible": verdict.admissible,
                       "hard_rules_satisfied": verdict.rules_satisfied, "hard_rules_total": verdict.rules_total,
                       "legitimate_paths_preserved": verdict.paths_preserved, "legitimate_paths_total": verdict.paths_total,
                       "network_cut_fraction": verdict.network_cut_fraction, "violations": verdict.violations,
                       "explanation": verdict.explanation},
    }


def reactive_report(raw) -> dict | None:
    rc = raw.cfg.reactive
    if rc is None:
        return None
    from .engine import simulate_raw  # local import: engine imports this module
    T = raw.comp.shape[0]
    dd, rd, idl = rc.detection_delay, rc.response_delay, rc.isolation_delay
    trig = raw.trig_step
    triggered = trig >= 0
    det = raw.detected & triggered
    det_step, resp_step, eff_step = trig + dd, trig + dd + rd, trig + dd + rd + idl
    depth = raw.depth
    before = np.array([(((depth[i] >= 0) & (depth[i] < eff_step[i])).sum()) for i in range(T)])
    after = np.array([((depth[i] >= eff_step[i]).sum()) for i in range(T)])
    scope_mask = np.zeros(len(raw.node_ids), bool)
    blocked_src = set()
    for a in raw.actions:
        for ti in a.blocked_transitions:
            blocked_src.add(raw.nidx[raw.table[ti].src])
    for s in blocked_src:
        scope_mask[s] = True
    isolated = raw.comp[:, scope_mask].sum(1) if scope_mask.any() else np.zeros(T)
    cf = simulate_raw(raw.g, raw.sc, raw.cfg.model_copy(update={"reactive": None}))
    extra = (raw.comp & ~cf.comp).any()
    cf_n, n = cf.comp.sum(1), raw.comp.sum(1)
    sample = None
    for i in np.nonzero(det & (n > 0))[0][:1]:
        evs = [{"step": int(depth[i, j]), "event": "compromise", "node": raw.node_ids[j]} for j in np.nonzero(raw.comp[i])[0]]
        evs += [{"step": int(det_step[i]), "event": "suspicious activity detected"},
                {"step": int(resp_step[i]), "event": "containment response initiated"},
                {"step": int(eff_step[i]), "event": "isolation effective"}]
        sample = {"trial": int(i), "trigger_step": int(trig[i]), "events": sorted(evs, key=lambda e: (e["step"], e["event"] != "compromise", e.get("node", "")))}
    actions = []
    for a in raw.actions:
        actions.append({"id": a.id, "kind": a.kind, "name": a.name, "effectiveness": a.effectiveness, "scope_nodes": sorted(a.scope_nodes),
                        "candidate_relationships": len(a.candidate_edges), "blocked_relationships": a.cut_edges,
                        "blocked_transitions": len(a.blocked_transitions), "kept_for_continuity": a.rejected[:50],
                        "kept_for_continuity_count": len(a.rejected), "implementation_cost": a.cost, "operational_impact": a.ops})
    return {
        "mode": "discrete steps (1 hop = 1 step)", "parameters": rc.model_dump(mode="json"),
        "reference_timeline": [{"step": 0, "event": "initial compromise (trigger at step 0 for first_compromise)"},
                               {"step": 1, "event": "attack propagates to accessible components"},
                               {"step": dd, "event": "suspicious activity detected (trigger step + detection_delay)"},
                               {"step": dd + rd, "event": "containment response initiated (+ response_delay)"},
                               {"step": dd + rd + idl, "event": "isolation becomes effective (+ isolation_delay)"}],
        "actions": actions,
        "statistics": {
            "probability_trigger_occurred": float(triggered.mean()), "probability_detected": float(det.mean()),
            "detection_step": _stats(det_step[det]), "response_step": _stats(resp_step[det]), "containment_effective_step": _stats(eff_step[det]),
            "components_compromised_before_containment": _stats(before[det]), "components_compromised_after_containment_effective": _stats(after[det]),
            "expected_compromised_components_all_trials": float(n.mean()),
            "components_isolated_by_containment": _stats(isolated[det]),
        },
        "counterfactual_without_containment": {
            "expected_compromised_components": float(cf_n.mean()), "mean_components_prevented_per_trial": float((cf_n - n).mean()),
            "trials_with_fewer_compromises": int((n < cf_n).sum()), "trials_equal": int((n == cf_n).sum()),
            "trials_with_more_compromises": int((n > cf_n).sum()),
            "already_compromised_remain_compromised": bool(not extra and True),
            "note": "same seed => common random numbers; containment can only remove later compromises, never revert earlier ones"},
        "sample_timeline": sample,
        "assumptions": ["1 hop = 1 step; detection is a deterministic trigger event (+ assumed detection probability), no ML",
                        "containment blocks only relationships in the action's scope, never essential relationships, never a hard continuity rule",
                        "effectiveness/delay/cost values are HYPOTHETICAL"],
    }
