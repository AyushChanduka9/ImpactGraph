"""ImpactGraph CLI.

  python -m impactgraph.cli summary
  python -m impactgraph.cli scenarios
  python -m impactgraph.cli simulate <scenario_id> [--trials N] [--seed S] [--controls none|baseline] [--extra ID ...] [--json FILE]
  python -m impactgraph.cli compare <scenario_id> [--trials N] [--seed S] [--json FILE]
  python -m impactgraph.cli benchmark [--trials 2000 10000]
"""
from __future__ import annotations

import argparse
import json
import sys
import time

from impactgraph.adapters import load_dataset
from impactgraph.continuity import check_continuity
from impactgraph.graph import build_graph, summarize
from impactgraph.simulation import (MAX_TRIALS, SimulationConfig, compare, default_variants, get_scenario,
                                    run_simulation)


def _bundle():
    from impactgraph.sbom import merged_dataset
    return build_graph(merged_dataset(load_dataset("synthetic_campus")))  # base dataset + persisted SBOM imports


def cmd_summary(a):
    b = _bundle()
    print(b.dataset.metadata.disclaimer)
    print(json.dumps(summarize(b.graph), indent=2))
    print(f"validation: {len(b.report.errors)} errors, {len(b.report.warnings)} warnings")
    results = check_continuity(b.graph, b.dataset.continuity_rules)
    for r in results:
        print(f"[{'OK ' if r.satisfied else 'FAIL'}] {r.rule_id}: {r.name}")
    return 0 if all(r.satisfied for r in results) else 1


def cmd_scenarios(a):
    for s in _bundle().dataset.scenarios:
        print(f"{s.id:26} {s.category:30} entries={len(s.entry_points)} rules={len(s.transition_rules)}  {s.name}")
    return 0


def _print_result(r):
    s, sc = r.summary, r.scenario
    print(f"\n{sc['name']} [{sc['id']}]  trials={s['trials']} seed={s['seed']} controls={r.config.control_set}"
          f"{'+' + ','.join(r.config.extra_controls) if r.config.extra_controls else ''}  id={r.simulation_id}")
    print("NOTE: probabilities are HYPOTHETICAL model assumptions.")
    print(f"  P(any entry compromised)         {s['probability_any_entry_compromised']:.3f}")
    print(f"  expected compromised components  {s['expected_compromised_components']:.2f}")
    print(f"  expected devices affected (upper bound) {s['expected_devices_affected']:.0f}")
    print(f"  P(reach critical asset)          {s['probability_reach_critical_asset']:.3f}")
    print(f"  expected impact score            {s['expected_impact_score']:.1f} / {s['max_possible_impact_score']:.0f} "
          f"({s['expected_impact_fraction']:.1%})")
    b = r.blast_radius["components_per_trial"]
    print(f"  blast radius  mean {b['mean']:.1f}  median {b['median']:.0f}  p95 {b['p95']:.0f}  max {b['max']:.0f}")
    print("  top nodes by compromise probability:")
    for n in sorted(r.nodes, key=lambda n: -n.compromise_probability)[:10]:
        print(f"    {n.id:28} P={n.compromise_probability:.3f}  impact_w={n.impact_weight:g}  risk={n.risk_contribution:.2f}")
    print("  top attack paths:")
    for p in r.top_paths[:5]:
        print(f"    {p.probability:.3f}  -> {p.target}: {' > '.join(p.nodes)}")
    t = r.timing
    if r.reactive:
        st = r.reactive["statistics"]
        cf = r.reactive["counterfactual_without_containment"]
        print(f"  reactive: P(detected)={st['probability_detected']:.2f} detection step={st['detection_step']['mean'] if st['detection_step'] else '-'} "
              f"containment effective step={st['containment_effective_step']['mean'] if st['containment_effective_step'] else '-'}")
        print(f"            compromised before containment={st['components_compromised_before_containment']['mean']:.2f}  "
              f"prevented vs no containment={cf['mean_components_prevented_per_trial']:.2f}/trial  (trials with more compromise: {cf['trials_with_more_compromises']})")
        for a_ in r.reactive["actions"]:
            print(f"            action {a_['id']:28} blocks {len(a_['blocked_relationships']):3} relationships, kept {a_['kept_for_continuity_count']} for continuity")
    c = r.availability["continuity"]
    print(f"  availability: essential services potentially affected={r.availability['expected_essential_services_potentially_affected']:.2f}; "
          f"continuity rules {c['hard_rules_satisfied']}/{c['hard_rules_total']}, legitimate paths {c['legitimate_paths_preserved']}/{c['legitimate_paths_total']}")
    print(f"  timing: {t['total_seconds']:.2f}s total ({t['ms_per_trial']:.3f} ms/trial, setup {t['setup_seconds']:.2f}s)")


def _cfg(a, **kw):
    return SimulationConfig(scenario_id=a.scenario, trials=a.trials, seed=a.seed, **kw)


def cmd_simulate(a):
    b = _bundle()
    sc = get_scenario(b.dataset, a.scenario)
    r = run_simulation(b.graph, sc, _cfg(a, control_set=a.controls, extra_controls=a.extra or [],
                                         blocked_relationships=a.block or [], reactive=_reactive(a), entry_override=_entries(a)))
    _print_result(r)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(r.model_dump_json(indent=1))
        print(f"  full JSON written to {a.json}")
    return 0


def _reactive(a):
    from impactgraph.simulation import ReactiveConfig, ReactiveTrigger
    if not getattr(a, "reactive", False):
        return None
    return ReactiveConfig(detection_delay=a.detection_delay, response_delay=a.response_delay, isolation_delay=a.isolation_delay,
                          containment_effectiveness=a.effectiveness, controls=a.reactive_controls or [],
                          trigger=ReactiveTrigger(type=a.trigger))


def _entries(a):
    from impactgraph.models import EntryPoint
    out = []
    for e in getattr(a, "entry", None) or []:
        node, _, p = e.partition(":")
        out.append(EntryPoint(node=node, initial_probability=float(p or 1.0)))
    return out or None


def cmd_sbom_import(a):
    import json as _j
    from impactgraph.sbom import SBOMImportError, SBOMValidationError, import_sbom
    doc = _j.load(open(a.file, encoding="utf-8"))
    try:
        rec, dup = import_sbom(load_dataset("synthetic_campus"), doc, a.app, a.file.replace("\\", "/").split("/")[-1])
    except (SBOMValidationError, SBOMImportError) as e:
        print("REJECTED:", e)
        return 1
    s = rec.summary
    print(f"{rec.sbom_id}{' (already imported)' if dup else ''}  application={s.application}  spec={rec.normalized.spec_version}")
    for k in ("total_components", "direct_dependencies", "transitive_dependencies", "vulnerability_findings", "new_nodes",
              "matched_components", "new_relationships", "existing_relationships_skipped"):
        print(f"  {k:32} {getattr(s, k)}")
    for k in ("unresolved_components", "invalid_relationships", "warnings"):
        print(f"  {k}: {getattr(s, k)}")
    return 0


def cmd_sbom_reset(a):
    """Remove every persisted SBOM import (restore the 107-node baseline). Explicit: requires --yes."""
    from impactgraph.sbom import delete_all, list_records
    recs = list_records()
    if not a.yes:
        print(f"{len(recs)} imported SBOM(s) would be removed: {[r.sbom_id for r in recs]}. Re-run with --yes to proceed.")
        return 1
    print("removed:", delete_all() or "nothing to remove")
    return 0


def cmd_sbom_list(a):
    from impactgraph.sbom import list_records
    for r in list_records():
        print(r.sbom_id, r.application_id, r.summary.total_components, "components", r.filename)
    return 0


def cmd_mitigate(a):
    from impactgraph.simulation import compare_strategies, rank_controls
    b = _bundle()
    sc = get_scenario(b.dataset, a.scenario)
    base = SimulationConfig(scenario_id=a.scenario, trials=a.trials, seed=a.seed, entry_override=_entries(a))
    out = compare_strategies(b.graph, sc, base, _reactive(a) or None)
    print(f"{sc.name}: 5 strategies, same seed {a.seed}, {a.trials} trials (HYPOTHETICAL assumptions)")
    print(f"  {'strategy':22} {'E[comp]':>8} {'P(crit)':>8} {'impact':>8} {'RRR':>6} {'cost':>5} {'ops':>5} {'detect':>6} {'contain':>7} {'pre-cont':>8} {'rules':>6}")
    for s in out["strategies"]:
        m = s["metrics"]
        f = lambda x: "-" if x is None else f"{x:.1f}"
        print(f"  {s['strategy']:22} {m['expected_compromised_components']:8.2f} {m['probability_reach_critical_asset']:8.3f} "
              f"{m['expected_impact_score']:8.1f} {s['relative_risk_reduction_vs_no_mitigation']:6.0%} {s['implementation_cost_units']:5.0f} "
              f"{s['operational_impact_index']:5.2f} {f(m['detection_step_mean']):>6} {f(m['containment_effective_step_mean']):>7} "
              f"{f(m['components_compromised_before_containment_mean']):>8} {s['essential_service_continuity']['hard_rules_satisfied']:>6}")
    print("  ranking:", " > ".join(f"{r['strategy']}{'*' if r['pareto_efficient'] else ''}" for r in out["ranking"]), "(* = Pareto-efficient)")
    if a.rank_controls:
        print("  single-control marginal value on top of baseline:")
        for r in rank_controls(b.graph, sc, base, _reactive(a))[:12]:
            print(f"    {r['control']:30} {r['category']:10} impact -{r['impact_reduction']:6.1f}  cost {r['cost_units']:.0f}  ops {r['operational_impact']:.2f}")
    if a.json:
        json.dump(out, open(a.json, "w", encoding="utf-8"), indent=1)
    return 0


def cmd_compare(a):
    b = _bundle()
    sc = get_scenario(b.dataset, a.scenario)
    out = compare(b.graph, sc, _cfg(a), default_variants(b.graph, sc))
    print(f"{sc.name}: same seed {a.seed}, {a.trials} trials (HYPOTHETICAL assumptions)")
    for v in out["variants"]:
        m = v["metrics"]
        print(f"  {v['name']:36} E[compromised]={m['expected_compromised_components']:6.2f}  "
              f"P(critical)={m['probability_reach_critical_asset']:.3f}  E[impact]={m['expected_impact_score']:7.1f}")
    for k, v in out["paired"].items():
        print(f"  paired vs {out['reference']}: {k}: smaller={v['trials_smaller_blast']} equal={v['trials_equal']} larger={v['trials_larger_blast']}")
    if a.json:
        json.dump(out, open(a.json, "w", encoding="utf-8"), indent=1)
    return 0


def cmd_benchmark(a):
    """Benchmark the engine; with --reactive also time the reactive (time-model) run and print the overhead."""
    from impactgraph.simulation import ReactiveConfig
    b = _bundle()
    print(f"{'scenario':26} {'trials':>7} {'mode':>9} {'transitions':>11} {'total s':>8} {'trials s':>9} {'ms/trial':>9}")
    for sc in b.dataset.scenarios:
        for n in a.trials:
            timings = {}
            for mode in (["static", "neutral", "reactive"] if a.reactive else ["static"]):
                best = None
                for _ in range(a.repeat):
                    rc = {"static": None, "neutral": ReactiveConfig(containment_effectiveness=0.0), "reactive": ReactiveConfig()}[mode]
                    cfg = SimulationConfig(scenario_id=sc.id, trials=n, reactive=rc)
                    r = run_simulation(b.graph, sc, cfg)
                    best = r.timing if best is None or r.timing["total_seconds"] < best["total_seconds"] else best
                timings[mode] = best
                print(f"{sc.id:26} {n:>7} {mode:>9} {int(best['transitions']):>11} {best['total_seconds']:>8.3f} "
                      f"{best['trials_seconds']:>9.3f} {best['ms_per_trial']:>9.4f}")
            if a.reactive:
                s_, r_ = timings["static"]["trials_seconds"], timings["neutral"]["trials_seconds"]
                print(f"{'':26} {n:>7} {'overhead':>9} {'':>11} {'':>8} {r_ - s_:>+9.3f} {100 * (r_ / s_ - 1):>+8.1f}%  <- time-model trial-loop overhead (same cascade, effectiveness 0)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="impactgraph")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("summary").set_defaults(fn=cmd_summary)
    sub.add_parser("scenarios").set_defaults(fn=cmd_scenarios)
    for name, fn in (("simulate", cmd_simulate), ("compare", cmd_compare)):
        p = sub.add_parser(name)
        p.add_argument("scenario")
        p.add_argument("--trials", type=int, default=2000)
        p.add_argument("--seed", type=int, default=42)
        p.add_argument("--json")
        if name in ("simulate",):
            p.add_argument("--reactive", action="store_true", help="enable time-based reactive containment")
            p.add_argument("--detection-delay", type=int, default=2)
            p.add_argument("--response-delay", type=int, default=1)
            p.add_argument("--isolation-delay", type=int, default=1)
            p.add_argument("--effectiveness", type=float, default=None, help="override containment effectiveness (0-1)")
            p.add_argument("--trigger", default="first_compromise", choices=["first_compromise", "critical_asset", "compromise_count"])
            p.add_argument("--reactive-controls", nargs="*")
            p.add_argument("--entry", nargs="*", help="override entry points as node:probability (e.g. an imported package)")
        if name == "simulate":
            p.add_argument("--controls", choices=["none", "baseline"], default="baseline")
            p.add_argument("--extra", nargs="*", help="candidate control ids to add")
            p.add_argument("--block", nargs="*", help="relationship ids to hypothetically cut")
        p.set_defaults(fn=fn)
    p = sub.add_parser("sbom-import"); p.add_argument("file"); p.add_argument("--app"); p.set_defaults(fn=cmd_sbom_import)
    sub.add_parser("sbom-list").set_defaults(fn=cmd_sbom_list)
    p = sub.add_parser("sbom-reset"); p.add_argument("--yes", action="store_true"); p.set_defaults(fn=cmd_sbom_reset)
    p = sub.add_parser("mitigate")
    p.add_argument("scenario"); p.add_argument("--trials", type=int, default=2000); p.add_argument("--seed", type=int, default=42)
    p.add_argument("--json"); p.add_argument("--rank-controls", action="store_true"); p.add_argument("--entry", nargs="*")
    p.add_argument("--reactive", action="store_true", default=True); p.add_argument("--detection-delay", type=int, default=2)
    p.add_argument("--response-delay", type=int, default=1); p.add_argument("--isolation-delay", type=int, default=1)
    p.add_argument("--effectiveness", type=float, default=None); p.add_argument("--trigger", default="first_compromise")
    p.add_argument("--reactive-controls", nargs="*"); p.set_defaults(fn=cmd_mitigate)
    p = sub.add_parser("benchmark")
    p.add_argument("--trials", type=int, nargs="+", default=[2000, MAX_TRIALS])
    p.add_argument("--repeat", type=int, default=3)
    p.add_argument("--reactive", action="store_true", help="also benchmark the time-based reactive model: 'neutral' (effectiveness 0 => identical cascade, isolates the time-model overhead) and default containment")
    p.set_defaults(fn=cmd_benchmark)
    a = ap.parse_args(argv)
    if not a.cmd:
        a = ap.parse_args(["summary"])
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
