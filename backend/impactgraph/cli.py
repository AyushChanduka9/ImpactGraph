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
    return build_graph(load_dataset("synthetic_campus"))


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
    print(f"  timing: {t['total_seconds']:.2f}s total ({t['ms_per_trial']:.3f} ms/trial, setup {t['setup_seconds']:.2f}s)")


def _cfg(a, **kw):
    return SimulationConfig(scenario_id=a.scenario, trials=a.trials, seed=a.seed, **kw)


def cmd_simulate(a):
    b = _bundle()
    sc = get_scenario(b.dataset, a.scenario)
    r = run_simulation(b.graph, sc, _cfg(a, control_set=a.controls, extra_controls=a.extra or [],
                                         blocked_relationships=a.block or []))
    _print_result(r)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(r.model_dump_json(indent=1))
        print(f"  full JSON written to {a.json}")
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
    b = _bundle()
    print(f"{'scenario':26} {'trials':>7} {'transitions':>11} {'total s':>8} {'trials s':>9} {'ms/trial':>9}")
    for sc in b.dataset.scenarios:
        for n in a.trials:
            best = None
            for _ in range(a.repeat):
                r = run_simulation(b.graph, sc, SimulationConfig(scenario_id=sc.id, trials=n))
                best = r.timing if best is None or r.timing["total_seconds"] < best["total_seconds"] else best
            print(f"{sc.id:26} {n:>7} {int(best['transitions']):>11} {best['total_seconds']:>8.3f} "
                  f"{best['trials_seconds']:>9.3f} {best['ms_per_trial']:>9.4f}")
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
        if name == "simulate":
            p.add_argument("--controls", choices=["none", "baseline"], default="baseline")
            p.add_argument("--extra", nargs="*", help="candidate control ids to add")
            p.add_argument("--block", nargs="*", help="relationship ids to hypothetically cut")
        p.set_defaults(fn=fn)
    p = sub.add_parser("benchmark")
    p.add_argument("--trials", type=int, nargs="+", default=[2000, MAX_TRIALS])
    p.add_argument("--repeat", type=int, default=3)
    p.set_defaults(fn=cmd_benchmark)
    a = ap.parse_args(argv)
    if not a.cmd:
        a = ap.parse_args(["summary"])
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
