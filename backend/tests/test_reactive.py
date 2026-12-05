"""Reactive containment (discrete time model) and availability analysis on tiny deterministic graphs."""
import numpy as np
import pytest

from impactgraph.continuity import evaluate_cut
from impactgraph.models import ContinuityRule, Selector
from impactgraph.simulation import ReactiveConfig, ReactiveTrigger, SimulationConfig, run_simulation, simulate_raw

from simhelpers import graph, node, rel, rule, scenario

NET = rule("net", "access")  # logical access hops: not counted by the network-wide cut limit
CH = [f"n{i}" for i in range(6)]


def chain(**kw):
    nodes = [node(n, "application", **kw) for n in CH]
    rels = [rel(CH[i], CH[i + 1], "access", p=1.0) for i in range(5)]
    return graph(nodes, rels), scenario([("n0", 1.0)], [NET])


def comp_names(raw, trial=0):
    return {n for n, i in raw.nidx.items() if raw.comp[trial, i]}


def run(g, sc, rc, trials=50, **kw):
    cfg = SimulationConfig(scenario_id=sc.id, trials=trials, seed=3, control_set="none", reactive=rc, **kw)
    return simulate_raw(g, sc, cfg)


def rcfg(**kw):
    kw.setdefault("controls", ["application_isolation"])
    kw.setdefault("containment_effectiveness", 1.0)
    return ReactiveConfig(**kw)


def test_no_reactive_whole_chain_compromised():
    g, sc = chain()
    raw = simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=10, control_set="none"))
    assert comp_names(raw) == set(CH)


def test_default_timeline_detection_2_response_1_effective_4():
    g, sc = chain()
    raw = run(g, sc, rcfg())
    # hops completing at step >= 4 are contained: n0..n3 compromised at steps 0..3, n4/n5 are not
    assert comp_names(raw) == {"n0", "n1", "n2", "n3"}
    assert (raw.trig_step == 0).all() and raw.detected.all()
    rep = run_simulation(g, sc, SimulationConfig(scenario_id="t", trials=50, seed=3, control_set="none", reactive=rcfg())).reactive
    st = rep["statistics"]
    assert st["detection_step"]["mean"] == 2 and st["response_step"]["mean"] == 3 and st["containment_effective_step"]["mean"] == 4
    assert st["components_compromised_before_containment"]["mean"] == 4  # n0..n3 (steps 0..3)
    assert [e["step"] for e in rep["reference_timeline"]] == [0, 1, 2, 3, 4]


@pytest.mark.parametrize("dd,rd,idl,expected", [(0, 0, 0, 1), (0, 0, 1, 1), (0, 0, 2, 2), (1, 0, 1, 2), (0, 1, 2, 3), (2, 1, 1, 4), (3, 2, 1, 6), (10, 0, 0, 6)])
def test_delays_shift_containment_step(dd, rd, idl, expected):
    g, sc = chain()
    raw = run(g, sc, rcfg(detection_delay=dd, response_delay=rd, isolation_delay=idl))
    assert len(comp_names(raw)) == min(expected, 6)  # entry (step 0) + hops completing before the effective step (= total delay)


def test_longer_detection_delay_never_reduces_compromise():
    g, sc = chain()
    sizes = [len(comp_names(run(g, sc, rcfg(detection_delay=d)))) for d in range(0, 7)]
    assert sizes == sorted(sizes) and sizes[0] < sizes[-1]


def test_response_delay_is_respected_independently():
    g, sc = chain()
    a = len(comp_names(run(g, sc, rcfg(detection_delay=1, response_delay=0))))
    b = len(comp_names(run(g, sc, rcfg(detection_delay=1, response_delay=3))))
    assert b == a + 3


def test_containment_effectiveness_zero_equals_no_reactive():
    g, sc = chain()
    base = simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=200, seed=9, control_set="none"))
    r0 = simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=200, seed=9, control_set="none", reactive=rcfg(containment_effectiveness=0.0)))
    assert (r0.comp == base.comp).all()


def test_partial_effectiveness_matches_theory_and_is_monotone():
    # one contained hop (n3->n4) with p=1; effectiveness c => P(n4) = 1 - c and n5 follows n4 (p=1 afterwards is also contained)
    g, sc = chain()
    res = {}
    for c in (0.0, 0.25, 0.5, 0.75, 1.0):
        raw = simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=4000, seed=5, control_set="none",
                                                     reactive=rcfg(containment_effectiveness=c)))
        res[c] = raw.comp[:, raw.nidx["n4"]].mean()
    assert res[0.0] == 1.0 and res[1.0] == 0.0
    assert abs(res[0.5] - 0.5) < 0.03 and abs(res[0.25] - 0.75) < 0.03
    vals = [res[c] for c in sorted(res)]
    assert vals == sorted(vals, reverse=True)


def test_already_compromised_components_stay_compromised():
    g, sc = chain()
    for dd in (0, 2, 4):
        base = simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=100, seed=2, control_set="none"))
        raw = run(g, sc, rcfg(detection_delay=dd), trials=100)
        eff = dd + 2
        for n in CH[:eff]:
            assert raw.comp[:, raw.nidx[n]].all()
        assert not (raw.comp & ~base.comp).any()  # containment never adds compromises
    rep = run_simulation(g, sc, SimulationConfig(scenario_id="t", trials=100, seed=2, control_set="none", reactive=rcfg())).reactive
    assert rep["counterfactual_without_containment"]["already_compromised_remain_compromised"]
    assert rep["counterfactual_without_containment"]["trials_with_more_compromises"] == 0


def test_only_relevant_components_are_affected():
    # contained scope = application sources only; an endpoint's outgoing hop is not blocked
    nodes = [node("e0", "endpoint_group"), node("e1", "endpoint_group"), node("e2", "endpoint_group"), node("e3", "endpoint_group"),
             node("e4", "endpoint_group"), node("e5", "endpoint_group")]
    g = graph(nodes, [rel(f"e{i}", f"e{i + 1}", "access", p=1.0) for i in range(5)])
    sc = scenario([("e0", 1.0)], [NET])
    raw = run(g, sc, rcfg())
    assert len(comp_names(raw)) == 6  # unrelated (non-application) services untouched
    assert raw.actions[0].blocked_transitions == []


def test_affected_nodes_and_relationships_overrides_and_validation():
    g, sc = chain()
    raw = run(g, sc, rcfg(affected_nodes=["n3"]))  # only n3's outgoing relationships may be contained
    assert comp_names(raw) == {"n0", "n1", "n2", "n3"}
    raw = run(g, sc, rcfg(affected_relationships=["acce__n4__n5"]))
    assert comp_names(raw) == {"n0", "n1", "n2", "n3", "n4"}
    with pytest.raises(ValueError):
        run(g, sc, rcfg(affected_nodes=["ghost"]))
    with pytest.raises(ValueError):
        run(g, sc, rcfg(affected_relationships=["ghost"]))
    with pytest.raises(ValueError):
        run(g, sc, ReactiveConfig(controls=["no-such-control"]))


def test_detection_trigger_variants():
    g, sc = chain()
    # compromise_count: trigger when 3 components are compromised (step 2) -> effective step 2+4=6 -> whole chain falls
    raw = run(g, sc, rcfg(trigger=ReactiveTrigger(type="compromise_count", count=3)))
    assert (raw.trig_step == 2).all() and len(comp_names(raw)) == 6
    raw = run(g, sc, rcfg(trigger=ReactiveTrigger(type="watched_nodes", nodes=["n1"]), detection_delay=0, response_delay=0, isolation_delay=0))
    assert (raw.trig_step == 1).all() and comp_names(raw) == {"n0", "n1"}  # effective step 1+0 => the hop completing at step 2 is blocked
    raw = run(g, sc, rcfg(trigger=ReactiveTrigger(type="zone_reached", zones=["z2"])))
    assert (raw.trig_step == -1).all() and not raw.detected.any() and len(comp_names(raw)) == 6  # never triggered => no containment
    with pytest.raises(ValueError):
        run(g, sc, rcfg(trigger=ReactiveTrigger(type="watched_nodes", nodes=[])))


def test_detection_probability_zero_means_no_containment_and_no_fake_alerts():
    g, sc = chain()
    raw = run(g, sc, rcfg(detection_probability=0.0))
    assert not raw.detected.any() and len(comp_names(raw)) == 6
    # no compromise at all => nothing detected (no random fabricated alerts)
    sc0 = scenario([("n0", 0.0)], [NET])
    raw0 = run(g, sc0, rcfg())
    assert not raw0.detected.any() and (raw0.trig_step == -1).all()


def test_attack_draws_identical_with_and_without_reactive():
    g, sc = chain()
    p = [rel(CH[i], CH[i + 1], "access", p=0.6) for i in range(5)]
    g = graph([node(n, "application") for n in CH], p)
    base = simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=500, seed=4, control_set="none"))
    r = simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=500, seed=4, control_set="none", reactive=rcfg(detection_probability=0.5)))
    assert not (r.comp & ~base.comp).any() and (r.comp.sum(1) <= base.comp.sum(1)).all()


def test_reproducible_with_same_seed_and_different_for_other_seed():
    g = graph([node(n, "application") for n in CH], [rel(CH[i], CH[i + 1], "access", p=0.6) for i in range(5)])
    sc = scenario([("n0", 1.0)], [NET])
    mk = lambda s: simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=300, seed=s, control_set="none", reactive=rcfg(detection_probability=0.7)))
    a, b, c = mk(1), mk(1), mk(2)
    assert (a.comp == b.comp).all() and (a.detected == b.detected).all() and not (a.comp == c.comp).all()


# ---------------------------------------------------------------- continuity preservation
def essential_graph():
    nodes = [node("web", "application"), node("auth", "application"), node("db", "database"), node("x", "application"), node("y", "application")]
    rels = [rel("web", "auth", "authentication", p=1.0, essential=True), rel("web", "db", "data_access", p=1.0, essential=True),
            rel("web", "x", "access", p=1.0), rel("x", "y", "access", p=1.0)]
    return graph(nodes, rels)


def test_essential_relationships_never_cut_by_containment():
    g = essential_graph()
    sc = scenario([("web", 1.0)], [NET, rule("auth", "authentication"), rule("data", "data_access")])
    raw = run(g, sc, rcfg(detection_delay=0, response_delay=0, isolation_delay=0))
    a = raw.actions[0]
    assert set(a.cut_edges) == {"acce__web__x", "acce__x__y"}
    assert all("authentication" not in k and "data_" not in k for k in a.cut_edges)
    assert {"auth", "db"} <= comp_names(raw)  # essential flows stay available (and, honestly, remain an attack path)
    assert comp_names(raw) == {"web", "auth", "db"}  # x, y contained


def test_continuity_guard_rejects_cut_violating_hard_rule():
    g = essential_graph()
    g.graph["continuity_rules"] = [ContinuityRule(id="r1", name="web reaches x", kind="reachability", sources=Selector(ids=["web"]), targets=Selector(ids=["x"]),
                                                  allowed_edge_types=["access"], essential=True)]
    ok = evaluate_cut(g, g.graph["continuity_rules"], [])
    assert ok.admissible
    bad = evaluate_cut(g, g.graph["continuity_rules"], ["acce__web__x"])
    assert not bad.admissible and bad.rules_satisfied == 0 and "web" in bad.explanation and "x" in bad.explanation
    sc = scenario([("web", 1.0)], [NET])
    raw = run(g, sc, rcfg(detection_delay=0, response_delay=0, isolation_delay=0))
    a = raw.actions[0]
    assert "acce__web__x" in {r["relationship"] for r in a.rejected}
    assert "acce__web__x" not in a.cut_edges and "x" in comp_names(raw)  # kept for continuity => not contained


def test_enforce_continuity_rejects_violating_blocked_relationship():
    g = essential_graph()
    g.graph["continuity_rules"] = [ContinuityRule(id="r1", name="web reaches x", kind="reachability", sources=Selector(ids=["web"]), targets=Selector(ids=["x"]),
                                                  allowed_edge_types=["access"], essential=True)]
    sc = scenario([("web", 1.0)], [NET])
    with pytest.raises(ValueError, match="Inadmissible mitigation"):
        simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=10, control_set="none", blocked_relationships=["acce__web__x"], enforce_continuity=True))
    # allowed when enforcement is explicitly off (what-if analysis), still reported as inadmissible in availability
    res = run_simulation(g, sc, SimulationConfig(scenario_id="t", trials=10, control_set="none", blocked_relationships=["acce__web__x"], enforce_continuity=False))
    assert not res.availability["continuity"]["admissible"] and res.availability["continuity"]["violations"]


def test_whole_network_disconnection_rejected():
    nodes = [node(f"m{i}", "application") for i in range(6)]
    rels = [rel(f"m{i}", f"m{j}", p=1.0) for i in range(6) for j in range(6) if i != j]
    g = graph(nodes, rels)
    v = evaluate_cut(g, [], [k for _, _, k in g.edges(keys=True)])
    assert not v.admissible and v.network_cut_fraction == 1.0 and "whole network" in v.explanation


# ---------------------------------------------------------------- availability vs cyber metrics
def test_availability_metrics_separate_from_cyber_metrics():
    g = essential_graph()
    sc = scenario([("db", 1.0)], [rule("rev", "data_access", direction="reverse")])
    res = run_simulation(g, sc, SimulationConfig(scenario_id="t", trials=200, seed=1, control_set="none"))
    av = res.availability
    assert "expected_compromised_components" in res.summary and "expected_compromised_components" not in av
    assert "expected_services_potentially_affected" in av and "expected_services_potentially_affected" not in res.summary
    web = next(s for s in av["per_service"] if s["id"] == "web")
    assert web["p_self_compromised"] == 1.0 and web["p_potentially_affected"] == 1.0  # essential dependency db compromised
    y = next(s for s in av["per_service"] if s["id"] == "y")
    assert y["p_potentially_affected"] == 0.0 and "db" in web["essential_dependencies"]


def test_reactive_run_availability_includes_cut_and_continuity_block():
    g, sc = chain()
    res = run_simulation(g, sc, SimulationConfig(scenario_id="t", trials=100, seed=1, control_set="none", reactive=rcfg()))
    c = res.availability["continuity"]
    assert c["admissible"] and c["cut_relationships"] > 0 and c["hard_rules_satisfied"] == c["hard_rules_total"]
    assert res.reactive["actions"][0]["blocked_relationships"]


def test_containment_never_cuts_more_than_half_of_network_connections():
    nodes = [node(f"m{i}", "application") for i in range(6)]
    g = graph(nodes, [rel(f"m{i}", f"m{i + 1}", p=1.0) for i in range(5)])  # 5 network_connection edges
    sc = scenario([("m0", 1.0)], [NET, rule("net2", "network_connection")])
    raw = run(g, sc, rcfg(detection_delay=0, response_delay=0, isolation_delay=0))
    a = raw.actions[0]
    assert len(a.cut_edges) <= 2 and any("whole network" in r["reason"] for r in a.rejected)
    res = run_simulation(g, sc, SimulationConfig(scenario_id="t", trials=20, control_set="none", reactive=rcfg()))
    assert res.availability["continuity"]["admissible"]
