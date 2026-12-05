"""Mathematical validation of the Monte Carlo engine on tiny deterministic graphs."""
import math

import numpy as np
import pytest

from impactgraph.simulation import SimulationConfig, build_transition_table, compute_probabilities, resolve_controls
from impactgraph.simulation import run_simulation, simulate_raw

from simhelpers import control, graph, node, rel, rule, scenario

NET = rule("net", "network_connection")


def run(g, sc, trials=10000, seed=1, **kw):
    return run_simulation(g, sc, SimulationConfig(scenario_id=sc.id, trials=trials, seed=seed, **kw))


def P(res):
    return {n.id: n.compromise_probability for n in res.nodes}


def tol(p, n, k=5):
    return k * math.sqrt(max(p * (1 - p), 1e-4) / n)


def test_chain_probabilities_match_theory():
    g = graph([node("a"), node("b"), node("c")], [rel("a", "b", p=0.5), rel("b", "c", p=0.5)])
    p = P(run(g, scenario([("a", 1.0)], [NET])))
    assert p["a"] == 1.0
    assert abs(p["b"] - 0.5) < tol(0.5, 10000)
    assert abs(p["c"] - 0.25) < tol(0.25, 10000)


def test_entry_probability_applied():
    g = graph([node("a"), node("b")], [rel("a", "b", p=1.0)])
    p = P(run(g, scenario([("a", 0.3)], [NET])))
    assert abs(p["a"] - 0.3) < tol(0.3, 10000) and abs(p["b"] - p["a"]) < 1e-12  # b == a exactly (p=1)


def test_diamond_noisy_or():
    # a->b, a->c, b->d, c->d each 0.5 : P(d)=1-(1-.25)^2=0.4375
    g = graph([node(x) for x in "abcd"], [rel("a", "b"), rel("a", "c"), rel("b", "d"), rel("c", "d")])
    p = P(run(g, scenario([("a", 1.0)], [NET])))
    assert abs(p["d"] - 0.4375) < tol(0.4375, 10000)


def test_certain_and_zero_transitions():
    g = graph([node(x) for x in "abcd"], [rel("a", "b", p=1.0), rel("b", "c", p=0.0), rel("a", "d", p=1.0)])
    r = run(g, scenario([("a", 1.0)], [NET]), trials=500)
    p = P(r)
    assert p["a"] == p["b"] == p["d"] == 1.0 and p["c"] == 0.0
    assert r.summary["expected_compromised_components"] == 3.0
    assert r.blast_radius["components_per_trial"]["std"] == 0.0


def test_zero_entry_probability_means_nothing_happens():
    g = graph([node("a"), node("b")], [rel("a", "b", p=1.0)])
    r = run(g, scenario([("a", 0.0)], [NET]), trials=300)
    assert r.summary["expected_compromised_components"] == 0 and r.visualization["sample_trials"] == []


def test_cycle_terminates_and_is_correct():
    g = graph([node(x) for x in "abc"], [rel("a", "b", p=1.0), rel("b", "c", p=1.0), rel("c", "a", p=1.0), rel("b", "a", p=1.0)])
    r = run(g, scenario([("a", 1.0)], [NET]), trials=200)
    assert set(P(r).values()) == {1.0}
    g = graph([node(x) for x in "abc"], [rel("a", "b"), rel("b", "c"), rel("c", "a")])
    p = P(run(g, scenario([("a", 1.0)], [NET])))
    assert abs(p["c"] - 0.25) < tol(0.25, 10000) and p["a"] == 1.0  # back-edge cannot re-compromise


def test_disconnected_and_direction_respected():
    g = graph([node(x) for x in "abxy"], [rel("a", "b", p=1.0), rel("y", "a", p=1.0)])
    p = P(run(g, scenario([("a", 1.0)], [NET]), trials=200))
    assert p["b"] == 1.0 and p["x"] == 0.0 and p["y"] == 0.0  # y->a edge does not let a reach y


def test_software_dependency_reverse_semantics():
    nodes = [node("app"), node("lib", "software_dependency"), node("base", "software_dependency"), node("other")]
    rels = [rel("app", "lib", "software_dependency", p=1.0), rel("lib", "base", "software_dependency", p=1.0, dependency_scope="transitive")]
    sw = rule("sw", "software_dependency", "reverse")
    g = graph(nodes, rels)
    # compromised base package compromises lib then app; unrelated node untouched
    p = P(run(g, scenario([("base", 1.0)], [sw], conds={"package_compromise": 1.0}), trials=100))
    assert p["lib"] == p["app"] == 1.0 and p["other"] == 0.0
    # compromised application does NOT compromise its packages (edge not traversed forward)
    p = P(run(g, scenario([("app", 1.0)], [sw]), trials=100))
    assert p["lib"] == 0.0 and p["base"] == 0.0
    t = build_transition_table(g, scenario([("base", 1.0)], [sw]))
    assert {(x.src, x.dst, x.direction) for x in t} == {("lib", "app", "reverse"), ("base", "lib", "reverse")}


def test_vendor_propagation_is_limited_to_explicit_relationships():
    nodes = [node("ven", "vendor"), node("erp"), node("db", "database"), node("student", "endpoint_group")]
    rels = [rel("ven", "erp", "vendor_supplies", p=0.4), rel("erp", "db", "data_access", p=1.0, permission="write"),
            rel("student", "erp", "access", p=1.0, permission="read")]
    g = graph(nodes, rels)
    sc = scenario([("ven", 1.0)], [rule("v", "vendor_supplies"), rule("d", "data_access", min_permission="read")])
    p = P(run(g, sc))
    assert abs(p["erp"] - 0.4) < tol(0.4, 10000) and p["db"] == p["erp"] and p["student"] == 0.0


def test_unsatisfiable_precondition_blocks_and_partial_condition_scales():
    nodes = [node("ven", "vendor"), node("vpn", "network_device")]
    rels = [rel("ven", "vpn", "access", p=1.0, permission="admin", requires=["vendor_credential"])]
    g = graph(nodes, rels)
    acc = rule("a", "access", min_permission="read")
    assert build_transition_table(g, scenario([("ven", 1.0)], [acc])) == []  # condition missing -> not traversable
    sc = scenario([("ven", 1.0)], [acc], conds={"vendor_credential": 0.5})
    assert abs(P(run(g, sc))["vpn"] - 0.5) < tol(0.5, 10000)


def test_min_permission_filters_transitions():
    g = graph([node("a"), node("b")], [rel("a", "b", "access", p=1.0, permission="read")])
    assert build_transition_table(g, scenario([("a", 1.0)], [rule("w", "access", min_permission="write")])) == []
    assert len(build_transition_table(g, scenario([("a", 1.0)], [rule("w", "access", min_permission="read")]))) == 1


def test_network_path_precondition():
    # logical access a->c needs a network path; none exists -> p forced to 0 (transition stays in table)
    g = graph([node("a"), node("b"), node("c")], [rel("a", "c", "access", p=1.0, permission="read"), rel("a", "b", p=1.0)])
    sc = scenario([("a", 1.0)], [rule("acc", "access", requires_network_path=True, min_permission="read")])
    assert P(run(g, sc, trials=50))["c"] == 0.0
    g = graph([node("a"), node("b"), node("c")], [rel("a", "c", "access", p=1.0, permission="read"), rel("a", "b", p=1.0), rel("b", "c", p=1.0)])
    assert P(run(g, sc, trials=50))["c"] == 1.0


# ---------------------------------------------------------------- controls & probability model (exact)
def hop_p(g, sc, **cfg):
    table = build_transition_table(g, sc)
    active, _ = resolve_controls(g, sc, cfg.get("control_set", "baseline"), cfg.get("extra", []))
    ps, ex = compute_probabilities(g, sc, table, active, frozenset(cfg.get("blocked", [])))
    return ps[0], ex[0]


def test_controls_use_residual_risk_product():
    nodes = [node("a"), node("b")]
    ctrls = [control("c1", "mfa", 0.5, nodes=["b"]), control("c2", "least_privilege", 0.5, nodes=["b"]),
             control("c3", "mfa", 0.9, nodes=["a"])]  # c3 targets the attacker side: mfa is victim-side -> not applied
    g = graph(nodes, [rel("a", "b", p=0.8)], ctrls)
    sc = scenario([("a", 1.0)], [NET])
    p, ex = hop_p(g, sc)
    assert p == pytest.approx(0.8 * 0.5 * 0.5) and ex["controls"] == ["c1", "c2"]  # not 0.8-0.5-0.5 (<0)
    assert hop_p(g, sc, control_set="none")[0] == pytest.approx(0.8)
    assert 0 <= p <= 1


def test_controls_reduce_simulated_probability_and_candidates_only_when_selected():
    ctrls = [control("base", "firewall_acl", 0.5, nodes=["b"]), control("cand", "mfa", 0.5, nodes=["b"], deployed=False)]
    g = graph([node("a"), node("b")], [rel("a", "b", p=0.8)], ctrls)
    sc = scenario([("a", 1.0)], [NET])
    pn = P(run(g, sc, control_set="none"))["b"]
    pb = P(run(g, sc, control_set="baseline"))["b"]
    pc = P(run(g, sc, control_set="baseline", extra_controls=["cand"]))["b"]
    assert pn > pb > pc
    assert abs(pb - 0.4) < tol(0.4, 10000) and abs(pc - 0.2) < tol(0.2, 10000)
    with pytest.raises(ValueError):
        run(g, sc, extra_controls=["nope"])


def test_common_random_numbers_make_controls_monotone():
    g = graph([node(x) for x in "abcde"], [rel("a", "b", p=0.7), rel("b", "c", p=0.7), rel("a", "d", p=0.6), rel("d", "e", p=0.6)],
              [control("k", "firewall_acl", 0.6, nodes=["b", "d"])])
    sc = scenario([("a", 1.0)], [NET])
    r0 = simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=1000, seed=3, control_set="none"))
    r1 = simulate_raw(g, sc, SimulationConfig(scenario_id="t", trials=1000, seed=3, control_set="baseline"))
    assert not (r1.comp & ~r0.comp).any()  # controlled compromise set is a subset in every trial
    assert r1.comp.sum() < r0.comp.sum()


def test_vulnerability_is_an_uplift_not_a_probability():
    vuln = dict(id="SYN-X", cvss=10.0, exploit_available=True)
    g = graph([node("a"), node("b", vulns=[vuln])], [rel("a", "b", p=0.2)], [control("patch", "dependency_patching", 0.9, nodes=["b"])])
    sc = scenario([("a", 1.0)], [NET])
    p, ex = hop_p(g, sc, control_set="none")
    assert p == pytest.approx(1 - 0.8 * 0.5) and p != 1.0  # CVSS 10 does not mean probability 1
    p2, _ = hop_p(g, sc, extra=["patch"], control_set="none")
    assert p2 == pytest.approx(1 - 0.8 * (1 - 0.5 * 0.1)) and p2 < p  # patching removes most of the uplift
    # vulnerable != compromised: without an incoming path the node is never compromised
    g2 = graph([node("a"), node("b", vulns=[vuln])], [])
    assert P(run(g2, sc, trials=100))["b"] == 0.0


def test_unexploited_vulnerability_has_smaller_uplift():
    v_hi = dict(id="V1", cvss=9.9, exploit_available=True)
    v_lo = dict(id="V2", cvss=9.9, exploit_available=False)
    sc = scenario([("a", 1.0)], [NET])
    pe = hop_p(graph([node("a"), node("b", vulns=[v_hi])], [rel("a", "b", p=0.0)]), sc)[0]
    pu = hop_p(graph([node("a"), node("b", vulns=[v_lo])], [rel("a", "b", p=0.0)]), sc)[0]
    assert pe == pytest.approx(0.5) and pu == pytest.approx(0.5 * 0.35)


def test_patching_entry_reduces_entry_probability():
    g = graph([node("pkg", "software_dependency"), node("app")], [rel("app", "pkg", "software_dependency", p=1.0)],
              [control("patch", "dependency_patching", 0.9, nodes=["pkg"], deployed=False)])
    sc = scenario([("pkg", 0.5)], [rule("sw", "software_dependency", "reverse")], conds={"package_compromise": 1.0})
    a = P(run(g, sc))["pkg"]
    b = P(run(g, sc, extra_controls=["patch"]))["pkg"]
    assert abs(a - 0.5) < tol(0.5, 10000) and abs(b - 0.05) < tol(0.05, 10000)


def test_blocked_relationship_sets_probability_zero_without_changing_layout():
    g = graph([node("a"), node("b")], [rel("a", "b", p=1.0, key="e1")])
    sc = scenario([("a", 1.0)], [NET])
    assert hop_p(g, sc, blocked=["e1"])[0] == 0.0
    assert P(run(g, sc, trials=50, blocked_relationships=["e1"]))["b"] == 0.0
    with pytest.raises(ValueError):
        run(g, sc, blocked_relationships=["ghost"])


def test_reactive_controls_are_reported_not_silently_applied():
    g = graph([node("a"), node("b")], [rel("a", "b", p=0.5)], [control("r", "endpoint_isolation", 0.9, nodes=["b"], category="reactive")])
    r = run(g, scenario([("a", 1.0)], [NET]), trials=50)
    assert [i["id"] for i in r.controls["ignored"]] == ["r"] and r.controls["applied"] == []


# ---------------------------------------------------------------- reproducibility & metrics
def test_reproducible_with_same_seed():
    g = graph([node(x) for x in "abcd"], [rel("a", "b"), rel("b", "c"), rel("a", "d"), rel("d", "c")])
    sc = scenario([("a", 0.8)], [NET])
    cfg = SimulationConfig(scenario_id="t", trials=800, seed=11)
    r1, r2 = simulate_raw(g, sc, cfg), simulate_raw(g, sc, cfg)
    assert (r1.comp == r2.comp).all() and (r1.par == r2.par).all()
    a, b = run_simulation(g, sc, cfg), run_simulation(g, sc, cfg)
    assert a.simulation_id == b.simulation_id and a.nodes == b.nodes and a.top_paths == b.top_paths and a.summary == b.summary
    r3 = simulate_raw(g, sc, cfg.model_copy(update={"seed": 12}))
    assert not (r1.comp == r3.comp).all()


def test_per_node_probability_blast_radius_and_impact_exact():
    # a->b->c certain; entry 0.5 => blast radius is 0 or 3 each trial
    nodes = [node("a", crit=1), node("b", crit=2), node("c", crit=5, device_count=40)]
    nodes[2] = node("c", "endpoint_group", crit=5, attributes={"device_count": 40})
    g = graph(nodes, [rel("a", "b", p=1.0), rel("b", "c", p=1.0)])
    r = run(g, scenario([("a", 0.5)], [NET]), trials=2000, seed=5)
    raw = simulate_raw(g, scenario([("a", 0.5)], [NET]), SimulationConfig(scenario_id="t", trials=2000, seed=5))
    k = raw.comp[:, 0].sum()
    assert P(r)["a"] == k / 2000 and P(r)["c"] == k / 2000
    assert r.blast_radius["histogram_components"] == {0: 2000 - int(k), 3: int(k)}
    assert r.blast_radius["components_per_trial"]["mean"] == pytest.approx(3 * k / 2000)
    assert r.blast_radius["components_per_trial_given_entry_compromised"]["mean"] == 3.0
    w = {1: 1, 2: 2, 5: 16}
    assert r.summary["expected_impact_score"] == pytest.approx((1 + 2 + 16) * k / 2000)
    assert sum(n.risk_contribution for n in r.nodes) == pytest.approx(r.summary["expected_impact_score"])
    assert r.summary["expected_devices_affected"] == pytest.approx(40 * k / 2000)
    assert r.summary["probability_reach_critical_asset"] == pytest.approx(k / 2000)
    node_c = next(n for n in r.nodes if n.id == "c")
    assert node_c.ci95_low <= node_c.compromise_probability <= node_c.ci95_high and node_c.mean_hop_depth == 2.0


def test_attack_paths_recorded_with_frequencies():
    g = graph([node(x) for x in "abct"], [rel("a", "b", p=1.0), rel("b", "t", p=1.0), rel("a", "c", p=1.0), rel("c", "t", p=1.0)])
    sc = scenario([("a", 1.0)], [NET], target_assets=["t"])
    r = run(g, sc, trials=100)
    assert len(r.top_paths) == 1 and r.top_paths[0].frequency == 100 and r.top_paths[0].hops == 2  # deterministic BFS parent
    assert r.top_paths[0].nodes == ["a", "b", "t"]
    assert r.visualization["sample_trials"][0]["events"][0]["node"] == "a"


def test_trial_count_limits():
    with pytest.raises(Exception):
        SimulationConfig(scenario_id="x", trials=10001)
    with pytest.raises(Exception):
        SimulationConfig(scenario_id="x", trials=0)
    assert SimulationConfig(scenario_id="x").trials == 2000
