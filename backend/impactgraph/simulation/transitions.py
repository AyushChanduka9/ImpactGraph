"""Attack-transition layer and per-hop probability model.

Two stages
----------
1. *Structural table* (``build_transition_table``): which (attacker node -> victim node) hops exist,
   derived from graph edges + the scenario's explicit :class:`TransitionRule` list.  Independent of
   controls, so the table (and therefore the random-number layout) is identical across control sets.
2. *Probabilities* (``compute_probabilities``): the transparent per-hop success probability.

Hop probability for transition t over edge e into victim v::

    p_norm   = min(1, base_e * rule_scale * scenario_scale) * Π_{c in e.requires} P(c)           (preconditions)
    u_i      = U_max * band(cvss_i) * maturity_i * R_patch(v)                                    (per vulnerability)
    p_attack = 1 - (1 - p_norm) * Π_i (1 - u_i)                                                  (noisy-OR)
    R_ctrl   = Π_{j in applicable controls} (1 - eff_j)                                          (residual risk)
    p        = p_attack * R_ctrl                                                                 (in [0, 1])

``band`` maps CVSS to a severity band weight (critical 1.0, high 0.75, medium 0.5, low 0.25); CVSS is
never used as a probability.  All constants are HYPOTHETICAL assumptions.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import networkx as nx

from impactgraph.models import PERMISSION_RANK, AttackScenario, TransitionRule

#: where each preventive/detective control type is enforced: edge (zone/rel-attached), u (attacker side), v (victim side)
ENFORCEMENT: dict[str, set[str]] = {
    "mfa": {"v"}, "least_privilege": {"v"}, "endpoint_protection": {"v"}, "ids_monitoring": {"v"},
    "api_authentication": {"u", "v"}, "vendor_restriction": {"u", "v"},
    "firewall_acl": {"u", "v", "edge"}, "network_segmentation": {"u", "v", "edge"},
}
#: zone-targeted controls of these types act on the victim's zone; ACL/segmentation zone controls act only on zone-crossing edges
ZONE_ON_VICTIM = {"mfa", "least_privilege", "endpoint_protection", "ids_monitoring", "api_authentication", "vendor_restriction"}
ENFORCED_CATEGORIES = {"preventive", "detective"}  # reactive controls need a time model (next milestone)


def cvss_band(cvss: float) -> float:
    return 1.0 if cvss >= 9.0 else 0.75 if cvss >= 7.0 else 0.5 if cvss >= 4.0 else 0.25


@dataclass(frozen=True)
class Transition:
    idx: int
    src: str  # attacker side
    dst: str  # victim side
    edge_key: str
    rel_type: str
    direction: str
    rule_id: str
    base: float
    cond: float
    id: str = field(init=False)

    def __post_init__(self):
        object.__setattr__(self, "id", f"{self.edge_key}:{self.direction}")


def build_transition_table(g: nx.MultiDiGraph, sc: AttackScenario) -> list[Transition]:
    cache = g.graph.setdefault("_sim_cache", {})
    key = ("table", sc.model_dump_json())
    if key in cache:
        return cache[key]
    applicable = {str(t) for t in sc.applicable_node_types}
    raw = []
    for u, v, k, d in sorted(g.edges(keys=True, data=True), key=lambda e: (e[0], e[1], e[2])):
        for rule in sc.transition_rules:
            if str(rule.relationship_type) != d["type"]:
                continue
            s, t = (u, v) if rule.direction == "forward" else (v, u)
            if s == t:
                continue
            st, tt = g.nodes[s]["type"], g.nodes[t]["type"]
            if st not in applicable or tt not in applicable:
                continue
            if rule.source_types and st not in {str(x) for x in rule.source_types}:
                continue
            if rule.target_types and tt not in {str(x) for x in rule.target_types}:
                continue
            if PERMISSION_RANK[d["permission"]] < PERMISSION_RANK[str(rule.min_permission)]:
                continue
            cond = 1.0
            for c in d["requires"]:
                cond *= sc.condition_probabilities.get(c, 0.0)
            if cond <= 0:
                continue
            if rule.base_probability_override is not None:
                base = rule.base_probability_override
            elif d["assumed_propagation_probability"] is not None:
                base = d["assumed_propagation_probability"]
            else:
                base = rule.default_probability
            base = min(1.0, base * rule.probability_scale * sc.probability_scale)
            raw.append((s, t, k, d["type"], rule.direction, rule.id, base, cond))
    raw.sort(key=lambda r: (r[0], r[1], r[2], r[5]))
    table = [Transition(i, *r) for i, r in enumerate(raw)]
    cache[key] = table
    return table


def network_reachability(g: nx.MultiDiGraph, blocked: frozenset[str]) -> dict[str, set[str]]:
    """Descendant sets over network_connection edges (external networks act as transit)."""
    cache = g.graph.setdefault("_sim_cache", {})
    key = ("reach", blocked)
    if key not in cache:
        net = nx.DiGraph()
        net.add_nodes_from(g.nodes)
        for u, v, k, d in g.edges(keys=True, data=True):
            if d["type"] == "network_connection" and k not in blocked:
                net.add_edge(u, v)
        cache[key] = {n: nx.descendants(net, n) for n in net.nodes}
    return cache[key]


def resolve_controls(g: nx.MultiDiGraph, sc: AttackScenario, control_set: str, extra: list[str]):
    """Return (active control dicts, ignored list[{id, reason}])."""
    all_c = g.graph["controls"]
    for cid in extra:
        if cid not in all_c:
            raise ValueError(f"Unknown control id '{cid}'")
    chosen = ([c for c in all_c.values() if c["deployed"]] if control_set == "baseline" else [])
    chosen += [all_c[cid] for cid in extra if all_c[cid] not in chosen]
    relevant = {str(t) for t in sc.relevant_control_types}
    active, ignored = [], []
    for c in sorted(chosen, key=lambda c: c["id"]):
        if c["category"] not in ENFORCED_CATEGORIES:
            ignored.append({"id": c["id"], "reason": "reactive control: enable it through the time-based `reactive` configuration, not control_set/extra_controls"})
        elif c["type"] not in relevant:
            ignored.append({"id": c["id"], "reason": f"control type '{c['type']}' not relevant to scenario"})
        else:
            active.append(c)
    return active, ignored


def _applies(c: dict, u: str, v: str, edge_ctrl: set[str], g: nx.MultiDiGraph) -> bool:
    sides = ENFORCEMENT.get(c["type"])
    if not sides:
        return False
    if "edge" in sides and c["id"] in edge_ctrl:
        return True
    if "u" in sides and u in c["targets_nodes"]:
        return True
    if "v" in sides and v in c["targets_nodes"]:
        return True
    return c["type"] in ZONE_ON_VICTIM and g.nodes[v]["zone"] in c["targets_zones"]


def entry_probability(g, sc: AttackScenario, node: str, p0: float, active: list[dict]) -> tuple[float, list[str]]:
    """Entry compromise probability; dependency patching on the entry node removes the vulnerable component."""
    resid, used = 1.0, []
    for c in active:
        if c["type"] == "dependency_patching" and node in c["targets_nodes"]:
            resid *= 1 - c["assumed_effectiveness"]
            used.append(c["id"])
    return p0 * resid, used


def compute_probabilities(g: nx.MultiDiGraph, sc: AttackScenario, table: list[Transition], active: list[dict],
                          blocked: frozenset[str]):
    """Return (list of p_final, list of explanation dicts) aligned with ``table``."""
    rules: dict[str, TransitionRule] = {r.id: r for r in sc.transition_rules}
    reach = network_reachability(g, blocked)
    vc = sc.vulnerability_conditions
    patch = [c for c in active if c["type"] == "dependency_patching"]
    ps, expl = [], []
    for t in table:
        d = g.edges[t.src if t.direction == "forward" else t.dst,
                    t.dst if t.direction == "forward" else t.src, t.edge_key]
        rule = rules[t.rule_id]
        p_norm = t.base * t.cond
        vuln_resid = 1.0
        if vc.enabled:
            r_patch = 1.0
            for c in patch:
                if t.dst in c["targets_nodes"]:
                    r_patch *= 1 - c["assumed_effectiveness"]
            for v in g.nodes[t.dst]["vulnerabilities"]:
                mat = 1.0 if v["exploit_available"] else vc.unexploited_maturity_factor
                vuln_resid *= 1 - vc.max_uplift * cvss_band(v["cvss"]) * mat * r_patch
        p_attack = 1 - (1 - p_norm) * vuln_resid
        edge_ctrl = set(d["controls_deployed"]) | set(d["controls_candidate"])
        used, resid = [], 1.0
        for c in active:
            if _applies(c, t.src, t.dst, edge_ctrl, g):
                resid *= 1 - c["assumed_effectiveness"]
                used.append(c["id"])
        p = p_attack * resid
        reachable = True
        if t.edge_key in blocked:
            p, reachable = 0.0, False
        elif rule.requires_network_path and t.dst not in reach[t.src]:
            p, reachable = 0.0, False
        ps.append(min(1.0, max(0.0, p)))
        expl.append({"p_base": t.base, "p_conditions": t.cond, "p_normal": p_norm, "vulnerability_uplift": 1 - vuln_resid,
                     "p_attack": p_attack, "residual_control_factor": resid, "controls": used,
                     "network_path": reachable, "blocked": t.edge_key in blocked})
    return ps, expl
