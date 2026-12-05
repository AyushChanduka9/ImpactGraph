"""Time-based reactive containment (discrete steps).

Time model (assumption): one attack hop = one step; a node compromised at hop depth d is compromised at step d.
Timeline per trial, with tau = step at which the configured *trigger* event first occurs in that trial:

    detection step   = tau + detection_delay          (suspicious activity detected; only if detection succeeds)
    response step    = detection + response_delay     (containment initiated)
    effective step   = response + isolation_delay     (isolation becomes effective)

Defaults (2, 1, 1) with trigger 'first_compromise' (tau = 0) give the reference timeline 0 compromise, 1 propagation,
2 detection, 3 containment initiated, 4 isolation effective.  A hop completing at step s >= effective step faces the
containment factor; earlier hops and already-compromised nodes are untouched (compromise is never undone).

Containment is expressed as blocked *relationships* (attacker-usable transitions), computed per action from its scope and
filtered by the continuity guard: essential relationships are never cut and no hard continuity rule may break.
Detection is a deterministic event trigger (+ optional assumed detection probability); no ML and no random fake alerts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Optional

import networkx as nx
from pydantic import BaseModel, Field

from impactgraph.continuity import ContinuityGuard

from .transitions import Transition

#: Reactive action kinds supported; 'application_isolation' is built in (no dataset control needed).
KIND_BY_CONTROL_TYPE = {"endpoint_isolation": "endpoint_isolation", "vendor_account_disable": "vendor_account_disable",
                        "communication_block": "communication_block", "emergency_containment": "emergency_containment"}
BUILTIN_ACTIONS = {
    "application_isolation": {"name": "Application server isolation", "kind": "application_isolation", "assumed_effectiveness": 0.8,
                              "implementation_cost": 2.0, "operational_impact": 0.10,
                              "description": "Quarantine a compromised application server: block its non-essential outbound relationships "
                                             "(HYPOTHETICAL effectiveness/cost assumptions)"}}
NETWORK_LOGICAL_TYPES = {"network_connection", "access", "management", "trust", "authentication", "data_access", "api_integration"}


class ReactiveTrigger(BaseModel):
    type: Literal["first_compromise", "critical_asset", "watched_nodes", "zone_reached", "compromise_count"] = "first_compromise"
    nodes: list[str] = Field(default_factory=list, description="for watched_nodes")
    zones: list[str] = Field(default_factory=list, description="for zone_reached")
    count: int = Field(3, ge=1, description="for compromise_count")
    critical_threshold: int = Field(5, ge=1, le=5, description="for critical_asset")


class ReactiveConfig(BaseModel):
    controls: list[str] = Field(default_factory=list, description="reactive control ids and/or 'application_isolation'; empty = all five containment actions")
    detection_delay: int = Field(2, ge=0, le=50)
    response_delay: int = Field(1, ge=0, le=50)
    isolation_delay: int = Field(1, ge=0, le=50)
    containment_effectiveness: Optional[float] = Field(None, ge=0, le=1, description="override every action's assumed effectiveness")
    detection_probability: float = Field(1.0, ge=0, le=1, description="HYPOTHETICAL P(detection succeeds | trigger occurs)")
    trigger: ReactiveTrigger = Field(default_factory=ReactiveTrigger)
    affected_nodes: list[str] = Field(default_factory=list, description="override action node scope")
    affected_relationships: list[str] = Field(default_factory=list, description="override action relationship scope")
    preserve_essential: bool = True


@dataclass
class Action:
    id: str
    kind: str
    name: str
    effectiveness: float
    cost: float
    ops: float
    scope_nodes: set = field(default_factory=set)
    candidate_edges: list = field(default_factory=list)
    cut_edges: list = field(default_factory=list)
    rejected: list = field(default_factory=list)
    blocked_transitions: list = field(default_factory=list)


def default_action_ids(g) -> list[str]:
    ids = [c["id"] for c in g.graph["controls"].values() if c["category"] == "reactive" and c["type"] in KIND_BY_CONTROL_TYPE]
    return sorted(ids) + sorted(BUILTIN_ACTIONS)


def _spec(g, cid):
    if cid in BUILTIN_ACTIONS:
        return cid, dict(BUILTIN_ACTIONS[cid], id=cid, targets_nodes=[], targets_zones=[])
    c = g.graph["controls"].get(cid)
    if c is None:
        raise ValueError(f"Unknown reactive control '{cid}'")
    if c["category"] != "reactive" or c["type"] not in KIND_BY_CONTROL_TYPE:
        raise ValueError(f"Control '{cid}' is not a reactive containment action "
                         f"(delay behaviour is configured with detection_delay/response_delay)")
    return KIND_BY_CONTROL_TYPE[c["type"]], c


def compile_actions(g: nx.MultiDiGraph, table: list[Transition], rc: ReactiveConfig) -> list[Action]:
    nodes = g.nodes
    for n in rc.affected_nodes:
        if n not in nodes:
            raise ValueError(f"Unknown affected node '{n}'")
    all_edges = {k for *_, k in g.edges(keys=True)}
    for r in rc.affected_relationships:
        if r not in all_edges:
            raise ValueError(f"Unknown affected relationship '{r}'")
    guard = ContinuityGuard(g, g.graph.get("continuity_rules", []))
    actions: list[Action] = []
    for cid in sorted(set(rc.controls or default_action_ids(g))):
        kind, c = _spec(g, cid)
        eff = rc.containment_effectiveness if rc.containment_effectiveness is not None else c["assumed_effectiveness"]
        a = Action(cid, kind, c.get("name", cid), eff, c.get("implementation_cost", 0.0), c.get("operational_impact", 0.0))
        tn = set(rc.affected_nodes) or set(c["targets_nodes"])
        zones = set(c["targets_zones"]) if not rc.affected_nodes else {nodes[n]["zone"] for n in rc.affected_nodes}
        if kind == "endpoint_isolation":
            a.scope_nodes = {n for n in nodes if nodes[n]["type"] == "endpoint_group" and (n in tn or nodes[n]["zone"] in zones)}
            match = lambda t: t.src in a.scope_nodes
        elif kind == "vendor_account_disable":
            a.scope_nodes = {n for n in tn if n in nodes and nodes[n]["type"] == "vendor"}
            match = lambda t: t.src in a.scope_nodes
        elif kind == "communication_block":
            a.scope_nodes = {n for n in tn if n in nodes and nodes[n]["type"] in ("api", "cloud_service")}
            match = lambda t: t.rel_type in ("api_integration", "trust") and (t.src in a.scope_nodes or t.dst in a.scope_nodes)
        elif kind == "emergency_containment":
            a.scope_nodes = {n for n in nodes if nodes[n]["zone"] in zones}
            match = lambda t: (t.rel_type in NETWORK_LOGICAL_TYPES and nodes[t.src]["zone"] != nodes[t.dst]["zone"]
                               and (nodes[t.src]["zone"] in zones or nodes[t.dst]["zone"] in zones))
        else:  # application_isolation
            a.scope_nodes = {n for n in (tn or nodes) if n in nodes and nodes[n]["type"] == "application"}
            match = lambda t: t.src in a.scope_nodes
        if rc.affected_relationships:
            rel = set(rc.affected_relationships)
            cand = [t for t in table if t.edge_key in rel]
        else:
            cand = [t for t in table if match(t)]
        a.candidate_edges = sorted({t.edge_key for t in cand})
        acc, rej = guard.greedy_admissible(a.candidate_edges, rc.preserve_essential)
        a.cut_edges, a.rejected = acc, rej
        acc_set = set(acc)
        a.blocked_transitions = [t.idx for t in cand if t.edge_key in acc_set]
        actions.append(a)
    return actions


def containment_vector(n_transitions: int, actions: list[Action]) -> list[float]:
    """Residual-risk combination across actions: factor c_t = 1 - prod(1 - eff) over actions blocking transition t."""
    resid = [1.0] * n_transitions
    for a in actions:
        for i in a.blocked_transitions:
            resid[i] *= 1 - a.effectiveness
    return [1 - r for r in resid]


def trigger_node_mask(g, node_ids: list[str], trig: ReactiveTrigger) -> Optional[list[bool]]:
    """Per-node boolean mask for node-based triggers (None for first_compromise / compromise_count)."""
    if trig.type == "critical_asset":
        return [g.nodes[n]["criticality"] >= trig.critical_threshold for n in node_ids]
    if trig.type == "watched_nodes":
        bad = [n for n in trig.nodes if n not in g.nodes]
        if bad or not trig.nodes:
            raise ValueError(f"watched_nodes trigger needs existing node ids (unknown: {bad})")
        return [n in set(trig.nodes) for n in node_ids]
    if trig.type == "zone_reached":
        bad = [z for z in trig.zones if z not in g.graph["zones"]]
        if bad or not trig.zones:
            raise ValueError(f"zone_reached trigger needs existing zone ids (unknown: {bad})")
        return [g.nodes[n]["zone"] in set(trig.zones) for n in node_ids]
    return None
