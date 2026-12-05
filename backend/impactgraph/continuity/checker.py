"""Evaluate configurable college continuity rules against a graph.

Rules come from the dataset (continuity_rules.json), never from code.  The checker
accepts hypothetical removals (``removed_edges`` as relationship ids, ``removed_nodes``)
so the future mitigation engine can test whether a proposed cut preserves essential
services.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

import networkx as nx

from impactgraph.models import ContinuityRule, Selector


@dataclass
class RuleResult:
    rule_id: str
    name: str
    satisfied: bool
    violations: list[str] = field(default_factory=list)


def resolve_selector(g: nx.MultiDiGraph, sel: Selector) -> set[str]:
    types = {str(t) for t in sel.types}
    out = set(sel.ids)
    for n, d in g.nodes(data=True):
        if d["zone"] in sel.zones or (types and d["type"] in types and not sel.zones and not sel.ids):
            out.add(n)
    if types and (sel.ids or sel.zones):  # types narrow zone/id selections when combined
        out = {n for n in out if g.nodes[n]["type"] in types}
    return out


def check_rule(g: nx.MultiDiGraph, rule: ContinuityRule,
               removed_edges: Iterable[str] = (), removed_nodes: Iterable[str] = ()) -> RuleResult:
    rem_e, rem_n = set(removed_edges), set(removed_nodes)
    sources = resolve_selector(g, rule.sources) - rem_n
    targets = resolve_selector(g, rule.targets) - rem_n if rule.kind == "reachability" else set()
    res = RuleResult(rule.id, rule.name, True)

    if not resolve_selector(g, rule.sources):
        res.satisfied = False
        res.violations.append("rule selects no source nodes")
        return res

    if rule.kind == "reachability":
        allowed = {str(t) for t in rule.allowed_edge_types}
        view = nx.DiGraph()
        view.add_nodes_from(n for n in g.nodes if n not in rem_n)
        for u, v, k, d in g.edges(keys=True, data=True):
            if d["type"] in allowed and k not in rem_e and u not in rem_n and v not in rem_n:
                view.add_edge(u, v)
        all_targets = resolve_selector(g, rule.targets)
        for s in all_targets - targets:
            res.violations.append(f"required target {s} removed")
        for s in resolve_selector(g, rule.sources) - sources:
            res.violations.append(f"required source {s} removed")
        for s in sources:
            for t in targets:
                if not nx.has_path(view, s, t):
                    res.violations.append(f"{s} cannot reach {t}")
    else:  # required_dependencies
        wanted = {str(t) for t in rule.relationship_types}
        tgt_filter = resolve_selector(g, rule.targets) if (rule.targets.ids or rule.targets.zones or rule.targets.types) else None
        for s in resolve_selector(g, rule.sources):
            for u, v, k, d in g.out_edges(s, keys=True, data=True):
                if d["type"] in wanted and d["essential"] and (tgt_filter is None or v in tgt_filter):
                    if k in rem_e or u in rem_n or v in rem_n:
                        res.violations.append(f"essential {d['type']} {u} -> {v} ({k}) broken")
    res.satisfied = not res.violations
    return res


def check_continuity(g: nx.MultiDiGraph, rules: Iterable[ContinuityRule],
                     removed_edges: Iterable[str] = (), removed_nodes: Iterable[str] = ()) -> list[RuleResult]:
    removed_edges, removed_nodes = set(removed_edges), set(removed_nodes)
    return [check_rule(g, r, removed_edges, removed_nodes) for r in rules]
