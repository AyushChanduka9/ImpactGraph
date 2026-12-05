"""Continuity guard: decides whether a proposed set of relationship cuts is admissible.

* ``evaluate_cut``  - full, explained verdict for a proposed cut (hard continuity rules + network-wide disconnection guard).
* ``ContinuityGuard.greedy_admissible`` - from candidate relationships, keep a cut only if (together with already accepted
  cuts) every hard continuity rule still holds; rejected ones come back with the reason.  Order is deterministic (sorted ids).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

import networkx as nx

from .checker import check_continuity, resolve_selector

MAX_NETWORK_CUT_FRACTION = 0.5


@dataclass
class Admissibility:
    admissible: bool
    violations: list[dict] = field(default_factory=list)
    network_cut_fraction: float = 0.0
    paths_total: int = 0
    paths_preserved: int = 0
    rules_total: int = 0
    rules_satisfied: int = 0
    explanation: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _pairs(g, rules):
    out = []
    for r in rules:
        if r.kind == "reachability":
            srcs, tgts = resolve_selector(g, r.sources), resolve_selector(g, r.targets)
            out += [(r, s, t) for s in sorted(srcs) for t in sorted(tgts)]
    return out


def evaluate_cut(g: nx.MultiDiGraph, rules, removed_edges: Iterable[str] = (), removed_nodes: Iterable[str] = (),
                 max_cut_fraction: float = MAX_NETWORK_CUT_FRACTION) -> Admissibility:
    rem_e, rem_n = set(removed_edges), set(removed_nodes)
    res = check_continuity(g, rules, rem_e, rem_n)
    viol = []
    for r in res:
        for v in r.violations:
            viol.append({"rule_id": r.rule_id, "rule": r.name, "reason": v})
    pairs = _pairs(g, rules)
    broken = {(x["rule_id"], x["reason"]) for x in viol}
    preserved = sum(1 for r, s, t in pairs if (r.id, f"{s} cannot reach {t}") not in broken)
    net_edges = [k for _, _, k, d in g.edges(keys=True, data=True) if d["type"] == "network_connection"]
    cut_net = [k for k in net_edges if k in rem_e]
    frac = len(cut_net) / len(net_edges) if net_edges else 0.0
    expl = []
    if frac > max_cut_fraction:
        viol.append({"rule_id": "guard-network-wide", "rule": "Never disconnect the whole network",
                     "reason": f"cut removes {frac:.0%} of network connections (limit {max_cut_fraction:.0%})"})
    if rem_n and len(rem_n) > 0.25 * g.number_of_nodes():
        viol.append({"rule_id": "guard-node-removal", "rule": "Never disconnect the whole network",
                     "reason": f"{len(rem_n)} nodes removed (> 25% of the graph)"})
    ok = not viol
    expl = ("Admissible: all hard continuity rules hold and the cut is limited in scope." if ok else
            "Inadmissible: " + "; ".join(f"[{v['rule']}] {v['reason']}" for v in viol[:6]))
    return Admissibility(ok, viol, frac, len(pairs), preserved, len(res), sum(1 for r in res if r.satisfied), expl)


class ContinuityGuard:
    """Incremental greedy admissibility filter over relationship ids."""

    def __init__(self, g: nx.MultiDiGraph, rules):
        self.g, self.rules = g, list(rules)
        self.reach = [r for r in self.rules if r.kind == "reachability"]
        self.dep = [r for r in self.rules if r.kind == "required_dependencies"]
        self.views = []  # per reachability rule: (rule, DiGraph, pair->keys, pairs)
        self.watched_types: set[str] = set()
        for r in self.reach:
            allowed = {str(t) for t in r.allowed_edge_types}
            self.watched_types |= allowed
            view, keys = nx.DiGraph(), {}
            view.add_nodes_from(g.nodes)
            for u, v, k, d in g.edges(keys=True, data=True):
                if d["type"] in allowed:
                    view.add_edge(u, v)
                    keys.setdefault((u, v), set()).add(k)
            srcs, tgts = resolve_selector(g, r.sources), resolve_selector(g, r.targets)
            self.views.append((r, view, keys, [(s, t) for s in sorted(srcs) for t in sorted(tgts)]))
        self.essential = {k for _, _, k, d in g.edges(keys=True, data=True) if d["essential"]}
        self.dep_types = {str(t) for r in self.dep for t in r.relationship_types}
        self.cut: set[str] = set()
        self.net_total = sum(1 for _, _, d in g.edges(data=True) if d["type"] == "network_connection")
        self.net_cut = 0

    def _edge_ends(self, key):
        for u, v, k in self.g.edges(keys=True):
            if k == key:
                return u, v
        return None

    def try_cut(self, key: str) -> tuple[bool, str]:
        d = None
        u = v = None
        for uu, vv, k, dd in self.g.edges(keys=True, data=True):
            if k == key:
                u, v, d = uu, vv, dd
                break
        if d is None:
            return False, "unknown relationship"
        if d["essential"] and d["type"] in self.dep_types:
            return False, f"essential {d['type']} dependency {u} -> {v} (required by a continuity rule)"
        if d["type"] == "network_connection" and key not in self.cut and self.net_total                 and (self.net_cut + 1) / self.net_total > MAX_NETWORK_CUT_FRACTION:
            return False, (f"would cut more than {MAX_NETWORK_CUT_FRACTION:.0%} of all network connections "
                           f"(never disconnect the whole network)")
        touched = []
        if d["type"] in self.watched_types:
            for rule, view, keys, pairs in self.views:
                if (u, v) in keys and key in keys[(u, v)]:
                    keys[(u, v)].discard(key)
                    removed_pair = not keys[(u, v)]
                    if removed_pair:
                        view.remove_edge(u, v)
                    touched.append((view, keys, removed_pair))
                    if removed_pair:
                        for s, t in pairs:
                            if not nx.has_path(view, s, t):
                                self._restore(touched, u, v, key)
                                return False, f"would break rule '{rule.name}': {s} cannot reach {t}"
        if key not in self.cut and d["type"] == "network_connection":
            self.net_cut += 1
        self.cut.add(key)
        return True, ""

    def _restore(self, touched, u, v, key):
        for view, keys, removed_pair in touched:
            keys[(u, v)].add(key)
            if removed_pair:
                view.add_edge(u, v)

    def greedy_admissible(self, candidates: Iterable[str], preserve_essential: bool = True):
        accepted, rejected = [], []
        for key in sorted(set(candidates)):
            if preserve_essential and key in self.essential:
                rejected.append({"relationship": key, "reason": "essential service relationship preserved"})
                continue
            ok, why = self.try_cut(key)
            (accepted.append(key) if ok else rejected.append({"relationship": key, "reason": why}))
        return accepted, rejected
