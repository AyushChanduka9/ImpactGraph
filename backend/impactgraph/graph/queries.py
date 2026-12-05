"""Small read-only helpers over the built graph."""
from __future__ import annotations

from collections import Counter

import networkx as nx

from impactgraph.models import RelationshipType as R


def nodes_by_type(g: nx.MultiDiGraph, node_type: str) -> list[str]:
    return [n for n, d in g.nodes(data=True) if d["type"] == str(node_type)]


def zone_members(g: nx.MultiDiGraph, zone_id: str) -> list[str]:
    return [n for n, d in g.nodes(data=True) if d["zone"] == zone_id]


def edges_by_type(g: nx.MultiDiGraph, rel_type: str) -> list[tuple[str, str, str]]:
    return [(u, v, k) for u, v, k, d in g.edges(keys=True, data=True) if d["type"] == str(rel_type)]


def project(g: nx.MultiDiGraph, edge_types: set[str]) -> nx.DiGraph:
    """Directed simple-graph view restricted to the given relationship types."""
    p = nx.DiGraph()
    p.add_nodes_from(g.nodes)
    for u, v, d in g.edges(data=True):
        if d["type"] in edge_types:
            p.add_edge(u, v)
    return p


def software_consumers(g: nx.MultiDiGraph, package_id: str) -> set[str]:
    """All components that (directly or transitively) depend on a package.

    Dependency edges point consumer -> package, so consumers are *ancestors*
    in the software-dependency projection.  Presence in this set means exposure
    to a compromised package, NOT that the consumer is compromised.
    """
    return nx.ancestors(project(g, {R.SOFTWARE_DEPENDENCY.value}), package_id)


def summarize(g: nx.MultiDiGraph) -> dict:
    return {
        "dataset_id": g.graph["dataset_id"],
        "dataset_version": g.graph["dataset_version"],
        "synthetic": g.graph["synthetic"],
        "fingerprint": g.graph["fingerprint"],
        "node_count": g.number_of_nodes(),
        "edge_count": g.number_of_edges(),
        "nodes_by_type": dict(Counter(d["type"] for _, d in g.nodes(data=True))),
        "nodes_by_zone": dict(Counter(d["zone"] for _, d in g.nodes(data=True))),
        "edges_by_type": dict(Counter(d["type"] for *_, d in g.edges(data=True))),
        "cross_zone_edges": sum(1 for *_, d in g.edges(data=True) if d["crosses_zone"]),
        "controls": {"deployed": sum(1 for c in g.graph["controls"].values() if c["deployed"]),
                     "candidate": sum(1 for c in g.graph["controls"].values() if not c["deployed"])},
    }
