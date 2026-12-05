"""Dataset / graph validation.

Operates on a NormalizedDataset so problems are reported *before* graph construction.
Returns a report with errors (block graph build) and warnings (informational).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

import networkx as nx

from impactgraph.models import NodeType as N, NormalizedDataset, RelationshipType as R

ALL = set(N)
NON_SW = ALL - {N.SOFTWARE_DEPENDENCY}

#: allowed (source types, target types) per relationship type
ALLOWED_ENDPOINTS: dict[R, tuple[set[N], set[N]]] = {
    R.NETWORK_CONNECTION: (NON_SW, NON_SW),
    R.ACCESS: (NON_SW - {N.NETWORK_DEVICE}, NON_SW),
    R.AUTHENTICATION: ({N.APPLICATION, N.INFRASTRUCTURE_ASSET, N.ENDPOINT_GROUP, N.NETWORK_DEVICE, N.CLOUD_SERVICE, N.VENDOR},
                       {N.INFRASTRUCTURE_ASSET, N.CLOUD_SERVICE}),
    R.DATA_ACCESS: ({N.APPLICATION, N.INFRASTRUCTURE_ASSET, N.ENDPOINT_GROUP, N.CLOUD_SERVICE, N.VENDOR},
                    {N.DATABASE, N.CLOUD_SERVICE, N.INFRASTRUCTURE_ASSET}),
    R.HOSTED_ON: ({N.APPLICATION, N.DATABASE, N.INFRASTRUCTURE_ASSET}, {N.INFRASTRUCTURE_ASSET, N.CLOUD_SERVICE}),
    R.SERVICE_DEPENDENCY: ({N.APPLICATION, N.INFRASTRUCTURE_ASSET, N.API, N.CLOUD_SERVICE, N.ENDPOINT_GROUP, N.DATABASE},
                           {N.APPLICATION, N.INFRASTRUCTURE_ASSET, N.DATABASE, N.API, N.CLOUD_SERVICE, N.NETWORK_DEVICE}),
    R.TRUST: (NON_SW, NON_SW),
    R.SOFTWARE_DEPENDENCY: ({N.APPLICATION, N.INFRASTRUCTURE_ASSET, N.SOFTWARE_DEPENDENCY, N.ENDPOINT_GROUP, N.NETWORK_DEVICE},
                            {N.SOFTWARE_DEPENDENCY}),
    R.VENDOR_SUPPLIES: ({N.VENDOR}, {N.APPLICATION, N.API, N.CLOUD_SERVICE, N.SOFTWARE_DEPENDENCY,
                                     N.INFRASTRUCTURE_ASSET, N.NETWORK_DEVICE}),
    R.API_INTEGRATION: ({N.APPLICATION, N.INFRASTRUCTURE_ASSET}, {N.API}),
    R.MANAGEMENT: ({N.INFRASTRUCTURE_ASSET, N.ENDPOINT_GROUP, N.VENDOR, N.APPLICATION},
                   {N.NETWORK_DEVICE, N.INFRASTRUCTURE_ASSET, N.APPLICATION, N.DATABASE, N.ENDPOINT_GROUP, N.CLOUD_SERVICE}),
}


@dataclass
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def error(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)


class GraphValidationError(Exception):
    def __init__(self, report: ValidationReport):
        self.report = report
        super().__init__("Dataset validation failed:\n  " + "\n  ".join(report.errors))


def _dups(items: list[str]) -> list[str]:
    return [k for k, v in Counter(items).items() if v > 1]


def validate_dataset(ds: NormalizedDataset) -> ValidationReport:
    rep = ValidationReport()
    valid_types = {t.value for t in N}
    valid_rels = {t.value for t in R}

    for d in _dups([n.id for n in ds.nodes]):
        rep.error(f"Duplicate node id: {d}")
    for d in _dups([r.id for r in ds.relationships]):
        rep.error(f"Duplicate relationship id: {d}")
    for d in _dups([z.id for z in ds.zones]):
        rep.error(f"Duplicate zone id: {d}")
    for d in _dups([c.id for c in ds.controls]):
        rep.error(f"Duplicate control id: {d}")

    nodes = {n.id: n for n in ds.nodes}
    zones = {z.id for z in ds.zones}
    rel_ids = {r.id for r in ds.relationships}

    for n in ds.nodes:
        if str(n.type) not in valid_types:
            rep.error(f"Node {n.id}: invalid node type '{n.type}'")
        if n.zone not in zones:
            rep.error(f"Node {n.id}: unknown zone '{n.zone}'")
        if n.type == N.SOFTWARE_DEPENDENCY:
            if not (n.purl and n.version):
                rep.error(f"Software dependency {n.id}: purl and version are required")
        elif n.purl or n.version:
            rep.warn(f"Node {n.id}: purl/version set on non-dependency node")

    rel_graph = nx.DiGraph()
    for r in ds.relationships:
        bad = False
        for end, nid in (("source", r.source), ("target", r.target)):
            if nid not in nodes:
                rep.error(f"Relationship {r.id}: {end} '{nid}' is not a known node (missing reference)")
                bad = True
        if str(r.type) not in valid_rels:
            rep.error(f"Relationship {r.id}: invalid relationship type '{r.type}'")
            continue
        if bad:
            continue
        if r.source == r.target:
            rep.error(f"Relationship {r.id}: self-loop on {r.source}")
        src_t, tgt_t = nodes[r.source].type, nodes[r.target].type
        allowed_src, allowed_tgt = ALLOWED_ENDPOINTS[R(r.type)]
        if src_t not in allowed_src or tgt_t not in allowed_tgt:
            rep.error(f"Relationship {r.id}: '{r.type}' not valid from {src_t} ({r.source}) to {tgt_t} ({r.target})")
        if r.type == R.SOFTWARE_DEPENDENCY:
            if r.dependency_scope not in ("direct", "transitive"):
                rep.error(f"Relationship {r.id}: software_dependency needs dependency_scope 'direct' or 'transitive'")
            elif r.dependency_scope == "transitive" and src_t != N.SOFTWARE_DEPENDENCY:
                rep.error(f"Relationship {r.id}: transitive dependency must originate from a package")
            elif r.dependency_scope == "direct" and src_t == N.SOFTWARE_DEPENDENCY:
                rep.error(f"Relationship {r.id}: direct dependency must originate from a consumer, not a package")
            rel_graph.add_edge(r.source, r.target)
        elif r.dependency_scope:
            rep.error(f"Relationship {r.id}: dependency_scope only valid for software_dependency")

    # dependency cycles (packages must form a DAG)
    try:
        cyc = nx.find_cycle(rel_graph)
        rep.error(f"Software dependency cycle: {cyc}")
    except nx.NetworkXNoCycle:
        pass

    # duplicate parallel relationships of the same type are suspicious
    pairs = Counter((r.source, r.target, str(r.type)) for r in ds.relationships)
    for (s, t, ty), c in pairs.items():
        if c > 1:
            rep.warn(f"{c} parallel '{ty}' relationships between {s} -> {t}")

    # controls
    for c in ds.controls:
        for nid in c.targets_nodes:
            if nid not in nodes:
                rep.error(f"Control {c.id}: unknown target node '{nid}'")
        for zid in c.targets_zones:
            if zid not in zones:
                rep.error(f"Control {c.id}: unknown target zone '{zid}'")
        for rid in c.targets_relationships:
            if rid not in rel_ids:
                rep.error(f"Control {c.id}: unknown target relationship '{rid}'")
        if not (c.targets_nodes or c.targets_zones or c.targets_relationships):
            rep.error(f"Control {c.id}: has no targets")

    # continuity rules
    for rule in ds.continuity_rules:
        for sel_name, sel in (("sources", rule.sources), ("targets", rule.targets)):
            for nid in sel.ids:
                if nid not in nodes:
                    rep.error(f"Continuity rule {rule.id}: unknown {sel_name} node '{nid}'")
            for zid in sel.zones:
                if zid not in zones:
                    rep.error(f"Continuity rule {rule.id}: unknown {sel_name} zone '{zid}'")
        if rule.kind == "reachability" and not rule.allowed_edge_types:
            rep.error(f"Continuity rule {rule.id}: reachability rule needs allowed_edge_types")
        if rule.kind == "required_dependencies" and not rule.relationship_types:
            rep.error(f"Continuity rule {rule.id}: required_dependencies rule needs relationship_types")

    # attack scenarios
    for d in _dups([sc.id for sc in ds.scenarios]):
        rep.error(f"Duplicate scenario id: {d}")
    for sc in ds.scenarios:
        applicable = set(sc.applicable_node_types)
        if not sc.entry_points:
            rep.error(f"Scenario {sc.id}: no entry points")
        for ep in sc.entry_points:
            if ep.node not in nodes:
                rep.error(f"Scenario {sc.id}: unknown entry node '{ep.node}'")
            elif nodes[ep.node].type not in applicable:
                rep.error(f"Scenario {sc.id}: entry node '{ep.node}' has non-applicable type {nodes[ep.node].type}")
        for nid in sc.target_assets:
            if nid not in nodes:
                rep.error(f"Scenario {sc.id}: unknown target asset '{nid}'")
        for d in _dups([r.id for r in sc.transition_rules]):
            rep.error(f"Scenario {sc.id}: duplicate transition rule id {d}")
        for k, v in sc.condition_probabilities.items():
            if not 0 <= v <= 1:
                rep.error(f"Scenario {sc.id}: condition probability '{k}' out of range")
        if not sc.transition_rules:
            rep.error(f"Scenario {sc.id}: no transition rules")

    # structural warnings
    touched = {r.source for r in ds.relationships} | {r.target for r in ds.relationships}
    for nid in nodes:
        if nid not in touched:
            rep.warn(f"Node {nid} has no relationships (isolated)")
    consumers = {r.target for r in ds.relationships if r.type == R.SOFTWARE_DEPENDENCY}
    for n in ds.nodes:
        if n.type == N.SOFTWARE_DEPENDENCY and n.id not in consumers:
            rep.warn(f"Package {n.id} is not depended on by any component")
    return rep
