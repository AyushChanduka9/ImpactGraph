"""Helpers to build tiny deterministic graphs/scenarios for mathematical validation."""
from impactgraph.graph import build_graph
from impactgraph.models import (AttackScenario, DatasetMetadata, NormalizedDataset, Node, Relationship,
                                SecurityControl, TransitionRule, Zone)


def node(id, type="application", zone="z1", crit=3, vulns=None, **extra):
    d = dict(id=id, name=id, type=type, zone=zone, criticality=crit, vulnerabilities=vulns or [])
    if type == "software_dependency":
        d.update(purl=f"pkg:generic/{id}@1", version="1")
    d.update(extra)
    return Node(**d)


def rel(a, b, type="network_connection", p=0.5, key=None, **kw):
    scope = kw.pop("dependency_scope", None)
    if type == "software_dependency" and scope is None:
        scope = "direct"
    return Relationship(id=key or f"{type[:4]}__{a}__{b}", source=a, target=b, type=type,
                        assumed_propagation_probability=p, dependency_scope=scope, **kw)


def rule(id, rel_type, direction="forward", **kw):
    return TransitionRule(id=id, relationship_type=rel_type, direction=direction, **kw)


def scenario(entries, rules, conds=None, node_types=None, **kw):
    from impactgraph.models import EntryPoint, NodeType
    return AttackScenario(
        id="t", name="t", category="test", description="test",
        entry_points=[EntryPoint(node=n, initial_probability=p) for n, p in entries],
        applicable_node_types=node_types or list(NodeType), transition_rules=rules,
        condition_probabilities=conds or {}, relevant_control_types=kw.pop("controls", list(__import__("impactgraph.models", fromlist=["ControlType"]).ControlType)), **kw)


def graph(nodes, rels, controls=None, zones=("z1", "z2")):
    ds = NormalizedDataset(
        metadata=DatasetMetadata(dataset_id="t", name="t", version="1", source_adapter="test", synthetic=True),
        zones=[Zone(id=z, name=z, trust_level=2) for z in zones], nodes=nodes, relationships=rels, controls=controls or [])
    return build_graph(ds, validate=False).graph


def control(id, type, eff, nodes=(), rels=(), zones=(), deployed=True, category="preventive"):
    return SecurityControl(id=id, name=id, type=type, category=category, deployed=deployed, targets_nodes=list(nodes),
                           targets_relationships=list(rels), targets_zones=list(zones), assumed_effectiveness=eff)
