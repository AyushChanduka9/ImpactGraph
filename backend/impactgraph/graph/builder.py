"""NetworkX graph construction from a NormalizedDataset.

Uses a MultiDiGraph keyed by relationship id so that several differently-typed
directed relationships between the same two components stay distinguishable.
Direction is always preserved; nothing is assumed bidirectional.
"""
from __future__ import annotations

from dataclasses import dataclass

import networkx as nx

from impactgraph.models import NormalizedDataset

from .validation import GraphValidationError, ValidationReport, validate_dataset


@dataclass
class GraphBundle:
    graph: nx.MultiDiGraph
    dataset: NormalizedDataset
    report: ValidationReport


def build_graph(dataset: NormalizedDataset, validate: bool = True) -> GraphBundle:
    report = validate_dataset(dataset)
    if validate and not report.ok:
        raise GraphValidationError(report)

    g = nx.MultiDiGraph(
        dataset_id=dataset.metadata.dataset_id,
        dataset_version=dataset.metadata.version,
        synthetic=dataset.metadata.synthetic,
        fingerprint=dataset.fingerprint(),
        zones={z.id: z.model_dump(mode="json") for z in dataset.zones},
        controls={c.id: c.model_dump(mode="json") for c in dataset.controls},
        continuity_rules=list(dataset.continuity_rules),
    )

    for n in dataset.nodes:
        data = n.model_dump(mode="json")
        nid = data.pop("id")
        data.update(controls_deployed=[], controls_candidate=[])
        g.add_node(nid, **data)

    for r in dataset.relationships:
        data = r.model_dump(mode="json")
        rid, src, tgt = data.pop("id"), data.pop("source"), data.pop("target")
        sz, tz = g.nodes[src]["zone"], g.nodes[tgt]["zone"]
        data.update(
            source_zone=sz, target_zone=tz, crosses_zone=sz != tz,
            controls_deployed=[], controls_candidate=[],
        )
        g.add_edge(src, tgt, key=rid, **data)

    _attach_controls(g, dataset)
    return GraphBundle(graph=g, dataset=dataset, report=report)


def _attach_controls(g: nx.MultiDiGraph, ds: NormalizedDataset) -> None:
    """Annotate nodes/edges with the controls that apply to them.

    A zone-targeted control applies to every node in the zone and to every edge that
    crosses into or out of the zone.
    """
    for c in ds.controls:
        slot = "controls_deployed" if c.deployed else "controls_candidate"
        zones = set(c.targets_zones)
        nodes = set(c.targets_nodes) | {n for n, d in g.nodes(data=True) if d["zone"] in zones}
        for n in nodes:
            g.nodes[n][slot].append(c.id)
        rels = set(c.targets_relationships)
        for u, v, k, d in g.edges(keys=True, data=True):
            if k in rels or (zones and d["crosses_zone"] and ({d["source_zone"], d["target_zone"]} & zones)):
                d[slot].append(c.id)
