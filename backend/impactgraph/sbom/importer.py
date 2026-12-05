"""Integrate a NormalizedSBOM into a NormalizedDataset (pure function; returns a new dataset).

Direction: application -> package (direct), package -> package (transitive), i.e. consumer -> dependency.
Compromise propagation (package -> dependents) is handled by the simulation's *reverse* transition rule, not here.
"""
from __future__ import annotations

import hashlib
import re

import networkx as nx

from impactgraph.models import (NodeType, NormalizedDataset, Node, Relationship, RelationshipType, Vulnerability)

from .models import ImportSummary, NormalizedSBOM
from .parser import ROOT, canonical_purl

REGISTRY_VENDOR = "ven-open-source-registries"
ASSUMED_DEP_PROBABILITY = 0.30  # HYPOTHETICAL, same default as the synthetic dataset's dependency edges
CONSUMER_TYPES = {NodeType.APPLICATION, NodeType.INFRASTRUCTURE_ASSET, NodeType.ENDPOINT_GROUP, NodeType.NETWORK_DEVICE}


class SBOMImportError(Exception):
    pass


def node_id_for(key: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", key.replace("pkg:", "").lower()).strip("-")
    if len(slug) > 70:
        slug = slug[:60] + "-" + hashlib.sha1(key.encode()).hexdigest()[:8]
    return "pkg-" + slug


def apply_sbom(ds: NormalizedDataset, nsbom: NormalizedSBOM, application_id: str | None) -> tuple[NormalizedDataset, ImportSummary]:
    ds = ds.model_copy(deep=True)
    nodes = {n.id: n for n in ds.nodes}
    if application_id is not None:
        app = nodes.get(application_id)
        if app is None:
            raise SBOMImportError(f"application_id '{application_id}' is not a node in the graph")
        if app.type not in CONSUMER_TYPES:
            raise SBOMImportError(f"node '{application_id}' of type {app.type} cannot consume software dependencies")
    warnings = list(nsbom.warnings)
    if application_id is None:
        warnings.append("SBOM not associated with a college application: packages imported without direct-dependency links")
    by_purl = {canonical_purl(n.purl): n.id for n in ds.nodes if n.purl}
    rel_ids = {r.id for r in ds.relationships}
    key_to_id: dict[str, str] = {}
    new_ids, matched_ids = [], []
    vuln_findings = 0
    sbom_tag = None

    for c in nsbom.components:
        nid = by_purl.get(canonical_purl(c.purl)) if c.purl else by_purl.get(c.key)
        if nid is None:
            nid = node_id_for(c.key)
            if nid in nodes:  # id clash with a different component
                nid = nid + "-" + hashlib.sha1(c.key.encode()).hexdigest()[:6]
            nodes[nid] = Node(
                id=nid, name=f"{c.name} {c.version}", type=NodeType.SOFTWARE_DEPENDENCY, subtype="package", zone="z-software",
                criticality=2, description=f"Imported from SBOM ({c.scope}); presence does not imply vulnerability or compromise",
                attributes={"imported_from_sbom": True, "component_type": c.component_type, "licenses": c.licenses,
                            "scope_in_sbom": c.scope},
                purl=c.purl or c.key, version=c.version, ecosystem=c.ecosystem, synthetic=False)
            ds.nodes.append(nodes[nid])
            by_purl[canonical_purl(c.purl or c.key)] = nid
            new_ids.append(nid)
        else:
            matched_ids.append(nid)
            n = nodes[nid]
            lic = sorted(set(n.attributes.get("licenses", [])) | set(c.licenses))
            if lic:
                n.attributes["licenses"] = lic
        key_to_id[c.key] = nid
        n = nodes[nid]
        have = {v.id for v in n.vulnerabilities}
        for v in c.vulnerabilities:
            if v.id not in have and v.cvss is not None:
                n.vulnerabilities.append(Vulnerability(
                    id=v.id, title=v.title, cvss=v.cvss, exploit_available=v.exploit_available, patch_available=v.patch_available,
                    description=(v.description or "") + (" [SBOM-supplied; cvss derived from severity band]" if v.cvss_derived_from_severity else " [SBOM-supplied]")))
                vuln_findings += 1
                have.add(v.id)

    # package-dependency graph used for cycle protection (existing + new)
    dag = nx.DiGraph()
    for r in ds.relationships:
        if r.type == RelationshipType.SOFTWARE_DEPENDENCY:
            dag.add_edge(r.source, r.target)
    invalid = list(nsbom.invalid_relationships)
    new_rel, skipped = 0, 0
    for e in nsbom.edges:
        if e.source == ROOT:
            if application_id is None:
                continue
            src, dst = application_id, key_to_id[e.target]
        else:
            src, dst = key_to_id[e.source], key_to_id[e.target]
        rid = f"soft__{src}__{dst}"
        if rid in rel_ids:
            skipped += 1
            continue
        if src == dst or (dag.has_node(src) and dag.has_node(dst) and nx.has_path(dag, dst, src)):
            invalid.append({"source": src, "target": dst, "reason": "would create a dependency cycle with existing graph; dropped"})
            continue
        dag.add_edge(src, dst)
        ds.relationships.append(Relationship(
            id=rid, source=src, target=dst, type=RelationshipType.SOFTWARE_DEPENDENCY, description=f"{e.scope} dependency (SBOM)",
            requires=["package_compromise"], dependency_scope="direct" if e.source == ROOT else "transitive",
            assumed_propagation_probability=ASSUMED_DEP_PROBABILITY, attributes={"origin": e.origin, "imported_from_sbom": True}))
        rel_ids.add(rid)
        new_rel += 1
    if REGISTRY_VENDOR in nodes:
        for nid in new_ids:
            rid = f"vend__{REGISTRY_VENDOR}__{nid}"
            if rid not in rel_ids:
                ds.relationships.append(Relationship(id=rid, source=REGISTRY_VENDOR, target=nid, type=RelationshipType.VENDOR_SUPPLIES,
                                                     description="registry/maintainers publish package", assumed_propagation_probability=0.10))
                rel_ids.add(rid)
                new_rel += 1
    cnt = lambda s: sum(1 for c in nsbom.components if c.scope == s)
    summary = ImportSummary(
        application=application_id, application_name=nsbom.application_name, total_components=len(nsbom.components),
        direct_dependencies=cnt("direct"), transitive_dependencies=cnt("transitive"), unattached_components=cnt("unattached"),
        vulnerability_findings=vuln_findings, new_nodes=len(new_ids), matched_components=len(matched_ids),
        new_relationships=new_rel, existing_relationships_skipped=skipped, new_node_ids=new_ids, matched_node_ids=sorted(set(matched_ids)),
        invalid_relationships=invalid, unresolved_components=nsbom.unresolved_dependencies, warnings=warnings)
    return ds, summary
