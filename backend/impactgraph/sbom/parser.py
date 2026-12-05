"""CycloneDX JSON parsing, validation and normalization.

Supported: bomFormat 'CycloneDX', specVersion 1.4 / 1.5 / 1.6, JSON only (no XML).
Parsed fields: metadata.component (application), components[] (incl. nested components), purl, version, licenses,
dependencies[] (ref -> dependsOn), vulnerabilities[] (id, source, ratings, affects, analysis, recommendation).
"""
from __future__ import annotations

import re
from collections import deque
from typing import Any
from urllib.parse import unquote

import networkx as nx

from .models import NormalizedSBOM, SBOMComponent, SBOMEdge, SBOMVulnerability

SUPPORTED_SPEC_VERSIONS = {"1.4", "1.5", "1.6"}
IMPORTED_TYPES = {"library", "framework", "application", "container", "platform"}
MAX_COMPONENTS = 5000
ROOT = "@root"
SEVERITY_CVSS = {"low": 3.0, "medium": 5.5, "high": 8.0, "critical": 9.5}  # band representatives, flagged when used


class SBOMValidationError(Exception):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("Invalid CycloneDX SBOM: " + "; ".join(errors))


def canonical_purl(purl: str) -> str:
    """purl without qualifiers/subpath; type/name lower-cased (pypi names normalised)."""
    base = purl.split("#", 1)[0].split("?", 1)[0]
    if not base.startswith("pkg:"):
        return base
    body = base[4:]
    typ, _, rest = body.partition("/")
    typ = typ.lower()
    name_ver, _, _ = rest.partition("@") if "@" in rest else (rest, "", "")
    ver = rest.split("@", 1)[1] if "@" in rest else ""
    path = unquote(name_ver)
    if typ == "pypi":
        path = re.sub(r"[-_.]+", "-", path).lower()
    elif typ in ("npm", "maven", "composer", "gem", "golang", "nuget"):
        path = path.lower() if typ in ("npm", "composer", "gem") else path
    return f"pkg:{typ}/{path}" + (f"@{unquote(ver)}" if ver else "")


def _purl_parts(purl: str):
    c = canonical_purl(purl)
    body = c[4:]
    typ, _, rest = body.partition("/")
    path, _, ver = rest.partition("@")
    return typ, path, ver


def _licenses(comp: dict) -> list[str]:
    out = []
    for item in comp.get("licenses", []) or []:
        if not isinstance(item, dict):
            continue
        if "expression" in item:
            out.append(str(item["expression"]))
        lic = item.get("license")
        if isinstance(lic, dict):
            v = lic.get("id") or lic.get("name")
            if v:
                out.append(str(v))
    return sorted(set(out))


def validate_structure(doc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["document must be a JSON object"]
    if doc.get("bomFormat") != "CycloneDX":
        errs.append("bomFormat must be 'CycloneDX'")
    sv = doc.get("specVersion")
    if sv not in SUPPORTED_SPEC_VERSIONS:
        errs.append(f"unsupported specVersion {sv!r}; supported: {sorted(SUPPORTED_SPEC_VERSIONS)}")
    comps = doc.get("components", [])
    if not isinstance(comps, list):
        errs.append("components must be an array")
        comps = []
    def walk(items, path):
        for i, c in enumerate(items):
            where = f"{path}[{i}]"
            if not isinstance(c, dict):
                errs.append(f"{where} must be an object")
                continue
            if not isinstance(c.get("name"), str) or not c["name"]:
                errs.append(f"{where}.name is required")
            if "type" in c and not isinstance(c["type"], str):
                errs.append(f"{where}.type must be a string")
            if "version" in c and not isinstance(c["version"], (str, int, float)):
                errs.append(f"{where}.version must be a string")
            if "components" in c:
                if isinstance(c["components"], list):
                    walk(c["components"], f"{where}.components")
                else:
                    errs.append(f"{where}.components must be an array")
    walk(comps, "components")
    deps = doc.get("dependencies", [])
    if not isinstance(deps, list):
        errs.append("dependencies must be an array")
    else:
        for i, d in enumerate(deps):
            if not isinstance(d, dict) or not isinstance(d.get("ref"), str):
                errs.append(f"dependencies[{i}].ref is required")
            elif "dependsOn" in d and not (isinstance(d["dependsOn"], list) and all(isinstance(x, str) for x in d["dependsOn"])):
                errs.append(f"dependencies[{i}].dependsOn must be an array of strings")
    vulns = doc.get("vulnerabilities", [])
    if not isinstance(vulns, list):
        errs.append("vulnerabilities must be an array")
    else:
        for i, v in enumerate(vulns):
            if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"]:
                errs.append(f"vulnerabilities[{i}].id is required")
    if isinstance(comps, list) and len(comps) > MAX_COMPONENTS:
        errs.append(f"too many top-level components (> {MAX_COMPONENTS})")
    return errs


def _flatten(items, parent=None, out=None):
    out = [] if out is None else out
    for c in items:
        out.append((c, parent))
        _flatten(c.get("components", []) or [], c, out)
    return out


def _vuln_from(v: dict, warnings: list[str]) -> SBOMVulnerability | None:
    best, sev, derived = None, None, False
    for r in v.get("ratings", []) or []:
        if not isinstance(r, dict):
            continue
        if isinstance(r.get("score"), (int, float)) and (best is None or r["score"] > best):
            best = float(r["score"])
        if r.get("severity") and (sev is None or str(r["severity"]).lower() in SEVERITY_CVSS):
            sev = str(r["severity"]).lower()
    if best is None and sev in SEVERITY_CVSS:
        best, derived = SEVERITY_CVSS[sev], True
        warnings.append(f"vulnerability {v['id']}: no numeric score; severity '{sev}' mapped to band value {best} (flagged)")
    if best is None:
        warnings.append(f"vulnerability {v['id']}: no rating supplied; skipped (no evidence of severity)")
        return None
    analysis = v.get("analysis") or {}
    return SBOMVulnerability(
        id=v["id"], source=(v.get("source") or {}).get("name") if isinstance(v.get("source"), dict) else None,
        title=(v.get("description") or "")[:120], cvss=min(10.0, best), severity=sev, cvss_derived_from_severity=derived,
        exploit_available=str(analysis.get("state", "")).lower() == "exploitable",
        patch_available=bool(v.get("recommendation")), description=v.get("description") or "")


def parse_cyclonedx(doc: Any) -> NormalizedSBOM:
    errs = validate_structure(doc)
    if errs:
        raise SBOMValidationError(errs)
    warnings: list[str] = []
    meta = doc.get("metadata") or {}
    app = meta.get("component") if isinstance(meta.get("component"), dict) else None
    root_ref = app.get("bom-ref") if app else None
    tools = []
    t = meta.get("tools")
    if isinstance(t, dict):
        t = t.get("components", [])
    for x in t or []:
        if isinstance(x, dict) and x.get("name"):
            tools.append(f"{x['name']} {x.get('version', '')}".strip())

    comps: dict[str, SBOMComponent] = {}
    ref_to_key: dict[str, str] = {}
    nested_edges: list[tuple[str, str]] = []
    key_of_obj: dict[int, str] = {}
    for c, parent in _flatten(doc.get("components", []) or []):
        ctype = str(c.get("type", "library"))
        if ctype not in IMPORTED_TYPES:
            warnings.append(f"component '{c['name']}' type '{ctype}' not imported (supported: {sorted(IMPORTED_TYPES)})")
            continue
        version = str(c.get("version", "")) or "unknown"
        purl = c.get("purl")
        if purl:
            key = canonical_purl(purl)
            typ, _, _ = _purl_parts(purl)
            eco = typ
            if "@" not in key:
                key = f"{key}@{version}"
        else:
            key = f"pkg:generic/{c['name'].lower()}@{version}"
            eco, purl = "generic", None
            warnings.append(f"component '{c['name']}@{version}' has no purl; identity derived from name/version")
        if key in comps:
            warnings.append(f"duplicate component {key} merged")
        comp = comps.setdefault(key, SBOMComponent(key=key, name=c["name"], version=version, purl=canonical_purl(purl) if purl else None,
                                                   ecosystem=eco, component_type=ctype))
        comp.licenses = sorted(set(comp.licenses) | set(_licenses(c)))
        ref = c.get("bom-ref")
        if ref:
            if ref in ref_to_key and ref_to_key[ref] != key:
                warnings.append(f"bom-ref '{ref}' reused for different components; first wins")
            else:
                ref_to_key[ref] = key
                comp.bom_refs.append(ref) if ref not in comp.bom_refs else None
        key_of_obj[id(c)] = key
        if parent is not None and id(parent) in key_of_obj and key_of_obj[id(parent)] != key:
            nested_edges.append((key_of_obj[id(parent)], key))

    # dependency edges
    edges: dict[tuple[str, str], SBOMEdge] = {}
    unresolved, invalid = [], []
    dep_entries = doc.get("dependencies", []) or []
    have_graph = bool(dep_entries)
    def resolve(ref):
        if root_ref is not None and ref == root_ref:
            return ROOT
        return ref_to_key.get(ref)
    for d in dep_entries:
        src = resolve(d["ref"])
        if src is None:
            if d.get("dependsOn") or True:
                unresolved.append({"ref": d["ref"], "reason": "dependency source ref matches no imported component"})
            continue
        for t_ref in d.get("dependsOn", []) or []:
            dst = resolve(t_ref)
            if dst is None:
                unresolved.append({"ref": t_ref, "from": d["ref"], "reason": "dependsOn ref not found among components"})
            elif dst == ROOT:
                invalid.append({"source": d["ref"], "target": t_ref, "reason": "dependency on the application itself"})
            elif dst == src:
                invalid.append({"source": d["ref"], "target": t_ref, "reason": "self-dependency"})
            else:
                edges.setdefault((src, dst), SBOMEdge(source=src, target=dst, scope="transitive"))
    for p, ch in nested_edges:
        edges.setdefault((p, ch), SBOMEdge(source=p, target=ch, scope="transitive", origin="nested"))

    # cycle guard among components (packages must form a DAG)
    dag = nx.DiGraph()
    kept: dict[tuple[str, str], SBOMEdge] = {}
    for (s, t_), e in sorted(edges.items()):
        if s != ROOT and dag.has_node(s) and dag.has_node(t_) and nx.has_path(dag, t_, s):
            invalid.append({"source": s, "target": t_, "reason": "would create a dependency cycle; relationship dropped"})
            continue
        dag.add_edge(s, t_)
        kept[(s, t_)] = e
    edges = kept

    # direct / transitive classification
    direct: set[str] = {t_ for (s, t_) in edges if s == ROOT}
    if not have_graph:
        direct = set(comps)
        warnings.append("SBOM has no dependency graph; all components treated as direct dependencies")
    elif not direct and root_ref is None:
        referenced = {t_ for (_, t_) in edges}
        direct = {k for k in comps if k not in referenced}
        warnings.append("no metadata.component root; components nobody depends on treated as direct dependencies")
    elif not direct:
        warnings.append("root component declares no dependencies; no direct dependencies identified")
    for k in sorted(direct):
        edges.setdefault((ROOT, k), SBOMEdge(source=ROOT, target=k, scope="direct"))
        edges[(ROOT, k)].scope = "direct"
    reach: set[str] = set()
    dq = deque(sorted(direct))
    seen = set(direct)
    while dq:
        n = dq.popleft()
        for (s, t_) in sorted(edges):
            if s == n and t_ not in seen:
                seen.add(t_); reach.add(t_); dq.append(t_)
    for k, c in comps.items():
        c.scope = "direct" if k in direct else "transitive" if k in reach else "unattached"
    unattached = [k for k, c in comps.items() if c.scope == "unattached"]
    if unattached and have_graph:
        warnings.append(f"{len(unattached)} component(s) not reachable from the application's dependency tree (kept, not linked)")
    # only keep edges whose source is attached
    edges = {k: e for k, e in edges.items() if e.source == ROOT or comps[e.source].scope != "unattached"}

    # vulnerabilities supplied by the SBOM
    for v in doc.get("vulnerabilities", []) or []:
        vv = _vuln_from(v, warnings)
        if vv is None:
            continue
        hit = 0
        for a in v.get("affects", []) or []:
            ref = a.get("ref") if isinstance(a, dict) else None
            key = ref_to_key.get(ref) if ref else None
            if key is None:
                unresolved.append({"ref": str(ref), "reason": f"vulnerability {v['id']} affects an unknown component"})
                continue
            if all(x.id != vv.id for x in comps[key].vulnerabilities):
                comps[key].vulnerabilities.append(vv)
                hit += 1
        if hit == 0:
            warnings.append(f"vulnerability {v['id']} matched no imported component")

    return NormalizedSBOM(
        spec_version=doc["specVersion"], serial_number=doc.get("serialNumber"),
        application_name=app.get("name") if app else None, application_version=str(app.get("version")) if app and app.get("version") else None,
        tools=tools, components=sorted(comps.values(), key=lambda c: c.key), edges=sorted(edges.values(), key=lambda e: (e.source, e.target)),
        unresolved_dependencies=unresolved, invalid_relationships=invalid, warnings=warnings)
