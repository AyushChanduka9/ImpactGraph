import { Fragment } from "react";
import type { GEdge, GNode } from "../api/types";
import { EDGE_STYLE, NODE_COLOR } from "./graphStyle";
import { TYPE_LABEL } from "./ui";

export function NodeInspector({ node, edges, nodes, zoneName, onSelect }: { node: GNode; edges: GEdge[]; nodes: Map<string, GNode>; zoneName: string; onSelect: (id: string, kind: "node" | "edge") => void }) {
  const out = edges.filter((e) => e.source === node.id), inn = edges.filter((e) => e.target === node.id);
  return (
    <div className="col">
      <div className="row"><span className="sq" style={{ background: NODE_COLOR[node.type] }} /><b>{node.name}</b><span className="tag">{TYPE_LABEL[node.type]}</span></div>
      <dl className="kv">
        <dt>id</dt><dd className="mono">{node.id}</dd><dt>zone</dt><dd>{zoneName}</dd><dt>criticality</dt><dd>{node.criticality} / 5 {node.criticality >= 5 && <span className="tag warn">critical</span>}</dd>
        {node.subtype && <><dt>subtype</dt><dd>{node.subtype}</dd></>}
        <dt>origin</dt><dd>{node.synthetic ? "synthetic dataset" : <span className="tag acc">imported (SBOM)</span>}</dd>
        {node.purl && <><dt>purl</dt><dd className="mono">{node.purl}</dd></>}
        {node.version && <><dt>version</dt><dd>{node.version}</dd></>}
        <dt>description</dt><dd>{node.description || "–"}</dd>
        <dt>controls deployed</dt><dd>{node.controls_deployed.length ? node.controls_deployed.map((c) => <span className="tag ok" key={c}>{c}</span>) : "–"}</dd>
        <dt>candidate controls</dt><dd>{node.controls_candidate.length ? node.controls_candidate.map((c) => <span className="tag" key={c}>{c}</span>) : "–"}</dd>
        {Object.entries(node.attributes).map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd></Fragment>)}
      </dl>
      {node.vulnerabilities.length > 0 && <div><h3>Vulnerabilities (listed ≠ compromised)</h3>{node.vulnerabilities.map((v) => (
        <div key={v.id} className="row"><span className="mono">{v.id}</span><span className="tag warn">CVSS {v.cvss ?? "–"}</span>{v.exploit_available && <span className="tag bad">exploit</span>}{v.patch_available && <span className="tag ok">patch</span>}</div>))}</div>}
      <RelList title={`Outgoing (${out.length})`} list={out} other={(e) => e.target} nodes={nodes} onSelect={onSelect} />
      <RelList title={`Incoming (${inn.length})`} list={inn} other={(e) => e.source} nodes={nodes} onSelect={onSelect} />
    </div>
  );
}
function RelList({ title, list, other, nodes, onSelect }: { title: string; list: GEdge[]; other: (e: GEdge) => string; nodes: Map<string, GNode>; onSelect: (id: string, k: "node" | "edge") => void }) {
  if (!list.length) return null;
  return <div><h3>{title}</h3><div className="scroll" style={{ maxHeight: 160 }}><table><tbody>{list.map((e) => (
    <tr key={e.id} className="click" onClick={() => onSelect(e.id, "edge")}><td><span className="sw" style={{ borderColor: EDGE_STYLE[e.type].color }} /> {e.type.replace("_", " ")}</td><td>{nodes.get(other(e))?.name ?? other(e)}</td></tr>))}</tbody></table></div></div>;
}

export function EdgeInspector({ edge, nodes, onSelect }: { edge: GEdge; nodes: Map<string, GNode>; onSelect: (id: string, kind: "node" | "edge") => void }) {
  const st = EDGE_STYLE[edge.type];
  const link = (id: string) => <a href="#" onClick={(ev) => { ev.preventDefault(); onSelect(id, "node"); }}>{nodes.get(id)?.name ?? id}</a>;
  return (
    <div className="col">
      <div className="row"><span className="sw" style={{ borderColor: st.color, width: 22 }} /><b>{st.label}</b></div>
      <dl className="kv">
        <dt>id</dt><dd className="mono">{edge.id}</dd><dt>from → to</dt><dd>{link(edge.source)} → {link(edge.target)}</dd>
        <dt>zones</dt><dd>{edge.source_zone} → {edge.target_zone} {edge.crosses_zone && <span className="tag warn">crosses zones</span>}</dd>
        <dt>permission</dt><dd>{edge.permission}</dd><dt>trust level</dt><dd>{edge.trust_level}</dd>
        {edge.protocol && <><dt>protocol/port</dt><dd>{edge.protocol} {edge.port ?? ""}</dd></>}
        <dt>essential service flow</dt><dd>{edge.essential ? <span className="tag ok">essential — never cut by mitigation</span> : "no"}</dd>
        {edge.dependency_scope && <><dt>dependency scope</dt><dd>{edge.dependency_scope}</dd></>}
        <dt>assumed hop p (hypothetical)</dt><dd>{edge.assumed_propagation_probability}</dd>
        {edge.requires.length > 0 && <><dt>requires</dt><dd>{edge.requires.join(", ")}</dd></>}
        <dt>description</dt><dd>{edge.description || "–"}</dd>
        <dt>controls deployed</dt><dd>{edge.controls_deployed.length ? edge.controls_deployed.map((c) => <span className="tag ok" key={c}>{c}</span>) : "–"}</dd>
        <dt>candidate controls</dt><dd>{edge.controls_candidate.length ? edge.controls_candidate.map((c) => <span className="tag" key={c}>{c}</span>) : "–"}</dd>
      </dl>
    </div>
  );
}
