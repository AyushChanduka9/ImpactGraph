import { useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import type { GEdge, GNode } from "../api/types";
import GraphView, { GraphHandle, Selection } from "../components/GraphView";
import { EdgeInspector, NodeInspector } from "../components/Inspector";
import { EdgeLegend, NodeLegend } from "../components/Legend";
import { ALL_EDGE_TYPES, EDGE_STYLE, NODE_COLOR } from "../components/graphStyle";
import { Card, Empty, ErrorBox, TYPE_LABEL, useAsync } from "../components/ui";
import { useCore } from "../data";

function toggle<T>(s: Set<T>, v: T): Set<T> { const n = new Set(s); n.has(v) ? n.delete(v) : n.add(v); return n; }

export default function Explorer() {
  const { graph, dataset } = useCore();
  const types = useMemo(() => Object.keys(dataset.summary.nodes_by_type), [dataset]);
  const [vt, setVt] = useState(new Set(types)), [vz, setVz] = useState(new Set(graph.zones.map((z) => z.id)));
  const [ve, setVe] = useState(new Set<string>(ALL_EDGE_TYPES));
  const [edges, setEdges] = useState(true), [onlyCrit, setOnlyCrit] = useState(false), [onlyExt, setOnlyExt] = useState(false);
  const [q, setQ] = useState(""), [sel, setSel] = useState<Selection>(null), [fit, setFit] = useState(0);
  const h = useRef<GraphHandle>(null);
  // optional propagation overlay from a stored backend simulation run
  const runs = useAsync(() => api.listSimulations());
  const [runId, setRunId] = useState("");
  const run = useAsync(() => (runId ? api.getSimulation(runId) : Promise.resolve(undefined)), [runId]);
  const overlay = useMemo(() => {
    if (!run.data) return undefined;
    const o: Record<string, { cls?: string[]; p?: number }> = {};
    for (const n of run.data.nodes) o[n.id] = { cls: ["heat"], p: n.compromise_probability };
    return o;
  }, [run.data]);
  const edgeInfo = useMemo(() => {
    if (!run.data) return { cls: undefined, w: undefined };
    const mx = Math.max(1e-9, ...run.data.visualization.edges.map((e) => e.traversal_frequency));
    const cls: Record<string, string[]> = {}, w: Record<string, number> = {};
    for (const e of run.data.visualization.edges) if (e.traversal_frequency >= 0.08 * mx) { cls[e.edge_id] = ["trav"]; w[e.edge_id] = 1 + 5 * Math.sqrt(e.traversal_frequency / mx); }
    return { cls, w };
  }, [run.data]);
  const nodes = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph]);
  const edgeMap = useMemo(() => new Map(graph.edges.map((e) => [e.id, e])), [graph]);
  const zoneName = (id: string) => graph.zones.find((z) => z.id === id)?.name ?? id;
  const hits = useMemo(() => {
    const s = q.trim().toLowerCase();
    return s ? graph.nodes.filter((n) => n.id.toLowerCase().includes(s) || n.name.toLowerCase().includes(s) || (n.purl ?? "").toLowerCase().includes(s)) : [];
  }, [q, graph]);
  const hitSet = useMemo(() => new Set(hits.map((n) => n.id)), [hits]);
  const onlyIds = useMemo(() => {
    if (!onlyCrit && !onlyExt) return undefined;
    return new Set(graph.nodes.filter((n) => (!onlyCrit || n.criticality >= 5) && (!onlyExt || ["vendor", "api", "cloud_service", "software_dependency", "external_network"].includes(n.type) || !n.synthetic)).map((n) => n.id));
  }, [onlyCrit, onlyExt, graph]);
  const pick = (id: string, kind: "node" | "edge") => { setSel({ kind, id }); if (kind === "node") h.current?.focus(id); };
  const shown = graph.nodes.filter((n) => vt.has(n.type) && vz.has(n.zone) && (!onlyIds || onlyIds.has(n.id))).length;
  const selNode: GNode | undefined = sel?.kind === "node" ? nodes.get(sel.id) : undefined;
  const selEdge: GEdge | undefined = sel?.kind === "edge" ? edgeMap.get(sel.id) : undefined;

  return (
    <>
      <div className="pagehead"><h1>Network Explorer</h1><p>All {graph.nodes.length} components grouped by network zone, with {graph.edges.length} typed, directed relationships (data from <code>/api/graph</code>).</p></div>
      <div className={`split3 ${sel ? "withdetails" : ""}`}>
        <div className="col">
          <Card title="Search"><input style={{ width: "100%" }} placeholder="name, id or purl…" value={q} onChange={(e) => setQ(e.target.value)} />
            {q && <div className="scroll" style={{ maxHeight: 150, marginTop: 6 }}>{hits.length ? <table><tbody>{hits.slice(0, 40).map((n) => <tr className="click" key={n.id} onClick={() => pick(n.id, "node")}><td>{n.name}</td><td className="faint">{n.type}</td></tr>)}</tbody></table> : <span className="faint">no match</span>}</div>}</Card>
          <Card title="Node types" right={<span className="faint">{shown} shown</span>}>
            {types.map((t) => <label className="chk" key={t}><input type="checkbox" checked={vt.has(t)} onChange={() => setVt(toggle(vt, t))} /><span className="sq" style={{ background: NODE_COLOR[t], marginTop: 3 }} />{TYPE_LABEL[t]} <span className="faint">{dataset.summary.nodes_by_type[t]}</span></label>)}
            <div className="row" style={{ marginTop: 6 }}><button className="btn small" onClick={() => setVt(new Set(types))}>all</button><button className="btn small" onClick={() => setVt(new Set())}>none</button></div>
            <label className="chk"><input type="checkbox" checked={onlyCrit} onChange={() => setOnlyCrit(!onlyCrit)} />Critical only (criticality 5)</label>
            <label className="chk"><input type="checkbox" checked={onlyExt} onChange={() => setOnlyExt(!onlyExt)} />External dependencies only</label>
          </Card>
          <Card title="Zones">
            <div className="scroll" style={{ maxHeight: 210 }}>{graph.zones.map((z) => <label className="chk" key={z.id}><input type="checkbox" checked={vz.has(z.id)} onChange={() => setVz(toggle(vz, z.id))} />{z.name} <span className="faint">{dataset.summary.nodes_by_zone[z.id] ?? 0}</span></label>)}</div>
            <div className="row" style={{ marginTop: 6 }}><button className="btn small" onClick={() => setVz(new Set(graph.zones.map((z) => z.id)))}>all</button><button className="btn small" onClick={() => setVz(new Set())}>none</button></div>
          </Card>
          <Card title="Relationship types" right={<label className="faint"><input type="checkbox" checked={edges} onChange={() => setEdges(!edges)} /> edges</label>}>
            {ALL_EDGE_TYPES.map((t) => <label className="chk" key={t}><input type="checkbox" checked={ve.has(t)} onChange={() => setVe(toggle(ve, t))} /><span className="sw" style={{ borderColor: EDGE_STYLE[t].color, borderTopStyle: EDGE_STYLE[t].line, width: 18, marginTop: 8 }} />{EDGE_STYLE[t].label.replace(" (consumer → package)", "")} <span className="faint">{dataset.summary.edges_by_type[t] ?? 0}</span></label>)}
          </Card>
        </div>
        <div className="col">
          <div className="row"><button className="btn small" onClick={() => setFit((x) => x + 1)}>Fit to view</button>
            <select value={runId} onChange={(e) => setRunId(e.target.value)} title="Overlay attack propagation from a stored simulation run"><option value="">Overlay: none</option>{runs.data?.map((r) => <option key={r.simulation_id} value={r.simulation_id}>{r.scenario_name} · {r.trials} trials · {r.control_set}{r.reactive ? "+reactive" : ""}</option>)}</select><span className="faint">scroll = zoom · drag = pan · click a node or edge to inspect its real attributes</span></div>
          <GraphView ref={h} data={graph} visibleTypes={vt} visibleZones={vz} visibleEdgeTypes={ve} onlyIds={onlyIds} showEdges={edges} searchHits={hitSet} selected={sel} onSelect={setSel} fitToken={fit} height={680} overlay={overlay} edgeClass={edgeInfo.cls} edgeWidth={edgeInfo.w} />
          {run.error != null && <ErrorBox error={run.error} />}
          {run.data && <div className="faint">Overlay: compromise probability from backend run <span className="mono">{run.data.simulation_id}</span> ({run.data.scenario.name}, {run.data.summary.trials} trials, seed {run.data.summary.seed}); red = P(compromise), bright edges = most traversed. Hypothetical model output.</div>}
          {runs.data && runs.data.length === 0 && <div className="faint">No stored simulation runs yet — run one in the Attack Simulator to overlay it here.</div>}
          <NodeLegend /><EdgeLegend />
        </div>
        {sel && <Card title="Details" right={<button className="btn small" onClick={() => setSel(null)}>close</button>}>
          {selNode ? <NodeInspector node={selNode} nodes={nodes} edges={graph.edges} zoneName={zoneName(selNode.zone)} onSelect={pick} />
            : selEdge ? <EdgeInspector edge={selEdge} nodes={nodes} onSelect={pick} />
            : <Empty>Selection not found.</Empty>}
        </Card>}
      </div>
    </>
  );
}
