import { useMemo, useState } from "react";
import type { SimResult } from "../api/types";
import { useCore } from "../data";
import { pct } from "./ui";

// "Links to cut" alert. Every row comes from the backend run: a reactive action's blocked_relationships
// (edge ids it cuts) and kept_for_continuity, ranked by how often the attacker traversed that edge in
// this run's trials (visualization.edges[].traversal_frequency). Nothing here is invented in the browser.
export default function CutLinksAlert({ res, onPick }: { res: SimResult; onPick?: (edgeId: string) => void }) {
  const { graph } = useCore();
  const [all, setAll] = useState(false);
  const r = res.reactive;
  const { cut, kept } = useMemo(() => {
    const used = new Map<string, number>();
    for (const e of res.visualization.edges) used.set(e.edge_id, Math.max(used.get(e.edge_id) ?? 0, e.traversal_frequency));
    const cutBy = new Map<string, string[]>(), keptWhy = new Map<string, string>();
    for (const a of r?.actions ?? []) {
      for (const id of a.blocked_relationships) cutBy.set(id, [...(cutBy.get(id) ?? []), a.name]);
      for (const k of a.kept_for_continuity) if (!keptWhy.has(k.relationship)) keptWhy.set(k.relationship, k.reason);
    }
    const f = (id: string) => used.get(id) ?? 0;
    const cut = [...cutBy.entries()].map(([id, by]) => ({ id, by, freq: f(id) })).sort((a, b) => b.freq - a.freq || a.id.localeCompare(b.id));
    const kept = [...keptWhy.entries()].filter(([id]) => !cutBy.has(id)).map(([id, reason]) => ({ id, reason, freq: f(id) })).sort((a, b) => b.freq - a.freq);
    return { cut, kept };
  }, [res, r]);

  const edges = useMemo(() => new Map(graph.edges.map((e) => [e.id, e])), [graph]);
  const name = (id: string) => graph.nodes.find((n) => n.id === id)?.name ?? id;
  const link = (id: string) => { const e = edges.get(id); return e ? <><b>{name(e.source)}</b> → <b>{name(e.target)}</b> <span className="faint">({e.type})</span></> : <span className="mono">{id}</span>; };

  if (!r) return <div className="cutalert info"><b>No “links to cut” alert for this run.</b> Reactive containment was off, so no containment action chose links to block. Turn it on (Configuration → Reactive containment → On) and re-run; this box then lists the exact links to cut.</div>;

  const onPath = cut.filter((c) => c.freq > 0);
  const shown = all ? cut : onPath.slice(0, 10);
  return <div className="cutalert">
    <div className="row" style={{ justifyContent: "space-between" }}>
      <div><b>⚠ Containment alert: cut {cut.length} link{cut.length === 1 ? "" : "s"}</b>{" "}
        <span className="faint">({onPath.length} of them were used by the attacker in this run; {kept.length} in-scope link{kept.length === 1 ? "" : "s"} kept open for essential services)</span></div>
      <label className="faint"><input type="checkbox" checked={all} onChange={() => setAll(!all)} /> show all {cut.length}</label></div>
    <p className="faint" style={{ margin: "4px 0 6px" }}>When the detection trigger fires, block these relationships. Ranked by how often attackers crossed each link in this run's {res.summary.trials.toLocaleString()} trials (most-used first). Probabilities are hypothetical model output.</p>
    {!shown.length ? <div className="faint">None of the links in containment scope were used by the attacker in this run (tick “show all” to list them).</div> :
      <div className="scroll" style={{ maxHeight: 320 }}><table><thead><tr><th>#</th><th>Cut this link</th><th className="num">Attacker used it</th><th>Cut by</th></tr></thead><tbody>
        {shown.map((c, i) => <tr key={c.id} className={onPick ? "click" : ""} onClick={() => onPick?.(c.id)}><td>{i + 1}</td><td>{link(c.id)}</td>
          <td className="num">{c.freq > 0 ? <><div>{pct(c.freq, 1)}</div><div className="bar"><i style={{ width: `${Math.min(100, c.freq * 100)}%` }} /></div></> : <span className="faint">not used</span>}</td>
          <td>{c.by.map((b) => <span className="tag" key={b}>{b}</span>)}</td></tr>)}</tbody></table></div>}
    {kept.length > 0 && <details style={{ marginTop: 6 }}><summary><b>Do NOT cut ({kept.length})</b> <span className="faint">— essential college service flows preserved</span></summary>
      <div className="scroll" style={{ maxHeight: 240 }}><table><thead><tr><th>Keep this link</th><th className="num">Attacker used it</th><th>Reason</th></tr></thead><tbody>
        {kept.map((k) => <tr key={k.id} className={onPick ? "click" : ""} onClick={() => onPick?.(k.id)}><td>{link(k.id)}</td><td className="num">{k.freq > 0 ? pct(k.freq, 1) : <span className="faint">not used</span>}</td><td className="faint">{k.reason}</td></tr>)}</tbody></table></div>
      <div className="faint" style={{ marginTop: 4 }}>Kept links that attackers use stay a residual risk: harden them with preventive controls (MFA, ACLs, least privilege) instead of cutting.</div></details>}
  </div>;
}
