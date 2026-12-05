import { useEffect, useState } from "react";
import { api } from "./api/client";
import { CoreProvider, useCore } from "./data";
import Overview from "./pages/Overview";
import Explorer from "./pages/Explorer";
import Simulator from "./pages/Simulator";
import SupplyChain from "./pages/SupplyChain";
import Mitigation from "./pages/Mitigation";
import MlDetection from "./pages/MlDetection";

const PAGES = [
  ["overview", "Overview"], ["explorer", "Network Explorer"], ["simulator", "Attack Simulator"], ["supply", "Supply Chain"], ["mitigation", "Mitigation & Risk"], ["ml", "ML Detection"],
] as const;
type PageId = (typeof PAGES)[number][0];

function Shell() {
  const { dataset, graph, reload } = useCore();
  const [epoch, setEpoch] = useState(0), [resetMsg, setResetMsg] = useState<string>();
  const imported = graph.nodes.filter((n) => !n.synthetic).length;
  const [page, setPage] = useState<PageId>((location.hash.slice(1) as PageId) || "overview");
  const [health, setHealth] = useState<string>("…");
  // cross-page handoff (e.g. Supply Chain -> Simulator with an entry override)
  const [handoff, setHandoff] = useState<{ scenario_id?: string; entry?: string } | null>(null);
  useEffect(() => { location.hash = page; }, [page]);
  useEffect(() => { api.health().then((h) => setHealth(`API v${h.version}`)).catch(() => setHealth("API down")); }, []);
  /** Explicit demo reset: confirmation dialog first, then removes all SBOM imports and clears the run history. */
  const resetDemo = async () => {
    try {
      const [boms, runs] = await Promise.all([api.sboms(), api.listSimulations()]);
      if (!window.confirm(`Reset the demo to the clean synthetic baseline?

This removes ${boms.length} imported SBOM(s) (${imported} imported graph nodes) and clears ${runs.length} stored simulation run(s). It cannot be undone.`)) return;
      const r = await api.resetImports(); await api.clearSimulations(); await api.mlClearAlerts();
      setResetMsg(`Reset done: ${r.removed.length} SBOM(s) removed; graph is ${r.graph.nodes} nodes / ${r.graph.edges} edges.`);
      reload(); setEpoch((e) => e + 1); setHandoff(null);
    } catch (e) { setResetMsg(`Reset failed: ${(e as Error).message}`); }
  };
  const go = (p: PageId, h?: { scenario_id?: string; entry?: string }) => { setHandoff(h ?? null); setPage(p); };
  return (
    <div className="app">
      <aside className="side">
        <div className="brand"><b>Impact<span>Graph</span></b><small>cyber-risk simulation</small></div>
        {PAGES.map(([id, label]) => <button key={id} className={`nav ${page === id ? "on" : ""}`} onClick={() => go(id)}>{label}</button>)}
        <div className="sidefoot">
          <div><span className={`dot ${health.startsWith("API v") ? "ok" : "bad"}`} />{health}</div>
          <div>dataset {dataset.summary.dataset_id} {dataset.summary.dataset_version}</div>
          <div>{dataset.summary.node_count} nodes · {dataset.summary.edge_count} edges</div>
          <div>{imported ? <span className="tag warn">+{imported} imported (SBOM)</span> : <span className="tag ok">clean baseline</span>}</div>
          <button className="btn small" style={{ marginTop: 6 }} onClick={resetDemo}>Reset demo state…</button>
          <div className="mono" title={dataset.summary.fingerprint}>fp {dataset.summary.fingerprint.slice(0, 10)}</div>
        </div>
      </aside>
      <main className="main" key={epoch}>
        <div className="banner">Synthetic dataset — not RVCE infrastructure. All probabilities are hypothetical model assumptions, not measured likelihoods.</div>
        {resetMsg && <div className="banner" style={{ background: "#10261c", borderColor: "#1f5a41", color: "#8be0b3" }}>{resetMsg} <a href="#" onClick={(e) => { e.preventDefault(); setResetMsg(undefined); }}>dismiss</a></div>}
        {page === "overview" && <Overview go={go} />}
        {page === "explorer" && <Explorer />}
        {page === "simulator" && <Simulator handoff={handoff} />}
        {page === "supply" && <SupplyChain go={go} />}
        {page === "mitigation" && <Mitigation />}
        {page === "ml" && <MlDetection />}
      </main>
    </div>
  );
}
export type Go = (p: PageId, h?: { scenario_id?: string; entry?: string }) => void;
export default function App() { return <CoreProvider><Shell /></CoreProvider>; }
