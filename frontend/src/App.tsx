import { useEffect, useState } from "react";
import { api } from "./api/client";
import { CoreProvider, useCore } from "./data";
import Overview from "./pages/Overview";
import Explorer from "./pages/Explorer";
import Simulator from "./pages/Simulator";
import SupplyChain from "./pages/SupplyChain";
import Mitigation from "./pages/Mitigation";

const PAGES = [
  ["overview", "Overview"], ["explorer", "Network Explorer"], ["simulator", "Attack Simulator"], ["supply", "Supply Chain"], ["mitigation", "Mitigation & Risk"],
] as const;
type PageId = (typeof PAGES)[number][0];

function Shell() {
  const { dataset } = useCore();
  const [page, setPage] = useState<PageId>((location.hash.slice(1) as PageId) || "overview");
  const [health, setHealth] = useState<string>("…");
  // cross-page handoff (e.g. Supply Chain -> Simulator with an entry override)
  const [handoff, setHandoff] = useState<{ scenario_id?: string; entry?: string } | null>(null);
  useEffect(() => { location.hash = page; }, [page]);
  useEffect(() => { api.health().then((h) => setHealth(`API v${h.version}`)).catch(() => setHealth("API down")); }, []);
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
          <div className="mono" title={dataset.summary.fingerprint}>fp {dataset.summary.fingerprint.slice(0, 10)}</div>
        </div>
      </aside>
      <main className="main">
        <div className="banner">Synthetic dataset — not RVCE infrastructure. All probabilities are hypothetical model assumptions, not measured likelihoods.</div>
        {page === "overview" && <Overview go={go} />}
        {page === "explorer" && <Explorer />}
        {page === "simulator" && <Simulator handoff={handoff} />}
        {page === "supply" && <SupplyChain go={go} />}
        {page === "mitigation" && <Mitigation />}
      </main>
    </div>
  );
}
export type Go = (p: PageId, h?: { scenario_id?: string; entry?: string }) => void;
export default function App() { return <CoreProvider><Shell /></CoreProvider>; }
