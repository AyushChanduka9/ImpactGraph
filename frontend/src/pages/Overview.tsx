import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api/client";
import { Card, Empty, ErrorBox, Spinner, Stat, TYPE_LABEL, fmtSec, num, pct, useAction, useAsync } from "../components/ui";
import { useCore } from "../data";
import type { Go } from "../App";
import { NODE_COLOR } from "../components/graphStyle";

export default function Overview({ go }: { go: Go }) {
  const { graph, dataset, scenarios, controls } = useCore();
  const s = dataset.summary;
  const sims = useAsync(() => api.listSimulations());
  const latestId = sims.data?.[0]?.simulation_id;
  const latest = useAsync(() => (latestId ? api.getSimulation(latestId) : Promise.resolve(undefined)), [latestId]);
  const seed = useAction(async () => { for (const sc of scenarios) await api.runSimulation({ scenario_id: sc.id, trials: 2000, seed: 42, control_set: "baseline", extra_controls: [] }); sims.reload(); });

  const external = graph.nodes.filter((n) => ["vendor", "api", "cloud_service", "software_dependency", "external_network"].includes(n.type) || !n.synthetic);
  const critical = graph.nodes.filter((n) => n.criticality >= 5);
  const ctlBy = (cat: string) => controls.filter((c) => c.category === cat);
  const zoneName = (id: string) => graph.zones.find((z) => z.id === id)?.name ?? id;
  const top = latest.data ? [...latest.data.nodes].filter((n) => !n.is_entry || n.compromise_probability < 1).sort((a, b) => b.risk_contribution - a.risk_contribution).slice(0, 10) : [];
  const zoneRisk = latest.data ? [...latest.data.zones].sort((a, b) => b.expected_compromised - a.expected_compromised).filter((z) => z.nodes > 0) : [];

  return (
    <>
      <div className="pagehead"><h1>Overview</h1><p>Live summary of the loaded dataset <code>{s.dataset_id}</code> and the simulations run against this backend process.</p></div>
      <div className="grid g6">
        <Stat label="Infrastructure components" value={s.node_count} sub={`${s.edge_count} relationships`} />
        <Stat label="Network zones" value={graph.zones.length} sub={`${s.cross_zone_edges} cross-zone edges`} />
        <Stat label="External dependencies" value={external.length} sub="vendors, APIs, cloud, packages, internet" />
        <Stat label="Critical assets" value={critical.length} sub="criticality 5" />
        <Stat label="Attack scenarios" value={scenarios.length} sub="MITRE ATT&CK-referenced" />
        <Stat label="Security controls" value={controls.length} sub={`${s.controls.deployed} deployed · ${s.controls.candidate} candidate`} />
      </div>
      <div className="grid g2" style={{ marginTop: 12 }}>
        <Card title="Components by type">
          <ResponsiveContainer width="100%" height={230}><BarChart data={Object.entries(s.nodes_by_type).map(([t, v]) => ({ t: TYPE_LABEL[t] ?? t, v, c: NODE_COLOR[t] })).sort((a, b) => b.v - a.v)} layout="vertical" margin={{ left: 40 }}>
            <CartesianGrid stroke="#1d2735" horizontal={false} /><XAxis type="number" stroke="#667" /><YAxis type="category" dataKey="t" stroke="#9ab" width={110} fontSize={11} />
            <Tooltip contentStyle={{ background: "#121821", border: "1px solid #243042" }} /><Bar dataKey="v" name="components">{Object.keys(s.nodes_by_type).map((t) => <Cell key={t} fill={NODE_COLOR[t]} />)}</Bar></BarChart></ResponsiveContainer>
        </Card>
        <Card title="Security controls">
          <table><thead><tr><th>Category</th><th className="num">Deployed</th><th className="num">Candidate</th><th>Types</th></tr></thead><tbody>
            {["preventive", "detective", "reactive"].map((c) => <tr key={c}><td>{c}</td><td className="num">{ctlBy(c).filter((x) => x.deployed).length}</td><td className="num">{ctlBy(c).filter((x) => !x.deployed).length}</td><td className="faint">{[...new Set(ctlBy(c).map((x) => x.type))].join(", ")}</td></tr>)}</tbody></table>
          <h3 style={{ marginTop: 10 }}>Deployed baseline</h3>
          {controls.filter((c) => c.deployed).map((c) => <span className="tag ok" key={c.id} title={c.description}>{c.name} · eff {c.assumed_effectiveness}</span>)}
        </Card>
      </div>
      <div className="grid g2" style={{ marginTop: 12 }}>
        <Card title="Highest-risk components" right={latest.data && <span className="faint">{latest.data.scenario.name} · {latest.data.summary.trials} trials · seed {latest.data.summary.seed}</span>}>
          {sims.loading || latest.loading ? <Spinner /> : sims.error ? <ErrorBox error={sims.error} onRetry={sims.reload} /> : !latest.data ? (
            <Empty>No simulation has been run on this backend yet.<br /><br /><button className="btn primary" disabled={seed.busy} onClick={() => seed.run()}>{seed.busy ? "Running 4 scenarios…" : "Run all 4 scenarios (baseline, 2,000 trials)"}</button>{seed.error != null && <ErrorBox error={seed.error} />}</Empty>
          ) : <div className="scroll"><table><thead><tr><th>Component</th><th>Zone</th><th className="num">P(comp.)</th><th className="num">Impact w</th><th className="num">Risk</th></tr></thead><tbody>
            {top.map((n) => <tr key={n.id}><td>{n.name}</td><td className="faint">{zoneName(n.zone)}</td><td className="num">{pct(n.compromise_probability)}</td><td className="num">{n.impact_weight}</td><td className="num">{num(n.risk_contribution)}</td></tr>)}</tbody></table></div>}
        </Card>
        <Card title="Risk distribution by network zone (expected compromised components)">
          {!latest.data ? <Empty>Run a simulation to populate zone risk.</Empty> :
            <ResponsiveContainer width="100%" height={Math.max(220, zoneRisk.length * 24)}><BarChart data={zoneRisk.map((z) => ({ name: z.name, v: +z.expected_compromised.toFixed(3), p: z.probability_any_compromised }))} layout="vertical" margin={{ left: 60 }}>
              <CartesianGrid stroke="#1d2735" horizontal={false} /><XAxis type="number" stroke="#667" /><YAxis type="category" dataKey="name" stroke="#9ab" width={130} fontSize={11} />
              <Tooltip contentStyle={{ background: "#121821", border: "1px solid #243042" }} formatter={(v: number, _n, p: any) => [`${v} (P any = ${pct(p.payload.p)})`, "expected compromised"]} /><Bar dataKey="v" fill="#ff6a6a" /></BarChart></ResponsiveContainer>}
        </Card>
      </div>
      <div className="grid g2" style={{ marginTop: 12 }}>
        <Card title="Available attack scenarios">
          {scenarios.map((sc) => <div key={sc.id} style={{ padding: "6px 0", borderBottom: "1px solid #1a2330" }}><div className="row"><b>{sc.name}</b><span className="spacer" /><button className="btn small" onClick={() => go("simulator", { scenario_id: sc.id })}>simulate →</button></div>
            <div className="faint">{sc.description}</div><div>{sc.mitre_techniques.slice(0, 3).map((t) => <span className="tag" key={t}>{t.split(" ")[0]}</span>)}</div></div>)}
        </Card>
        <Card title="Recent simulation runs" right={<button className="btn small" onClick={sims.reload}>refresh</button>}>
          {!sims.data?.length ? <Empty>No runs yet (results are held in memory by the API process).</Empty> : <div className="scroll"><table><thead><tr><th>Scenario</th><th>Mode</th><th className="num">Trials</th><th className="num">E[comp]</th><th className="num">P(crit)</th><th className="num">Time</th></tr></thead><tbody>
            {sims.data.slice(0, 12).map((r) => <tr key={r.simulation_id}><td>{r.scenario_name}</td><td className="faint">{r.control_set}{r.reactive ? " +reactive" : ""}{r.extra_controls ? ` +${r.extra_controls} prev` : ""}{r.entry_override ? " +entry" : ""}</td><td className="num">{r.trials}</td><td className="num">{num(r.expected_compromised_components)}</td><td className="num">{pct(r.probability_reach_critical_asset)}</td><td className="num">{fmtSec(r.total_seconds)}</td></tr>)}</tbody></table></div>}
        </Card>
      </div>
    </>
  );
}
