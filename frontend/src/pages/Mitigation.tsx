import { Fragment, useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api/client";
import type { Admissibility, CompareResult, ReactiveCfg, SimResult } from "../api/types";
import { Card, Empty, ErrorBox, Spinner, Stat, Tabs, num, pct, useAction } from "../components/ui";
import { useCore } from "../data";
import { DEFAULT_REACTIVE, ReactiveForm } from "./Simulator";

const LABEL: Record<string, string> = { no_mitigation: "No mitigation", baseline_controls: "Baseline controls", candidate_preventive: "Candidate preventive", reactive_containment: "Reactive containment", combined: "Combined" };
const COLOR: Record<string, string> = { no_mitigation: "#ff6a6a", baseline_controls: "#f5a524", candidate_preventive: "#5aa9ff", reactive_containment: "#b58cff", combined: "#4cc38a" };
const tip = { contentStyle: { background: "#121821", border: "1px solid #243042" } };

export default function Mitigation() {
  const { scenarios } = useCore();
  const [scenarioId, setScenarioId] = useState(scenarios[0].id);
  const [trials, setTrials] = useState(2000), [seed, setSeed] = useState(42), [rank, setRank] = useState(false);
  const [rc, setRc] = useState<ReactiveCfg>(DEFAULT_REACTIVE);
  const [res, setRes] = useState<CompareResult>();
  const [tab, setTab] = useState<"compare" | "controls" | "containment" | "admiss">("compare");
  const run = useAction(async () => { setRes(await api.compareMitigations({ scenario_id: scenarioId, trials, seed, reactive: rc, rank_controls: rank })); });
  const bad = !Number.isInteger(trials) || trials < 1 || trials > 10000 ? "Trials must be an integer between 1 and 10,000" : null;
  return (
    <>
      <div className="pagehead"><h1>Mitigation &amp; Risk Analysis</h1><p>Five strategies simulated with the same seed and trials (paired comparison) by <code>POST /api/mitigations/compare</code>. Costs and operational-impact values are hypothetical units.</p></div>
      <Card title="Comparison settings">
        <div className="cfg"><label className="f">Scenario<select value={scenarioId} onChange={(e) => setScenarioId(e.target.value)}>{scenarios.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
          <label className="f">Trials<input type="number" min={1} max={10000} value={trials} onChange={(e) => setTrials(Number(e.target.value))} /></label>
          <label className="f">Seed<input type="number" min={0} value={seed} onChange={(e) => setSeed(Number(e.target.value))} /></label>
          <label className="chk" style={{ alignSelf: "end" }}><input type="checkbox" checked={rank} onChange={() => setRank(!rank)} /><span>Also rank each control<small>slower: one run per control</small></span></label></div>
        <ReactiveForm rc={rc} setRc={setRc} />
        <div className="row" style={{ marginTop: 10 }}><button className="btn primary" disabled={run.busy || !!bad} onClick={() => run.run()}>{run.busy ? "Comparing…" : "Run comparison"}</button>{run.busy && <Spinner label="Running five strategies on the backend" />}{bad && <span className="tag bad">{bad}</span>}</div>
        {run.error != null && <div style={{ marginTop: 8 }}><ErrorBox error={run.error} /></div>}
      </Card>
      <div style={{ marginTop: 12 }}>
        <Tabs tabs={[["compare", "Strategy comparison"], ["controls", "Controls & their effects"], ["containment", "Containment actions"], ["admiss", "Continuity check"]]} value={tab} onChange={setTab} />
        {tab === "compare" && (res ? <Compare res={res} /> : !run.busy && <Empty>Run a comparison to see no-mitigation, baseline, preventive, reactive and combined results.</Empty>)}
        {tab === "controls" && <Controls res={res} scenarioId={scenarioId} />}
        {tab === "containment" && <Containment scenarioId={scenarioId} trials={trials} seed={seed} rc={rc} />}
        {tab === "admiss" && <Admiss />}
      </div>
    </>
  );
}

function Compare({ res }: { res: CompareResult }) {
  const rows = res.strategies;
  const data = (f: (r: typeof rows[0]) => number) => rows.map((r) => ({ name: LABEL[r.strategy], v: +f(r).toFixed(4), key: r.strategy }));
  const chart = (title: string, f: (r: typeof rows[0]) => number, fmt?: (v: number) => string) => (
    <Card title={title}><ResponsiveContainer width="100%" height={210}><BarChart data={data(f)} margin={{ left: -10, bottom: 18 }}><CartesianGrid stroke="#1d2735" /><XAxis dataKey="name" stroke="#889" fontSize={10} interval={0} angle={-12} textAnchor="end" height={46} /><YAxis stroke="#889" fontSize={11} />
      <Tooltip {...tip} formatter={(v: number) => (fmt ? fmt(v) : v)} /><Bar dataKey="v">{rows.map((r) => <Cell key={r.strategy} fill={COLOR[r.strategy]} />)}</Bar></BarChart></ResponsiveContainer></Card>);
  const best = res.ranking[0];
  const by = Object.fromEntries(rows.map((r) => [r.strategy, r]));
  return (
    <div className="col">
      <div className="grid g4"><Stat label="Best admissible strategy" value={<span style={{ fontSize: 17 }}>{LABEL[best?.strategy] ?? "–"}</span>} sub={`residual impact ${num(best?.residual_expected_impact, 1)}`} />
        <Stat label="Risk reduction (vs none)" value={pct(by.combined?.relative_risk_reduction_vs_no_mitigation, 0)} sub="combined strategy, expected impact" /><Stat label="Baseline reduction (vs none)" value={pct(by.baseline_controls?.relative_risk_reduction_vs_no_mitigation, 0)} />
        <Stat label="Inadmissible strategies" value={res.inadmissible_strategies.length} sub={res.inadmissible_strategies.map((s) => LABEL[s]).join(", ") || "all keep essential services"} /></div>
      <div className="grid g3">{chart("Expected compromised components", (r) => r.metrics.expected_compromised_components)}{chart("P(critical asset compromised) %", (r) => r.metrics.probability_reach_critical_asset * 100, (v) => `${v.toFixed(1)}%`)}{chart("Expected impact score", (r) => r.metrics.expected_impact_score)}
        {chart("Blast radius (mean components)", (r) => r.metrics.blast_radius_mean)}{chart("Risk reduction vs no mitigation %", (r) => r.relative_risk_reduction_vs_no_mitigation * 100, (v) => `${v.toFixed(1)}%`)}{chart("Essential services potentially affected", (r) => r.service_availability.expected_essential_services_potentially_affected)}</div>
      <Card title="Strategy table"><div className="scroll" style={{ maxHeight: "none" }}><table><thead><tr><th>Strategy</th><th className="num">E[compromised]</th><th className="num">P(critical)</th><th className="num">Impact</th><th className="num">Blast mean / p95</th><th className="num">Risk red. vs none</th><th className="num">Risk red. vs baseline</th><th className="num">Services affected (all / essential)</th>
        <th className="num">Detect step</th><th className="num">Contain step</th><th className="num">Compromised before containment</th><th>Continuity</th><th className="num">Cost</th><th className="num">Ops impact</th></tr></thead><tbody>
        {rows.map((r) => <tr key={r.strategy}><td><span className="sq" style={{ background: COLOR[r.strategy] }} /> <b>{LABEL[r.strategy]}</b><div className="faint" style={{ maxWidth: 220 }}>{r.description}</div></td>
          <td className="num">{num(r.metrics.expected_compromised_components)}</td><td className="num">{pct(r.metrics.probability_reach_critical_asset)}</td><td className="num">{num(r.metrics.expected_impact_score, 1)}</td><td className="num">{num(r.metrics.blast_radius_mean, 1)} / {r.metrics.blast_radius_p95}</td>
          <td className="num">{pct(r.relative_risk_reduction_vs_no_mitigation, 0)}</td><td className="num">{pct(r.relative_risk_reduction_vs_baseline, 0)}</td><td className="num">{num(r.service_availability.expected_services_potentially_affected)} / {num(r.service_availability.expected_essential_services_potentially_affected)}</td>
          <td className="num">{num(r.metrics.detection_step_mean, 1)}</td><td className="num">{num(r.metrics.containment_effective_step_mean, 1)}</td><td className="num">{num(r.metrics.components_compromised_before_containment_mean, 1)}</td>
          <td>{r.essential_service_continuity.admissible ? <span className="tag ok">compliant</span> : <span className="tag bad">violates</span>}<div className="faint">{r.essential_service_continuity.hard_rules_satisfied} rules · {pct(r.essential_service_continuity.legitimate_paths_preserved_fraction, 0)} paths · {r.essential_service_continuity.relationships_cut} cut</div></td>
          <td className="num">{r.implementation_cost_units}</td><td className="num">{num(r.operational_impact_index)}</td></tr>)}</tbody></table></div>
        <div className="faint" style={{ marginTop: 6 }}>Paired trials vs no mitigation (smaller / equal / larger blast): {rows.slice(1).map((r) => `${LABEL[r.strategy]} ${r.paired_vs_no_mitigation.trials_smaller_blast}/${r.paired_vs_no_mitigation.trials_equal}/${r.paired_vs_no_mitigation.trials_larger_blast}`).join(" · ")}</div></Card>
      <div className="grid g2">
        <Card title="Ranking (transparent — no composite score)"><table><thead><tr><th>#</th><th>Strategy</th><th className="num">Residual impact</th><th className="num">Cost</th><th className="num">Ops impact</th><th>Pareto</th></tr></thead><tbody>
          {res.ranking.map((r) => <tr key={r.strategy}><td>{r.rank}</td><td>{LABEL[r.strategy]}</td><td className="num">{num(r.residual_expected_impact, 1)}</td><td className="num">{r.implementation_cost_units}</td><td className="num">{num(r.operational_impact_index)}</td><td>{r.pareto_efficient ? <span className="tag ok">efficient</span> : <span className="tag">dominated</span>}</td></tr>)}</tbody></table>
          <ol className="faint">{res.ranking_method.map((m, i) => <li key={i}>{m}</li>)}</ol></Card>
        <Card title="Impact reduction per cost unit (vs baseline)">{res.ranking_by_value_for_cost.length ? <table><thead><tr><th>#</th><th>Strategy</th><th className="num">Reduction</th><th className="num">Cost</th><th className="num">Per cost unit</th></tr></thead><tbody>{res.ranking_by_value_for_cost.map((r) => <tr key={r.strategy}><td>{r.rank}</td><td>{LABEL[r.strategy]}</td><td className="num">{num(r.impact_reduction_vs_baseline, 1)}</td><td className="num">{r.cost_units}</td><td className="num">{num(r.impact_reduction_per_cost_unit, 2)}</td></tr>)}</tbody></table> : <Empty>No strategy improves on baseline with a cost.</Empty>}
          <h3 style={{ marginTop: 10 }}>Assumptions</h3><ul className="faint">{res.assumptions.map((a, i) => <li key={i}>{a}</li>)}</ul></Card></div>
      <div className="grid g2">{["candidate_preventive", "combined"].map((k) => <Card key={k} title={`${LABEL[k]} — preventive controls added`}>{by[k].preventive_controls_added.length ? by[k].preventive_controls_added.map((c) => <span className="tag acc" key={c}>{c}</span>) : <span className="faint">none</span>}{by[k].reactive_actions.length > 0 && <><h3 style={{ marginTop: 8 }}>Reactive actions</h3>{by[k].reactive_actions.map((c) => <span className="tag" key={c}>{c}</span>)}</>}</Card>)}</div>
    </div>
  );
}

function Controls({ res, scenarioId }: { res?: CompareResult; scenarioId: string }) {
  const { controls, scenarios } = useCore();
  const sc = scenarios.find((s) => s.id === scenarioId)!;
  const [open, setOpen] = useState<string>();
  const eff = useMemo(() => new Map((res?.control_ranking ?? []).map((r) => [r.control, r])), [res]);
  const rows = [...controls].sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
  return <Card title="All security controls" right={<span className="faint">{res?.control_ranking ? "per-control effect from this scenario's comparison (paired seeds, one control added to baseline)" : "enable “Also rank each control” in the settings and run a comparison to see each control's effect"}</span>}>
    <div className="scroll" style={{ maxHeight: 520 }}><table><thead><tr><th>Control</th><th>Category</th><th>Status</th><th className="num">Eff.</th><th className="num">Cost</th><th className="num">Ops</th><th>Relevant here</th><th className="num">Impact reduction</th><th className="num">P(critical) reduction</th><th className="num">Compromised reduction</th></tr></thead><tbody>
      {rows.map((c) => { const e = eff.get(c.id); return <Fragment key={c.id}>
        <tr className="click" onClick={() => setOpen(open === c.id ? undefined : c.id)}><td>{c.name}<div className="faint mono">{c.id}</div></td><td>{c.category}</td><td>{c.deployed ? <span className="tag ok">deployed</span> : <span className="tag">candidate</span>}</td><td className="num">{c.assumed_effectiveness}</td><td className="num">{c.implementation_cost}</td><td className="num">{c.operational_impact}</td>
          <td>{sc.relevant_control_types.includes(c.type) ? "yes" : <span className="faint">no</span>}</td><td className="num">{e ? num(e.impact_reduction, 2) : "–"}</td><td className="num">{e ? pct(e.critical_probability_reduction, 1) : "–"}</td><td className="num">{e ? num(e.compromised_components_reduction, 2) : "–"}</td></tr>
        {open === c.id && <tr><td colSpan={10}><div>{c.description}</div><div className="faint">type {c.type} · targets nodes: {c.targets_nodes.join(", ") || "–"} · zones: {c.targets_zones.join(", ") || "–"} · relationships: {c.targets_relationships.length || "–"}</div></td></tr>}</Fragment>; })}
      {res?.control_ranking?.filter((r) => r.category === "reactive").map((r) => <tr key={r.control}><td>{r.name}<div className="faint mono">{r.control}</div></td><td>reactive action</td><td><span className="tag acc">containment</span></td><td className="num">–</td><td className="num">{r.cost_units}</td><td className="num">{r.operational_impact}</td><td>yes</td><td className="num">{num(r.impact_reduction, 2)}</td><td className="num">{pct(r.critical_probability_reduction, 1)}</td><td className="num">{num(r.compromised_components_reduction, 2)}</td></tr>)}</tbody></table></div></Card>;
}

function Containment({ scenarioId, trials, seed, rc }: { scenarioId: string; trials: number; seed: number; rc: ReactiveCfg }) {
  const [res, setRes] = useState<SimResult>();
  const run = useAction(async () => { setRes(await api.runSimulation({ scenario_id: scenarioId, trials, seed, control_set: "baseline", extra_controls: [], reactive: rc })); });
  const r = res?.reactive;
  return <Card title="Containment actions and what the continuity guard kept" right={<button className="btn primary small" disabled={run.busy} onClick={() => run.run()}>{run.busy ? "Running…" : "Inspect with current settings"}</button>}>
    <div className="faint">Runs the scenario with reactive containment using the settings above. Each action blocks only relationships in its scope; relationships that would break an essential college service are <b>kept</b> and listed with the reason.</div>
    {run.error != null && <ErrorBox error={run.error} />}{run.busy && <Spinner />}
    {!r && !run.busy && <Empty>No data yet.</Empty>}
    {r && <div className="col" style={{ marginTop: 8 }}>
      <div className={res!.availability.continuity.admissible ? "banner" : "err"} style={res!.availability.continuity.admissible ? { background: "#10261c", borderColor: "#1f5a41", color: "#8be0b3" } : {}}>{res!.availability.continuity.explanation} ({res!.availability.continuity.hard_rules_satisfied}/{res!.availability.continuity.hard_rules_total} hard rules, {res!.availability.continuity.legitimate_paths_preserved}/{res!.availability.continuity.legitimate_paths_total} legitimate paths, {res!.availability.continuity.cut_relationships} relationships cut)</div>
      {r.actions.map((a) => <details key={a.id} className="card"><summary><b>{a.name}</b> <span className="faint mono">{a.id}</span> — blocks <b>{a.blocked_relationships.length}</b> relationships, kept <b>{a.kept_for_continuity_count}</b> · eff {a.effectiveness} · cost {a.implementation_cost} · ops {a.operational_impact}</summary>
        <div className="faint">scope: {a.scope_nodes.length} nodes · {a.candidate_relationships} candidate relationships</div>
        {a.kept_for_continuity.length > 0 ? <div className="scroll" style={{ maxHeight: 200 }}><table><thead><tr><th>Relationship not cut</th><th>Reason</th></tr></thead><tbody>{a.kept_for_continuity.map((k) => <tr key={k.relationship}><td className="mono">{k.relationship}</td><td>{k.reason}</td></tr>)}</tbody></table></div> : <div className="faint">nothing had to be kept</div>}
        {a.kept_for_continuity_count > a.kept_for_continuity.length && <div className="faint">showing first {a.kept_for_continuity.length}</div>}</details>)}</div>}
  </Card>;
}

function Admiss() {
  const { graph } = useCore();
  const [ids, setIds] = useState<string[]>([]);
  const [type, setType] = useState(""), [pick, setPick] = useState("");
  const [out, setOut] = useState<Admissibility>();
  const check = useAction(async (rels: string[]) => { setOut(await api.admissibility(rels)); });
  const byType = (t: string) => graph.edges.filter((e) => e.type === t).map((e) => e.id);
  const preset = (label: string, rels: string[]) => <button className="btn small" key={label} onClick={() => { setIds(rels); check.run(rels); }}>{label} ({rels.length})</button>;
  const options = graph.edges.filter((e) => !type || e.type === type);
  return <Card title="Test a proposed mitigation cut (POST /api/mitigations/admissibility)">
    <div className="faint">Propose relationships to disable. The backend checks every hard continuity rule (Student/Faculty → Portal &amp; LMS, Admin → ERP, Finance → Payment gateway, App server → database, Apps → authentication) and the “never disconnect the whole network” limit.</div>
    <div className="row" style={{ margin: "8px 0" }}>{preset("Cut ALL network connections", byType("network_connection"))}{preset("Cut all authentication", byType("authentication"))}{preset("Cut all data access", byType("data_access"))}{preset("Cut all essential flows", graph.edges.filter((e) => e.essential).map((e) => e.id))}{preset("Cut all API integrations", byType("api_integration"))}</div>
    <div className="row"><select value={type} onChange={(e) => setType(e.target.value)}><option value="">all types</option>{[...new Set(graph.edges.map((e) => e.type))].map((t) => <option key={t}>{t}</option>)}</select>
      <select value={pick} onChange={(e) => setPick(e.target.value)} style={{ maxWidth: 420 }}><option value="">Add a relationship…</option>{options.map((e) => <option key={e.id} value={e.id}>{e.source} → {e.target} [{e.type}]{e.essential ? " ★essential" : ""}</option>)}</select>
      <button className="btn small" disabled={!pick || ids.includes(pick)} onClick={() => { setIds([...ids, pick]); setPick(""); }}>add</button><button className="btn small" disabled={!ids.length} onClick={() => setIds([])}>clear</button>
      <button className="btn primary" disabled={check.busy} onClick={() => check.run(ids)}>{check.busy ? "Checking…" : `Check ${ids.length} relationships`}</button></div>
    {ids.length > 0 && <div style={{ margin: "6px 0", maxHeight: 70, overflow: "auto" }}>{ids.slice(0, 60).map((i) => <span className="tag" key={i}>{i}</span>)}{ids.length > 60 && <span className="faint"> +{ids.length - 60} more</span>}</div>}
    {check.error != null && <ErrorBox error={check.error} />}
    {out && <div className="col" style={{ marginTop: 8 }}>
      <div className={out.admissible ? "banner" : "err"} style={out.admissible ? { background: "#10261c", borderColor: "#1f5a41", color: "#8be0b3" } : {}}><b>{out.admissible ? "ADMISSIBLE" : "REJECTED"}</b> — {out.explanation}</div>
      <div className="row"><span className="tag">hard rules {out.rules_satisfied}/{out.rules_total}</span><span className="tag">legitimate paths {out.paths_preserved}/{out.paths_total}</span><span className="tag">network connections cut {pct(out.network_cut_fraction, 0)}</span></div>
      {out.violations.length > 0 && <table><thead><tr><th>Violated rule</th><th>Why</th></tr></thead><tbody>{out.violations.map((v, i) => <tr key={i}><td>{v.rule}</td><td>{v.reason}</td></tr>)}</tbody></table>}</div>}
  </Card>;
}
