import { useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import type { SbomRecord, SimResult } from "../api/types";
import type { Go } from "../App";
import DepGraph from "../components/DepGraph";
import GraphView from "../components/GraphView";
import { Card, Empty, ErrorBox, Spinner, Stat, Tabs, num, pct, useAction, useAsync } from "../components/ui";
import { useCore } from "../data";
import { NODE_COLOR } from "../components/graphStyle";
import { INK } from "../theme";

export default function SupplyChain({ go }: { go: Go }) {
  const { graph, reload } = useCore();
  const samples = useAsync(() => api.sbomSamples());
  const list = useAsync(() => api.sboms());
  const [sel, setSel] = useState<string>();
  const rec = useAsync<SbomRecord | undefined>(() => (sel ? api.sbom(sel) : Promise.resolve(undefined)), [sel]);
  const apps = useMemo(() => graph.nodes.filter((n) => n.type === "application"), [graph]);
  const [appFor, setAppFor] = useState<Record<string, string>>({});
  const [uploadApp, setUploadApp] = useState("");
  const file = useRef<HTMLInputElement>(null);
  const [localErr, setLocalErr] = useState<string>();
  const [last, setLast] = useState<string>();

  const after = async (r: { sbom_id: string; already_imported: boolean; summary: { total_components: number; new_nodes: number } } | undefined) => {
    if (!r) return; setSel(r.sbom_id); setLast(r.already_imported ? "This SBOM was already imported — nothing duplicated." : `Imported: ${r.summary.new_nodes} new graph nodes.`);
    list.reload(); reload();
  };
  const importSample = useAction(async (name: string, app: string | null) => after(await api.importSample(name, app)));
  const upload = useAction(async (f: File) => {
    let doc: unknown;
    try { doc = JSON.parse(await f.text()); } catch (e) { throw new Error(`${f.name} is not valid JSON: ${(e as Error).message}`); }
    await after(await api.uploadSbom(doc, uploadApp || null, f.name));
  });
  const del = useAction(async (id: string) => { await api.deleteSbom(id); if (sel === id) setSel(undefined); setLast("SBOM removed from the backend graph."); list.reload(); reload(); });

  return (
    <>
      <div className="pagehead"><h1>Supply Chain</h1><p>CycloneDX SBOMs are imported by the backend importer (<code>/api/sboms</code>) and merged into the live graph. A vulnerable or listed package is <b>not</b> compromised — it only matters if a simulation reaches it.</p></div>
      <div className="grid g2">
        <Card title="Bundled sample SBOMs (hand-authored in Syft's CycloneDX layout)">
          {samples.loading ? <Spinner /> : samples.error ? <ErrorBox error={samples.error} onRetry={samples.reload} /> : samples.data?.map((s) => (
            <div key={s.name} className="row" style={{ padding: "6px 0", borderBottom: "1px solid var(--line)" }}>
              <div><b>{s.application}</b> <span className="faint">{s.components} components · CycloneDX {s.spec_version}</span><div className="mono faint">{s.name}</div></div><span className="spacer" />
              <select value={appFor[s.name] ?? s.suggested_application_id ?? ""} onChange={(e) => setAppFor({ ...appFor, [s.name]: e.target.value })}><option value="">(no application)</option>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
              <button className="btn small" disabled={importSample.busy} onClick={() => importSample.run(s.name, (appFor[s.name] ?? s.suggested_application_id) || null)}>Import</button></div>))}
          {importSample.error != null && <ErrorBox error={importSample.error} />}
        </Card>
        <Card title="Upload a CycloneDX JSON SBOM">
          <div className="col"><label className="f">Consuming college application<select value={uploadApp} onChange={(e) => setUploadApp(e.target.value)}><option value="">(unassociated — no application edge)</option>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
            <input ref={file} type="file" accept=".json,application/json" onChange={(e) => { setLocalErr(undefined); const f = e.target.files?.[0]; if (f) { if (f.size > 20e6) setLocalErr("File larger than 20 MB"); else upload.run(f); } if (file.current) file.current.value = ""; }} />
            {upload.busy && <Spinner label="Validating and importing on the backend" />}{localErr && <div className="err">{localErr}</div>}{upload.error != null && <ErrorBox error={upload.error} />}
            <div className="faint">The document is validated server-side (bomFormat, specVersion 1.4–1.6, components, dependencies, vulnerabilities). Invalid files are rejected with the reasons.</div></div>
        </Card>
      </div>
      {last && <div className="banner ok" style={{ marginTop: 12 }}>{last}</div>}
      <Card title="Imported SBOMs" right={<button className="btn small" onClick={list.reload}>refresh</button>} className="" >
        {list.loading ? <Spinner /> : list.error ? <ErrorBox error={list.error} onRetry={list.reload} /> : !list.data?.length ? <Empty>No SBOM imported yet. Import a sample or upload a file.</Empty> :
          <div className="scroll" style={{ maxHeight: 260 }}><table><thead><tr><th>Application</th><th>File</th><th className="num">Components</th><th className="num">Direct</th><th className="num">Transitive</th><th className="num">Vuln.</th><th className="num">New nodes</th><th className="num">Matched</th><th /></tr></thead><tbody>
            {list.data.map((r) => <tr key={r.sbom_id} className={`click ${sel === r.sbom_id ? "sel" : ""}`} onClick={() => setSel(r.sbom_id)}><td>{r.application_id ?? <span className="faint">unassociated</span>} <span className="faint">({r.summary.application_name})</span></td><td className="mono">{r.filename}</td><td className="num">{r.summary.total_components}</td><td className="num">{r.summary.direct_dependencies}</td><td className="num">{r.summary.transitive_dependencies}</td><td className="num">{r.summary.vulnerability_findings}</td><td className="num">{r.summary.new_nodes}</td><td className="num">{r.summary.matched_components}</td>
              <td><button className="btn small danger" disabled={del.busy} onClick={(e) => { e.stopPropagation(); del.run(r.sbom_id); }}>remove</button></td></tr>)}</tbody></table></div>}
        {del.error != null && <ErrorBox error={del.error} />}
      </Card>
      {sel && (rec.loading ? <Spinner /> : rec.error ? <ErrorBox error={rec.error} onRetry={rec.reload} /> : rec.data && <Detail rec={rec.data} go={go} />)}
    </>
  );
}

function Detail({ rec, go }: { rec: SbomRecord; go: Go }) {
  const { graph } = useCore();
  const s = rec.summary, n = rec.normalized;
  const [tab, setTab] = useState<"components" | "tree" | "network" | "propagation" | "issues">("components");
  const [q, setQ] = useState("");
  const importedIds = useMemo(() => new Set([...s.new_node_ids, ...s.matched_node_ids]), [s]);
  const [onlyImported, setOnlyImported] = useState(true);
  const only = useMemo(() => { if (!onlyImported) return undefined; const ids = new Set(importedIds); if (rec.application_id) ids.add(rec.application_id); return ids; }, [onlyImported, importedIds, rec.application_id]);
  const comps = n.components.filter((c) => (c.name + c.version + (c.purl ?? "")).toLowerCase().includes(q.toLowerCase()));
  const vulns = n.components.filter((c) => c.vulnerabilities.length);
  return (
    <div className="col" style={{ marginTop: 12 }}>
      <div className="grid g6">
        <Stat label="Application" value={<span style={{ fontSize: 16 }}>{s.application ?? "—"}</span>} sub={`${s.application_name ?? ""} ${n.application_version ?? ""}`} />
        <Stat label="Components" value={s.total_components} sub={`CycloneDX ${n.spec_version}`} /><Stat label="Direct" value={s.direct_dependencies} /><Stat label="Transitive" value={s.transitive_dependencies} />
        <Stat label="Vulnerability findings" value={s.vulnerability_findings} sub="as supplied by the SBOM" /><Stat label="Graph impact" value={`${s.new_nodes} new`} sub={`${s.matched_components} matched existing · ${s.new_relationships} new edges`} />
      </div>
      <Tabs tabs={[["components", "Components"], ["tree", "Dependency tree"], ["network", "In network graph"], ["propagation", "Propagation to applications"], ["issues", `Unresolved / warnings (${s.unresolved_components.length + s.invalid_relationships.length + s.warnings.length})`]]} value={tab} onChange={setTab} />
      {tab === "components" && <Card title="Components" right={<input placeholder="filter…" value={q} onChange={(e) => setQ(e.target.value)} />}>
        <div className="scroll" style={{ maxHeight: 440 }}><table><thead><tr><th>Package</th><th>Version</th><th>Scope</th><th>Licenses</th><th>PURL</th><th>Vulnerability metadata (supplied)</th></tr></thead><tbody>
          {comps.map((c) => <tr key={c.key}><td>{c.name}</td><td>{c.version}</td><td><span className={`tag ${c.scope === "direct" ? "acc" : ""}`}>{c.scope}</span></td><td>{c.licenses.join(", ") || "–"}</td><td className="mono faint">{c.purl}</td>
            <td>{c.vulnerabilities.map((v) => <div key={v.id}><span className="mono">{v.id}</span> <span className="tag warn">CVSS {v.cvss ?? "–"}{v.cvss_derived_from_severity ? " (band)" : ""}</span><span className="tag">{v.severity}</span>{v.exploit_available && <span className="tag bad">exploit</span>}{v.patch_available && <span className="tag ok">patch</span>}</div>)}</td></tr>)}</tbody></table></div>
        {vulns.length === 0 && <div className="faint" style={{ marginTop: 6 }}>This SBOM supplied no vulnerability metadata; none is invented.</div>}</Card>}
      {tab === "tree" && <Card title="Dependency relationships (application → direct → transitive)"><DepGraph rec={rec} height={520} /><div className="row faint"><span className="li"><span className="sq" style={{ background: NODE_COLOR.application }} />application</span><span className="li"><span className="sq" style={{ background: INK.ok }} />direct</span><span className="li"><span className="sq" style={{ background: NODE_COLOR.software_dependency }} />transitive</span><span className="li"><span className="sq" style={{ background: INK.warn }} />has vulnerability metadata</span></div></Card>}
      {tab === "network" && <Card title="Imported packages inside the college network graph" right={<label className="faint"><input type="checkbox" checked={onlyImported} onChange={() => setOnlyImported(!onlyImported)} /> show only imported packages + consuming application</label>}>
        <GraphView data={graph} importedIds={importedIds} onlyIds={only} height={560} fitToken={Number(onlyImported)} />
        <div className="faint">Lime halo = package imported or matched by this SBOM ({importedIds.size} nodes). Edges point consumer → package.</div></Card>}
      {tab === "propagation" && <Propagation rec={rec} go={go} />}
      {tab === "issues" && <div className="grid g2"><Card title="Unresolved dependencies">{s.unresolved_components.length ? s.unresolved_components.map((u, i) => <div key={i} className="row"><span className="tag warn">unresolved</span><span className="mono">{u.ref}</span><span className="faint">{u.reason}</span></div>) : <span className="faint">none</span>}</Card>
        <Card title="Invalid relationships">{s.invalid_relationships.length ? s.invalid_relationships.map((u, i) => <div key={i}><span className="mono">{u.source} → {u.target}</span> <span className="faint">{u.reason}</span></div>) : <span className="faint">none</span>}</Card>
        <Card title="Warnings" className="">{s.warnings.length ? s.warnings.map((w, i) => <div key={i} className="faint">• {w}</div>) : <span className="faint">none</span>}<p className="faint">{s.note}</p></Card></div>}
    </div>
  );
}

function Propagation({ rec, go }: { rec: SbomRecord; go: Go }) {
  const { graph } = useCore();
  const s = rec.summary;
  const pkgs = useMemo(() => [...new Set([...s.new_node_ids, ...s.matched_node_ids])].sort(), [s]);
  const [pkg, setPkg] = useState(pkgs[0] ?? "");
  const [res, setRes] = useState<SimResult>();
  const [pathIdx, setPathIdx] = useState(0);
  const run = useAction(async () => { const r = await api.runSimulation({ scenario_id: "sc-dependency-compromise", trials: 2000, seed: 42, control_set: "baseline", extra_controls: [], entry_override: [{ node: pkg, initial_probability: 1 }], record_trials: 0 }); setRes(r); setPathIdx(0); });
  const name = (id: string) => graph.nodes.find((n) => n.id === id)?.name ?? id;
  const paths = useMemo(() => (res ? [...res.top_paths, ...res.best_path_per_target].filter((p) => p.nodes[0] === pkg && p.nodes.some((id) => graph.nodes.find((n) => n.id === id)?.type === "application")) : []), [res, pkg, graph]);
  const path = paths[pathIdx];
  const overlay = useMemo(() => {
    if (!res) return undefined;
    const o: Record<string, { cls?: string[]; p?: number }> = {};
    const on = new Set(path?.nodes ?? []);
    for (const n of res.nodes) o[n.id] = { cls: on.has(n.id) ? ["pathnode"] : n.compromise_probability > 0 ? ["exposed"] : ["safe"] };
    return o;
  }, [res, path]);
  const onlyIds = useMemo(() => { if (!res) return undefined; const s = new Set(res.nodes.filter((n) => n.compromise_probability > 0).map((n) => n.id)); (path?.nodes ?? []).forEach((p) => s.add(p)); return s; }, [res, path]);
  const edgeClass = useMemo(() => Object.fromEntries((path?.steps ?? []).map((st) => [st.edge_id, ["pathedge"]])), [path]);
  const apps = res ? res.nodes.filter((n) => n.type === "application" && n.compromise_probability > 0).sort((a, b) => b.compromise_probability - a.compromise_probability) : [];
  return (
    <Card title="Package → application propagation (backend simulation, scenario “Malicious or vulnerable third-party dependency”)">
      <div className="row"><label className="f">Assume this package is compromised (entry p₀ = 1)<select value={pkg} onChange={(e) => setPkg(e.target.value)}>{pkgs.map((p) => <option key={p} value={p}>{name(p)}</option>)}</select></label>
        <button className="btn primary" disabled={run.busy || !pkg} onClick={() => run.run()}>{run.busy ? "Running…" : "Simulate (2,000 trials, baseline controls)"}</button>
        {res && <button className="btn" onClick={() => go("simulator", { scenario_id: "sc-dependency-compromise", entry: pkg })}>Open in Attack Simulator →</button>}</div>
      <div className="faint" style={{ margin: "6px 0" }}>Compromise travels package → consumer (reverse of the stored consumer → package edge). Applications never compromise their own dependencies.</div>
      {run.error != null && <ErrorBox error={run.error} />}
      {res && <div className="grid g2">
        <div><h3>Applications reached</h3>{apps.length ? <table><thead><tr><th>Application</th><th className="num">P(compromise)</th><th className="num">95% CI</th></tr></thead><tbody>{apps.map((a) => <tr key={a.id}><td>{a.name}</td><td className="num">{pct(a.compromise_probability, 2)}</td><td className="num">{pct(a.ci95_low, 1)}–{pct(a.ci95_high, 1)}</td></tr>)}</tbody></table> : <Empty>No application was reached from this package in the simulated trials.</Empty>}
          <h3 style={{ marginTop: 10 }}>Observed paths package → application ({paths.length})</h3>
          <div className="scroll" style={{ maxHeight: 220 }}><table><tbody>{paths.map((p, i) => <tr key={i} className={`click ${i === pathIdx ? "sel" : ""}`} onClick={() => setPathIdx(i)}><td className="num">{pct(p.probability, 2)}</td><td>{p.nodes.map(name).join(" → ")}</td></tr>)}</tbody></table></div>
          <div className="faint">E[compromised] {num(res.summary.expected_compromised_components)} · P(critical) {pct(res.summary.probability_reach_critical_asset)} · {res.timing.total_seconds.toFixed(2)} s</div></div>
        <div><GraphView data={graph} overlay={overlay} edgeClass={edgeClass} dimOthers height={420} onlyIds={onlyIds} /></div></div>}
      {!res && !run.busy && <Empty>Run the simulation to see which applications this package can reach.</Empty>}
      {run.busy && <Spinner label="Executing on the backend" />}
    </Card>
  );
}
