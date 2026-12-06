import { useState } from "react";
import { api } from "../api/client";
import type { PublicAlert, PublicBinaryMetrics, PublicTriggerResult } from "../api/types";
import { Card, Empty, ErrorBox, Spinner, Stat, num, pct, useAction, useAsync } from "../components/ui";
import { useCore } from "../data";

const MIXES: [string, number | null][] = [["Natural test-set mix (about 55% attack)", null], ["50% attack", 0.5], ["10% attack (closer to a quiet network)", 0.1]];
const mb = (n?: number) => (n == null ? "–" : `${(n / 1048576).toFixed(1)} MB`);

function Confusion({ labels, rows }: { labels: string[]; rows: number[][] }) {
  return (
    <div className="scroll" style={{ maxHeight: 380 }}>
      <table><thead><tr><th>true ↓ / predicted →</th>{labels.map((l) => <th key={l} className="num" title={l}>{l.slice(0, 5)}</th>)}</tr></thead><tbody>
        {rows.map((r, i) => {
          const tot = r.reduce((a, b) => a + b, 0) || 1;
          return <tr key={labels[i]}><td><b>{labels[i]}</b> <span className="faint">n={tot}</span></td>{r.map((v, j) => {
            const f = v / tot;
            return <td key={j} className="num" title={`${labels[i]} → ${labels[j]}: ${v} (${(f * 100).toFixed(1)}% of row)`}
              style={{ background: `color-mix(in oklch, var(--accent) ${Math.round(f * 75)}%, transparent)`, color: f > 0.55 ? "oklch(0.985 0.004 85)" : undefined }}>{v}</td>;
          })}</tr>;
        })}</tbody></table>
    </div>
  );
}

const Bin = ({ b }: { b: PublicBinaryMetrics }) => <>precision {num(b.precision, 3)} · recall {num(b.recall, 3)} · F1 {num(b.f1, 3)} · AUC {num(b.roc_auc, 3)} · FPR {pct(b.false_positive_rate)}</>;

export default function MlPublic() {
  const { scenarios, graph } = useCore();
  const status = useAsync(() => api.publicStatus());
  const alerts = useAsync(() => api.publicAlerts());
  const [contam, setContam] = useState(0.05), [n, setN] = useState(200), [seed, setSeed] = useState(7), [mix, setMix] = useState(0), [minConf, setMinConf] = useState(0.5);
  const [review, setReview] = useState<PublicAlert | null>(null), [confirmed, setConfirmed] = useState(false);
  const [scenarioId, setScenarioId] = useState(""), [entry, setEntry] = useState(""), [trials, setTrials] = useState(2000), [simSeed, setSimSeed] = useState(42);
  const [triggered, setTriggered] = useState<PublicTriggerResult>();

  const train = useAction(async () => { await api.publicTrain(contam); status.reload(); });
  const replay = useAction(async () => { const r = await api.publicReplay({ n_flows: n, seed, attack_fraction: MIXES[mix][1], min_confidence: minConf }); alerts.reload(); return r; });
  const trig = useAction(async (a: PublicAlert) => {
    const r = await api.publicTrigger(a.alert_id, { confirm: true, scenario_id: scenarioId, entry_node: entry, trials, seed: simSeed });
    setTriggered(r); setReview(null); setConfirmed(false); alerts.reload(); return r;
  });

  const s = status.data, m = s?.metrics, ds = s?.dataset_summary, scName = (id: string) => scenarios.find((x) => x.id === id)?.name ?? id;
  const sc = scenarios.find((x) => x.id === scenarioId);
  const entryIds = new Set(sc?.entry_points.map((e) => e.node) ?? []);
  const nodes = [...graph.nodes].sort((a, b) => a.id.localeCompare(b.id));
  const openReview = (a: PublicAlert) => { setReview(a); setConfirmed(false); setTriggered(undefined); setScenarioId(""); setEntry(""); };

  return (
    <>
      <div className="grid g2">
        <Card title="1 · Public dataset and models" right={<span className="tag acc">PUBLIC benchmark data · UNSW-NB15</span>}>
          {status.loading ? <Spinner /> : status.error ? <ErrorBox error={status.error} onRetry={status.reload} /> : !s ? null : (
            <>
              <p style={{ marginTop: 0 }}>Models trained on the <b>official UNSW-NB15 training partition</b> and evaluated on its <b>official testing partition</b>. This is separate from the synthetic campus models and says
                nothing about the RVCE campus. CICIDS2017 was not used.</p>
              {!s.data_present ? (
                <Empty>UNSW-NB15 files not found in <span className="mono">{s.data_dir}</span>.<br />Download UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv from the dataset authors ({s.source.page}) — see docs/PUBLIC_DATASET_UNSW_NB15.md.</Empty>
              ) : (
                <>
                  <table><thead><tr><th>File</th><th className="num">Size</th><th>SHA-256 (recorded at download)</th></tr></thead><tbody>
                    {Object.values(s.files).map((f) => <tr key={f.file}><td className="mono">{f.file}</td><td className="num">{mb(f.size_bytes)}</td><td className="mono faint">{f.recorded_sha256.slice(0, 16)}…</td></tr>)}</tbody></table>
                  <div className="row" style={{ marginTop: 12 }}>
                    <label className="f">Isolation Forest contamination<input type="number" step={0.01} min={0.01} max={0.5} value={contam} onChange={(e) => setContam(+e.target.value)} /></label>
                    <button className={`btn ${s.trained ? "" : "primary"}`} disabled={train.busy} onClick={() => train.run()}>{train.busy ? "Training on UNSW-NB15…" : s.trained ? "Retrain on UNSW-NB15" : "Train on UNSW-NB15 (about 30 s)"}</button>
                  </div>
                  {train.error != null && <ErrorBox error={train.error} />}
                </>)}
              <details style={{ marginTop: 12 }}><summary className="muted">Source, licence and citation</summary>
                <p className="faint" style={{ fontSize: 12 }}>{s.source.files_location}<br />{s.source.licence_note}<br />Download date recorded: {s.provenance?.download_date_recorded ?? "2026-12-06"}</p>
                <ul className="faint" style={{ fontSize: 12, paddingLeft: 18 }}>{s.source.citation.map((c) => <li key={c}>{c}</li>)}</ul></details>
            </>)}
        </Card>
        <Card title="Dataset and training facts">
          {!ds ? <Empty>Train the models to see row counts, feature counts and timings.</Empty> : (
            <>
              <div className="grid g3">
                <Stat label="Training rows" value={ds.train_rows.toLocaleString()} sub={`${ds.benign_train_rows_for_isolation_forest.toLocaleString()} benign used by Isolation Forest`} />
                <Stat label="Test rows (held out)" value={ds.test_rows.toLocaleString()} sub="official testing partition" />
                <Stat label="Features" value={`${ds.numeric_features_used}+${ds.categorical_features_used.length}`} sub={`${ds.encoded_feature_count_random_forest} encoded (of ${ds.raw_feature_columns} offered)`} />
              </div>
              <dl className="kv" style={{ marginTop: 12 }}>
                <dt>Sampling</dt><dd>{ds.sampling}</dd>
                <dt>Excluded a priori</dt><dd className="mono">{ds.excluded_a_priori.join(", ")} (raw TCP sequence numbers); id, label, attack_cat are never inputs</dd>
                <dt>Unseen in training</dt><dd>states {ds.test_only_category_values.state?.join(", ") || "none"} appear only in test → "other"</dd>
                <dt>Train/test duplicates</dt><dd>{ds.test_rows_duplicated_in_train.toLocaleString()} test rows have an exact feature duplicate in training (see de-duplicated figures below)</dd>
                <dt>Training time</dt><dd>Isolation Forest {s?.timing_seconds?.isolation_forest_train} s · Random Forest {s?.timing_seconds?.random_forest_train} s</dd>
                <dt>Inference (per 1,000 flows)</dt><dd>Isolation Forest {s?.timing_seconds?.inference_ms_per_1000_flows.isolation_forest} ms · Random Forest {s?.timing_seconds?.inference_ms_per_1000_flows.random_forest} ms</dd>
                <dt>Tuning</dt><dd>{s?.hyperparameters?.tuning}</dd>
              </dl>
            </>)}
        </Card>
      </div>

      <Card title="2 · Evaluation on the held-out UNSW-NB15 testing partition" right={<span className="faint">not comparable to the synthetic-campus metrics</span>}>
        {!m ? <Empty>No public-dataset evaluation yet. Train the models first.</Empty> : (
          <>
            <div className="grid g5">
              <Stat label="Random Forest accuracy" value={pct(m.random_forest.accuracy)} sub={`10 classes · macro AUC ${num(m.random_forest.macro_roc_auc_ovr, 3)}`} />
              <Stat label="Random Forest macro-F1" value={num(m.random_forest.macro_f1, 3)} sub={`weighted-F1 ${num(m.random_forest.weighted_f1, 3)}`} />
              <Stat label="Isolation Forest F1" value={num(m.isolation_forest.f1, 3)} sub={`precision ${num(m.isolation_forest.precision, 3)} · recall ${num(m.isolation_forest.recall, 3)}`} />
              <Stat label="Isolation Forest AUC" value={num(m.isolation_forest.roc_auc, 3)} sub="attack vs benign" />
              <Stat label="False-positive rate" value={pct(m.isolation_forest.false_positive_rate)} sub={`Random Forest as detector: ${pct(m.random_forest.binary_attack_vs_normal.false_positive_rate)}`} />
            </div>
            <p className="faint" style={{ fontSize: 12 }}>Random Forest as an attack-vs-normal detector (1 − P(Normal)): <Bin b={m.random_forest.binary_attack_vs_normal} />. Isolation Forest (benign-only training): <Bin b={m.isolation_forest} />.
              De-duplicated test ({m.deduplicated_test.rows_kept.toLocaleString()} rows, {m.deduplicated_test.rows_removed.toLocaleString()} exact train duplicates removed): Random Forest accuracy {pct(m.deduplicated_test.random_forest.accuracy)}, macro-F1 {num(m.deduplicated_test.random_forest.macro_f1, 3)}; Isolation Forest F1 {num(m.deduplicated_test.isolation_forest.f1, 3)}, AUC {num(m.deduplicated_test.isolation_forest.roc_auc, 3)}.</p>
            <div className="grid g2">
              <div>
                <h3>Per attack category</h3>
                <div className="scroll"><table><thead><tr><th>Category</th><th className="num">Precision</th><th className="num">Recall</th><th className="num">F1</th><th className="num">Support</th><th className="num">IF flags</th></tr></thead><tbody>
                  {Object.entries(m.random_forest.per_category).map(([c, v]) => <tr key={c}><td>{c}</td><td className="num">{num(v.precision, 3)}</td><td className="num">{num(v.recall, 3)}</td><td className="num">{num(v.f1, 3)}</td><td className="num">{v.support.toLocaleString()}</td>
                    <td className="num">{c === "Normal" ? <span className="faint">{pct(m.isolation_forest.false_positive_rate)} (FPR)</span> : pct(m.isolation_forest.detection_rate_by_category[c], 0)}</td></tr>)}</tbody></table></div>
                <p className="faint" style={{ fontSize: 12 }}>Weak categories (Analysis, Backdoor, DoS) are heavily confused with each other in UNSW-NB15; the numbers are reported as measured, not tuned on the test set.</p>
              </div>
              <div><h3>Confusion matrix (rows = true, shading = share of row)</h3><Confusion labels={m.random_forest.confusion_matrix.labels} rows={m.random_forest.confusion_matrix.rows_true_cols_predicted} /></div>
            </div>
          </>)}
      </Card>

      <Card title="3 · Replay held-out flows → alerts">
        <p className="faint" style={{ fontSize: 12, marginTop: 0 }}>Replays a seeded sample of labelled <b>held-out UNSW-NB15 test flows</b> through both models. The UNSW label is shown only to judge the replay; the models never see it.
          UNSW attack categories are <b>not</b> mapped to campus scenarios — you choose the scenario and campus component when you review an alert.</p>
        <div className="row">
          <label className="f" style={{ width: 100 }}>Flows<input type="number" min={1} max={500} value={n} onChange={(e) => setN(+e.target.value)} /></label>
          <label className="f" style={{ width: 80 }}>Seed<input type="number" value={seed} onChange={(e) => setSeed(+e.target.value)} /></label>
          <label className="f" style={{ flex: 1, minWidth: 220 }}>Attack share in the sample<select value={mix} onChange={(e) => setMix(+e.target.value)}>{MIXES.map(([l], i) => <option key={l} value={i}>{l}</option>)}</select></label>
          <label className="f" style={{ width: 130 }}>Min. confidence<input type="number" step={0.05} min={0} max={1} value={minConf} onChange={(e) => setMinConf(+e.target.value)} /></label>
          <button className={`btn ${m && !review ? "primary" : ""}`} disabled={!s?.trained || replay.busy} onClick={() => replay.run()}>{replay.busy ? "Replaying…" : "Replay flows and generate alerts"}</button>
        </div>
        {replay.error != null && <ErrorBox error={replay.error} />}
        {replay.result && <p className="faint" style={{ fontSize: 12 }}>{replay.result.alerts_created} alert(s) from {replay.result.flows_replayed} flows ({replay.result.true_attack_flows_in_sample} truly attack); {replay.result.alerts_correct_category} alerted with the correct UNSW category.</p>}
      </Card>

      <Card title="4 · Alerts — review and confirm" right={<span className="faint">{alerts.data?.length ?? 0} stored</span>}>
        {alerts.error != null ? <ErrorBox error={alerts.error} onRetry={alerts.reload} /> : !alerts.data?.length ? <Empty>No public-dataset alerts yet.</Empty> : (
          <div className="scroll"><table><thead><tr><th>Alert</th><th className="num">Flow</th><th>Proto / service / state</th><th className="num">IF score</th><th>Predicted UNSW category</th><th className="num">Conf.</th><th>UNSW label (replay)</th><th>Status</th><th /></tr></thead><tbody>
            {alerts.data.slice(0, 15).map((a) => <tr key={a.alert_id}><td className="mono">{a.alert_id}</td><td className="num">{a.flow_id}</td>
              <td className="faint">{a.flow_summary.proto} / {a.flow_summary.service} / {a.flow_summary.state}</td><td className="num">{num(a.anomaly_score, 3)}</td><td>{a.predicted_category}</td><td className="num">{pct(a.confidence, 0)}</td>
              <td>{a.ground_truth_category} <span className={`tag ${a.correct ? "ok" : "bad"}`}>{a.correct ? "match" : "differs"}</span></td>
              <td><span className={`tag ${a.status === "pending_review" ? "warn" : "ok"}`}>{a.status}</span></td>
              <td>{a.trigger_eligible && a.status === "pending_review" && <button className="btn small" onClick={() => openReview(a)}>Review…</button>}</td></tr>)}</tbody></table></div>)}
        {review && (
          <div className="card inset" style={{ marginTop: 12, borderColor: "var(--accent)" }}>
            <h3>Review alert {review.alert_id}</h3>
            <p>UNSW-NB15 flow {review.flow_id} ({review.flow_summary.proto}/{review.flow_summary.service}/{review.flow_summary.state}) was scored {num(review.anomaly_score, 3)} by the Isolation Forest and classified <b>{review.predicted_category}</b> with {pct(review.confidence, 0)} model confidence.
              This is a suspicion from a model trained on public benchmark data, <b>not</b> a confirmed compromise. A public attack label is not a campus scenario: choose the scenario and the campus component yourself. The entry probability will be the scenario's own hypothetical value; ML confidence is never used.</p>
            <div className="row">
              <label className="f" style={{ minWidth: 240 }}>Campus scenario (your choice)<select value={scenarioId} onChange={(e) => { setScenarioId(e.target.value); setEntry(""); }}><option value="">select…</option>{scenarios.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</select></label>
              <label className="f" style={{ minWidth: 260 }}>Entry component (your choice)<select value={entry} disabled={!scenarioId} onChange={(e) => setEntry(e.target.value)}><option value="">select…</option>
                <optgroup label="Scenario entry points">{nodes.filter((x) => entryIds.has(x.id)).map((x) => <option key={x.id} value={x.id}>{x.id}</option>)}</optgroup>
                <optgroup label="Other components (backend checks applicability)">{nodes.filter((x) => !entryIds.has(x.id)).map((x) => <option key={x.id} value={x.id}>{x.id}</option>)}</optgroup></select></label>
              <label className="f" style={{ width: 90 }}>Trials<input type="number" min={100} max={10000} value={trials} onChange={(e) => setTrials(+e.target.value)} /></label>
              <label className="f" style={{ width: 80 }}>Seed<input type="number" value={simSeed} onChange={(e) => setSimSeed(+e.target.value)} /></label>
            </div>
            <div className="row" style={{ marginTop: 12 }}>
              <label className="chk"><input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />I confirm this scenario should be simulated from this component</label>
              <button className="btn primary" disabled={!confirmed || !scenarioId || !entry || trig.busy} onClick={() => trig.run(review)}>{trig.busy ? "Running…" : "Launch Monte Carlo simulation"}</button>
              <button className="btn" onClick={() => setReview(null)}>Cancel</button>
            </div>
          </div>)}
        {trig.error != null && <ErrorBox error={trig.error} />}
        {triggered && (
          <div className="card inset" style={{ marginTop: 12 }}>
            <h3>Simulation launched from public-dataset alert {triggered.alert.alert_id}</h3>
            <div className="grid g3">
              <Stat label="Expected compromised" value={num(triggered.summary.expected_compromised_components)} sub={`${scName(triggered.scenario_id)} · entry ${triggered.entry_point.node} p0=${triggered.entry_point.initial_probability}`} />
              <Stat label="P(reach critical asset)" value={pct(triggered.summary.probability_reach_critical_asset)} />
              <Stat label="Expected impact" value={num(triggered.summary.expected_impact_score, 1)} sub={`run ${triggered.simulation_id}`} />
            </div>
            <p className="faint" style={{ fontSize: 12 }}>Hypothetical model output from the existing Monte Carlo engine; the scenario and entry component were chosen by you, not inferred from the UNSW label.</p>
          </div>)}
      </Card>
    </>
  );
}
