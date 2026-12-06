// Browser smoke test for the ImpactGraph dashboard (puppeteer-core driving a locally installed Chrome/Edge).
// Usage:  node scripts/smoke.mjs [baseUrl]      (default http://localhost:5173; backend must be reachable through that origin)
// Env:    BROWSER=<path to chrome/msedge>   SMOKE_SHOTS=<dir to save screenshots>
// It starts from, and finally restores, the clean 107-node baseline (uses the explicit reset endpoints).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import puppeteer from "puppeteer-core";

const BASE = process.argv[2] ?? "http://localhost:5173";
const SHOTS = process.env.SMOKE_SHOTS;
const CANDIDATES = [process.env.BROWSER, "C:/Program Files/Google/Chrome/Application/chrome.exe", "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
  "/usr/bin/google-chrome", "/usr/bin/chromium", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].filter(Boolean);
const exe = CANDIDATES.find((p) => fs.existsSync(p));
if (!exe) { console.error("No Chrome/Edge found; set BROWSER=<path>"); process.exit(2); }

const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok: !!ok, detail }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const api = async (method, url, body) => { const r = await fetch(BASE + url, { method, headers: body ? { "Content-Type": "application/json" } : undefined, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, json: await r.json().catch(() => null) }; };

const browser = await puppeteer.launch({ executablePath: exe, headless: "new", args: ["--no-sandbox"], defaultViewport: { width: 1440, height: 900 } });
let page, errors = [];
async function newPage(viewport) {
  page = await browser.newPage();
  if (viewport) await page.setViewport(viewport);
  errors = [];
  page.on("pageerror", (e) => errors.push("pageerror: " + e.message));
  page.on("console", (m) => {
    // deliberate invalid-input tests make the browser log 4xx resource errors (expected); anything else is a real error
    if (m.type() === "error" && !/status of (400|422)/.test(m.text())) errors.push("console: " + m.text());
  });
  page.on("dialog", (d) => d.accept());
  return page;
}
const text = (sel) => page.$eval(sel, (e) => e.innerText);
const nav = async (label) => { await page.evaluate((l) => [...document.querySelectorAll(".nav")].find((x) => x.textContent === l).click(), label); await sleep(500); };
const waitFor = async (fn, arg, ms = 15000) => { try { await page.waitForFunction(fn, { timeout: ms }, arg); return true; } catch { return false; } };
const setInput = (label, value) => page.evaluate((label, value) => {
  const el = [...document.querySelectorAll("label.f")].find((l) => l.textContent.trim().startsWith(label))?.querySelector("input,select");
  if (!el) throw new Error("no field " + label);
  const proto = el.tagName === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, "value").set.call(el, String(value));
  el.dispatchEvent(new Event(el.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
}, label, value);
const clickBtn = (label) => page.evaluate((l) => { const b = [...document.querySelectorAll("button")].find((x) => x.textContent.trim() === l || x.textContent.trim().startsWith(l)); if (!b) throw new Error("no button " + l); b.click(); }, label);
const clickTab = (label) => page.evaluate((l) => { const b = [...document.querySelectorAll(".tabs button")].find((x) => x.textContent.trim().startsWith(l)); if (!b) throw new Error("no tab " + l); b.click(); }, label);
const stat = (label) => page.evaluate((l) => { const s = [...document.querySelectorAll(".stat")].find((x) => x.querySelector(".l")?.textContent.startsWith(l)); return s ? { v: s.querySelector(".v").innerText, s: s.querySelector(".s")?.innerText ?? "" } : null; }, label);
const pct = (x, d = 1) => `${(x * 100).toFixed(d)}%`;
// Deliberate invalid-input steps make the browser log 4xx "Failed to load resource" lines; those are expected, everything else is a real error.
const noErrors = (name) => { const real = errors.filter((e) => !/status of (400|422)/.test(e)); check(`no browser errors: ${name}`, real.length === 0, real.slice(0, 2).join(" | ")); };
const graphNodes = () => page.evaluate(() => { const c = document.querySelector(".cy"); return c ? { w: c.getBoundingClientRect().width, h: c.getBoundingClientRect().height, canvases: c.querySelectorAll("canvas").length } : null; });

try {
  // ---------- clean baseline
  await api("DELETE", "/api/sboms?confirm=true"); await api("DELETE", "/api/simulations?confirm=true");
  const health = await api("GET", "/health");
  check("backend reachable through the frontend origin", health.status === 200 && health.json.status === "ok", BASE);

  // ---------- pages load
  await newPage();
  // landing + 404 (video is decorative and streams, so wait for the DOM only)
  await page.goto(BASE + "/", { waitUntil: "domcontentloaded" }); await sleep(800);
  check("landing renders with an entry link and synthetic-data note", await page.evaluate(() => !!document.querySelector(".lp a.lp-enter[href='#overview']") && document.querySelector(".lp-note")?.textContent.toLowerCase().includes("synthetic") && !document.querySelector(".side")));
  await page.click(".lp-enter"); await page.waitForSelector(".side", { timeout: 15000 }).catch(() => {});
  check("landing entry opens the dashboard", await page.evaluate(() => !!document.querySelector(".side") && location.hash === "#overview"));
  await page.goto(BASE + "/#no-such-page", { waitUntil: "domcontentloaded" }); await sleep(800);
  check("unknown route shows the 404 screen with a way back", await page.evaluate(() => document.querySelector(".lp-eyebrow")?.textContent.includes("404") && !!document.querySelector(".lp a[href='#overview']")));
  await page.goto(BASE + "/#overview", { waitUntil: "networkidle0" }); await page.waitForSelector(".side .nav", { timeout: 15000 }).catch(() => {});
  check("app shell renders (no blank screen)", (await text("body")).length > 200 && (await text(".side")).includes("Overview"));
  for (const [label, h1] of [["Overview", "Overview"], ["Network Explorer", "Network Explorer"], ["Attack Simulator", "Attack Simulator"], ["Supply Chain", "Supply Chain"], ["Mitigation & Risk", "Mitigation & Risk Analysis"], ["ML Detection", "ML Detection"]]) {
    await nav(label); await sleep(700);
    const t = await text("main");
    check(`page loads: ${label}`, t.includes(h1) && t.length > 300, `${t.length} chars`);
  }
  noErrors("five pages");

  // ---------- Overview numbers vs API
  const ds = (await api("GET", "/api/dataset")).json.summary;
  await nav("Overview");
  check("Overview: component count equals /api/dataset", (await stat("Infrastructure components"))?.v === String(ds.node_count), `${ds.node_count}`);
  check("Overview: baseline is 107 nodes / 492 edges", ds.node_count === 107 && ds.edge_count === 492);

  // ---------- Explorer
  await nav("Network Explorer"); await sleep(1500);
  const g1 = await graphNodes();
  check("Explorer: graph canvas rendered at desktop width (>= 800px)", g1 && g1.canvases >= 1 && g1.w >= 800 && g1.h > 400, JSON.stringify(g1));
  check("Explorer: shows all 107 nodes", (await text("main")).includes("107 shown"));
  await page.evaluate(() => [...document.querySelectorAll("label.chk")].find((l) => l.textContent.startsWith("Network device")).querySelector("input").click());
  await sleep(500);
  const afterFilter = await text("main");
  check("Explorer: type filter hides nodes (107 -> 87)", afterFilter.includes("87 shown"));
  await page.evaluate(() => [...document.querySelectorAll("label.chk")].find((l) => l.textContent.startsWith("Critical only")).querySelector("input").click()); await sleep(500);
  const crit = await text("main");
  check("Explorer: critical-only filter keeps rendering", /\d+ shown/.test(crit) && (await graphNodes()).canvases >= 1);
  await page.evaluate(() => { for (const l of document.querySelectorAll("label.chk")) { const i = l.querySelector("input"); if (!i.checked) i.click(); } });
  await sleep(300);
  await page.evaluate(() => [...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "none" && b.closest(".card").textContent.includes("Zones")).click()); await sleep(400);
  check("Explorer: all zones hidden shows 0 nodes without crashing", (await text("main")).includes("0 shown"));
  await page.evaluate(() => [...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "all" && b.closest(".card").textContent.includes("Zones")).click()); await sleep(400);
  await page.type("input[placeholder^='name, id']", "finance"); await sleep(400);
  check("Explorer: search finds components", (await text(".split3")).toLowerCase().includes("finance"));
  await page.evaluate(() => document.querySelector(".split3 tr.click")?.click()); await sleep(600);
  check("Explorer: selecting a node shows real attributes", (await text(".split3")).includes("criticality"));
  noErrors("explorer filtering/selection");

  // ---------- Simulator: workflow 1 (student device) with accuracy checks
  await nav("Attack Simulator");
  await setInput("Scenario", "sc-student-device"); await setInput("Trials", 2000); await setInput("Random seed", 42);
  await clickBtn("Run simulation");
  check("Simulator: results appear", await waitFor(() => document.querySelectorAll(".stat").length >= 6));
  const run1 = (await api("GET", "/api/simulations")).json[0];
  const sim1 = (await api("GET", `/api/simulations/${run1.simulation_id}`)).json;
  const S = sim1.summary, B = sim1.blast_radius.components_per_trial;
  check("Metric: expected compromised == API", (await stat("Expected compromised"))?.v === S.expected_compromised_components.toFixed(2), `${S.expected_compromised_components.toFixed(2)}`);
  check("Metric: P(critical asset) == API", (await stat("P(critical asset reached)"))?.v === pct(S.probability_reach_critical_asset), pct(S.probability_reach_critical_asset));
  check("Metric: expected impact == API", (await stat("Expected impact"))?.v === S.expected_impact_score.toFixed(1), S.expected_impact_score.toFixed(1));
  const br = await stat("Blast radius");
  check("Metric: blast radius mean/median/p95/max == API", br?.v === B.mean.toFixed(1) && br.s.includes(`median ${B.median}`) && br.s.includes(`p95 ${B.p95}`) && br.s.includes(`max ${B.max}`), br?.s);
  check("Metric: run recorded with seed 42 and 2000 trials", sim1.config.seed === 42 && sim1.summary.trials === 2000);
  // per-node table vs API
  const top = [...sim1.nodes].sort((a, b) => b.compromise_probability - a.compromise_probability)[0];
  const row = await page.evaluate(() => { const r = document.querySelector("table tbody tr.click"); return r ? [...r.querySelectorAll("td")].map((t) => t.innerText) : null; });
  check("Metric: top node probability and Wilson CI == API", row && row[3].startsWith(pct(top.compromise_probability, 2)) && row[4] === `${pct(top.ci95_low, 2)} – ${pct(top.ci95_high, 2)}`, `${top.name} ${pct(top.compromise_probability, 2)}`);
  const nonzero = sim1.nodes.filter((n) => n.compromise_probability > 0).length;
  check("Metric: per-node table lists every node with P>0", (await text("main")).toLowerCase().includes(`per-node compromise probability (${nonzero})`), `${nonzero} nodes`);
  // overlays
  await clickTab("Trial replay"); await sleep(500);
  check("Simulator: trial replay uses real recorded trials", (await text("main")).includes("Real event log from trial #"));
  await clickTab("Probability heat"); await sleep(300); await clickTab("Attack path"); await sleep(300);
  await clickTab("Attack paths"); await page.evaluate(() => document.querySelector("table tbody tr.click")?.click()); await sleep(500);
  check("Simulator: selecting an attack path highlights it", (await text("main")).includes("edge types:"));
  noErrors("simulator run + overlays");
  // preventive profile, compare via API-backed second run
  await page.evaluate(() => window.scrollTo(0, 0)); await page.evaluate(() => document.querySelector(".main").scrollTo(0, 0));
  await setInput("Security profile", "preventive"); await clickBtn("Run simulation");
  await waitFor(() => document.querySelector("main")?.innerText.includes("Run details"));
  await sleep(1500);
  const runs = (await api("GET", "/api/simulations")).json;
  check("Workflow 1: preventive run recorded and reduces expected compromised", runs.length >= 2 && runs[0].extra_controls > 0 && runs[0].expected_compromised_components < runs[1].expected_compromised_components, `${runs[1].expected_compromised_components.toFixed(2)} -> ${runs[0].expected_compromised_components.toFixed(2)}`);

  // ---------- Workflow 3: reactive containment
  await setInput("Security profile", "baseline"); await setInput("Reactive containment", "on");
  await setInput("Detection delay", 2); await setInput("Response delay", 1);
  await clickBtn("Run simulation"); await sleep(2500);
  const rrun = (await api("GET", "/api/simulations")).json[0];
  const rsim = (await api("GET", `/api/simulations/${rrun.simulation_id}`)).json;
  await clickTab("Reactive containment"); await sleep(500);
  const rs = rsim.reactive.statistics, cf = rsim.reactive.counterfactual_without_containment;
  const det = await stat("Detection step"), eff = await stat("Containment effective step"), prev = await stat("Prevented per trial");
  check("Reactive: detection step == API", det?.v === rs.detection_step.mean.toFixed(2), det?.v);
  check("Reactive: containment step == API (detection 2 + response 1 + isolation 1 = 4)", eff?.v === rs.containment_effective_step.mean.toFixed(2) && rs.containment_effective_step.mean === 4, eff?.v);
  check("Reactive: prevented per trial == API counterfactual", prev?.v === cf.mean_components_prevented_per_trial.toFixed(2), prev?.v);
  check("Reactive: already-compromised nodes remain compromised, none worse", cf.already_compromised_remain_compromised && cf.trials_with_more_compromises === 0);
  check("Reactive: results include continuity compliance", rsim.availability.continuity.admissible && rsim.availability.continuity.hard_rules_satisfied === rsim.availability.continuity.hard_rules_total);

  // ---------- Workflow 5 (overlay part): Explorer shows a real run's propagation
  await nav("Network Explorer"); await sleep(1000);
  await page.evaluate((id) => { const s = [...document.querySelectorAll("select")].find((x) => [...x.options].some((o) => o.value === id)); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(s, id); s.dispatchEvent(new Event("change", { bubbles: true })); }, rrun.simulation_id);
  await sleep(1500);
  check("Explorer: propagation overlay loads the selected backend run", (await text("main")).includes(`backend run ${rrun.simulation_id}`) && (await graphNodes()).canvases >= 1);
  await page.evaluate(() => [...document.querySelectorAll("label.chk")].find((l) => l.textContent.startsWith("Application")).querySelector("input").click()); await sleep(500);
  noErrors("explorer overlay + filter");
  await nav("Attack Simulator");

  // ---------- ML detection workflow: telemetry -> IF -> RF -> alert -> user confirmation -> Monte Carlo
  await api("DELETE", "/api/ml/alerts?confirm=true"); await api("DELETE", "/api/simulations?confirm=true");
  await nav("ML Detection"); await sleep(800);
  await page.evaluate(() => [...document.querySelectorAll("button")].find((b) => /^(Retrain|Train)/.test(b.textContent.trim())).click()); await waitFor(() => document.body.innerText.toLowerCase().includes("isolation forest f1"), null, 60000);
  check("ML page loads with model metrics", (await text("main")).toLowerCase().includes("isolation forest f1") && (await text("main")).includes("SYNTHETIC"));
  await setInput("Scenario preset", "student");
  await clickBtn("Generate telemetry"); await waitFor(() => document.body.innerText.includes("synthetic records"));
  await clickBtn("Run anomaly detection"); await clickBtn("Run attack classification");
  check("ML: detection table shows the injected component", await waitFor(() => [...document.querySelectorAll("table tr")].some((r) => r.innerText.startsWith("stu-ep-byod") && /suspicious_student_endpoint/.test(r.innerText))));
  const rowTxt = await page.evaluate(() => [...document.querySelectorAll("table tr")].find((r) => r.innerText.startsWith("stu-ep-byod")).innerText);
  const gtel = (await api("POST", "/api/ml/telemetry/generate", { seed: 7, attacks: [{ component_id: "stu-ep-byod", category: "suspicious_student_endpoint", intensity: 1 }] })).json.records;
  const apiDet = (await api("POST", "/api/ml/detect", { records: gtel })).json.results.find((r) => r.component_id === "stu-ep-byod");
  check("ML: UI anomaly score equals backend value", rowTxt.includes(apiDet.anomaly_score.toFixed(3)), `${apiDet.anomaly_score.toFixed(3)} in "${rowTxt.replace(/\s+/g, " ").slice(0, 80)}"`);
  await clickBtn("Generate alerts");
  check("ML: alert listed with recommended scenario", await waitFor(() => [...document.querySelectorAll("table tr")].some((r) => r.innerText.includes("al-") && r.innerText.includes("stu-ep-byod") && r.innerText.includes("Review"))));
  check("ML: alert creation did not mark anything compromised (status pending, no simulation)", (await api("GET", "/api/ml/alerts")).json.every((a) => a.status === "pending_review" && a.simulation_id === null) && (await api("GET", "/api/simulations")).json.length === 0);
  await page.evaluate(() => [...document.querySelectorAll("table tr")].find((r) => r.innerText.includes("stu-ep-byod") && r.innerText.includes("Review")).querySelector("button").click());
  await sleep(300);
  check("ML: launch disabled until the user confirms", await page.evaluate(() => [...document.querySelectorAll("button")].find((b) => b.textContent.startsWith("Launch Monte Carlo")).disabled));
  await page.evaluate(() => document.querySelector(".card .chk input[type=checkbox]").click()); await sleep(200);
  await clickBtn("Launch Monte Carlo"); 
  check("ML: confirmed alert launches the Monte Carlo run", await waitFor(() => document.body.innerText.toLowerCase().includes("simulation launched from alert"), null, 60000), await page.evaluate(() => document.querySelector(".err")?.innerText ?? ""));
  const sims = (await api("GET", "/api/simulations")).json;
  check("ML: exactly one stored run, scenario sc-student-device", sims.length === 1 && sims[0].scenario_id === "sc-student-device", JSON.stringify(sims.map((x) => x.scenario_id)));
  const mlv = (await stat("Expected compromised"))?.v;
  check("ML: displayed expected-compromised equals the stored run", mlv === sims[0].expected_compromised_components.toFixed(2), `${mlv}`);
  const noconf = await api("POST", `/api/ml/alerts/${(await api("GET", "/api/ml/alerts")).json[0].alert_id}/trigger`, {});
  check("ML: trigger without confirmation is refused (400)", noconf.status === 400);
  noErrors("ML detection workflow");
  await api("DELETE", "/api/ml/alerts?confirm=true"); await api("DELETE", "/api/simulations?confirm=true");

  // ---------- public dataset (UNSW-NB15) mode: separate models/metrics/alerts; same confirmation gate; analyst picks scenario + entry
  const pst0 = (await api("GET", "/api/ml/public/status")).json;
  if (!pst0.data_present) { console.log("SKIP  public-dataset mode checks: UNSW-NB15 files not present in", pst0.data_dir); }
  else {
    const synthBefore = (await api("GET", "/api/ml/models/status")).json;
    await clickTab("Public dataset"); await sleep(800);
    await page.evaluate(() => [...document.querySelectorAll("button")].find((b) => /^(Retrain on|Train on UNSW)/.test(b.textContent.trim())).click());
    await waitFor(() => document.body.innerText.includes("Random Forest accuracy"), null, 180000);
    const pst = (await api("GET", "/api/ml/public/status")).json, pm = pst.metrics;
    const ptxt = await text("main");
    check("Public ML: provenance + disclaimers shown (public data, CICIDS2017 not used)", ptxt.includes("UNSW-NB15") && ptxt.includes("CICIDS2017 was not used") && ptxt.includes("not comparable to the synthetic"));
    check("Public ML: official partition row counts shown (175,341 / 82,332)", ptxt.includes("175,341") && ptxt.includes("82,332"));
    check("Public ML: UI Random Forest accuracy == API metric", (await stat("Random Forest accuracy"))?.v === (pm.random_forest.accuracy * 100).toFixed(1) + "%", `${(pm.random_forest.accuracy * 100).toFixed(1)}%`);
    check("Public ML: UI macro-F1 and Isolation Forest F1 == API", (await stat("Random Forest macro-F1"))?.v === pm.random_forest.macro_f1.toFixed(3) && (await stat("Isolation Forest F1"))?.v === pm.isolation_forest.f1.toFixed(3));
    check("Public ML: confusion matrix totals the 82,332 test flows and lists all 10 categories", pm.random_forest.confusion_matrix.rows_true_cols_predicted.flat().reduce((a, b) => a + b, 0) === 82332 && ["Fuzzers", "Reconnaissance", "Worms", "Shellcode"].every((c) => ptxt.includes(c)));
    const synthAfter = (await api("GET", "/api/ml/models/status")).json;
    check("Public ML: synthetic models/metrics untouched by public training", synthAfter.trained_at === synthBefore.trained_at && synthAfter.metrics.random_forest.macro_f1 === synthBefore.metrics.random_forest.macro_f1);
    await setInput("Flows", "60"); await clickBtn("Replay flows"); await waitFor(() => document.body.innerText.includes("alert(s) from 60 flows"), null, 60000);
    const pal = (await api("GET", "/api/ml/public/alerts")).json;
    check("Public ML: replay created alerts, none mapped to a campus scenario, none simulated", pal.length > 0 && pal.every((a) => a.recommended_scenario === null && a.status === "pending_review" && a.simulation_id === null && a.campus_mapping === null) && (await api("GET", "/api/simulations")).json.length === 0);
    check("Public ML: alerts show public UNSW categories (not campus categories)", pal.every((a) => ["Normal", "Analysis", "Backdoor", "DoS", "Exploits", "Fuzzers", "Generic", "Reconnaissance", "Shellcode", "Worms"].includes(a.predicted_category)));
    // the alerts table reloads after the replay summary appears: wait for it
    await waitFor(() => [...document.querySelectorAll("button")].some((b) => b.textContent.trim() === "Review…"), null, 15000);
    await page.evaluate(() => [...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "Review…").click()); await sleep(300);
    const launchDisabled = () => page.evaluate(() => [...document.querySelectorAll("button")].find((b) => b.textContent.startsWith("Launch Monte Carlo")).disabled);
    check("Public ML: launch disabled until scenario, entry and confirmation are all given", await launchDisabled());
    await setInput("Campus scenario", "sc-student-device"); await setInput("Entry component", "stu-ep-byod"); await sleep(200);
    check("Public ML: still disabled without the confirmation tick", await launchDisabled());
    const noconfP = await api("POST", `/api/ml/public/alerts/${pal.find((a) => a.trigger_eligible).alert_id}/trigger`, { scenario_id: "sc-student-device", entry_node: "stu-ep-byod" });
    check("Public ML: trigger without confirmation is refused (400)", noconfP.status === 400);
    await page.evaluate(() => document.querySelector(".card.inset .chk input[type=checkbox]").click()); await sleep(200);
    check("Public ML: enabled after confirmation", !(await launchDisabled()));
    await clickBtn("Launch Monte Carlo"); await waitFor(() => document.body.innerText.includes("Simulation launched from public-dataset alert"), null, 60000);
    const psims = (await api("GET", "/api/simulations")).json;
    check("Public ML: exactly one stored run, scenario sc-student-device (analyst-chosen)", psims.length === 1 && psims[0].scenario_id === "sc-student-device", JSON.stringify(psims.map((x) => x.scenario_id)));
    check("Public ML: displayed expected-compromised equals the stored run", (await stat("Expected compromised"))?.v === psims[0].expected_compromised_components.toFixed(2));
    noErrors("Public dataset ML mode");
    await api("DELETE", "/api/ml/public/alerts?confirm=true"); await api("DELETE", "/api/simulations?confirm=true");
    await clickTab("Synthetic campus"); await sleep(300);
  }
  await nav("Attack Simulator");

  // ---------- invalid input handling
  await setInput("Trials", 0); await sleep(200);
  check("Invalid trials (0) disables Run and explains", (await text("main")).includes("Trials must be an integer between 1 and 10,000") && await page.evaluate(() => [...document.querySelectorAll("button")].find((b) => b.textContent.trim().startsWith("Run simulation")).disabled));
  await setInput("Trials", 99999); await sleep(200);
  check("Invalid trials (99999) rejected client-side", (await text("main")).includes("Trials must be an integer"));
  await setInput("Trials", 500);
  await page.evaluate(() => { const s = [...document.querySelectorAll("select")].find((x) => [...x.options].some((o) => o.value === "ext-internet")); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(s, "ext-internet"); s.dispatchEvent(new Event("change", { bubbles: true })); });
  await clickBtn("add"); await clickBtn("Run simulation"); await sleep(1500);
  check("Invalid entry override shows the backend 422 message", (await text("main")).includes("HTTP 422") && (await text("main")).includes("not applicable"));
  noErrors("reactive + invalid input");

  // ---------- Workflow 2: supply chain
  await nav("Supply Chain"); await sleep(800);
  check("Supply Chain: bundled samples listed", (await text("main")).includes("sample_nodejs_student_portal.cdx.json"));
  await clickBtn("Import"); await sleep(2500);
  const ds2 = (await api("GET", "/api/dataset")).json.summary;
  check("Supply Chain: import changed the backend graph 107 -> 157", ds2.node_count === 157, `${ds2.node_count} nodes / ${ds2.edge_count} edges`);
  const sboms = (await api("GET", "/api/sboms")).json;
  const sm = sboms[0].summary;
  const stTxt = await text("main");
  check("Supply Chain: summary shows 52 components, 3 direct, 49 transitive, 50 new nodes", sm.total_components === 52 && sm.direct_dependencies === 3 && sm.transitive_dependencies === 49 && sm.new_nodes === 50 && stTxt.includes("50 new") && stTxt.includes("Transitive"));
  check("Supply Chain: unresolved dependency reported", sm.unresolved_components.length === 1);
  await clickTab("Dependency tree"); await sleep(800); await clickTab("In network graph"); await sleep(900);
  check("Supply Chain: tree and network views render", (await graphNodes())?.canvases >= 1);
  await clickTab("Propagation");
  await page.evaluate(() => { const s = [...document.querySelectorAll("select")].find((x) => [...x.options].some((o) => o.value === "pkg-npm-qs-6-7-0")); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(s, "pkg-npm-qs-6-7-0"); s.dispatchEvent(new Event("change", { bubbles: true })); });
  await clickBtn("Simulate"); await waitFor(() => document.querySelector("main")?.innerText.includes("Applications reached")); await sleep(500);
  const pr = (await api("GET", "/api/simulations")).json[0];
  const psim = (await api("GET", `/api/simulations/${pr.simulation_id}`)).json;
  const express = psim.nodes.find((n) => n.id === "pkg-express"), portal = psim.nodes.find((n) => n.id === "app-student-portal");
  const ptxt = await text("main");
  check("Propagation: entry package P=100%, consumer applications reached", psim.nodes.find((n) => n.id === "pkg-npm-qs-6-7-0").compromise_probability === 1 && portal.compromise_probability > 0 && ptxt.includes(pct(portal.compromise_probability, 2)), `express ${pct(express.compromise_probability)} portal ${pct(portal.compromise_probability, 2)}`);
  check("Propagation: paths start at the package and end in applications/targets", psim.top_paths.some((p) => p.nodes[0] === "pkg-npm-qs-6-7-0" && p.nodes.includes("app-student-portal")));
  noErrors("supply chain");
  // upload error handling
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ig-smoke-"));
  const bad1 = path.join(tmp, "notjson.json"); fs.writeFileSync(bad1, "this is { not json");
  const bad2 = path.join(tmp, "spdx.json"); fs.writeFileSync(bad2, JSON.stringify({ bomFormat: "SPDX", components: [] }));
  const input = await page.$("input[type=file]");
  await input.uploadFile(bad1); await sleep(800);
  check("Upload: non-JSON file -> clear error", (await text("main")).includes("is not valid JSON"));
  await input.uploadFile(bad2); await sleep(1200);
  check("Upload: invalid CycloneDX -> backend validation errors shown", (await text("main")).includes("Invalid CycloneDX SBOM"));
  check("Upload: failed uploads imported nothing", (await api("GET", "/api/sboms")).json.length === 1);
  noErrors("upload errors");

  // ---------- Workflow 4: mitigation comparison
  await nav("Mitigation & Risk");
  await setInput("Scenario", "sc-student-device"); await setInput("Trials", 2000);
  await clickBtn("Run comparison"); check("Mitigation: comparison table appears", await waitFor(() => document.querySelector("main")?.innerText.toLowerCase().includes("strategy table"), null, 30000));
  const cmp = (await api("POST", "/api/mitigations/compare", { scenario_id: "sc-student-device", trials: 2000, seed: 42, reactive: { detection_delay: 2, response_delay: 1, isolation_delay: 1, detection_probability: 1, trigger: { type: "first_compromise" } } })).json;
  const cells = await page.evaluate(() => [...document.querySelectorAll("table")].find((t) => t.textContent.includes("E[compromised]"))?.querySelectorAll("tbody tr") ? [...[...document.querySelectorAll("table")].find((t) => t.textContent.includes("E[compromised]")).querySelectorAll("tbody tr")].map((r) => [...r.querySelectorAll("td")].map((c) => c.innerText.split("\n")[0])) : []);
  const names = ["No mitigation", "Baseline controls", "Candidate preventive", "Reactive containment", "Combined"];
  let ok = cells.length === 5;
  for (const [i, s] of cmp.strategies.entries()) {
    const c = cells[i]; if (!c) { ok = false; break; }
    ok = ok && c[0].includes(names[i]) && c[1] === s.metrics.expected_compromised_components.toFixed(2) && c[2] === pct(s.metrics.probability_reach_critical_asset) && c[3] === s.metrics.expected_impact_score.toFixed(1) && c[5] === pct(s.relative_risk_reduction_vs_no_mitigation, 0);
  }
  check("Mitigation: all 5 strategies' E[compromised], P(critical), impact, risk-reduction == API", ok);
  const none = cmp.strategies[0].metrics.expected_impact_score, comb = cmp.strategies[4];
  check("Mitigation: risk reduction = (none - strategy)/none recomputed independently", cmp.strategies.every((s) => Math.abs(s.relative_risk_reduction_vs_no_mitigation - (none - s.metrics.expected_impact_score) / none) < 1e-9), pct(comb.relative_risk_reduction_vs_no_mitigation, 0));
  check("Mitigation: reactive timing shown (detect 2, contain 4)", cmp.strategies[3].metrics.detection_step_mean === 2 && cmp.strategies[3].metrics.containment_effective_step_mean === 4);
  check("Mitigation: every strategy keeps essential services (continuity compliant)", cmp.strategies.every((s) => s.essential_service_continuity.admissible && s.essential_service_continuity.legitimate_paths_preserved_fraction === 1));
  check("Mitigation: paired seeds - no strategy worse than none in any trial", cmp.strategies.every((s) => s.paired_vs_no_mitigation.trials_larger_blast === 0));
  await clickTab("Continuity check"); await sleep(300);
  await clickBtn("Cut ALL network connections"); await sleep(1500);
  const rej = await text("main");
  check("Inadmissible cut REJECTED with an explanation naming the violated rule", rej.includes("REJECTED") && rej.includes("Student devices -> Student portal and LMS"));
  const adm = (await api("POST", "/api/mitigations/admissibility", { relationships: (await api("GET", "/api/graph")).json.edges.filter((e) => e.type === "network_connection").map((e) => e.id) })).json;
  check("Rejection explanation == API verdict (rules, paths)", !adm.admissible && rej.includes(`hard rules ${adm.rules_satisfied}/${adm.rules_total}`) && rej.includes(`legitimate paths ${adm.paths_preserved}/${adm.paths_total}`), adm.explanation.slice(0, 80));
  await clickTab("Containment actions"); await clickBtn("Inspect with current settings"); await sleep(2500);
  const ct = (await text("main")).toLowerCase();
  check("Containment inspection lists the 5 actions with blocked / kept-for-continuity counts", ["application server isolation", "vendor account disabling", "targeted emergency containment"].every((n) => ct.includes(n)) && ct.includes("kept"));
  noErrors("mitigation");

  // ---------- demo reset
  const before = (await api("GET", "/api/sboms")).json.length;
  await page.evaluate(() => [...document.querySelectorAll("button")].find((b) => b.textContent.includes("Reset demo state")).click()); await sleep(2000);
  const dsr = (await api("GET", "/api/dataset")).json.summary;
  check("Reset: dialog-confirmed reset restores the 107-node baseline", before === 1 && dsr.node_count === 107 && dsr.edge_count === 492 && (await api("GET", "/api/sboms")).json.length === 0 && (await api("GET", "/api/simulations")).json.length === 0);
  // the sidebar footer is only visible while the collapsed rail is hovered, so read its DOM text
  check("Reset: UI announces clean baseline", await page.evaluate(() => document.querySelector(".sidefoot")?.textContent.includes("clean baseline")));
  await page.close();

  // ---------- backend unavailable
  await newPage();
  await page.setRequestInterception(true);
  page.on("request", (r) => (/^\/(api\/|health)/.test(new URL(r.url()).pathname) ? r.abort() : r.continue()));
  await page.goto(BASE + "/#overview", { waitUntil: "networkidle0" });
  const down = await text("body");
  check("Backend unavailable: clear error state with start command (not blank)", down.includes("backend could not be reached") && down.includes("uvicorn") && down.includes("Cannot reach"), "");
  await page.close();

  // ---------- responsive layout / readability
  for (const [w, h] of [[1920, 1080], [1366, 768], [1024, 768], [800, 600]]) {
    await newPage({ width: w, height: h });
    await page.goto(BASE + "/#explorer", { waitUntil: "networkidle0" }); await sleep(1500);
    const m = await page.evaluate(() => ({ cy: (() => { const c = document.querySelector(".cy"); const r = c.getBoundingClientRect(); return { w: r.width, h: r.height }; })(), overflowX: document.documentElement.scrollWidth > window.innerWidth + 2 || document.querySelector(".main").scrollWidth > document.querySelector(".main").clientWidth + 2 }));
    check(`Responsive ${w}x${h}: graph >= 480px wide, no horizontal page overflow`, m.cy.w >= 480 && !m.overflowX, `graph ${Math.round(m.cy.w)}x${Math.round(m.cy.h)}`);
    if (SHOTS) { fs.mkdirSync(SHOTS, { recursive: true }); await page.screenshot({ path: path.join(SHOTS, `explorer-${w}x${h}.png`) }); }
    noErrors(`explorer ${w}x${h}`);
    await page.close();
  }
} catch (e) {
  check("smoke script ran to completion", false, e.stack?.split("\n").slice(0, 3).join(" | "));
} finally {
  await api("DELETE", "/api/sboms?confirm=true").catch(() => {}); await api("DELETE", "/api/simulations?confirm=true").catch(() => {});
  await browser.close();
}
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
if (failed.length) { console.log("FAILED:\n" + failed.map((f) => " - " + f.name + (f.detail ? ` (${f.detail})` : "")).join("\n")); process.exit(1); }
