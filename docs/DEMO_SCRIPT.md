# ImpactGraph — Live Demo Script (5–7 minutes)

> All data is SYNTHETIC. All probabilities and control effectiveness values are HYPOTHETICAL modelling assumptions,
> not measurements, and not RVCE infrastructure. Say this in the first 20 seconds.

## 0. Startup (before the audience arrives)

Terminal 1 (backend, http://127.0.0.1:8000):

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m uvicorn impactgraph.api.main:app --port 8000
```

Terminal 2 (frontend, http://localhost:5173):

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. The sidebar tag must read **clean baseline** (107 nodes / 492 relationships).
If it reads "+N imported (SBOM)": click **Reset demo state…** (confirm) — see "Reset" below.

## Reset to the clean baseline (any time)

- UI: sidebar **Reset demo state…** → confirm. Removes imported SBOM data and stored runs; shows what was removed.
- CLI: `python -m impactgraph.cli sbom-reset` lists what would be removed; add `--yes` to remove.
- API: `DELETE /api/sboms?confirm=true`, `DELETE /api/simulations?confirm=true` (refused with 400 without `confirm`).

Nothing is deleted silently. Restore check: graph returns to 107 nodes / 492 relationships.

## Sequence

| Time | Page | Action | What to say |
|---|---|---|---|
| 0:00 | Overview | Show dataset card, zones, node counts | Synthetic 107-node engineering college; modular adapter so approved RVCE data can replace it. |
| 0:45 | Network Explorer | Zone filter, search "database", click a critical node, relationship details | Typed nodes/edges, zones, criticality 1–5. Hover a zone to show segmentation. |
| 1:30 | Attack Simulator | Scenario **Compromised student device**, 2,000 trials, seed 42, baseline controls → Run | Monte Carlo (independent-cascade, live-edge, seeded). Hypothetical probabilities. |
| 2:15 | Attack Simulator | Show per-node probabilities + 95% CI, blast radius, top attack paths | Expect: ~12.19 expected compromised, P(critical asset) ≈ 40.0%, impact ≈ 83.0, blast radius median 7 / p95 42 / max 58, top node Student BYOD ≈ 87.9%. |
| 2:45 | Network Explorer | Pick the run in **Overlay:** select | Heat + edge widths come from the backend run, not the front end. |
| 3:15 | Attack Simulator | Enable preventive controls (MFA, segmentation, …), re-run with same seed | Expected compromised falls 12.19 → 4.84 (paired seed = common random numbers). |
| 3:45 | Supply Chain | **Import sample SBOM** (Node.js student portal) | 52 components (3 direct, 49 transitive); graph grows 107→157 nodes, 492→627 edges; 1 unresolved dependency reported honestly. |
| 4:30 | Supply Chain | Scenario **dependency compromise**, entry `pkg-npm-qs-6-7-0`, p0 = 1 | A vulnerable package is NOT automatically compromised; here we *assume* it is the entry point. Expect express ≈ 37.1%, student portal ≈ 7.85%, E[compromised] ≈ 3.0, P(critical) ≈ 8.6%. |
| 5:15 | Mitigation & Risk | Reactive containment: detection 2, response 1, isolation 1 | Containment effective at step 4; already-compromised nodes stay compromised; compares with the no-containment counterfactual. |
| 5:45 | Mitigation & Risk | Compare 5 strategies | Impact none 127.3, baseline 83.0, preventive 15.9, reactive 51.4, combined 15.5 (risk reduction 0/35/87/60/88%). Ranking formula is shown. |
| 6:30 | Mitigation & Risk | Try an inadmissible cut (e.g. >50% of network connections) | Guard refuses with an explanation: the whole campus network is never disabled; 10 hard rules / 41 legitimate paths are preserved. |
| 7:00 | Reset | **Reset demo state…** | Back to 107 nodes. Demo is repeatable. |

Numbers above are real outputs of seed 42 / 2,000 trials on this build; the app recomputes them exactly (deterministic). If
your numbers differ, the dataset or seed differs — trust the screen, not this table.

## Repeatable demos

1. **Student-device compromise:** Simulator → sc-student-device, 2000 trials, seed 42, baseline.
2. **Third-party dependency compromise:** import sample SBOM → sc-dependency-compromise, entry `pkg-npm-qs-6-7-0`.
3. **Reactive containment:** Mitigation page → delays 2/1/1; observe detection step 2, containment step 4.
4. **Before/after mitigation:** Simulator preventive toggle, or Mitigation five-strategy comparison.

## Explaining the assumptions

- Propagation: each relationship carries a hypothetical transition probability (type, vulnerability, permission, controls
  scale it); one attack hop = one step. See `docs/SIMULATION_MODEL.md`.
- Controls: effectiveness values are assumptions (MFA, segmentation, patching, …), combined as residual risk 1 − Π(1 − eᵢ).
- A vulnerable package raises a transition probability only if a dependency edge exists and the entry/propagation conditions hold.
- Confidence intervals quantify Monte Carlo sampling error only, not model uncertainty.
- Risk reduction = (impact_none − impact_strategy) / impact_none, computed by the backend.

## Automated rehearsal

`cd frontend; npm run smoke -- http://localhost:5173` drives the real UI in Edge/Chrome (74 checks, resets before/after).
