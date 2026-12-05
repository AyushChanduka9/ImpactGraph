# Final Test Report (Milestone 5, 2026-12-05)

| Area | Result |
|---|---|
| Backend pytest suite | **172 passed** (1 warning) |
| Frontend `tsc` + `npm run build` | **succeeds** (bundle ~1 MB, chunk-size warning only) |
| Browser smoke + accuracy suite (`npm run smoke`) | **74/74 checks passed** against a fresh backend with a clean data dir |
| Clean-clone install/test/build/preview/proxy | passed (169 tests at clone time; 3 reset/CORS tests added since) |

## Part A - clean start
pip install, backend startup, npm install, production build, Vite proxy to backend, CORS (loopback any port allowed, non-loopback
rejected, tested), API error handling (400/422/404 surface in the UI without blank screens).

## Part B - end-to-end workflows (all automated in the smoke suite)
1. Student device, 2000 trials, seed 42: expected compromised 12.19, P(critical) 40.0%, impact 83.0, blast radius median 7 / p95 42 / max 58; preventive controls -> 4.84. PASS
2. Supply chain: sample SBOM import (52 components, 50 new nodes, 2 matched, 135 new edges; graph 107->157 nodes, 492->627 edges);
   dependency compromise from `pkg-npm-qs-6-7-0`: express 37.1%, student portal 7.85%. PASS
3. Reactive containment (2/1/1): detection step 2, containment effective step 4; already-compromised nodes remain compromised. PASS
4. Five strategies: impact 127.3 / 83.0 / 15.9 / 51.4 / 15.5, risk reduction 0/35/87/60/88%; inadmissible cut refused with explanation. PASS
5. Network exploration: zone/type filters, search, node/relationship selection, propagation overlay from a stored run. PASS

## Part C - frontend smoke
5 pages load, no uncaught console errors, no blank screens, invalid SBOM upload and invalid scenario input produce visible errors,
backend-unavailable banner (via request interception), filtered/hidden-node graph, responsive layouts.

## Part E - accuracy
Dashboard values (per-node probabilities, CIs, expected compromised, critical probability, impact, blast radius, risk reduction,
detection/containment steps) are asserted equal to the backend JSON in the smoke suite.

## Remaining issues
None critical known. See KNOWN_LIMITATIONS.md. Numbers are hypothetical-model outputs, not measurements.

---
# Release-freeze verification (Milestone 7, checkpoint 9d1eb65, tree clean)
| Check | Result |
|---|---|
| Backend pytest | **201 passed** (172 pre-ML + 29 ML), 1 third-party deprecation warning |
| `tsc --noEmit` | no errors |
| `npm run build` | succeeds (641 modules; bundle ~1 MB chunk-size warning only) |
| Browser smoke on a freshly started backend (:8010, empty data/model dirs) + Vite dev (:5180) | **86/86 passed** (all six pages load; ML models trained and persisted on first use) |
| `scripts/demo_walkthrough.py` (15 steps), run twice | identical results (reproducible) |
| Difference from previously reported numbers | none (201 / 86 as expected) |

Stale-server finding: a leftover backend on :8000 returns 404 for `/api/ml/*` (old code). It was not touched; validation used other ports. See KNOWN_LIMITATIONS.md.
ML metrics are held-out *synthetic* evaluation only (docs/ML_DETECTION.md); UNSW-NB15 / CICIDS2017 were not used.
