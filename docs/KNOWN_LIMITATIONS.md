# Known Limitations (Milestone 5)

- **Synthetic data only.** 107-node network and all probabilities/effectiveness/cost values are hypothetical assumptions; results are
  model outputs, not measured risk. No RVCE data is included.
- **Coarse time model.** 1 attack hop = 1 step; detection is a deterministic trigger (+ optional assumed probability); no ML.
- **Sampling error only.** Confidence intervals reflect Monte Carlo variance, not parameter uncertainty.
- **Results in memory.** Stored simulation runs live in the backend process and vanish on restart (SBOM imports persist as JSON
  under `IMPACTGRAPH_DATA_DIR`, default `backend/data_store`).
- **Sample SBOMs are hand-authored** in Syft/CycloneDX layout (Syft was not available); one dependency is intentionally unresolved.
  Vulnerability scanning (OSV) is not integrated.
- **Frontend bundle ≈ 1 MB** (no code-splitting); Vite warns about chunk size. Not a functional problem.
- **Backend-unavailable state** was verified by request interception in the browser smoke test, not by killing a live backend.
- **Smoke test needs a local Edge/Chrome** (puppeteer-core, no browser download); it is not part of the backend pytest suite.
- **Single user, no auth.** CORS is limited to loopback origins (plus `IMPACTGRAPH_CORS_ORIGINS`). Not hardened for deployment;
  Docker Compose is not yet provided.
- **Graph layout** is a zone-grouped preset layout, tuned for ≥1366×768; very small windows collapse panels instead of reflowing the graph.
- Stale `:8000`/`:5173` dev processes from earlier sessions can serve old code; stop them before the demo.

## ML detection (Milestone 6)
- Models are trained and evaluated on **synthetic** telemetry from one generator; reported metrics reflect the generator's assumptions, not real networks. UNSW-NB15 is used only in the separate public mode (docs/PUBLIC_DATASET_UNSW_NB15.md: flow features, not campus telemetry, modest RF macro-F1 0.511); CICIDS2017 was not used.
- Train and test share the same 107 node ids and the same generator; no unseen-node generalisation is measured. The Random Forest sees the node class, so it partly learns "which category fits which component".
- Isolation Forest flags ~5% of normal telemetry (by design of contamination = 0.05) and benign spikes; every alert needs human review. Weak (stealthy) attacks are missed (recall ~0.75-0.86).
- Alerts are stored in memory (lost on backend restart); trained models persist in `backend/model_store/`.
- Telemetry is one window per component (no time-series modelling); imported SBOM package nodes receive the "package" profile.
- joblib model files are pickle-based: only load files this application produced.

## Release-freeze notes (Milestone 7)
- **Stale dev servers:** an old backend may still listen on :8000 (this machine had one that returned 404 for `/api/ml/*`). Before the demo run
  `curl http://127.0.0.1:8000/api/ml/models/status`; a 404 means stale code, so stop that process (or use another port, e.g. `--port 8010` with `IMPACTGRAPH_API=http://127.0.0.1:8010`).
- The demo walkthrough script and smoke suite were verified on a freshly started backend/frontend on ports 8010/5180 with empty data and model directories.
- Real RVCE data would be required for: calibrated probabilities, real telemetry, unseen-node ML evaluation (see PROJECT_SPEC and ML_DETECTION).
