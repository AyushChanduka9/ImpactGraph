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
