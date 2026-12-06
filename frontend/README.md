# ImpactGraph frontend (Milestone 4)

React 18 + Vite + TypeScript, Cytoscape.js (network graphs), Recharts (charts), plain CSS (warm light theme, OKLCH tokens, see "Design system" below). No state library, no router
(hash-based page switch). **Every number shown comes from the FastAPI backend; the frontend computes nothing about risk.**

```powershell
cd frontend
npm install
npm run dev        # http://localhost:5173  (needs the backend on http://127.0.0.1:8000)
npm run build      # type-check + production build into dist/
npm run preview    # serve dist/ on :4173
```

## Structure
```
src/
  api/types.ts        TypeScript mirrors of the backend JSON (graph, scenarios, simulation, SBOM, mitigation)
  api/client.ts       typed fetch client + ApiError (status, FastAPI detail rendered as text)
  data.tsx            CoreProvider: loads graph/dataset/scenarios/controls once; reload() after SBOM changes
  components/         GraphView (Cytoscape wrapper), graphStyle, Inspector, Legend, DepGraph, ui helpers (useAsync/useAction)
  pages/              Overview, Explorer, Simulator, SupplyChain, Mitigation
```

## Design system (visual pass after the release freeze; no behaviour change)
- **Tokens:** `src/styles.css` `:root` (OKLCH neutrals with a warm cast, one teal accent, semantic ok/warn/danger for data meaning only). `src/theme.ts` holds the
  hex equivalents for Cytoscape and Recharts, which cannot read OKLCH/CSS variables. Change a colour in both places.
- **Type:** Inter Variable (optical sizing) and JetBrains Mono Variable, self-hosted via `@fontsource-variable/*` (works offline). Six sizes: 11 / 12 / 13 / 15 / 20 / 28; weights 300-600;
  negative tracking on display sizes only.
- **Controls:** 36px buttons and inputs (32px `.small`), one 6px radius; primary = near-black, secondary = transparent with a hairline border; at most one primary button per screen state.
- **Motion:** 0.24s fade with 4px rise on page entry, 0.15s hover transitions; disabled under `prefers-reduced-motion`.
- Class names and button/tab text are unchanged (the browser smoke suite selects on them): 86/86 checks pass.

## Backend endpoints used
GET `/health`, `/api/dataset`, `/api/graph`, `/api/scenarios`, `/api/controls`, `/api/reactive-actions`, `/api/simulations` (list),
`/api/simulations/{id}`, `/api/sboms`, `/api/sboms/{id}`, `/api/sboms/samples`; POST `/api/simulations/run`, `/api/sboms/upload`,
`/api/sboms/import-sample`, `/api/mitigations/compare`, `/api/mitigations/admissibility`; DELETE `/api/sboms/{id}`.
Added for the UI (read-only / convenience, simulation logic untouched): CORS for the Vite origins, `GET /api/simulations`,
`GET /api/sboms/samples`, `POST /api/sboms/import-sample`.

## Notes / limitations
- Graph layout is a deterministic zone-grouped grid (Cytoscape compound nodes per network zone), not a force layout.
- Filtering removes elements from the Cytoscape instance and restores them (display:none on edges crashed Cytoscape's bezier code).
- Trial replay uses the backend's real recorded sample trials (`record_trials`, 5 requested); it is not a re-simulation.
- Simulation results live in backend memory; the Overview "recent runs" list is empty after a backend restart.
- No frontend unit tests yet; verification was done by driving the running app (see docs/IMPLEMENTATION_STATUS.md).
