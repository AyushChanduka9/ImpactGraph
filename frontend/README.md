# ImpactGraph frontend (Milestone 4)

React 18 + Vite + TypeScript, Cytoscape.js (network graphs), Recharts (charts), plain CSS (dark theme matched to the landing page, OKLCH tokens, see "Design system" below). No state library, no router
(hash routing: `#home` landing, `#<page>` dashboard, anything else a 404 screen). **Every number shown comes from the FastAPI backend; the frontend computes nothing about risk.**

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

## Design system (visual layer only; no behaviour change)
- **Landing + 404:** `src/pages/Landing.tsx`, `src/landing.css`. Full-viewport background video served from `public/landing-bg.mp4` (no overlay),
  white Geist Mono type, gradient hero text. The pixel graph mark (`Mark`) is shared with the dashboard sidebar.
- **Dashboard tokens:** `src/styles.css` `:root`, matched to the landing page: near-black blue-grey neutrals, white for active state and primary
  buttons, one sky-blue accent for links, focus and pills, semantic ok/warn/danger for data meaning only. `src/theme.ts` holds the hex equivalents
  for Cytoscape and Recharts, which cannot read OKLCH/CSS variables. Change a colour in both places.
- **Type:** Geist Mono Variable for headings, labels, nav, tabs, buttons and figures; Inter Variable for running text. All self-hosted via
  `@fontsource-variable/*` (works offline). Sizes 11 / 12 / 13 / 15 / 22 / 28; page titles use the landing's white-to-faded gradient.
- **Shape:** square 2-3px corners, 1px hairlines, 36px controls (32px `.small`); primary = white fill with dark text.
- **Sidebar:** 60px icon rail that expands over the page on hover or keyboard focus.
- **Motion:** 0.24s fade with 4px rise on page entry, 0.15s hover transitions; disabled under `prefers-reduced-motion`.
- Class names and button/tab text are unchanged (the browser smoke suite selects on them): 104/104 checks pass.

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
