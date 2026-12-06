# ImpactGraph frontend (Milestone 4)

React 18 + Vite + TypeScript, Cytoscape.js (network graphs), Recharts (charts), plain CSS (navy "contagion map" theme shared by the landing page and dashboard, OKLCH tokens, see "Design system" below). No state library, no router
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
- **Backdrop:** `src/components/NetworkBackdrop.tsx` draws a seeded, procedurally generated network on a canvas (decorative: not the
  campus dataset and not simulation output). On the landing page it is live: a compromise spreads hop by hop, defended nodes stop it, then
  it resets (~30 fps, paused when the tab is hidden, a still frame under `prefers-reduced-motion`). With `interactive` (landing only) the
  pointer probes it: nearby nodes lean in and brighten, the hovered node shows its links, neighbours and state, and a click starts a new
  spread from that node (defended nodes can't be an entry). Behind the dashboard it is one quiet still frame.
- **Landing + 404:** `src/pages/Landing.tsx`, `src/landing.css`: top nav, left-aligned hero, two actions, live figures from `/api/dataset`
  and `/api/scenarios` (hidden if the backend is down), and a synthetic-data note under the figures. The pixel mark (`Mark`) is shared with the sidebar.
- **Dashboard look:** navy canvas; text directly on it (titles, intros, tabs, sidebar) is white; content sits on solid white cards with navy
  text and the network graph has a solid light canvas. Tokens in `src/styles.css`: a light CARD set (`:root, .card, .legend`) and a CANVAS set
  (`.main, .side`) that swaps only the neutrals. `src/theme.ts` holds the light-surface hex values for Cytoscape and Recharts. Change a colour in both places.
- **Type:** Inter Variable for UI, headings and copy; Geist Mono Variable for small labels, nav, tabs, buttons and figures. All self-hosted via
  `@fontsource-variable/*` (works offline). Sizes 11 / 12 / 13 / 15 / 24 / 28.
- **Shape:** 6px controls / 8px cards, 1px hairlines, 36px controls (32px `.small`); primary = deep navy on cards, white on the canvas.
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
