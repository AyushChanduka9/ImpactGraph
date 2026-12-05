# Implementation Status (updated 2026-12-05, after Milestone 2)

## Completed - Milestone 1: Foundation
- Project structure, git repo, requirements, pytest config
- Pydantic normalized schema (10 node types, 11 relationship types, zones, controls, vulnerabilities, continuity rules)
- Dataset adapter contract + `synthetic_campus` adapter; `rvce` adapter placeholder (contract documented, not implemented)
- Synthetic campus fixtures: 107 nodes, 492 directed relationships, 14 zones, 26 controls (6 baseline, 20 candidate), 10 continuity rules
- NetworkX MultiDiGraph builder with zone/cross-zone/control annotations and dataset fingerprint
- Validation (duplicates, missing refs, invalid types/relationships, dependency definitions, cycles, control/rule targets)
- Continuity checker with hypothetical-removal support
- Read-only FastAPI endpoints + CLI summary
- 39 foundation tests

## Completed - Milestone 2: Scenarios + Monte Carlo engine (see docs/SIMULATION_MODEL.md)
- Scenario schema + 4 scenarios in `scenarios.json` (student device, faculty credential, dependency, vendor/API)
- Attack-transition layer with explicit direction semantics (e.g. package -> consumer reversal), permission/precondition/network-path checks
- Transparent probability model (preconditions, vulnerability noisy-OR uplift, residual-risk control combination)
- Custom NumPy Monte Carlo (live-edge/independent cascade), seeds, common random numbers, 2,000 default / 10,000 max trials
- Metrics: per-node P (+CI), blast radius, critical-asset reach, ranked paths, impact/risk (kept separate), zones, visualization overlay
- Before/after comparison (`compare`), what-if relationship cuts
- API: /api/scenarios, /api/controls, POST /api/simulations/run, GET /api/simulations/{id}, POST /api/simulations/compare
- CLI: summary, scenarios, simulate, compare, benchmark
- 88 tests passing (39 foundation + 49 new); benchmark 2,000 trials in 0.07-0.15 s, 10,000 in 0.4-0.7 s on the dev machine

## Not started (next milestones)
1. Sensitivity analysis over assumed probabilities; calibration notes
3. CycloneDX SBOM import + 1-2 sample SBOMs; optional vulnerability inputs
4. Mitigation engine (preventive/reactive; no-mitigation vs preventive vs reactive vs combined; continuity-preserving)
5. React + Vite + Cytoscape.js frontend
6. Docker Compose, SQLite persistence (optional)

## Limitations / open items
- Reactive controls / time-based containment not modelled yet (listed as ignored in results); see SIMULATION_MODEL.md section 8
- Results held in memory only (no SQLite persistence yet)
- Edge probabilities and control effectiveness are unvalidated assumptions.
- Topology hairpin paths (see PROJECT_SPEC limitations) rely on ACL controls to be suppressed in simulation.
- RVCE adapter awaits approved, sanitized data.
- All simulation outputs derive from hypothetical assumptions; none are measured real-world probabilities.
