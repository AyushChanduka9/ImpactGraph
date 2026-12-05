# Implementation Status (updated 2026-12-05)

## Completed - Milestone 1: Foundation
- Project structure, git repo, requirements, pytest config
- Pydantic normalized schema (10 node types, 11 relationship types, zones, controls, vulnerabilities, continuity rules)
- Dataset adapter contract + `synthetic_campus` adapter; `rvce` adapter placeholder (contract documented, not implemented)
- Synthetic campus fixtures: 107 nodes, 492 directed relationships, 14 zones, 26 controls (6 baseline, 20 candidate), 10 continuity rules
- NetworkX MultiDiGraph builder with zone/cross-zone/control annotations and dataset fingerprint
- Validation (duplicates, missing refs, invalid types/relationships, dependency definitions, cycles, control/rule targets)
- Continuity checker with hypothetical-removal support
- Read-only FastAPI endpoints + CLI summary
- 39 automated tests passing

## Not started (next milestones)
1. Attack scenario definitions (4 required) with entry points + MITRE ATT&CK mapping
2. Monte Carlo propagation engine (reproducible seeds, per-node probabilities, paths, blast radius, sensitivity, benchmark)
3. CycloneDX SBOM import + 1-2 sample SBOMs; optional vulnerability inputs
4. Mitigation engine (preventive/reactive; no-mitigation vs preventive vs reactive vs combined; continuity-preserving)
5. React + Vite + Cytoscape.js frontend
6. Docker Compose, SQLite persistence (optional)

## Limitations / open items
- Edge probabilities and control effectiveness are unvalidated assumptions.
- Topology hairpin paths (see PROJECT_SPEC limitations) rely on ACL controls to be suppressed in simulation.
- RVCE adapter awaits approved, sanitized data.
- No simulation results exist yet; none are claimed.
