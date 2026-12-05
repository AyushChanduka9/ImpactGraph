# ImpactGraph

Graph-based cybersecurity simulation platform for a college network and its third-party dependencies:
model the infrastructure, simulate internal and supply-chain attacks (Monte Carlo), quantify blast radius,
and compare preventive/reactive mitigations. See [CLAUDE.md](CLAUDE.md) and [docs/PROJECT_SPEC.md](docs/PROJECT_SPEC.md).

> **All bundled data is SYNTHETIC and HYPOTHETICAL. It is not RVCE infrastructure.** Probabilities and control
> effectiveness values are modelling assumptions, not measurements.

**Status:** Milestone 1 (foundation) done: data model, adapters, synthetic campus, graph build/validation, continuity rules,
minimal read-only API. Simulation, mitigation engine, SBOM import and frontend are NOT implemented yet
(see [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md)).

## Setup (Windows PowerShell, Python 3.10+)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```powershell
# tests
python -m pytest -q

# print a summary of the synthetic graph + continuity checks
python -m impactgraph.cli

# API (docs at http://127.0.0.1:8000/docs)
python -m uvicorn impactgraph.api.main:app --reload
```

Endpoints: `GET /health`, `/api/dataset`, `/api/graph`, `/api/nodes/{id}`, `/api/continuity`.

## Layout

```
backend/impactgraph/
  models/        Pydantic normalized schema (nodes, relationships, zones, controls, continuity rules)
  adapters/      DatasetAdapter contract; synthetic_campus adapter; RVCE adapter placeholder
  data/synthetic_campus/   JSON fixtures (metadata, zones, nodes, relationships, controls, continuity_rules)
  graph/         NetworkX MultiDiGraph builder, validation, queries
  continuity/    configurable essential-service-flow checker
  api/           FastAPI foundation
backend/tests/   pytest suite
scripts/generate_synthetic_campus.py   authoring helper that regenerates the fixtures
```

Switching datasets: implement a `DatasetAdapter` returning a `NormalizedDataset` (see `adapters/rvce.py` for the
contract); graph construction, validation and continuity checks need no changes.
