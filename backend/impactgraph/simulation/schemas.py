"""Request / result schemas for simulations (JSON-ready; Cytoscape-friendly overlay included)."""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from impactgraph.models import EntryPoint

from .reactive import ReactiveConfig

MAX_TRIALS = 10_000
DEFAULT_TRIALS = 2_000
#: HYPOTHETICAL asset-importance weights by criticality (1-5); roughly doubling per level.
DEFAULT_IMPACT_WEIGHTS = {1: 1.0, 2: 2.0, 3: 4.0, 4: 8.0, 5: 16.0}


class SimulationConfig(BaseModel):
    scenario_id: str
    trials: int = Field(DEFAULT_TRIALS, ge=1, le=MAX_TRIALS)
    seed: int = Field(42, ge=0)
    control_set: Literal["none", "baseline"] = "baseline"
    extra_controls: list[str] = Field(default_factory=list, description="candidate control ids added on top of control_set")
    blocked_relationships: list[str] = Field(default_factory=list, description="relationship ids hypothetically cut (p=0)")
    critical_threshold: int = Field(5, ge=1, le=5, description="criticality >= this counts as a critical asset")
    top_paths: int = Field(15, ge=1, le=200)
    record_trials: int = Field(3, ge=0, le=20, description="number of real sample trials returned as event logs")
    impact_weights: Optional[dict[int, float]] = None
    include_all_transitions: bool = False
    reactive: Optional[ReactiveConfig] = Field(None, description="enable time-based reactive containment")
    entry_override: Optional[list[EntryPoint]] = Field(None, description="replace the scenario's entry points (e.g. an imported package)")
    enforce_continuity: bool = Field(False, description="reject blocked_relationships that violate hard continuity rules")


class NodeResult(BaseModel):
    id: str
    name: str
    type: str
    zone: str
    criticality: int
    is_entry: bool
    compromise_probability: float
    ci95_low: float
    ci95_high: float
    impact_weight: float
    risk_contribution: float = Field(description="compromise_probability x impact_weight (kept separate from probability)")
    expected_devices_affected: Optional[float] = None
    mean_hop_depth: Optional[float] = None
    dominant_parent: Optional[dict[str, Any]] = None


class PathResult(BaseModel):
    rank: int
    target: str
    frequency: int
    probability: float = Field(description="frequency / trials")
    share_of_target_compromises: float
    hops: int
    nodes: list[str]
    steps: list[dict[str, Any]]


class SimulationResult(BaseModel):
    simulation_id: str
    scenario: dict[str, Any]
    config: SimulationConfig
    dataset: dict[str, Any]
    controls: dict[str, Any]
    summary: dict[str, Any]
    blast_radius: dict[str, Any]
    critical_assets: dict[str, Any]
    zones: list[dict[str, Any]]
    nodes: list[NodeResult]
    top_paths: list[PathResult]
    best_path_per_target: list[PathResult]
    visualization: dict[str, Any]
    availability: dict[str, Any] = Field(default_factory=dict)
    reactive: Optional[dict[str, Any]] = None
    timing: dict[str, float]
    model_notice: str = ("All probabilities are HYPOTHETICAL model assumptions; results are simulated "
                         "estimates under those assumptions, not measured real-world likelihoods.")
