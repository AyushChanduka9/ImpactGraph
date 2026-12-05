"""Request/response schemas for the SBOM and mitigation endpoints."""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field

from impactgraph.models import EntryPoint
from impactgraph.sbom.models import ImportSummary
from impactgraph.simulation import MAX_TRIALS, ReactiveConfig


class SBOMUploadRequest(BaseModel):
    bom: dict[str, Any] = Field(description="CycloneDX JSON document (specVersion 1.4-1.6)")
    application_id: Optional[str] = Field(None, description="existing college node that consumes this SBOM's dependencies")
    filename: Optional[str] = None


class SBOMUploadResponse(BaseModel):
    sbom_id: str
    already_imported: bool
    summary: ImportSummary
    graph: dict[str, int]


class SBOMListItem(BaseModel):
    sbom_id: str
    filename: Optional[str]
    application_id: Optional[str]
    imported_at: str
    spec_version: str
    summary: ImportSummary


class MitigationCompareRequest(BaseModel):
    scenario_id: str
    trials: int = Field(2000, ge=1, le=MAX_TRIALS)
    seed: int = Field(42, ge=0)
    reactive: Optional[ReactiveConfig] = None
    preventive_controls: Optional[list[str]] = Field(None, description="candidate preventive ids; default = all relevant")
    entry_override: Optional[list[EntryPoint]] = None
    rank_controls: bool = Field(False, description="also rank each single control's marginal value (slower)")
    include_results: bool = False


class AdmissibilityRequest(BaseModel):
    relationships: list[str] = Field(default_factory=list, description="relationship ids proposed to be cut")
    nodes: list[str] = Field(default_factory=list, description="node ids proposed to be isolated/removed")
