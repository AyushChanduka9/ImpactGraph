"""Future adapter for approved, sanitized RVCE infrastructure data (NOT IMPLEMENTED).

Contract for whoever implements it
----------------------------------
* Subclass :class:`DatasetAdapter` (or :class:`JsonFixtureAdapter` if the sanitized
  export is converted to the standard fixture layout) and return a
  :class:`NormalizedDataset` with ``metadata.synthetic = False``.
* Use stable, anonymized node IDs (lowercase kebab-case); never embed IP addresses,
  hostnames, credentials or personal data unless explicitly approved.
* Every relationship must reference existing node IDs and a valid RelationshipType.
* Probabilities / control effectiveness remain explicit assumptions until calibrated.
* Run ``impactgraph.graph.validate_dataset`` on the result; it must have zero errors.
"""
from __future__ import annotations

from pathlib import Path

from impactgraph.models import NormalizedDataset

from .base import DatasetAdapter


class RVCEDatasetAdapter(DatasetAdapter):
    name = "rvce"

    #: sanitized inputs expected from the college (to be agreed)
    EXPECTED_INPUTS = (
        "asset inventory (anonymized IDs, type, zone, criticality)",
        "network topology / VLAN-zone mapping and firewall policy summary",
        "application-to-database and identity dependencies",
        "vendor / third-party service list",
        "CycloneDX SBOMs for key applications (optional)",
    )

    def __init__(self, source: str | Path):
        self.source = Path(source)

    def load(self) -> NormalizedDataset:
        raise NotImplementedError(
            "RVCE adapter is a placeholder. Awaiting approved, sanitized RVCE data; "
            "see the contract in this module's docstring."
        )
