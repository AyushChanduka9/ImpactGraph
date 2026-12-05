"""Dataset adapter contract.

An adapter converts *some* source (JSON fixtures, CMDB export, scanner output, ...)
into a :class:`NormalizedDataset`.  Graph construction, validation, continuity
checks and simulation depend only on the normalized schema.
"""
from __future__ import annotations

import json
from abc import ABC, abstractmethod
from pathlib import Path

from pydantic import ValidationError

from impactgraph.models import (
    AttackScenario, ContinuityRule, DatasetMetadata, NormalizedDataset, Node, Relationship,
    SecurityControl, Zone,
)


class DatasetLoadError(Exception):
    """Raised when source data cannot be normalized (malformed / schema violation)."""


class DatasetAdapter(ABC):
    #: unique adapter name used in the registry and dataset metadata
    name: str = "base"

    @abstractmethod
    def load(self) -> NormalizedDataset:
        """Load and normalize the dataset. Must not perform simulation logic."""


class JsonFixtureAdapter(DatasetAdapter):
    """Reads the standard fixture layout from a directory:

    metadata.json, zones.json, nodes.json, relationships.json, controls.json,
    continuity_rules.json, scenarios.json (optional)
    """

    def __init__(self, directory: str | Path):
        self.directory = Path(directory)

    def _read(self, filename: str, required: bool = True):
        path = self.directory / filename
        if not path.exists():
            if required:
                raise DatasetLoadError(f"Missing fixture file: {path}")
            return []
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise DatasetLoadError(f"Invalid JSON in {path}: {exc}") from exc

    def load(self) -> NormalizedDataset:
        try:
            meta = DatasetMetadata(**{**self._read("metadata.json"), "source_adapter": self.name})
            return NormalizedDataset(
                metadata=meta,
                zones=[Zone(**z) for z in self._read("zones.json")],
                nodes=[Node(**n) for n in self._read("nodes.json")],
                relationships=[Relationship(**r) for r in self._read("relationships.json")],
                controls=[SecurityControl(**c) for c in self._read("controls.json", required=False)],
                continuity_rules=[ContinuityRule(**c) for c in self._read("continuity_rules.json", required=False)],
                scenarios=[AttackScenario(**c) for c in self._read("scenarios.json", required=False)],
            )
        except ValidationError as exc:
            raise DatasetLoadError(f"Schema violation in {self.directory}: {exc}") from exc
