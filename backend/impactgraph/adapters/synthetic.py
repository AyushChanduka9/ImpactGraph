from __future__ import annotations

from pathlib import Path

from .base import JsonFixtureAdapter

DEFAULT_SYNTHETIC_DIR = Path(__file__).resolve().parent.parent / "data" / "synthetic_campus"


class SyntheticCampusAdapter(JsonFixtureAdapter):
    """Loads the HYPOTHETICAL engineering-college dataset shipped with ImpactGraph.

    It is not a description of RVCE (or any real) infrastructure.
    """

    name = "synthetic_campus"

    def __init__(self, directory: str | Path = DEFAULT_SYNTHETIC_DIR):
        super().__init__(directory)
