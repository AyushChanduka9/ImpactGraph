from .base import DatasetAdapter, DatasetLoadError, JsonFixtureAdapter
from .rvce import RVCEDatasetAdapter
from .synthetic import DEFAULT_SYNTHETIC_DIR, SyntheticCampusAdapter

ADAPTERS: dict[str, type[DatasetAdapter]] = {
    SyntheticCampusAdapter.name: SyntheticCampusAdapter,
    RVCEDatasetAdapter.name: RVCEDatasetAdapter,
}


def load_dataset(adapter: str = "synthetic_campus", **kwargs):
    """Load a normalized dataset through a registered adapter."""
    if adapter not in ADAPTERS:
        raise KeyError(f"Unknown adapter '{adapter}'. Available: {sorted(ADAPTERS)}")
    return ADAPTERS[adapter](**kwargs).load()


__all__ = ["DatasetAdapter", "DatasetLoadError", "JsonFixtureAdapter", "RVCEDatasetAdapter",
           "SyntheticCampusAdapter", "DEFAULT_SYNTHETIC_DIR", "ADAPTERS", "load_dataset"]
