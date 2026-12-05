import pytest

from impactgraph.adapters import load_dataset
from impactgraph.graph import build_graph


@pytest.fixture(scope="session")
def dataset():
    return load_dataset("synthetic_campus")


@pytest.fixture(scope="session")
def bundle(dataset):
    return build_graph(dataset)


@pytest.fixture(scope="session")
def graph(bundle):
    return bundle.graph
