import os
import tempfile

# isolate the local SBOM store from the developer's data before anything imports the API
os.environ["IMPACTGRAPH_DATA_DIR"] = tempfile.mkdtemp(prefix="impactgraph-test-")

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
