"""``python -m impactgraph.cli`` - print dataset summary, validation and continuity status."""
import json
import sys

from impactgraph.adapters import load_dataset
from impactgraph.continuity import check_continuity
from impactgraph.graph import build_graph, summarize


def main(adapter: str = "synthetic_campus") -> int:
    ds = load_dataset(adapter)
    b = build_graph(ds)
    print(ds.metadata.disclaimer)
    print(json.dumps(summarize(b.graph), indent=2))
    print(f"validation: {len(b.report.errors)} errors, {len(b.report.warnings)} warnings")
    results = check_continuity(b.graph, ds.continuity_rules)
    for r in results:
        print(f"[{'OK ' if r.satisfied else 'FAIL'}] {r.rule_id}: {r.name}")
    return 0 if all(r.satisfied for r in results) else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))
