"""Reproducible SYNTHETIC telemetry generator tied to campus graph node ids.

Everything here is a hypothetical modelling assumption: baselines per node class, attack signatures and their intensities are
invented for demonstration; they are NOT measurements and NOT derived from UNSW-NB15, CICIDS2017 or any real network.
Attack samples draw an intensity in [0.15, 1]; low-intensity ('stealthy') samples overlap with normal behaviour on purpose, and
~4% of normal samples carry benign spikes (backup jobs, login rushes) so that detection is not artificially perfect.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import numpy as np

from .features import ATTACK_CLASSES, FEATURES, NORMAL, Features, TelemetryRecord, node_class

EPOCH = datetime(2026, 12, 1, tzinfo=timezone.utc)  # fixed synthetic clock: generation is reproducible
WINDOW = timedelta(minutes=5)

# median values per node class (HYPOTHETICAL): cpu, mem, pps, sent, recv, conns, failed, unusual_mb, dns, flow_s
_P = {
    "student_endpoint": (25, 45, 300, 2e6, 8e6, 40, 0.3, 0.2, 30, 45),
    "faculty_endpoint": (22, 48, 250, 1.5e6, 6e6, 30, 0.2, 0.15, 25, 50),
    "other_endpoint": (20, 42, 200, 1e6, 4e6, 25, 0.2, 0.1, 20, 55),
    "identity_service": (30, 55, 1500, 2e7, 2e7, 150, 3.0, 0.05, 10, 8),
    "application": (40, 55, 2000, 5e7, 3e7, 200, 1.0, 0.1, 10, 20),
    "database": (35, 70, 1500, 8e7, 2e7, 80, 0.5, 0.05, 2, 120),
    "network_device": (20, 35, 20000, 5e8, 5e8, 1500, 0.2, 0.1, 5, 10),
    "vendor_side": (15, 30, 150, 1e6, 1e6, 5, 0.3, 0.1, 5, 300),
    "package": (10, 20, 100, 5e5, 5e5, 8, 0.02, 0.02, 3, 15),
    "infrastructure": (30, 50, 1000, 2e7, 2e7, 100, 1.0, 0.1, 8, 60),
}
_SIGMA = np.array([0.25, 0.12, 0.35, 0.5, 0.5, 0.35, 0.8, 0.9, 0.35, 0.35])
_IDX = {f: i for i, f in enumerate(FEATURES)}

# multiplicative attack signatures (low, high) per feature, applied as exp(intensity * log(m)); cpu/mem additive (percent points)
_SIG = {
    "suspicious_student_endpoint": {"unusual_outbound_mb": (5, 80), "dns_requests_per_min": (2, 8), "active_connections": (2, 6),
                                    "bytes_sent": (2, 10), "cpu_util_pct": (10, 35)},
    "suspicious_faculty_credentials": {"failed_logins": (8, 120), "active_connections": (1.5, 3), "unusual_outbound_mb": (3, 30),
                                       "bytes_recv": (1.5, 4), "cpu_util_pct": (3, 15)},
    "malicious_dependency": {"unusual_outbound_mb": (10, 150), "dns_requests_per_min": (3, 15), "flow_duration_sec": (2, 8),
                             "packets_per_sec": (1.5, 3), "cpu_util_pct": (10, 30)},
    "suspicious_vendor_access": {"flow_duration_sec": (3, 10), "bytes_recv": (2, 10), "unusual_outbound_mb": (3, 40),
                                 "active_connections": (2, 5), "failed_logins": (1, 6)},
}
#: node classes where each category is 'natural'; 25% of generated attacks are placed elsewhere on purpose
COMPATIBLE_CLASSES = {
    "suspicious_student_endpoint": {"student_endpoint"},
    "suspicious_faculty_credentials": {"faculty_endpoint", "identity_service"},
    "malicious_dependency": {"package", "application"},
    "suspicious_vendor_access": {"vendor_side"},
}


def _sample(rng, ncls: str, node_scale: float, label: str, intensity: float | None) -> dict:
    med = np.array(_P[ncls], dtype=float) * node_scale
    v = med * np.exp(rng.normal(0, _SIGMA))
    v[0] = np.clip(rng.normal(_P[ncls][0], 6), 1, 98)
    v[1] = np.clip(rng.normal(_P[ncls][1], 6), 1, 98)
    v[6] = rng.poisson(max(_P[ncls][6], 0.01))
    if label == NORMAL:
        if rng.random() < 0.04:  # benign spike: nightly backup / login rush
            kind = rng.integers(3)
            if kind == 0:
                v[_IDX["bytes_sent"]] *= rng.uniform(3, 8)
            elif kind == 1:
                v[_IDX["failed_logins"]] += rng.poisson(6)
            else:
                v[_IDX["cpu_util_pct"]] = min(95, v[_IDX["cpu_util_pct"]] + rng.uniform(15, 40))
    else:
        k = intensity if intensity is not None else rng.uniform(0.15, 1.0)
        for f, (lo, hi) in _SIG[label].items():
            i = _IDX[f]
            if f in ("cpu_util_pct", "mem_util_pct"):
                v[i] = min(99, v[i] + k * rng.uniform(lo, hi))
            elif f == "failed_logins":
                v[i] += rng.poisson(k * rng.uniform(lo, hi))
            else:
                v[i] *= np.exp(k * np.log(rng.uniform(lo, hi)))
    return {f: float(max(0.0, min(v[i], 1e12))) for f, i in _IDX.items()}


def _node_scale(nid: str) -> float:
    return 0.8 + 0.45 * ((sum(ord(c) * (i + 1) for i, c in enumerate(nid)) % 100) / 100)  # stable per-node baseline offset


def _nodes(graph) -> list[dict]:
    return [{"id": n, **d} for n, d in graph.nodes(data=True)]


def generate_training_set(graph, n: int, seed: int, class_mix: dict[str, float] | None = None):
    """Labelled SYNTHETIC samples: returns (records). Attack placement: 75% on natural node classes, 25% elsewhere."""
    mix = class_mix or {NORMAL: 0.58, "suspicious_student_endpoint": 0.14, "suspicious_faculty_credentials": 0.12,
                        "malicious_dependency": 0.10, "suspicious_vendor_access": 0.06}
    rng = np.random.default_rng(seed)
    nodes = _nodes(graph)
    by_class: dict[str, list] = {}
    for nd in nodes:
        by_class.setdefault(node_class(nd), []).append(nd)
    labels = rng.choice(list(mix), size=n, p=np.array(list(mix.values())) / sum(mix.values()))
    out = []
    for i, lab in enumerate(labels):
        if lab == NORMAL or rng.random() < 0.25:
            nd = nodes[rng.integers(len(nodes))]
        else:
            pool = [x for c in sorted(COMPATIBLE_CLASSES[lab]) for x in by_class.get(c, [])]
            nd = pool[rng.integers(len(pool))] if pool else nodes[rng.integers(len(nodes))]
        out.append(_record(rng, nd, str(lab), None, f"syn-{seed}-{i}", EPOCH + WINDOW * (i % 288)))
    return out


def _record(rng, nd, label, intensity, rid, ts) -> TelemetryRecord:
    f = _sample(rng, node_class(nd), _node_scale(nd["id"]), label, intensity)
    return TelemetryRecord(record_id=rid, timestamp=ts, component_id=nd["id"], features=Features(**f), synthetic=True,
                           synthetic_ground_truth=label)


def generate_telemetry(graph, seed: int = 7, windows: int = 1, attacks: list[dict] | None = None, random_attacks: int = 0,
                       nodes: list[str] | None = None) -> list[TelemetryRecord]:
    """Telemetry for demo/inference: one record per node and window, normal unless an attack is injected.

    attacks: [{"component_id", "category", "intensity" (optional 0-1)}] injected in every window >= 1 (or window 0 if windows==1).
    random_attacks: number of extra attacks placed on randomly chosen compatible nodes (seeded)."""
    rng = np.random.default_rng(seed)
    allnodes = {n["id"]: n for n in _nodes(graph)}
    ids = nodes or sorted(allnodes)
    for i in ids:
        if i not in allnodes:
            raise ValueError(f"Unknown component '{i}'")
    plan = {}
    for a in attacks or []:
        if a["component_id"] not in allnodes:
            raise ValueError(f"Unknown component '{a['component_id']}'")
        if a["category"] not in ATTACK_CLASSES:
            raise ValueError(f"Unknown attack category '{a['category']}' (valid: {ATTACK_CLASSES})")
        plan[a["component_id"]] = (a["category"], a.get("intensity"))
    by_class: dict[str, list] = {}
    for i in ids:
        by_class.setdefault(node_class(allnodes[i]), []).append(i)
    for _ in range(random_attacks):
        cat = ATTACK_CLASSES[rng.integers(len(ATTACK_CLASSES))]
        pool = [x for c in sorted(COMPATIBLE_CLASSES[cat]) for x in by_class.get(c, [])]
        if pool:
            plan[pool[rng.integers(len(pool))]] = (cat, None)
    recs = []
    for w in range(windows):
        ts = EPOCH + timedelta(days=60) + WINDOW * w
        for nid in ids:
            lab, inten = plan.get(nid, (NORMAL, None)) if (w == windows - 1) else (NORMAL, None)
            recs.append(_record(rng, allnodes[nid], lab, inten, f"tel-{seed}-w{w}-{nid}", ts))
    return recs
