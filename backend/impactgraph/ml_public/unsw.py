"""UNSW-NB15 official training/testing partition: provenance, checksum verification, schema-checked loading.

Files are NOT bundled with the repository (they are third-party data). Obtain them from the dataset authors (see ``SOURCE``) and put them in
``backend/data_public/unsw_nb15/`` (override with ``IMPACTGRAPH_PUBLIC_DATA_DIR``).
"""
from __future__ import annotations

import csv
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

import numpy as np

SOURCE = {
    "name": "UNSW-NB15",
    "page": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
    "files_location": "official UNSW Canberra OneDrive folder linked from the page above: UNSW-NB15 dataset / CSV Files / Training and Testing Sets",
    "licence_note": "Free use for academic research purposes (per the dataset page); cite the papers below.",
    "citation": [
        "Moustafa, Nour, and Jill Slay. \"UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set).\" "
        "Military Communications and Information Systems Conference (MilCIS), 2015. IEEE, 2015.",
        "Moustafa, Nour, and Jill Slay. \"The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the "
        "comparison with the KDD99 dataset.\" Information Security Journal: A Global Perspective (2016): 1-14.",
    ],
}
FILES = {"train": "UNSW_NB15_training-set.csv", "test": "UNSW_NB15_testing-set.csv", "features": "NUSW-NB15_features.csv"}
#: SHA-256 recorded when the files were downloaded for this project (UNSW does not publish checksums). A mismatch means a different file.
RECORDED_SHA256 = {
    "UNSW_NB15_training-set.csv": "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa",
    "UNSW_NB15_testing-set.csv": "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559",
    "NUSW-NB15_features.csv": "c55f19cceebb6360dc50f44f8a5f246ccefbcf8a6c604ac1ad46e643869cafce",
}
RECORDED_DOWNLOAD_DATE = "2026-12-06"  # from the downloaded files' modification time; downloaded by the project owner from the official page

COLUMNS = ["id", "dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sttl", "dttl", "sload", "dload", "sloss", "dloss",
           "sinpkt", "dinpkt", "sjit", "djit", "swin", "stcpb", "dtcpb", "dwin", "tcprtt", "synack", "ackdat", "smean", "dmean", "trans_depth",
           "response_body_len", "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm", "is_ftp_login",
           "ct_ftp_cmd", "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst", "is_sm_ips_ports", "attack_cat", "label"]
LABEL_COLUMNS = ("id", "attack_cat", "label")          # never model inputs
CATEGORICAL = ("proto", "service", "state")
#: raw TCP initial sequence numbers: arbitrary identifiers, not behaviour; excluded a priori (decided before any test-set result was seen)
DROPPED = ("stcpb", "dtcpb")
RAW_FEATURES = [c for c in COLUMNS if c not in LABEL_COLUMNS]          # 42 columns offered by the dataset
NUMERIC = [c for c in RAW_FEATURES if c not in CATEGORICAL and c not in DROPPED]   # 37 model inputs (before encoding)
CATEGORIES = ["Normal", "Analysis", "Backdoor", "DoS", "Exploits", "Fuzzers", "Generic", "Reconnaissance", "Shellcode", "Worms"]
NORMAL = "Normal"


class DataError(Exception):
    """Missing file, checksum mismatch or schema violation."""


def data_dir() -> Path:
    return Path(os.environ.get("IMPACTGRAPH_PUBLIC_DATA_DIR") or Path(__file__).resolve().parents[2] / "data_public" / "unsw_nb15")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_files(with_checksums: bool = True) -> dict:
    """Presence, size and SHA-256 of each file against the checksums recorded at download."""
    out = {}
    for key, name in FILES.items():
        p = data_dir() / name
        rec = {"file": name, "present": p.exists(), "recorded_sha256": RECORDED_SHA256[name]}
        if p.exists():
            rec["size_bytes"] = p.stat().st_size
            if with_checksums:
                rec["sha256"] = sha256(p)
                rec["matches_recorded"] = rec["sha256"] == RECORDED_SHA256[name]
        out[key] = rec
    return out


@dataclass
class Flows:
    """A batch of flows with model-relevant arrays only (labels kept separately for evaluation)."""
    ids: np.ndarray                 # dataset row ids (NOT a model input)
    numeric: np.ndarray             # (n, len(NUMERIC)) float
    categorical: np.ndarray         # (n, 3) object, columns = CATEGORICAL
    category: np.ndarray | None     # attack_cat labels (evaluation / supervised target only)
    label: np.ndarray | None        # 0 normal / 1 attack
    fingerprints: np.ndarray        # per-row hash of ALL raw feature fields, used only for duplicate / leakage accounting

    def __len__(self):
        return len(self.ids)

    def subset(self, idx) -> "Flows":
        return Flows(self.ids[idx], self.numeric[idx], self.categorical[idx], None if self.category is None else self.category[idx],
                     None if self.label is None else self.label[idx], self.fingerprints[idx])


def _fingerprint(values: list[str]) -> str:
    return hashlib.blake2b("\x1f".join(values).encode(), digest_size=12).hexdigest()


def load_split(split: str) -> Flows:
    """Load the official ``train`` or ``test`` partition. The header must equal the expected 45 columns exactly."""
    if split not in ("train", "test"):
        raise ValueError("split must be 'train' or 'test'")
    p = data_dir() / FILES[split]
    if not p.exists():
        raise DataError(f"UNSW-NB15 file not found: {p}. Download it from {SOURCE['page']} (see docs/PUBLIC_DATASET_UNSW_NB15.md).")
    with open(p, newline="", encoding="utf-8-sig") as f:
        rd = csv.reader(f)
        header = next(rd)
        if header != COLUMNS:
            raise DataError(f"{p.name}: unexpected columns. missing={sorted(set(COLUMNS) - set(header))} extra={sorted(set(header) - set(COLUMNS))}")
        rows = list(rd)
    ix = {c: i for i, c in enumerate(COLUMNS)}
    feat_ix = [ix[c] for c in RAW_FEATURES]
    num_ix = [ix[c] for c in NUMERIC]
    cat_ix = [ix[c] for c in CATEGORICAL]
    n = len(rows)
    if any(len(r) != len(COLUMNS) for r in rows):
        raise DataError(f"{p.name}: ragged rows")
    numeric = np.empty((n, len(NUMERIC)))
    for j, c in enumerate(num_ix):
        numeric[:, j] = [float(r[c]) if r[c] != "" else np.nan for r in rows]
    categorical = np.array([[r[c] for c in cat_ix] for r in rows], dtype=object)
    category = np.array([r[ix["attack_cat"]].strip() for r in rows], dtype=object)
    label = np.array([int(r[ix["label"]]) for r in rows])
    bad = sorted(set(category) - set(CATEGORIES))
    if bad:
        raise DataError(f"{p.name}: unknown attack_cat values {bad}")
    if not np.array_equal(label == 0, category == NORMAL):
        raise DataError(f"{p.name}: label and attack_cat disagree")
    ids = np.array([int(r[0]) for r in rows])
    fp = np.array([_fingerprint([r[c] for c in feat_ix]) for r in rows], dtype=object)
    return Flows(ids, numeric, categorical, category, label, fp)


def flows_from_records(records: list[dict]) -> Flows:
    """Build Flows from API-supplied dicts. Requires exactly the 42 raw feature names (an ``id`` is tolerated, label fields are rejected)."""
    need = set(RAW_FEATURES)
    for i, r in enumerate(records):
        leaked = sorted(set(r) & {"attack_cat", "label"})
        if leaked:
            raise DataError(f"record {i}: label fields {leaked} must not be supplied for scoring")
        keys = set(r) - {"id"}
        if keys != need:
            raise DataError(f"record {i}: feature mismatch. missing={sorted(need - keys)} extra={sorted(keys - need)}")
    n = len(records)
    numeric = np.empty((n, len(NUMERIC)))
    for j, c in enumerate(NUMERIC):
        try:
            numeric[:, j] = [float(r[c]) for r in records]
        except (TypeError, ValueError):
            raise DataError(f"feature '{c}' must be numeric in every record")
    categorical = np.array([[str(r[c]) for c in CATEGORICAL] for r in records], dtype=object)
    ids = np.array([int(r.get("id", i)) for i, r in enumerate(records)])
    fp = np.array([_fingerprint([str(r[c]) for c in RAW_FEATURES]) for r in records], dtype=object)
    return Flows(ids, numeric, categorical, None, None, fp)
