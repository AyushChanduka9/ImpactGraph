"""Alerts raised from public-dataset (UNSW-NB15) model output: a SEPARATE store from the synthetic-campus alerts.

A public alert is a replayed UNSW-NB15 *held-out test* flow with the models' verdict. UNSW attack categories (Exploits, Fuzzers, ...) are NOT
equated with any campus scenario and no scenario is ever proposed automatically: the analyst picks the scenario and campus entry component
at review time and must confirm explicitly. ML confidence is never used as a propagation probability.
"""
from __future__ import annotations

import hashlib
from collections import OrderedDict

from .unsw import CATEGORICAL, NORMAL, NUMERIC, Flows

ALERTS: "OrderedDict[str, dict]" = OrderedDict()
MAX_ALERTS = 500
DEFAULT_MIN_CONFIDENCE = 0.5
SUMMARY_FIELDS = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "rate"]
DISCLAIMER = ("Output of models trained on UNSW-NB15 (public benchmark data) replayed on a held-out test flow: a suspicion, not a confirmed compromise. "
              "The public attack category is not mapped to a campus scenario; ML confidence is not an attack-propagation probability.")


def build_alert(flows: Flows, i: int, res: dict, min_confidence: float) -> dict:
    fid = int(flows.ids[i])
    summary = {f: float(flows.numeric[i, NUMERIC.index(f)]) for f in SUMMARY_FIELDS}
    summary.update({c: str(flows.categorical[i, k]) for k, c in enumerate(CATEGORICAL)})
    attack = res["predicted_category"] != NORMAL
    return {
        "alert_id": "pal-" + hashlib.sha1(f"unsw-test|{fid}".encode()).hexdigest()[:10],
        "source": "UNSW-NB15 held-out test replay", "synthetic": False, "public_dataset": "UNSW-NB15",
        "flow_id": fid, "flow_summary": summary,
        "anomaly_score": res["anomaly_score"], "anomaly_flag": res["anomaly_flag"],
        "predicted_category": res["predicted_category"], "confidence": res["confidence"], "top_probabilities": res["top_probabilities"],
        "meets_review_threshold": bool(attack and res["confidence"] >= min_confidence),
        "ground_truth_category": None if flows.category is None else str(flows.category[i]),
        "correct": None if flows.category is None else bool(flows.category[i] == res["predicted_category"]),
        "ground_truth_note": "UNSW label of the replayed test flow, shown to evaluate this replay only; the models never see it",
        "recommended_scenario": None,
        "trigger_eligible": attack,
        "trigger_reason": ("predicted as an attack: analyst may choose a campus scenario and entry component, then confirm" if attack
                           else "predicted Normal: nothing to simulate"),
        "status": "pending_review", "simulation_id": None, "campus_mapping": None, "disclaimer": DISCLAIMER,
    }


def store(alert: dict) -> dict:
    old = ALERTS.get(alert["alert_id"])
    if old and old["status"] != "pending_review":
        return old  # never overwrite a reviewed alert
    ALERTS[alert["alert_id"]] = alert
    ALERTS.move_to_end(alert["alert_id"])
    while len(ALERTS) > MAX_ALERTS:
        ALERTS.popitem(last=False)
    return alert
