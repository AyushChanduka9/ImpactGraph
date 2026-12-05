"""Alert schema, category -> existing-scenario mapping and the eligibility rules for proposing a scenario.

An alert is a *proposal for human review*. It never marks a node compromised and its ML confidence is never used as a
propagation probability. A scenario is only recommended when ALL conditions hold (see ``evaluate_trigger``).
"""
from __future__ import annotations

import hashlib
from collections import OrderedDict
from datetime import datetime
from typing import Optional

from pydantic import BaseModel

from .features import NORMAL, node_class

SCENARIO_MAPPING = {"suspicious_student_endpoint": "sc-student-device", "suspicious_faculty_credentials": "sc-faculty-credential",
                    "malicious_dependency": "sc-dependency-compromise", "suspicious_vendor_access": "sc-vendor-compromise"}
#: node classes on which a category is meaningful for its scenario
APPLICABLE = {"suspicious_student_endpoint": {"student_endpoint"},
              "suspicious_faculty_credentials": {"faculty_endpoint", "identity_service"},
              "malicious_dependency": {"package", "application"},
              "suspicious_vendor_access": {"vendor_side"}}
DEFAULT_MIN_CONFIDENCE = 0.5
ALERTS: "OrderedDict[str, dict]" = OrderedDict()
MAX_ALERTS = 500


class Alert(BaseModel):
    alert_id: str
    timestamp: datetime
    component_id: str
    anomaly_score: float
    anomaly_flag: bool
    predicted_attack_category: str
    confidence: float
    recommended_scenario: Optional[str]
    source_model: str = "IsolationForest+RandomForestClassifier (scikit-learn, SYNTHETIC-trained)"
    # extras
    component_name: str = ""
    class_probabilities: dict = {}
    top_deviations: list = []
    trigger_eligible: bool = False
    trigger_reason: str = ""
    status: str = "pending_review"       # pending_review | confirmed_simulated
    simulation_id: Optional[str] = None
    synthetic: bool = True
    disclaimer: str = ("ML output on synthetic telemetry: a suspicion, not a confirmed compromise. "
                       "ML confidence is not an attack-propagation probability.")


def evaluate_trigger(graph, component_id: str, anomaly_flag: bool, category: str, confidence: float, min_confidence: float):
    """Return (scenario_id | None, reason)."""
    if not anomaly_flag:
        return None, "not flagged anomalous by Isolation Forest"
    if category == NORMAL:
        return None, "Random Forest classifies the traffic as normal"
    if confidence < min_confidence:
        return None, f"classification confidence {confidence:.2f} is below the review threshold {min_confidence:.2f}"
    nd = {"id": component_id, **graph.nodes[component_id]}
    if node_class(nd) not in APPLICABLE[category]:
        return None, (f"category '{category}' does not apply to a {node_class(nd)} component; "
                      f"no existing scenario models this combination")
    return SCENARIO_MAPPING[category], "anomalous + classified as attack + confidence above threshold + component type fits scenario"


def build_alert(graph, det: dict, cls: dict, min_confidence: float) -> Alert:
    sc, why = evaluate_trigger(graph, det["component_id"], det["anomaly_flag"], cls["predicted_attack_category"],
                               cls["confidence"], min_confidence)
    aid = "al-" + hashlib.sha1(f"{det['record_id']}|{det['timestamp'].isoformat()}".encode()).hexdigest()[:10]
    return Alert(alert_id=aid, timestamp=det["timestamp"], component_id=det["component_id"], anomaly_score=det["anomaly_score"],
                 anomaly_flag=det["anomaly_flag"], predicted_attack_category=cls["predicted_attack_category"],
                 confidence=cls["confidence"], recommended_scenario=sc, component_name=graph.nodes[det["component_id"]]["name"],
                 class_probabilities=cls["class_probabilities"], top_deviations=det["top_deviations"],
                 trigger_eligible=sc is not None, trigger_reason=why)


def store(alert: Alert) -> dict:
    d = alert.model_dump(mode="json")
    old = ALERTS.get(alert.alert_id)
    if old and old["status"] != "pending_review":
        return old  # never overwrite a reviewed alert
    ALERTS[alert.alert_id] = d
    ALERTS.move_to_end(alert.alert_id)
    while len(ALERTS) > MAX_ALERTS:
        ALERTS.popitem(last=False)
    return d
