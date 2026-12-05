"""Repeatable API-level run of the 15-step demonstration; prints the genuine values the dashboard shows.

Usage: python scripts/demo_walkthrough.py [base_url]   (default http://127.0.0.1:8000)
Resets the demo state first and restores the clean baseline at the end. All numbers are HYPOTHETICAL model outputs on SYNTHETIC data.
"""
import json
import sys
import urllib.error
import urllib.request

B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/")


def call(m, p, b=None):
    r = urllib.request.Request(B + p, method=m, data=json.dumps(b).encode() if b is not None else None, headers={"Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(r, timeout=300))
    except urllib.error.HTTPError as e:
        return {"_status": e.code, **json.loads(e.read() or b"{}")}


def top(res, k=3):
    return [(n["id"], round(n["compromise_probability"], 3)) for n in sorted(res["nodes"], key=lambda n: -n["compromise_probability"]) if not n["is_entry"]][:k]


out = {}
print("step 1  reset to baseline")
call("DELETE", "/api/sboms?confirm=true"); call("DELETE", "/api/simulations?confirm=true"); call("DELETE", "/api/ml/alerts?confirm=true")
d = call("GET", "/api/dataset")["summary"]; out["baseline"] = (d["node_count"], d["edge_count"]); print("       nodes/edges", out["baseline"])
print("step 2  network explorer data:", len(call("GET", "/api/graph")["zones"]), "zones")
sim = call("POST", "/api/simulations/run", {"scenario_id": "sc-student-device", "trials": 2000, "seed": 42, "control_set": "baseline"})
s = sim["summary"]
print("step 3  student device, 2000 trials, seed 42")
print("step 4  expected compromised", round(s["expected_compromised_components"], 2), "P(critical)", round(s["probability_reach_critical_asset"], 3), "impact", round(s["expected_impact_score"], 1), "top", top(sim))
out["student"] = (round(s["expected_compromised_components"], 4), round(s["expected_impact_score"], 3))
imp = call("POST", "/api/sboms/import-sample", {"name": "sample_nodejs_student_portal.cdx.json", "application_id": "app-student-portal"})
g = call("GET", "/api/dataset")["summary"]; out["after_import"] = (g["node_count"], g["edge_count"])
print("step 5  SBOM imported -> nodes/edges", out["after_import"])
dep = call("POST", "/api/simulations/run", {"scenario_id": "sc-dependency-compromise", "trials": 2000, "seed": 42, "entry_override": [{"node": "pkg-npm-qs-6-7-0", "initial_probability": 1.0}]})
ds = dep["summary"]
print("step 6  package compromise (pkg-npm-qs-6-7-0, p0=1): expected", round(ds["expected_compromised_components"], 2), "P(critical)", round(ds["probability_reach_critical_asset"], 3), "top", top(dep, 4))
out["dep"] = (round(ds["expected_compromised_components"], 4),)
rc = call("POST", "/api/simulations/run", {"scenario_id": "sc-student-device", "trials": 2000, "seed": 42, "reactive": {"detection_delay": 2, "response_delay": 1, "isolation_delay": 1}})
r = rc["summary"]; rr = rc.get("reactive") or {}
print("step 7  reactive containment: expected compromised", round(r["expected_compromised_components"], 2), "(no containment:", round(s["expected_compromised_components"], 2), ") keys:", [k for k in rc if "reactive" in k])
out["reactive"] = round(r["expected_compromised_components"], 4)
print("step 8-9 ML telemetry")
att = [{"component_id": "stu-ep-byod", "category": "suspicious_student_endpoint", "intensity": 1}, {"component_id": "fac-ep-laptops", "category": "suspicious_faculty_credentials", "intensity": 1},
       {"component_id": "pkg-log4j-core", "category": "malicious_dependency", "intensity": 1}, {"component_id": "ven-managed-it", "category": "suspicious_vendor_access", "intensity": 1},
       {"component_id": "db-lms", "category": "suspicious_student_endpoint", "intensity": 1}]
tel = call("POST", "/api/ml/telemetry/generate", {"seed": 7, "attacks": att})
gt = {x["component_id"]: x["synthetic_ground_truth"] for x in tel["records"]}
print("       records", tel["count"])
det = call("POST", "/api/ml/detect", {"records": tel["records"]}); cls = call("POST", "/api/ml/classify", {"records": tel["records"]})
print("step 10 flagged", det["flagged"], "of", det["count"])
al = call("POST", "/api/ml/alerts/generate", {"records": tel["records"], "min_confidence": 0.5})
inj = [a for a in al["alerts"] if gt[a["component_id"]] != "normal"]
print("step 11 alerts", al["alerts_created"], "(false alerts on normal components:", sum(gt[a["component_id"]] == "normal" for a in al["alerts"]), ")")
for a in sorted(inj, key=lambda a: a["component_id"]):
    print("       ", a["component_id"], round(a["anomaly_score"], 3), a["predicted_attack_category"], round(a["confidence"], 2), "->", a["recommended_scenario"])
out["alerts"] = sorted((a["component_id"], round(a["anomaly_score"], 4), a["recommended_scenario"]) for a in inj)
noc = call("POST", f"/api/ml/alerts/{[a for a in inj if a['component_id'] == 'stu-ep-byod'][0]['alert_id']}/trigger", {})
print("step 12 trigger without confirmation ->", noc.get("_status"))
tr = call("POST", f"/api/ml/alerts/{[a for a in inj if a['component_id'] == 'stu-ep-byod'][0]['alert_id']}/trigger", {"confirm": True, "trials": 2000, "seed": 42})
print("step 13 confirmed:", tr["scenario_id"], tr["entry_point"], {k: round(v, 3) for k, v in tr["summary"].items()})
out["ml_sim"] = round(tr["summary"]["expected_compromised_components"], 4)
mit = call("POST", "/api/mitigations/compare", {"scenario_id": "sc-student-device", "trials": 2000, "seed": 42, "rank_controls": True})
print("step 14 top controls by impact reduction:")
for c in mit["control_ranking"][:3]:
    print("       ", c["name"], round(c["impact_reduction"], 1), "cost", c["cost_units"], "admissible", c["admissible"])
print("step 15 strategies (expected impact, risk reduction vs none):")
for st in mit["strategies"]:
    print("       ", st["strategy"], round(st["metrics"]["expected_impact_score"], 1), f"{st.get('relative_risk_reduction_vs_no_mitigation', 0):.0%}")
out["strategies"] = [(st["strategy"], round(st["metrics"]["expected_impact_score"], 3)) for st in mit["strategies"]]
bad = call("POST", "/api/mitigations/admissibility", {"relationships": [k["id"] for k in call("GET", "/api/graph")["edges"] if k["type"] == "network_connection"][:200]})
print("extra   inadmissible mass network cut ->", bad.get("admissible"), "|", str(bad.get("explanation"))[:110])
call("DELETE", "/api/sboms?confirm=true"); call("DELETE", "/api/simulations?confirm=true"); call("DELETE", "/api/ml/alerts?confirm=true")
d = call("GET", "/api/dataset")["summary"]
print("restore nodes/edges", (d["node_count"], d["edge_count"]))
print("FINGERPRINT", json.dumps(out, sort_keys=True))
