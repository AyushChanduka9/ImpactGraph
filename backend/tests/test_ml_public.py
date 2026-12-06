"""Public-dataset (UNSW-NB15) ML: schema, preprocessing, feature alignment, training/inference, persistence, alerts, integration.

Most tests run on a small FORMAT FIXTURE written to a temp folder (random numbers in the UNSW-NB15 column layout, NOT UNSW data) so they work
without the real files. Tests marked `real` use the official files in backend/data_public/unsw_nb15 and are skipped when those are absent.
"""
import csv
import os

import numpy as np
import pytest
from fastapi.testclient import TestClient

from impactgraph.api.main import app
from impactgraph.api.state import RESULTS, _bundle
from impactgraph.ml_public import alerts as A
from impactgraph.ml_public import models as M
from impactgraph.ml_public import unsw
from impactgraph.ml_public.preprocess import OTHER, UnswPreprocessor
from impactgraph.simulation import SimulationConfig, get_scenario, run_simulation
from impactgraph.simulation.schemas import EntryPoint

client = TestClient(app)
CATS = unsw.CATEGORIES
PROTOS = ["tcp", "udp", "icmp", "arp"]


def write_fixture(path, n, seed, extra_state=False):
    """Format fixture: random rows in the official 45-column layout (class-dependent magnitudes so a forest can learn something)."""
    rng = np.random.default_rng(seed)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(unsw.COLUMNS)
        for i in range(n):
            c = CATS[i % len(CATS)]
            k = CATS.index(c)
            row = {}
            for col in unsw.COLUMNS:
                if col in unsw.CATEGORICAL:
                    continue
                row[col] = float(np.round(rng.lognormal(mean=1.0 + 0.4 * k, sigma=0.5), 4))
            row.update(id=i + 1, proto=PROTOS[k % 4], service="-" if k % 2 else "http", state="CON" if k % 3 else ("ACC" if extra_state else "FIN"),
                       attack_cat=c, label=0 if c == "Normal" else 1)
            w.writerow([row[col] for col in unsw.COLUMNS])


@pytest.fixture(scope="module")
def fx(tmp_path_factory):
    d = tmp_path_factory.mktemp("unsw_fixture")
    write_fixture(d / unsw.FILES["train"], 1000, 1)
    write_fixture(d / unsw.FILES["test"], 500, 2, extra_state=True)
    (d / unsw.FILES["features"]).write_text("No.,Name\n", encoding="utf-8")
    models = tmp_path_factory.mktemp("unsw_models")
    old = {k: os.environ.get(k) for k in ("IMPACTGRAPH_PUBLIC_DATA_DIR", "IMPACTGRAPH_PUBLIC_MODEL_DIR")}
    os.environ["IMPACTGRAPH_PUBLIC_DATA_DIR"], os.environ["IMPACTGRAPH_PUBLIC_MODEL_DIR"] = str(d), str(models)
    meta = M.train_models(verify_checksums=False)
    yield {"dir": d, "models": models, "meta": meta}
    for k, v in old.items():
        os.environ.pop(k) if v is None else os.environ.__setitem__(k, v)


@pytest.fixture(autouse=True)
def clean_alerts():
    A.ALERTS.clear()
    yield
    A.ALERTS.clear()


# ---------------------------------------------------------------- schema / loading
def test_expected_columns_and_inputs():
    assert len(unsw.COLUMNS) == 45 and len(unsw.RAW_FEATURES) == 42
    for c in ("id", "label", "attack_cat", "stcpb", "dtcpb"):
        assert c not in unsw.NUMERIC and c not in unsw.CATEGORICAL, f"{c} must never be a model input"
    assert len(unsw.NUMERIC) == 37 and set(unsw.CATEGORICAL) == {"proto", "service", "state"}
    assert len(unsw.CATEGORIES) == 10 and unsw.NORMAL in unsw.CATEGORIES


def test_loader_rejects_wrong_header(tmp_path, monkeypatch):
    bad = tmp_path / unsw.FILES["train"]
    bad.write_text("a,b,c\n1,2,3\n", encoding="utf-8")
    monkeypatch.setenv("IMPACTGRAPH_PUBLIC_DATA_DIR", str(tmp_path))
    with pytest.raises(unsw.DataError, match="unexpected columns"):
        unsw.load_split("train")


def test_loader_missing_file_message(tmp_path, monkeypatch):
    monkeypatch.setenv("IMPACTGRAPH_PUBLIC_DATA_DIR", str(tmp_path))
    with pytest.raises(unsw.DataError, match="not found"):
        unsw.load_split("test")


def test_loader_label_and_category_agree(fx):
    for s in ("train", "test"):
        f = unsw.load_split(s)
        assert np.array_equal(f.label == 0, f.category == unsw.NORMAL)
        assert f.numeric.shape == (len(f), 37) and f.categorical.shape == (len(f), 3)


# ---------------------------------------------------------------- preprocessing
def test_preprocessor_fit_on_train_only_and_unseen_category(fx):
    tr, te = unsw.load_split("train"), unsw.load_split("test")
    pre = UnswPreprocessor().fit(tr)
    mean_before = pre.mean.copy()
    assert "ACC" not in pre.vocab["state"] and "ACC" in set(te.categorical[:, 2])      # test-only value
    X = pre.transform(te)
    assert np.array_equal(pre.mean, mean_before), "transform must not refit"
    assert X.shape == (len(te), len(pre.feature_names)) and np.isfinite(X).all()
    col = pre.feature_names.index(f"state={OTHER}")
    acc_rows = te.categorical[:, 2] == "ACC"
    assert (X[acc_rows, col] == 1).all() and X[~acc_rows & ~np.isin(te.categorical[:, 2], pre.vocab["state"]), col].size == 0
    # each categorical block is one-hot
    start = len(unsw.NUMERIC)
    for c in unsw.CATEGORICAL:
        w = len(pre.vocab[c]) + 1
        assert (X[:, start:start + w].sum(1) == 1).all()
        start += w


def test_preprocessor_statistics_differ_between_fits_on_different_rows(fx):
    tr = unsw.load_split("train")
    benign = tr.subset(np.nonzero(tr.label == 0)[0])
    a, b = UnswPreprocessor().fit(benign), UnswPreprocessor().fit(tr)
    assert not np.allclose(a.mean, b.mean)


def test_nonfinite_values_are_filled(fx):
    tr = unsw.load_split("train")
    pre = UnswPreprocessor().fit(tr)
    te = unsw.load_split("test")
    te.numeric[0, 0], te.numeric[1, 3], te.numeric[2, 5] = np.nan, np.inf, -np.inf
    X = pre.transform(te)
    assert np.isfinite(X).all() and pre.nonfinite_seen == 3


# ---------------------------------------------------------------- feature alignment
def _good_record(i=0):
    return {c: (1.0 if c not in unsw.CATEGORICAL else {"proto": "tcp", "service": "http", "state": "FIN"}[c]) for c in unsw.RAW_FEATURES} | {"id": i}


def test_feature_alignment_errors():
    unsw.flows_from_records([_good_record()])
    with pytest.raises(unsw.DataError, match="missing"):
        r = _good_record(); r.pop("dur"); unsw.flows_from_records([r])
    with pytest.raises(unsw.DataError, match="extra"):
        unsw.flows_from_records([_good_record() | {"bogus": 1}])
    with pytest.raises(unsw.DataError, match="label fields"):
        unsw.flows_from_records([_good_record() | {"label": 1}])
    with pytest.raises(unsw.DataError, match="numeric"):
        unsw.flows_from_records([_good_record() | {"dur": "x"}])


def test_encoded_width_matches_model_input(fx):
    b = M.load_models()
    f = unsw.flows_from_records([_good_record()])
    assert b["pre_rf"].transform(f).shape[1] == b["rf"].n_features_in_
    assert b["pre_if"].transform(f).shape[1] == b["iso"].n_features_in_


# ---------------------------------------------------------------- training / inference / persistence
def test_training_metadata_and_provenance(fx):
    m = fx["meta"]
    assert m["dataset"]["train_rows"] == 1000 and m["dataset"]["test_rows"] == 500
    assert m["dataset"]["benign_train_rows_for_isolation_forest"] == sum(1 for i in range(1000) if CATS[i % 10] == "Normal")
    assert m["provenance"]["synthetic"] is False and "CICIDS2017 was NOT used" in m["provenance"]["note"]
    assert m["metrics"]["data"].startswith("UNSW-NB15 held-out")
    rf = m["metrics"]["random_forest"]
    assert 0 <= rf["accuracy"] <= 1 and 0 <= rf["macro_f1"] <= 1 and set(rf["per_category"]) == set(CATS)
    cm = np.array(rf["confusion_matrix"]["rows_true_cols_predicted"])
    assert cm.shape == (10, 10) and cm.sum() == 500
    assert 0 <= m["metrics"]["isolation_forest"]["false_positive_rate"] <= 1
    assert m["timing_seconds"]["random_forest_train"] > 0


def test_isolation_forest_uses_benign_only(fx):
    b = M.load_models()
    tr = unsw.load_split("train")
    benign = tr.subset(np.nonzero(tr.label == 0)[0])
    ref = UnswPreprocessor().fit(benign)
    assert np.allclose(b["pre_if"].mean, ref.mean)           # IF transformer saw benign rows only
    assert not np.allclose(b["pre_rf"].mean, ref.mean)       # RF transformer saw all training rows


def test_random_forest_uses_real_categories(fx):
    b = M.load_models()
    assert sorted(str(c) for c in b["rf"].classes_) == sorted(CATS)


def test_inference_shape_and_persistence(fx):
    te = unsw.load_split("test")
    res = M.score(M.load_models(), te.subset(np.arange(20)))
    assert len(res) == 20 and {"flow_id", "anomaly_score", "anomaly_flag", "predicted_category", "confidence", "top_probabilities"} <= set(res[0])
    assert all(r["predicted_category"] in CATS and 0 <= r["confidence"] <= 1 for r in res)
    # persistence: independent files in the public model dir; a fresh load gives identical output
    assert (fx["models"] / "unsw_models.joblib").exists() and (fx["models"] / "unsw_meta.json").exists()
    M._cache.update(key=None, bundle=None)
    assert [r["predicted_category"] for r in M.score(M.load_models(), te.subset(np.arange(20)))] == [r["predicted_category"] for r in res]


def test_public_models_independent_of_synthetic_store(fx):
    from impactgraph.ml import models as synth
    assert M.model_dir() != synth.model_dir()
    assert not (M.model_dir() / "ml_models.joblib").exists()


def test_training_refuses_unverified_files(fx):
    with pytest.raises(unsw.DataError, match="SHA-256"):
        M.train_models(save=False)          # fixture files do not match the recorded checksums


def test_public_module_does_not_import_synthetic_ml():
    import pathlib
    for p in pathlib.Path(M.__file__).parent.glob("*.py"):
        src = p.read_text(encoding="utf-8")
        assert "impactgraph.ml " not in src and "impactgraph.ml." not in src and "from impactgraph.ml import" not in src, p.name


# ---------------------------------------------------------------- API + alerts + integration
def test_status_endpoint(fx):
    s = client.get("/api/ml/public/status").json()
    assert s["trained"] and s["dataset"] == "UNSW-NB15" and s["synthetic"] is False
    assert "provenance" in s and s["metrics"]["random_forest"]["accuracy"] == fx["meta"]["metrics"]["random_forest"]["accuracy"]


def test_score_endpoint_and_validation(fx):
    r = client.post("/api/ml/public/score", json={"flows": [_good_record(1), _good_record(2)]})
    assert r.status_code == 200 and r.json()["count"] == 2
    assert client.post("/api/ml/public/score", json={"flows": [_good_record() | {"label": 1}]}).status_code == 422
    assert client.post("/api/ml/public/score", json={"flows": []}).status_code == 422


def test_replay_alerts_are_public_labelled_and_unmapped(fx):
    r = client.post("/api/ml/public/alerts/generate", json={"n_flows": 100, "seed": 3, "attack_fraction": 0.5}).json()
    assert r["flows_replayed"] == 100 and r["true_attack_flows_in_sample"] == 50 and r["alerts_created"] > 0
    for a in r["alerts"]:
        assert a["predicted_category"] in CATS and a["public_dataset"] == "UNSW-NB15" and a["synthetic"] is False
        assert a["recommended_scenario"] is None and a["campus_mapping"] is None and a["status"] == "pending_review"
        assert a["ground_truth_category"] in CATS and "never see it" in a["ground_truth_note"]
    # reproducible sample
    r2 = client.post("/api/ml/public/alerts/generate", json={"n_flows": 100, "seed": 3, "attack_fraction": 0.5}).json()
    assert [a["alert_id"] for a in r["alerts"]] == [a["alert_id"] for a in r2["alerts"]]
    assert len(client.get("/api/ml/public/alerts").json()) == r["alerts_created"]


def test_replay_rejects_impossible_mix(fx):
    r = client.post("/api/ml/public/alerts/generate", json={"n_flows": 500, "seed": 1, "attack_fraction": 0.0})
    assert r.status_code == 422 and "Cannot draw" in r.json()["detail"]


def test_public_alerts_do_not_touch_synthetic_alerts(fx):
    from impactgraph.ml import alerts as SA
    SA.ALERTS.clear()
    client.post("/api/ml/public/alerts/generate", json={"n_flows": 50, "seed": 1})
    assert len(SA.ALERTS) == 0 and len(A.ALERTS) > 0


def _attack_alert():
    out = client.post("/api/ml/public/alerts/generate", json={"n_flows": 60, "seed": 5, "attack_fraction": 0.6}).json()["alerts"]
    return next(a for a in out if a["trigger_eligible"])


def test_alert_creation_does_not_simulate(fx):
    n = len(RESULTS)
    client.post("/api/ml/public/alerts/generate", json={"n_flows": 100, "seed": 9})
    assert len(RESULTS) == n and all(a["simulation_id"] is None for a in A.ALERTS.values())


def test_trigger_requires_confirmation_and_choices(fx):
    a = _attack_alert()
    body = {"scenario_id": "sc-student-device", "entry_node": "stu-ep-byod", "trials": 200}
    assert client.post(f"/api/ml/public/alerts/{a['alert_id']}/trigger", json=body).status_code == 400              # no confirm
    assert client.post(f"/api/ml/public/alerts/{a['alert_id']}/trigger", json={"confirm": True, "trials": 200}).status_code == 422   # no scenario/entry
    assert client.post(f"/api/ml/public/alerts/{a['alert_id']}/trigger", json=body | {"confirm": True, "scenario_id": "nope"}).status_code == 404
    assert client.post(f"/api/ml/public/alerts/{a['alert_id']}/trigger", json=body | {"confirm": True, "entry_node": "nope"}).status_code == 422
    assert client.post("/api/ml/public/alerts/pal-missing/trigger", json=body | {"confirm": True}).status_code == 404
    assert A.ALERTS[a["alert_id"]]["status"] == "pending_review"


def test_trigger_normal_flow_is_refused(fx):
    out = client.post("/api/ml/public/alerts/generate", json={"n_flows": 40, "seed": 11, "attack_fraction": 0.0}).json()["alerts"]
    normals = [a for a in out if not a["trigger_eligible"]]
    if not normals:
        pytest.skip("no Normal-predicted flagged alert in this sample")
    r = client.post(f"/api/ml/public/alerts/{normals[0]['alert_id']}/trigger",
                    json={"confirm": True, "scenario_id": "sc-student-device", "entry_node": "stu-ep-byod"})
    assert r.status_code == 409


def test_confirmed_trigger_equals_direct_run_and_ignores_ml_confidence(fx):
    a = _attack_alert()
    body = {"confirm": True, "scenario_id": "sc-student-device", "entry_node": "stu-ep-byod", "trials": 400, "seed": 42}
    r = client.post(f"/api/ml/public/alerts/{a['alert_id']}/trigger", json=body).json()
    b = _bundle()
    sc = get_scenario(b.dataset, "sc-student-device")
    p0 = {e.node: e.initial_probability for e in sc.entry_points}["stu-ep-byod"]
    assert r["entry_point"]["initial_probability"] == p0 and p0 != a["confidence"]
    direct = run_simulation(b.graph, sc, SimulationConfig(scenario_id=sc.id, trials=400, seed=42, control_set="baseline",
                                                          entry_override=[EntryPoint(node="stu-ep-byod", initial_probability=p0)])).model_dump(mode="json")
    assert r["summary"]["expected_compromised_components"] == direct["summary"]["expected_compromised_components"]
    assert r["summary"]["expected_impact_score"] == direct["summary"]["expected_impact_score"]
    al = A.ALERTS[a["alert_id"]]
    assert al["status"] == "confirmed_simulated" and al["simulation_id"] in RESULTS
    assert al["campus_mapping"] == {"scenario_id": "sc-student-device", "entry_node": "stu-ep-byod", "chosen_by": "analyst", "initial_probability": p0}


def test_clear_public_alerts_requires_confirm(fx):
    client.post("/api/ml/public/alerts/generate", json={"n_flows": 50, "seed": 2})
    assert client.delete("/api/ml/public/alerts").status_code == 400 and len(A.ALERTS) > 0
    assert client.delete("/api/ml/public/alerts?confirm=true").status_code == 200 and len(A.ALERTS) == 0


def test_untrained_models_give_clear_409(tmp_path, monkeypatch):
    monkeypatch.setenv("IMPACTGRAPH_PUBLIC_MODEL_DIR", str(tmp_path / "empty"))
    M._cache.update(key=None, bundle=None)
    r = client.post("/api/ml/public/score", json={"flows": [_good_record()]})
    assert r.status_code == 409 and "not trained" in r.json()["detail"]
    assert client.get("/api/ml/public/status").json()["trained"] is False


# ---------------------------------------------------------------- real official files (skipped when absent)
REAL_DIR = unsw.data_dir()          # captured at import, before the fixture re-points the environment
real = pytest.mark.skipif(not all((REAL_DIR / n).exists() for n in unsw.FILES.values()), reason="official UNSW-NB15 files not downloaded")


@real
def test_real_files_match_recorded_checksums(monkeypatch):
    monkeypatch.setenv("IMPACTGRAPH_PUBLIC_DATA_DIR", str(REAL_DIR))
    v = unsw.verify_files()
    assert all(x["present"] and x["matches_recorded"] for x in v.values()), v


@real
def test_real_partition_facts(monkeypatch):
    monkeypatch.setenv("IMPACTGRAPH_PUBLIC_DATA_DIR", str(REAL_DIR))
    tr, te = unsw.load_split("train"), unsw.load_split("test")
    assert (len(tr), len(te)) == (175341, 82332)                       # official partition sizes
    assert np.isfinite(tr.numeric).all() and np.isfinite(te.numeric).all()
    assert set(tr.category) == set(te.category) == set(CATS)
    assert int((tr.label == 0).sum()) == 56000 and int((te.label == 0).sum()) == 37000


@real
def test_real_training_end_to_end(tmp_path, monkeypatch):
    """Genuine UNSW-NB15 training and held-out evaluation (about 30 s). Invariants only; exact figures are recorded in docs."""
    monkeypatch.setenv("IMPACTGRAPH_PUBLIC_DATA_DIR", str(REAL_DIR))
    monkeypatch.setenv("IMPACTGRAPH_PUBLIC_MODEL_DIR", str(tmp_path))
    m = M.train_models()
    assert m["dataset"]["train_rows"] == 175341 and m["dataset"]["test_rows"] == 82332 and m["dataset"]["sampling"].startswith("none")
    assert m["dataset"]["encoded_feature_count_random_forest"] == 74
    assert all(f["matches_recorded"] for f in m["provenance"]["files"].values())
    assert "ACC" not in m["preprocessing"]["random_forest"]["categorical"]["state"]["vocabulary"]
    rf, iso = m["metrics"]["random_forest"], m["metrics"]["isolation_forest"]
    assert 0.5 < rf["accuracy"] < 1.0 and 0.3 < rf["macro_f1"] < 1.0 and 0.5 < iso["roc_auc"] < 1.0
    assert np.array(rf["confusion_matrix"]["rows_true_cols_predicted"]).sum() == 82332
    assert m["metrics"]["deduplicated_test"]["rows_removed"] == m["dataset"]["test_rows_duplicated_in_train"] > 0
