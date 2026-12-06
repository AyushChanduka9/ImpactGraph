# Public Dataset ML Mode — UNSW-NB15

A second, **separate** ML mode (`backend/impactgraph/ml_public/`, API `/api/ml/public/*`, UI tab "Public dataset (UNSW-NB15)" on the ML Detection page).
It trains an Isolation Forest and a Random Forest on the official UNSW-NB15 training partition and evaluates them on the official testing partition.
The synthetic-campus ML models, the Monte Carlo engine, SBOM and mitigation code were not modified. CICIDS2017 was **not** used.

## Source and citation
- Dataset page: https://research.unsw.edu.au/projects/unsw-nb15-dataset (UNSW Canberra Cyber). Files were downloaded by the project owner from the
  official OneDrive folder linked there (`CSV Files / Training and Testing Sets`) on **2026-12-06** (date taken from file modification time).
- Citations:
  1. Moustafa, N. and Slay, J. "UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)." MilCIS 2015.
  2. Moustafa, N. and Slay, J. "The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset." Information Security Journal 2016.
- The files are **gitignored** (`backend/data_public/`); check the dataset's own licence terms before redistributing.

## Files and checksums (SHA-256, recorded at download; verified before every training run)
| File | Bytes | SHA-256 |
|---|---|---|
| `UNSW_NB15_training-set.csv` | 32,293,018 | `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` |
| `UNSW_NB15_testing-set.csv` | 15,380,800 | `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` |
| `NUSW-NB15_features.csv` | – | `c55f19cceebb6360dc50f44f8a5f246ccefbcf8a6c604ac1ad46e643869cafce` |

UNSW publishes no checksums; these were computed locally. Training refuses to run on a mismatching file.

## Inspection findings
- Training 175,341 rows, testing 82,332 rows (the official split, used in full; **no sampling**). 45 columns: `id`, `attack_cat`, `label` plus 42 raw features.
- No missing values and no infinite values. Test-only `state` values `ACC`, `CLO` are mapped to an `__other__` bucket.
- Labels are consistent: `label==0` iff `attack_cat==Normal`. Ten categories: Normal, Analysis, Backdoor, DoS, Exploits, Fuzzers, Generic, Reconnaissance, Shellcode, Worms.
- Strong class imbalance (e.g. Worms, Shellcode, Analysis, Backdoor are rare).
- **Train/test duplicates:** 8,541 test rows have feature vectors identical to a training row. They stay in the headline evaluation (official partition untouched), and a second, de-duplicated evaluation is reported next to it.

## Preprocessing (fitted on training rows only)
- Excluded a priori: `id`, `label`, `attack_cat` (labels) and `stcpb`, `dtcpb` (TCP base sequence numbers, effectively random identifiers). 37 numeric + 3 categorical (`proto`, `service`, `state`) features remain.
- Numeric: non-finite → training median, clip ≥ 0, `log1p`, z-score with training mean/std.
- Categorical: one-hot; `proto` limited to the 12 most frequent training values; unseen/rare values → `__other__`.
- Two preprocessors: Isolation Forest's is fitted on **benign training flows only**; Random Forest's on all training flows. Encoded widths 66 and 74.
- Class imbalance: `class_weight="balanced_subsample"` (no resampling).

## Models
- Isolation Forest: 150 trees, contamination 0.05, trained on the 56,000 benign training flows only.
- Random Forest: 100 trees, `min_samples_leaf=2`, `class_weight="balanced_subsample"`, seed 1234, 10 real UNSW categories.
- No hyper-parameter tuning against the test set. Saved to `backend/model_store/unsw_nb15/` (`unsw_models.joblib`, `unsw_meta.json`), independent of the synthetic models.

## Measured results (held-out official testing partition, 82,332 flows; deterministic across runs)
Isolation Forest (binary, flag = attack): precision 0.876, recall 0.451, F1 0.596, ROC-AUC 0.820, false-positive rate 0.079.
Weak on most categories: detection rate Generic 0.94, Backdoor 0.27, Analysis 0.21, DoS 0.15, Worms 0.11, Fuzzers 0.11, Exploits 0.10, Reconnaissance 0.02, Shellcode 0.00.

Random Forest (10 classes): accuracy 0.722, macro-F1 0.511, weighted-F1 0.765, macro ROC-AUC (one-vs-rest) 0.949.
Per-class F1: Normal 0.812, Analysis 0.005, Backdoor 0.081, DoS 0.269, Exploits 0.699, Fuzzers 0.380, Generic 0.982, Reconnaissance 0.857, Shellcode 0.365, Worms 0.659.
As attack-vs-normal (1 − P(Normal)): precision 0.800, recall 0.983, F1 0.882, ROC-AUC 0.981, false-positive rate 0.302 (many Normal flows labelled Fuzzers: 9,337).

De-duplicated test (73,791 rows kept, 8,541 removed): RF accuracy 0.757, macro-F1 0.542; IF F1 0.621, ROC-AUC 0.822.

Timing: IF training ≈ 1 s, RF training ≈ 7 s, data loading ≈ 6–7 s; inference 22 ms (IF) and 5 ms (RF) per 1,000 flows.
The full confusion matrix is in `unsw_meta.json` and the UI.

## Limitations
- These are honest but modest numbers; Analysis, Backdoor and DoS are heavily confused with each other, and the false-positive rate of the RF is high.
- UNSW-NB15 is 2015 lab-generated traffic. Metrics describe that dataset only and say nothing about the RVCE campus.
- Flow features are not campus telemetry; there is no flow → campus-component mapping. Public alerts are **replays of held-out test flows**, not live traffic.
- A public attack category is never mapped to a campus scenario. The analyst chooses scenario and entry component and must confirm; the entry probability is the scenario's own value, **never the ML confidence**.

## How to reproduce
1. Download the two CSVs into `backend/data_public/unsw_nb15/` (or set `IMPACTGRAPH_PUBLIC_DATA_DIR`).
2. `POST /api/ml/public/train` or the "Train on UNSW-NB15" button (~30 s).
3. `POST /api/ml/public/alerts/generate` (or "Replay") then review and optionally trigger (`/api/ml/public/alerts/{id}/trigger`, `confirm=true`).
4. Tests: `backend/tests/test_ml_public.py` (30 tests; 3 use the real files and skip if absent). Smoke: 15 public-mode checks.
