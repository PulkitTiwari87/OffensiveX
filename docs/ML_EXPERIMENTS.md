# ML Experiments

Audit 2026-10-17. Three result classes are kept separate: **A. recorded** (from the Kaggle run, 2026-10-14), **B. newly reproduced here**, **C. could not be reproduced**.

## C. Could not be reproduced

Training/evaluation need `nvd_cve_records.parquet` (201,542 × 106, 41.8 MB, Kaggle dataset `afr1ste/nvd-cve-cvss-kev-vulnerabilities-2020-2026`). It is **not on this machine** and no network download was attempted. Therefore the metrics in A could not be recomputed, and dataset statistics not already recorded (missing-value rates, duplicate counts beyond the exclusion ledger, class balance of untouched columns) were **not computed**.

## B. Reproduced / verified here

| Check | Command / method | Result |
|---|---|---|
| Artifact integrity | `sha256sum backend/models/*/models/*.joblib` | all 3 equal the pins in `backend/.env` (`6a4346f3…`, `ca6b0f4d…`, `4ddcc554…`) — PASS |
| Recorded metrics are the Kaggle ones | `cmp backend/models/<slot>/metrics.json artifacts/…/extracted/…/metrics.json` | byte-identical for both slots — PASS |
| Environment match | venv: scikit-learn 1.6.1 / numpy 2.1.3 / pandas 2.3.3 / joblib 1.6.0 = training pins; global Python (used by the server on :8000): scikit-learn 1.3.2 → loader would refuse | recorded |
| Live inference | `ml_probe.py` calling `service.get_advisories()` with the real settings | see table below — PASS (runs; quality not assessed) |
| Real-scan integration | `GET /findings/{id}/ml-advisory` for a scanner finding | `[]` (no CVE) — expected; **ML not exercised by real scans** |

Inference probes (synthetic CVE text; ids `CVE-2099-*` are fake):

| Input | Severity advisory | Exploit advisory | Latency |
|---|---|---|---|
| remote unauth heap-overflow RCE text, CWE-122, no vector | 9.1 / CRITICAL | KEV prob 0.0, flag False | 3.96 s (cold load) |
| local info-leak w/ user click, vector given, CWE-200 | not offered (vector present → deterministic score authoritative) | 0.0012, flag False | 55 ms |
| "Minor cosmetic text issue in help page", no CWE | 6.5 / MEDIUM | 0.0, flag False | 396 ms |
| no CVE id | `[]` | `[]` | — |

Observation: the third input is clearly low-impact yet gets MEDIUM 6.5 — consistent with the model's weak R² (0.41) and LOW-class F1 (0.16).

## A. Recorded results (not re-run)

**Notebook 01 — severity** (187,943 rows after exclusions; chronological 70/15/15 = 131,560 / 28,191 / 28,192; seed 42; Kaggle CPU, 2,219 s)

| Metric (test) | Value | Baseline |
|---|---|---|
| Regression MAE | 0.987 (95 % CI 0.977–0.997) | dummy 1.436 |
| RMSE / R² | 1.328 / 0.407 | |
| within ±0.5 / band accuracy | 37.4 % / 64.5 % | |
| Classification accuracy / balanced acc. | 0.624 / 0.569 | |
| macro-F1 | 0.519 (CI 0.512–0.526) | dummy 0.156 |
| ROC-AUC (ovr macro) / PR-AUC | 0.829 / 0.567 | |
| per-class F1 LOW/MEDIUM/HIGH/CRITICAL | 0.157 / 0.710 / 0.595 / 0.484 | |
| Experiment A ("reconstruct score from the vector") | RF MAE 0.0076, R² 0.998 | benchmark only — not predictive ability |
| Split protocol sensitivity | chronological MAE ≈1.02 vs random-stratified ≈0.86 | random splits flatter the model |

**Notebook 02 — exploit likelihood** (178,466 eligible CVEs, 532 positives; splits train 95,287/269 pos, val 23,819/83, test 35,691/104; 90-day embargo)

| Metric (test, calibrated `logreg_text`) | Value |
|---|---|
| PR-AUC | 0.0775 (CI 0.046–0.125); chance 0.0029; rank-by-CVSS 0.0121; dummy 0.0026 |
| ROC-AUC | 0.915 (CI 0.888–0.933) |
| Brier | calibrated 0.00280 vs constant-prevalence 0.00291 (raw 0.00721) |
| @ threshold 0.01003 | TP 75, FP 2,695, FN 29, TN 32,892 → recall 0.721, precision 0.027, F1 0.052, flagged 7.8 % |
| recall@1/2/5/10 % | 0.23 / 0.375 / 0.54 / 0.74 |
| Candidate comparison (`model_comparison.csv`) | `logreg_text` selected on validation; HGB/RF/LogReg have lower test PR-AUC (≈0.03) |

**Notebook 03 — contextual risk:** gate failed ("no contextual-labels file supplied; public datasets contain no environmental outcomes or analyst priorities") → **no model trained**; outputs are deterministic `risk_model_v1` analysis and files named `*_SIMULATED.csv`. Nothing from it is a measured result.

Notebooks themselves contain **no saved cell outputs** (0 of 63 code cells); results exist only in `artifacts/ml-research/` (git-ignored) and `backend/models/*/metrics.json`.

## Leakage / validity checks (from recorded files)

Chronological splits with embargo; leakage tables list excluded columns; ablations (`ablation_feature_sets.csv`, `leakage_ablation.csv`) exist. Not independently re-checked here (no data). Concerns listed in [ML_AI_AUDIT.md §5](../ML_AI_AUDIT.md).
