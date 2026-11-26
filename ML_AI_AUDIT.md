# OffensiveX — ML and AI Audit

Audit date 2026-10-17. Details: [feature inventory](docs/ML_FEATURE_INVENTORY.md) · [experiments](docs/ML_EXPERIMENTS.md) · [datasets](docs/DATASET_AND_FEATURES.md).

## 1. Three kinds of "intelligence" in OffensiveX

| Kind | Where | Used by the running pipeline? |
|---|---|---|
| **LLM reasoning** (Gemini `gemini-3.1-flash-lite` via the OpenAI-compatible provider, configured in `backend/.env`) | `agents/*`, `llm/*`, report executive summary | **Yes** — verified: a real run drove Recon → Vulnerability → 3× Investigation |
| **Deterministic code** | tool adapters, normalizer, `attack_graph/engine.py`, `risk/engine.py` (`risk_model_v1`) | **Yes** — creates findings, graph paths, risk scores |
| **Trained ML** (scikit-learn) | `ml_advisory/*`, artifacts in `backend/models/` | **No, not in practice** (see §3) |

## 2. Model inventory

| # | Model | Task | Algorithm | Artifact | Trained | Integrated | Used by running app |
|---|---|---|---|---|---|---|---|
| 1 | CVE severity **regressor** | regression: CVSS v3.1 base score from description/CWE | `HistGradientBoostingRegressor` (lr 0.1, max_leaf_nodes 63) over TF-IDF(20k)+SVD(64)+categoricals+keyword flags | `backend/models/severity/models/severity_regressor.joblib` | Yes, Kaggle 2026-10-14, full data | `GET /findings/{id}/ml-advisory` | Only if a finding has a CVE + description and no CVSS vector |
| 2 | CVE severity **classifier** | 4-class band LOW/MEDIUM/HIGH/CRITICAL | `HistGradientBoostingClassifier` (max_leaf_nodes 63), same features | `severity_classifier.joblib` | Yes | same | same |
| 3 | **Exploit likelihood** | binary: CVE added to CISA KEV ≤90 days after NVD publication | `logreg_text` (logistic regression on text + CVSS metrics + flags) + isotonic calibration; threshold 0.01003 (recall target 0.8 on validation) | `exploit_likelihood_bundle.joblib` | Yes | same | Only for findings with CVE + description |
| 4 | **Contextual risk prioritization** | proposed | — | none | **No. Suitability gate failed**: no contextual labels exist in public datasets | — | No |

Evidence: `backend/models/*/{metrics,target_definition,threshold,feature_schema}.json`, `artifacts/ml-research/*/hyperparameters.json`, `notebooks/0{1,2,3}_*.ipynb`, `ml_advisory/service.py`.

Inference entry point: `offensivex.ml_advisory.service.get_advisories()`. It unpickles a joblib file only if its SHA-256 equals the pin in `OFFENSIVEX_ML_ARTIFACT_PINS`, scikit-learn major.minor equals the training version, and the artifact is not `fast_dev`; any failure returns `[]`. Training entry points: only the notebooks (run on Kaggle); there is no training script in `backend/`.

## 3. Integration status — the important finding

- The endpoint is wired: `GET /api/v1/findings/{id}/ml-advisory`. **Verified live** on a real finding: `ml_advisory: []`.
- Why empty: the only implemented finding class (missing security headers) has `cve = NULL`; `get_advisories` returns `[]` unless `cve` matches `CVE-YYYY-N{4+}` and a description exists. **Nothing in the code populates `Finding.cve` from a scan** (grep: `agents/vulnerability.py` mentions CVE only in a comment saying header gaps are not CVEs).
- The CLI and dashboard never call the advisory endpoint (grep of `frontend/src`, `cli.py`: no references).
- Calling the service directly (venv, scikit-learn 1.6.1, enabled, pins match) **works** on synthetic CVE text — see experiments §3. Under the global Python on :8000 (scikit-learn 1.3.2) it would refuse to load.
- To make it matter: add a CVE-producing discovery capability (e.g. service version → NVD lookup), store `cve/description/cwe/cvss_vector` on findings, surface the advisory in CLI/dashboard, and meet the §9 gates of `docs/roadmap/ml-integration-contract.md` (out-of-time revalidation, threshold sign-off, loader security review).

## 4. Model quality (recorded; not retrained here)

The full dataset (41.8 MB parquet, 201,542 × 106) is not on this machine, so training could not be reproduced. I verified instead: `backend/models/*/metrics.json` is byte-identical to the Kaggle extract; the three `.joblib` SHA-256s equal the configured pins; inference loads and runs. Headline test numbers (chronological split):

- Severity regressor: MAE **0.987**, R² **0.407** (dummy MAE 1.436). Classifier: macro-F1 **0.519** (dummy 0.156), accuracy 0.624; LOW-class F1 only 0.157.
- Exploit likelihood: PR-AUC **0.077** (95 % CI 0.046–0.125; chance 0.0029), ROC-AUC 0.915; at the chosen threshold recall 0.72 but **precision 0.027** (7.8 % of CVEs flagged). Ranking by raw CVSS gets PR-AUC 0.012; a hindsight-contaminated EPSS reference gets 0.244.
- The model cards label these EXPERIMENTAL, not for production.

Own probe: "Minor cosmetic text issue in help page" → 6.5 / MEDIUM; a remote unauthenticated heap-overflow RCE description → 9.1 / CRITICAL with KEV probability 0.0 (isotonic calibration maps many scores to 0). It is a text-similarity estimate, not an assessment.

## 5. Leakage review

Documented and mostly sound: severity drops all `cvss_*`, `epss_*`, `kev_*`, `vuln_status`, `last_modified`; exploit scrubs "exploited in the wild" sentences, applies a 90-day embargo between splits, and drops CVEs within one horizon of the snapshot. Residual risks: (a) exploit features use the CVSS v3 vector/score, and the model card says "features reflect current NVD state" (scores can be added after publication); (b) only 269/83/104 positives per split; (c) CVEs listed in KEV *before* publication count as positives; (d) `logreg_text` test PR-AUC in `model_comparison.csv` (0.097) differs from the calibrated bundle's `metrics.json` (0.077) — not explained in the files I read.

## 6. LLM architecture

| Aspect | Finding (source) |
|---|---|
| Providers | `llm/providers/openai_compat.py` (httpx; Gemini via base URL — verified), `anthropic.py` (SDK; **unverified**, no key) |
| Config | `OFFENSIVEX_LLM_*` in `core/config.py`; startup fails fast if enabled but incomplete; a Gemini model without base URL is rejected (key would reach api.openai.com) |
| Prompts | `llm/structured.py` `SYSTEM_PROMPT`; `agents/runtime.py` builds trusted/untrusted sections |
| Context | scope and ids (trusted); tool output, headers, history (fenced in `<untrusted_data>`, clipped) |
| Output | Pydantic schema per agent; invalid → bounded retry → fail |
| Tool use | model requests a capability + parameters; code checks the agent's allowed set, then Registry/Scope Guard; the model cannot create findings |
| Limits | timeout 60 s, 2 retries, output tokens 2048 default (8192 in `.env`), prompt cap 60 000 chars; permanent errors not retried; prompts never logged |
| Fallback | none — with the LLM disabled agents cannot run (no mocking) |
| Injection controls | fencing, toolset enforcement, scope guard, output cross-checks (investigation `still_present` must match the tool result; validation verdict must match the check) |
| Cost | real run: 5 agent runs + 1 summary in ~25 s; token counts are logged by the provider layer, not collected in this audit |

LLM prose is advisory (report summary labelled "AI-generated", citation-grounding checked); severity, confidence, risk and status come from deterministic code.
