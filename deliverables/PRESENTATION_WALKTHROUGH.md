# OffensiveX — Presentation Walkthrough

Prepared 2026-12-06 from the repository (code, `backend/models/*`, `docs/roadmap/current-status.md`) and by loading the three model artifacts with `backend/.venv`. Where an older document disagrees with the code, the code wins and this file says so. Status words follow `docs/Guardrail.md` §7: IMPLEMENTED, TESTED, VERIFIED, EXPERIMENTAL, MOCKED.

---

## 1. The 60-second pitch

OffensiveX is an AI-assisted penetration-testing platform for **authorized** targets only. An operator registers a target and a written scope; a second person (separation of duties) approves it. An orchestrator then runs specialised agents. An LLM decides *which* read-only tool to run next; every call passes through a **Tool Registry → Scope Guard → Sandbox** gate. Tool output becomes observations, observations become findings, findings are re-checked and optionally validated. A **deterministic** attack-graph engine and a **deterministic** risk engine turn findings into attack paths and a 0–10 risk score. A report (JSON/Markdown) is produced, viewable in a React dashboard or a CLI.

The differentiator is **bounded agency**: the LLM can pick tools but can never create a finding, set a severity, set a risk score, widen scope, or confirm its own claim. Separately, three **scikit-learn models** trained on 187k real CVEs (a severity regressor, a severity classifier, and an exploit-likelihood model) give *advisory* estimates (CVSS score/band from text, and likelihood of CISA-KEV listing). They are EXPERIMENTAL and never change an authoritative field.

---

## 2. Three kinds of "intelligence"

| Kind | Where | Role | Can it change authoritative data? |
|---|---|---|---|
| LLM (OpenAI-compatible API; Anthropic provider exists but never run) | `agents/*`, `llm/*`, report summary | chooses tools, interprets results, writes the AI executive summary | No. Output is schema-validated and cross-checked against tool results |
| Deterministic code | tool adapters, `observations/normalizer.py`, `attack_graph/engine.py`, `risk/engine.py`, `vuln_match/*` | creates findings, graph paths, risk scores | Yes — this is the only layer that does |
| Trained ML (scikit-learn) | `ml_advisory/*`, `backend/models/` | advisory estimates for CVE findings | No. Separate response field, labelled estimate |

---

## 3. Architecture

```
CLI / React dashboard ──HTTP + cookie + CSRF──► FastAPI routers (transport only)
                                                   │
                                           services/* (business logic)
                                                   │            │
                                              PostgreSQL     pipeline thread
                                                                │
        Orchestrator ─► Recon ─► Vulnerability ─► Investigation ─► Validation (opt-in)
                              │ each agent = LLM decision loop (AgentSession)
                              ▼
                        Tool Registry ─► Scope Guard + Network Guard ─► adapters ─► authorized target
                              │                                     (sandbox: Docker, optional tools)
                              ▼
                  Observation normalizer ─► Findings (+ Evidence)
                              ▼
          vuln_match (version → CVE, deterministic, no LLM)
                              ▼
        Attack-graph engine (rules v2) ─► Risk engine (risk_model_v2) ─► Report builder
```

Layering rule: routers hold transport only; `services/` hold logic; engines contain no LLM imports.

### The agents — be precise
The design names seven agents. In code:
- **LLM-driven:** Recon, Vulnerability, Investigation, Validation.
- **Deterministic, not LLM:** Attack Graph, Risk.
- **Reporting:** deterministic assembly + one LLM "Executive Summary (AI-generated)" that is checked for grounded citations.
- Orchestrator is a sequential in-process stage runner (status PARTIAL: no queue, retries or concurrency).

### Tool adapters present
`dns_resolution`, `http_probe`, `security_header_scan`, `cookie_flag_scan`, `cors_scan`, `tls_certificate_scan`, `tls_configuration_scan` (testssl, deep), `web_crawl` (katana, deep), `zap_passive_scan` (deep), `port_scan` (Nmap in sandbox, deep), source/image scans (hadolint, syft, checkov), three AWS checks (**MOCKED**, never run against real AWS), each web class with a paired `*_validation` check.

---

## 4. One run, end to end

1. **Target + scope** — `POST /targets`, then an authorization with scope rules (`domain:host@port`), an attestation and an expiry.
2. **Separation of duties** — an analyst cannot approve; `AUTHORIZATIONS_DECIDE` is an admin permission (observed: HTTP 403, then approve as admin).
3. **Assessment** — refused unless an approved, unexpired, non-revoked authorization with non-empty scope exists. Authorization is re-checked on **every tool call**.
4. **Recon agent** — LLM picks `dns_resolution`/`http_probe` for in-scope hosts.
5. **Vulnerability agent** — LLM picks scanners; the **normalizer** (code) creates findings, de-duplicated by fingerprint `(assessment, asset, source, component)`. The agent cannot originate a finding.
6. **Version → CVE matching** (`vuln_match/matcher.py`, ADR-029) — banners/headers are fingerprinted (e.g. Apache 2.4.x), matched against CVE records by CPE range. Matched findings get `cve`, `cwe`, `cvss_score`, `cvss_vector`, `description` written verbatim from the record, status `SUSPECTED`, confidence 0.5 (0.3 if a distro marker suggests back-ported fixes). A version match is a *lead*, never a confirmed vulnerability.
7. **Investigation agent** — re-checks each finding with the same read-only capability, writes Evidence, moves `DISCOVERED→SUSPECTED→INVESTIGATING`. It cannot output `CONFIRMED`/`REJECTED` (not representable in its schema). Its `still_present` claim must match what the tool saw, or the run fails.
8. **Validation agent** — only if the assessment's validation flag is on; only pre-reviewed non-destructive checks; the only path to `CONFIRMED`/`REJECTED`. A finding with no evidence cannot be confirmed.
9. **Attack graph** (`RULES_VERSION = "v2"`) — deterministic rules, e.g. missing X-Frame-Options → clickjacking-assisted action; `cve-network-unauth-*` rules for network-reachable CVEs (read from the CVSS vector). Bounded BFS path search. Edge evidence level (`verified/observed/inferred/potential`) is derived from the causing finding's real status; "no path found" is never presented as "safe".
10. **Risk** (`risk_model_v2`, ADR-030):
    ```
    v1 = severity_weight*10 × confidence × (criticality + exposure)/2 × graph_factor
    exploit_factor = 1.5 if CVE in imported CISA KEV
                     1 + 0.5×EPSS if an EPSS score is imported
                     1.0 otherwise
    risk = clamp(v1 × exploit_factor, 0, 10)      bands: ≥7.5 critical, ≥5 high, ≥2.5 medium
    ```
    Deterministic, monotonic, every default is flagged in `unknowns_defaulted`, `heuristic_not_validated: true` is stored in each breakdown. KEV/EPSS data is imported offline (feeds currently **MOCKED** with synthetic data).
11. **Report** — immutable snapshot, JSON + Markdown, untrusted content escaped, AI summary grounding-checked.
12. **Delivery** — dashboard (`/dashboard`): overview, targets/authorizations, assessments, findings, attack paths (drawn graph), reports, audit; plus the `offensivex` CLI (exit codes 0–7).

Cross-cutting: argon2id passwords, HttpOnly/SameSite=Strict cookie sessions, CSRF, login throttle, three roles with a central permission map, append-only audit log, PostgreSQL as the source of truth, each stage commits so a later failure keeps earlier findings.

---

## 5. The LLM layer

- **Provider interface** `llm/providers/`: OpenAI-compatible (httpx) and Anthropic (SDK). Currently configured in `backend/.env`: Groq endpoint, model `openai/gpt-oss-120b`. Earlier verified runs used Google Gemini (`gemini-3.1-flash-lite`) and a local Ollama model (`scripts/ofx-hivedesk.Modelfile`, tuned for an 8 GB RTX 4060). The **Anthropic provider is tested with fakes only**.
- **Prompt construction:** trusted section (scope, ids, agent job) + untrusted section (tool output, headers, history) fenced in `<untrusted_data>` and clipped. Prompt cap 60,000 chars; prompts are never logged.
- **Decision loop** (`AgentSession`): model returns a Pydantic-schema decision (capability + parameters) → check it is in *this agent's* toolset → request pre-validation (errors fed back to the model) → Registry → Scope Guard/Network Guard → adapter → parsed result back. Bounded steps; invalid output → bounded retry (2) → fail. Timeout 60 s; permanent errors not retried.
- **Output cross-checks:** investigation `still_present` must match the tool; validation verdict must match the check; the summary must cite real findings.
- **Prompt-injection posture:** tool output is data; the model cannot widen scope or use a capability outside its toolset; findings and scores come only from code.
- **No fallback:** with the LLM disabled, agents do not run (no mocking in production).
- **Honest evidence:** the suite tests agent *mechanics* with a scripted model. Real models have run only against local lab pages. A formal real-model evaluation on 2026-12-01 **did not meet its pass mark on attempt 1** (`docs/roadmap/agent-evaluation.md`).

---

## 6. The trained ML models

### 6.1 Dataset
- **Source:** Kaggle `afr1ste/nvd-cve-cvss-kev-vulnerabilities-2020-2026` (listed CC0; not independently verified). Derived from NVD, CISA KEV, FIRST EPSS.
- **File:** `nvd_cve_records.parquet`, 41,842,471 bytes, **201,542 rows × 106 columns**, SHA-256 `01b7a22d…`, fingerprint `85bab2ed…`. Snapshot date 2026-04-28.
- **Not on this machine** — the repo holds only metadata, so training could not be reproduced here. What *was* verified: the stored `metrics.json` equals the Kaggle output byte for byte; the three `.joblib` SHA-256s equal the configured pins; the artifacts load and predict.
- **Row accounting (severity):** 201,542 − 7,063 NVD "Rejected" − 6,536 with no CVSS v3.x = **187,943**; class NONE dropped for classification (3 rows). No malformed/duplicate ids, no missing descriptions or dates.
- **Splits (chronological by publication date, seed 42):**
  - Severity 70/15/15 → 131,560 / 28,191 / 28,192.
  - Exploit: train 2020-01-02…2024-03-27 (95,287 rows, 269 positives), validation 2024-06-25…2025-01-30 (23,819 / 83), test 2025-04-30…2026-01-28 (35,691 / 104), with **90-day embargo gaps**. 178,466 eligible CVEs after dropping those published within 90 days of the snapshot.
- Random stratified splits were run for comparison only: MAE ≈ 0.86 (random) vs ≈ 1.02 (chronological). Random splits flatter the model; the headline uses chronological.
- Notebooks: `notebooks/01_cve_severity_prediction.ipynb`, `02_…`, `03_…`, run on Kaggle CPU (`FAST_DEV=False`). **The notebooks contain no saved cell outputs**; results live in `artifacts/ml-research/` (git-ignored) and `backend/models/*/metrics.json`.

### 6.2 Models 1 and 2 — CVE severity (regressor + classifier)
**Task:** estimate the CVSS v3.1 base score (0–10) and band (LOW / MEDIUM / HIGH / CRITICAL) from the **CVE description + CWE only**. The official score is a deterministic function of the vector (a random forest reconstructs it with MAE 0.0076, R² 0.998) — that benchmark proves the label, not predictive ability. The real, hard question is: *how much severity is in the text?*

**Architecture (printed from the artifact):** one scikit-learn `Pipeline`:
```
ColumnTransformer
 ├─ text:  description_en → TfidfVectorizer(max_features=20000, ngram 1–2, min_df=5, sublinear_tf) → TruncatedSVD(64)
 ├─ cat:   OneHotEncoder(handle_unknown='infrequent_if_exist', min_frequency=50) on source_identifier, primary_cwe_id
 └─ num:   pass-through (FunctionTransformer, no scaling — trees do not need it) on 18 columns:
           desc_length, desc_words + 16 regex keyword flags (kw_rce, kw_sqli, kw_xss, kw_memory,
           kw_auth_bypass, kw_privesc, kw_dos, kw_traversal, kw_csrf, kw_infoleak, kw_remote,
           kw_local, kw_unauth, kw_auth, kw_user_interaction, kw_exploit_public)
→ HistGradientBoostingRegressor / HistGradientBoostingClassifier
   (max_iter=200, max_leaf_nodes=63, l2_regularization=1.0, early_stopping=False, random_state=42)
```
21 input columns → **393 engineered features** after preprocessing (64 SVD + one-hot categories + 18 numeric). Both boosters used all 200 rounds (`n_iter_ = 200`, no early stopping), so more rounds might help; this was not explored. Candidates compared — regression: dummy mean, Ridge (α=3), random forest, HGB; classification: dummy prior, logistic regression, random forest, HGB. HGB selected for both.

**Why this design:** TF-IDF+SVD compresses text into 64 dense dimensions that tree models handle well; keyword flags inject domain knowledge cheaply; HGB handles mixed numeric/categorical features and is fast on 130k rows.

**Leakage controls:** every `cvss_*`, `epss_*`, `kev_*`, `vuln_status`, `last_modified` column is dropped; the loader *rejects* forbidden columns rather than coercing.

**Test results (chronological holdout, 28,192 CVEs):**

| Metric | Model | Baseline |
|---|---|---|
| MAE | **0.987** (95% CI 0.977–0.997) | dummy 1.436 |
| RMSE / R² | 1.328 / **0.407** | |
| within ±0.5 / band accuracy | 37.4% / 64.5% | |
| Classifier macro-F1 | **0.519** (CI 0.512–0.526) | dummy 0.156 |
| accuracy / balanced accuracy | 0.624 / 0.569 | |
| ROC-AUC (OvR macro) / PR-AUC | 0.829 / 0.567 | |
| per-class F1 L/M/H/C | 0.157 / 0.710 / 0.595 / 0.484 | |

Permutation importance (MAE increase): `description_en` 0.332, `primary_cwe_id` 0.112, `kw_sqli` 0.066, `kw_xss` 0.052, `kw_rce` 0.050, `kw_remote` 0.043.

**Read honestly:** better than the baseline, but R² 0.41 means text explains under half the variance. LOW is only ~3% of rows (F1 0.157). Live probe: "Minor cosmetic text issue in help page" returned 6.5 / MEDIUM. Hence "advisory estimate for CVEs without an official score", never a replacement for the calculator.

### 6.3 Model 3 — Exploit likelihood
**Task:** probability that a CVE is added to **CISA KEV within 90 days of NVD publication** (a proxy for "attackers use this"). Negative means "not recorded in KEV in the window", *not* "never exploited". Prevalence ≈ **0.30%** (532 positives of 178,466).

**Architecture (printed from the artifact):** `bundle = {pipeline, calibrator, threshold, …}`:
```
ColumnTransformer
 ├─ text: TfidfVectorizer(20000, ngram 1–2, min_df=5, sublinear_tf)   # raw sparse TF-IDF, no SVD
 ├─ cat:  OneHotEncoder(min_frequency=30) on c3_AV, c3_AC, c3_PR, c3_UI, c3_S, c3_C, c3_I, c3_A,
 │        source_identifier, primary_cwe_id
 └─ num:  SimpleImputer(median) → StandardScaler on 20 columns:
          cvss3_score, has_cvss3, desc_length, desc_words, 16 kw_* flags
→ LogisticRegression(C=3.0, class_weight='balanced', max_iter=500)
→ IsotonicRegression calibrator (out_of_bounds='clip')
→ flag = calibrated_probability ≥ 0.01003
```
31 input columns → **20,362 engineered features** (20,000 TF-IDF terms/bigrams + 362 one-hot/numeric); the logistic regression has one coefficient per feature plus an intercept of −5.26. Candidates: dummy, logistic regression (C=0.1), `logreg_text` (selected on validation), random forest, HGB; tree models scored lower on test (PR-AUC ≈ 0.03).

**Design decisions to defend**
- *Leakage guard:* sentences that state exploitation evidence ("exploited in the wild", "zero-day", "actively exploited"…) are removed from the text before featurising, otherwise the model reads the answer. CVSS v2, v4, EPSS, KEV and date columns are forbidden.
- *Metrics:* with 1 positive per ~340 rows, accuracy and ROC-AUC mislead, so the evaluation uses **PR-AUC**, recall@k%, lift and calibration.
- *Calibration:* isotonic regression chosen over Platt by validation CV Brier (0.003383 vs 0.003393). Raw logistic output with `balanced` weights is over-confident (Brier 0.00721); calibrated Brier is 0.00280 vs 0.00291 for "always predict the prevalence".
- *Threshold:* policy "recall target 0.8" picked on **validation** → 0.01003.

**What the logistic regression learned (largest coefficients, standardized features, read as correlation not cause):**
- Strongly positive: vendor/product words — `infrastructure`, `windows search`, `zimbra`, `ivanti`, `ios`, `in v8`, `environment variables` — and the CNA `secure@citrix.com`.
- Strongly negative: `tvos`, `watchos`, `server spoofing`, `component elevation`, CWE-269, CWE-73, `cvss AV:P` (physical access), `kw_csrf`, CNA `ics-cert@hq.dhs.gov`.
- Takeaway for the viva: much of the signal is "which vendors/products get exploited", which is real but **drifts over time** and is not a causal property of the bug. That is why recall is only moderate and why the model card forbids reading importances causally.

**Split arithmetic:** the three splits sum to 154,797 rows and 456 positives; the 90-day embargo gaps between them (plus the dropped censoring window) remove about 23.7k rows and 76 of the 532 positives from 178,466 eligible CVEs.

**Test results (chronological holdout, 104 positives):**

| Metric | Value |
|---|---|
| PR-AUC | **0.0775** (CI 0.046–0.125); chance 0.0029; rank-by-CVSS 0.0121 |
| ROC-AUC | 0.915 (CI 0.888–0.933) |
| at threshold 0.01003 | TP 75, FP 2,695, FN 29, TN 32,892 → recall **0.721**, precision **0.027**, 7.8% of CVEs flagged |
| recall@1 / 2 / 5 / 10 % | 0.23 / 0.375 / 0.54 / 0.74 (lift 23× at top 1%) |

**Read honestly:** ~27× better than chance on PR-AUC, but low in absolute terms; precision 2.7% means it is a **triage ordering tool** ("review these 7.8% first and catch 72% of the later-KEV CVEs"), not a detector. A hindsight-contaminated EPSS reference scores 0.244, so EPSS is stronger.

### 6.4 Model 4 — contextual risk prioritisation: *not trained*
Notebook 03's suitability gate **failed**: public datasets contain no asset criticality/environment outcomes or analyst priorities. No model was trained; nothing from it is a measured result. Risk therefore stays the deterministic `risk_model_v2`. Saying this clearly is a strength: the project refused to fake a model.

### 6.5 Known limitations of the ML work
- Only 269 / 83 / 104 positives per split → wide CIs.
- Exploit features use NVD state "as of the snapshot"; scores can be added after publication (residual leakage risk).
- CVEs listed in KEV *before* publication count as positives (unpredictable by construction).
- `model_comparison.csv` shows test PR-AUC 0.097 (CI 0.055–0.151) for `logreg_text` on its raw output (that row's Brier equals the raw 0.0072), vs 0.0775 for the calibrated bundle in `metrics.json`. The confidence intervals overlap heavily. A plausible reason is that isotonic regression is a step function, so it creates ties among scores and can degrade ranking metrics. **That is plausible, not traced** — say exactly that if asked.
- No out-of-time re-validation, no stakeholder threshold sign-off, no security review of the loader (contract §9 gates not all met).
- Model cards: EXPERIMENTAL, "not for production".

---

## 7. How the models run at inference

Entry point: `ml_advisory.service.get_advisories(cve, description, cvss_vector, cwe)`, exposed as `GET /api/v1/findings/{id}/ml-advisory`.

1. **Gate:** returns `[]` unless `ML_ADVISORY_ENABLED` is true (default **false**; it is `true` in this machine's `backend/.env`), the id matches `CVE-YYYY-N{4+}`, and a non-empty description exists.
2. **Which model runs:**
   - Finding has **no CVSS vector** → severity models run (regressor → clipped 0–10 score, classifier → band) *and* exploit model runs.
   - Finding **has a vector** → severity models are **skipped** (the deterministic calculator is authoritative); only the exploit model runs.
   - **Consequence today:** the only code that sets `Finding.cve` is `vuln_match/matcher.py`, and it keeps only CVE records that have both a score and a vector (it will not invent a severity). So every CVE finding a scan can create carries a vector, the severity regressor and classifier have **no reachable path from a scan**, and only the exploit model can fire. The severity models are currently reachable only by calling the service or the endpoint on a finding that has a CVE and description but no vector (for example data entered or seeded by hand). Future work: create unscored-CVE findings with an ML estimate attached, which is exactly the case the regressor was built for.
3. **Load safety (first call only, then cached):** joblib is pickle (code execution), so an artifact is loaded only if its **SHA-256 equals an operator-pinned value** (`OFFENSIVEX_ML_ARTIFACT_PINS`), scikit-learn major.minor equals the training version (1.6.x), the schema name/version matches, and the artifact is not `fast_dev`. Any failure → "no advisory" + a structured warning; the request never fails.
4. **Input validation (`ml_advisory/features.py`)** is a port of the notebooks' `prepare_inputs` so train and serve cannot drift. Unknown or leakage-prone columns raise. CWE must match `CWE-\d+` or `NVD-CWE-(noinfo|Other)`, else treated as unknown. For the exploit model: parse the vector, compute the official CVSS v3.0/3.1 score if absent, scrub exploitation statements, add length and 16 regex flags.
5. **Predict:** severity → `Pipeline.predict`; exploit → `pipeline.predict_proba[:,1]` → `IsotonicRegression.predict` → compare to threshold.
6. **Response envelope:** `is_estimate: true`, `model_id`, versions, artifact SHA, training-dataset fingerprint, `degraded_inputs` (e.g. `source_identifier` is never supplied → "unknown" category), `estimate_meaning` text, `known_exploited_check: "not_performed"`, `limitations_ref: model_card.md`.
7. **Hard rule:** nothing here reads or writes `Finding.severity`, `cvss_score`, `status`, `risk_score`, evidence or graph state.

Latency measured (venv, sklearn 1.6.1): 3.96 s cold load, ~55–400 ms warm.

### Integration status — be accurate
- **Older docs are stale on one point.** `ML_AI_AUDIT.md` (2026-10-17) says nothing produces CVE findings. Since wave 1 (2026-11-27) `vuln_match` writes `cve`, `cwe`, `cvss_*` and `description` onto matched findings, so the path *can* feed the advisory. But the **NVD feed is MOCKED (no real NVD import yet)**, and no real-data CVE run has been done.
- The advisory is **not** called inside the assessment pipeline, the report builder, the CLI or the dashboard. The dashboard's tools page lists `ml_advisory` as a card (status EXPERIMENTAL) but does not call the endpoint; the dashboard's ML Proof page shows static numbers copied from the stored metrics.
- Wired and tested: endpoint, loader, feature port (`tests/unit/test_ml_advisory.py`, `tests/integration/test_ml_advisory_api.py`).
- **Demo caution:** run `uvicorn` from `backend/.venv`. Under the global Python (scikit-learn 1.3.2) the loader refuses the artifacts and every advisory is `[]`.

---

## 8. Guardrails to name out loud

Default-deny scope; authorization checked on every tool call; Scope Guard + Network Guard (IP-pinned connections, private targets only if explicitly allowed); read-only by default; validation opt-in and only pre-reviewed non-destructive checks; LLM cannot create findings or scores; never fabricate evidence/CVE/CVSS; `inferred/potential` edges never presented as compromise; "no path" never means "safe"; "KEV = false" never means "not exploited"; no secrets in code/logs; sandbox containers non-root, read-only FS, no network by default, resource limits, wall-clock kill; egress filter for scanners (ADR-031).

---

## 9. Honest status (say this before they ask)

- Backend tests: latest recorded full run **2,487 passed, 1 skipped, 3 deselected, 1 xfailed** (24 min), `ruff` and `mypy src` clean (current-status.md, 2026-12-01). Recorded in the status doc; **not re-run for this document**. None of the recent passes were independently reviewed.
- Real LLM behaviour: demonstrated on local lab pages only; formal evaluation missed its pass mark on attempt 1. Anthropic provider never run.
- NVD, KEV, EPSS feeds: synthetic/MOCKED. AWS checks: MOCKED, never run against real AWS.
- ML models: real training on real data, but modest and EXPERIMENTAL; not wired into the live pipeline.
- Dashboard: type check, 46 component tests, production build; the overview, findings, attack graph, report summary and cancel flow were seen in a browser against real runs (2026-11-30). No E2E suite. Last demo rehearsal (`scripts/demo.py --clean --rehearse --local-llm`, local model `ofx-hivedesk`) passed: 3 findings confirmed, risk 3.75 / 2.5 / 2.5, scan 313 s.
- Notebook 03: trained nothing, by design.
- Some documents (api, findings, tool-registry, agents, README) lag the code; `docs/roadmap/current-status.md` is the declared source of truth.

---

## 10. Likely questions and short answers

**Why not use the official CVSS calculator instead of a regressor?** We do whenever a vector exists, and the service skips the regressor in that case. The regressor is designed for CVEs published *without* a score. Honest caveat: today's version matcher only creates findings for CVEs that already have a score and vector, so the regressor is not reachable from a scan yet; wiring it to unscored CVEs is the next step.

**When does your severity model actually run?** Only when something calls the advisory endpoint on a finding with a CVE and description but no vector. No current scan path produces such a finding. The exploit model is the one reachable from scan-produced findings.

**Why a chronological split?** Production predicts *future* CVEs from past ones. Random splits leak era-specific wording and templates. In the split-sensitivity experiment, MAE was about 1.02 with a chronological split vs 0.86 with a random one (the experiment's own numbers; the headline model's chronological test MAE is 0.987). We report the honest one.

**Why PR-AUC and not accuracy/ROC-AUC for exploit likelihood?** 0.3% positives: predicting "never" is 99.7% accurate. ROC-AUC (0.915) is flattered by the huge negative class. PR-AUC (0.0775 vs chance 0.0029) shows real but modest skill.

**Why isotonic calibration?** `class_weight='balanced'` inflates probabilities (raw Brier 0.0072, worse than predicting the base rate). Isotonic is monotonic, non-parametric, and won on validation Brier over Platt. Side effect: it maps many low scores to exactly 0.0, so a probability of 0.0 means "below the model's resolution", not "safe".

**Why a recall-target threshold?** For triage, missing a later-exploited CVE costs more than reviewing extra ones. Threshold fixed on validation (recall 0.8), test recall came out 0.72 — the gap is shown, not hidden.

**How do you prevent leakage?** Drop `cvss_*`/`epss_*`/`kev_*`/`vuln_status`/`last_modified` for severity; scrub exploitation sentences for exploit; 90-day embargo between splits; drop CVEs within one horizon of the snapshot; the serving code rejects forbidden columns. Residual risks are listed in §6.5.

**Why did notebook 03 train nothing?** The suitability gate checks for contextual labels; none exist publicly. Training on synthetic labels would only learn our own formula.

**Why is ML advisory-only?** R² 0.41 and precision 2.7% are triage-grade. The guardrails say scores come from the deterministic Risk Agent; the contract forbids ML from touching `severity`, `risk_score` or `status`.

**Why is the 0.097 vs 0.077 PR-AUC different?** The 0.097 row is the raw logistic output, the 0.0775 is after isotonic calibration; the intervals overlap heavily (0.055–0.151 vs 0.046–0.125). Isotonic regression is a step function, so ties can reduce ranking quality — plausible, not traced. Say that.

**What did the exploit model actually learn?** Mostly which vendors and products get exploited (Citrix, Ivanti, Zimbra, Windows components) and which do not (tvOS, watchOS, ICS advisories). It is a useful prior, but it will drift as attacker focus shifts, which is why it is advisory and labelled EXPERIMENTAL.

**What stops the LLM from attacking something out of scope?** It never touches the network. It requests a capability; code checks the agent's toolset, then Registry, Scope Guard and Network Guard against the approved authorization, on every call. Out-of-scope calls are denied and logged as `ToolExecution` rows.

**What if the LLM lies or is prompt-injected by a web page?** Page content is fenced as untrusted data; output must match a schema; `still_present` and verdicts are cross-checked against what the tool measured; the model cannot create findings or scores.

**Is it exactly "autonomous"?** Bounded agency: the LLM chooses among a small allowed toolset inside an approved scope; humans approve scope and may override findings.

**What's original?** The data model, finding lifecycle with enforced transitions, scope/authorization gating, deterministic attack-graph with evidence levels and the risk model, plus the leakage-controlled ML research. The agent-over-tools pattern is shared with public projects (the design doc credits Strix).
