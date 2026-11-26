# Datasets and Features

Audit 2026-10-17. Feature-level detail: [ML_FEATURE_INVENTORY.md](ML_FEATURE_INVENTORY.md).

## Datasets referenced

| Dataset | Source | Access | Size | License |
|---|---|---|---|---|
| `nvd_cve_records.parquet` | Kaggle `afr1ste/nvd-cve-cvss-kev-vulnerabilities-2020-2026`; derived from NVD, CISA KEV, FIRST EPSS | **Remote** (Kaggle notebook input); **not stored locally**; the repo holds only its metadata | 41,842,471 bytes; 201,542 rows × 106 columns; SHA-256 `01b7a22d…59d6024`; fingerprint `85bab2ed…e85ba` | "CC0 per Kaggle listing" (`dataset_metadata.json`); not independently checked |
| NVD (live API) | — | **Not used** by the application at runtime | — | — |
| Contextual labels (asset criticality/outcomes) | none exists | Notebook 03 expects a user-supplied file (`CONTEXT_LABELS_PATH = None`) | — | — |
| Lab fixture | `http.server` page on 127.0.0.1:8099 | Local, used only for the live run | 1 page | n/a |

The application itself ships no CVE database; its only runtime data is what tools observe and what operators enter.

## Row accounting (from `exclusion_ledger.csv`, notebook 01)

201,542 loaded → −7,063 NVD `Rejected` → 194,479 → no CVSS v3.1 (other/missing version) −6,536 → **187,943** analysis rows → classification drops class `NONE` (3 rows). Malformed ids 0, duplicate CVE ids 0, missing descriptions 0, missing dates 0 (as recorded). Notebook 02: 178,466 eligible CVEs after censoring CVEs published within 90 days of the 2026-04-28 snapshot.

## Targets

| Model | Target | Positive / classes |
|---|---|---|
| severity regressor | CVSS v3.1 base score | continuous |
| severity classifier | band | LOW 815 / MEDIUM 12,783 / HIGH 10,899 / CRITICAL 3,694 (validation counts) |
| exploit likelihood | KEV within 90 d of publication | 532 positives of 178,466 (≈0.30 %): train 0.282 %, val 0.348 %, test 0.291 % |

## Imbalance

Severity: LOW is ~3 % of rows and has F1 0.157. Exploit: ~1 positive per 340 rows; hence PR-AUC, recall@k, calibration and a recall-target threshold are used instead of accuracy.

## Split strategy

Chronological by `published_date`: severity 70/15/15 (131,560 / 28,191 / 28,192); exploit train 2020-01-02…2024-03-27, validation 2024-06-25…2025-01-30, test 2025-04-30…2026-01-28 with 90-day embargo gaps. Random stratified splits were also run for comparison only.

## Not computed here (data absent)

Per-column missing-value rates, duplicate rates across splits, column dtypes of all 106 columns. Recorded files (`leakage_table.csv`, `exclusion_ledger.csv`, `performance_by_year.csv`) are the only evidence available. The `.ipynb` files contain no saved outputs, so they cannot answer these either.

## Data that the running application stores

PostgreSQL tables listed in [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md): targets, authorizations/scope rules, assessments, assets, observations, findings (+ evidence), agent runs, tool executions, attack graph, reports, users, sessions, audit log.
