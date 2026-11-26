# ML Feature Inventory

Sources: `backend/models/*/feature_schema.json`, `backend/src/offensivex/ml_advisory/features.py`. Audit 2026-10-17. See [ML_AI_AUDIT.md](../ML_AI_AUDIT.md).

## Model 1 & 2 — CVE severity (regressor + classifier)

**Target (not an input):** regression = CVSS v3.1 base score (0–10); classification = band derived from it (LOW/MEDIUM/HIGH/CRITICAL; `NONE` dropped, 3 rows).
**Columns passed to the models (`model_columns`, 21):**

| Feature | Meaning | Source at inference | Type / encoding | Derived? |
|---|---|---|---|---|
| `description_en` | English CVE description | finding `description` (required; rejected if empty) | text → TF-IDF 20k terms → SVD 64 | raw |
| `source_identifier` | CNA/NVD source of the record | **never supplied** → "unknown" category (listed in `degraded_inputs`) | categorical | raw |
| `primary_cwe_id` | weakness class | finding `cwe`; must match `CWE-\d+` or `NVD-CWE-(noinfo\|Other)`, else treated unknown | categorical | raw |
| `desc_length`, `desc_words` | size of description | computed from text | int32 | derived |
| `kw_rce, kw_sqli, kw_xss, kw_memory, kw_auth_bypass, kw_privesc, kw_dos, kw_traversal, kw_csrf, kw_infoleak, kw_remote, kw_local, kw_unauth, kw_auth, kw_user_interaction, kw_exploit_public` | regex keyword flags over lower-cased text (`FLAG_PATTERNS`) | computed from text | int8 0/1 | derived |

**Forbidden at inference** (rejected, not coerced): any column matching `cvss|score|severity|epss|kev|exploitab|impact|vuln_status|last_modified…` and any column outside `{description_en, source_identifier, primary_cwe_id}`.
Top permutation importances (MAE increase): `description_en` 0.332, `primary_cwe_id` 0.112, `kw_sqli` 0.066, `kw_xss` 0.052, `kw_rce` 0.050, `kw_remote` 0.043.

## Model 3 — Exploit likelihood

**Target:** CVE listed in CISA KEV within 90 days after NVD publication (negative = *not recorded in window*, not "never exploited").
**Allowed raw inputs:** `description_en`, `cvss_v3_vector`, `cvss_v3_base_score`, `source_identifier`, `primary_cwe_id`.

| Feature | Meaning | Preprocessing | Consumed? |
|---|---|---|---|
| `description_en` | description with sentences stating exploitation evidence **removed** (`EXPLOIT_STMT_PATTERN`) | scrubbed, then TF-IDF | yes |
| `cvss3_score` | v3 base score; if absent, recomputed from the vector with the official calculator | float, NaN if no vector | yes |
| `has_cvss3` | vector/score present | int 0/1 | yes |
| `c3_AV, c3_AC, c3_PR, c3_UI, c3_S, c3_C, c3_I, c3_A` | CVSS v3 metric values from the vector | categorical, `MISSING` if unparsable | yes |
| `desc_length`, `desc_words`, 16 `kw_*` flags | as above | derived | yes |
| `source_identifier`, `primary_cwe_id` | as above | categorical | yes |
| `cvss_v2*`, `cvss_v40*`, `epss*`, `kev*`, `published`, `last_modified`, `vuln_status`, lag/label columns | — | forbidden / never passed | no |

(The exact `model_columns` list is stored inside the joblib bundle; the schema JSON lists the groups above.)

## What a real OffensiveX scan can supply today

Findings from the header scanner have no CVE, CWE or CVSS vector → **no feature set can be built → no advisory**. Contextual attributes (asset criticality, internet exposure) exist only in the deterministic `risk_model_v1` (`Target.default_criticality/default_exposure`, `Asset.criticality/exposure`); no ML model consumes them. Exploit availability / KEV / EPSS are not collected by the application.
