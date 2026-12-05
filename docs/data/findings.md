# Findings

Status: PLANNED
Related: [observations.md](observations.md) · [evidence-model.md](evidence-model.md) · [../security/validation.md](../security/validation.md)

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> DISCOVERED
    DISCOVERED --> SUSPECTED: correlated, awaiting investigation
    SUSPECTED --> INVESTIGATING: Investigation Agent picks it up
    INVESTIGATING --> SUSPECTED: inconclusive, left for later / reporting as unconfirmed
    INVESTIGATING --> CONFIRMED: Validation Agent check passes, or explicit analyst override
    INVESTIGATING --> REJECTED: Validation Agent check fails, or explicit analyst override
    CONFIRMED --> REPORTED
    REJECTED --> REPORTED
    INVESTIGATING --> REPORTED: validation disabled or inconclusive — reported as unconfirmed
    SUSPECTED --> REPORTED: reported as unconfirmed, if the assessment ends before investigation finishes
```

**Only two things can move a finding to `CONFIRMED` or `REJECTED`: the Validation Agent's checked outcome, or an explicit, audited analyst override** (see [../agents/investigation-agent.md](../agents/investigation-agent.md) and [../agents/validation-agent.md](../agents/validation-agent.md), both of which state this explicitly). Investigation alone — however strongly evidenced — never promotes a finding past `INVESTIGATING`. If an assessment has validation disabled (the default), an investigated finding's ceiling is `INVESTIGATING`, reported as **unconfirmed**, unless an analyst manually confirms or rejects it through the explicit override path. (An earlier version of this diagram allowed "strongly evidenced" findings to reach `CONFIRMED` without validation; that was a documentation contradiction, corrected here — see `roadmap/implementation-blueprint.md` §14.)

**Generating a report does not change a finding's status** (ADR-035, [../Decision.md](../Decision.md)), so an analyst can still confirm or reject an `INVESTIGATING` finding afterwards. The edges into `REPORTED` remain in the state machine, but nothing in the application takes them. Findings that an earlier version left `REPORTED` stay that way; reports and exports read their earlier verdict from report provenance (`finding_statuses`) or stored JSON, and say so when it was not recorded.

## Finding sources built today

The three newer web classes are `TESTED` against local lab servers only; CVE matching is `MOCKED` (synthetic data only).

| `source` | `affected_component` | Severity | Confidence | Re-check and validation | Attack-graph rule |
|---|---|---|---|---|---|
| `security_header_scan` | header name | medium | 1.0 | same scan; `security_header_validation_check` | `X-Frame-Options` only |
| `cookie_flag_scan` | `<cookie name>: <HttpOnly\|SameSite\|Secure>` (`Secure` over HTTPS only) | low | 1.0 | same scan; `cookie_flag_validation_check` | none |
| `tls_certificate_scan` | `expired`, `not yet valid`, `hostname mismatch`, `untrusted chain`, `expires within 30 days` | medium; low for expiring | 1.0 | same scan; `tls_certificate_validation_check` | none |
| `tls_configuration_scan` (deep scans) | `SSL 2 offered`, `SSL 3 offered`, `TLS 1.0 offered`, `TLS 1.1 offered`, `NULL ciphers offered`, `anonymous ciphers offered`, `export ciphers offered`, `low-strength ciphers offered`, `3DES or IDEA ciphers offered`, `no server cipher order` (only if CBC or weaker suites are offered) | low for TLS 1.0, TLS 1.1, 3DES/IDEA and cipher order; else medium. Fixed in our normalizer, not testssl's rating, not CVSS | 1.0 | same scan; `tls_configuration_validation_check` | none |
| `cors_scan` | `reflects any origin with credentials`, `reflects any origin`, `null origin allowed with credentials` | medium for the first; else low | 1.0 | same scan; `cors_validation_check` | none |
| `zap_passive_scan` (deep scans) | `private IP address in the response` (ZAP rule 2), `debug error message in the response` (10023), `application error message in the response` (90022) | low (fixed in our normalizer, not ZAP's rating, not CVSS) | 0.5 (a text pattern) | same scan, same URL; `zap_passive_validation_check`. Rejects only on a fetched 2xx page without the match | none |
| `cve_version_match` | `CVE-YYYY-NNNN (product version)` | CVSS v3.x band | 0.5; 0.3 with a distribution marker | one `http_probe` re-check; **no validation check** | CVE rules, if vector and CWE qualify |

A 4xx/5xx response yields no cookie or CORS finding; missing headers are judged on 2xx only. Weak protocols and cipher categories come only from `tls_configuration_scan` (IMPLEMENTED, local lab only); certificates only from `tls_certificate_scan`. CBC suites alone are not reported. A server that drops some handshakes can make an offered option look absent.

`zap_passive_scan` is IMPLEMENTED (local lab only). A 4xx/5xx response yields no finding from it. Its evidence names the URL and the condition; the matched text is not stored.

For `cve_version_match`, a deterministic step (no LLM) moves `DISCOVERED → SUSPECTED`, and the re-check moves it `→ INVESTIGATING` if the version is still announced. The Investigation and Validation agents refuse this source, so only an analyst override confirms or rejects it, and only from `INVESTIGATING` ([../security/version-cve-matching.md](../security/version-cve-matching.md)).

## Why scanner output should not automatically become a confirmed vulnerability

Explained in full in [../security/vulnerability-discovery.md](../security/vulnerability-discovery.md) and [../security/validation.md](../security/validation.md); in short: scanners produce hypotheses with a known false-positive rate, and reporting every hit as confirmed would mean OffensiveX occasionally reports something false as a real vulnerability — which the project's guardrails explicitly forbid (never "fabricate findings," [../Guardrail.md §3](../Guardrail.md#3-safety--never)).

## Confidence and evidence

Every finding carries a `confidence` (how sure the *current* evidence makes OffensiveX, distinct from any one observation's own confidence) and must have ≥ 1 linked `Evidence` item once it leaves `DISCOVERED` (see [evidence-model.md](evidence-model.md)). A finding with no evidence cannot be `CONFIRMED` — enforced in code on both paths (the Validation Agent writes evidence before it can return a verdict; the analyst override refuses without it), not by a database constraint.

## Canonical fields (carried over from the original finding model, still applicable)

`id`, `assessment_id`, `asset_id`, `title`, `description`, `severity`, `confidence`, `cvss_score`/`cvss_vector` (only if a source provided them), `cve`/`cwe` (only if a source provided them), `source`, `source_reference`, `affected_component`, `status` (per the lifecycle above), `risk_score`/`risk_breakdown`/`risk_model_version` (written only by the Risk Agent), `first_seen`/`last_seen`.

## What's new since the pre-agent design

The original design had a simpler lifecycle (`open / accepted_risk / false_positive / fixed`, set directly by an analyst). The agent architecture inserts an **investigation and validation** phase *before* a finding is ever shown to an analyst as actionable, so `DISCOVERED → SUSPECTED → INVESTIGATING → CONFIRMED/REJECTED` happens automatically as part of the assessment, and the analyst-facing lifecycle (triage status: accept risk, mark fixed, etc.) applies afterward, to `CONFIRMED` findings, exactly as before.
