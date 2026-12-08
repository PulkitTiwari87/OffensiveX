# Reporting

Status: JSON and Markdown IMPLEMENTED (Phase 14), see [../roadmap/current-status.md](../roadmap/current-status.md).
Related: [../agents/reporting-agent.md](../agents/reporting-agent.md) · [../data/evidence-model.md](../data/evidence-model.md)

## Report sections

1. Executive Summary (AI-authored prose, grounded in the sections below; always labeled as AI-generated)
2. Scope
3. Attack Surface
4. Technologies
5. Findings
6. Confirmed Vulnerabilities
7. Evidence
8. Attack Paths
9. Risk Analysis
10. Remediation
11. Technical Appendix (raw tool/agent provenance: tool versions, agent-run IDs, model/prompt versions)

## Added in wave 1

`TESTED` with synthetic CVE, KEV and EPSS data only (integrations `MOCKED`).

- **Technologies:** each fingerprint with its result (`matched`, `no_match`, `not_checked`), reason, counts, omitted matches, and the CVE data import date and snapshot SHA-256. No result is worded as clean.
- **Findings:** `cve`, `cwe`, CVSS score and vector, and the caveat for `cve_version_match`. NVD descriptions are in neither the report nor the summary prompt.
- **Risk Analysis:** KEV/EPSS values per CVE finding, and the data snapshots used, attributed to CISA and FIRST.
- **Empty Findings or Attack Paths sections** say "This is not a clean result" and list the assessment status, failed stages and unchecked items.
- **Coverage** (always rendered): failed tool calls by capability, status (`killed`, `denied`, `timed_out`) and count, with no request or error text, and each web crawl that skipped, capped, truncated or did not fetch something. A stage succeeds when one of its tool calls fails, so these show nowhere else. Synthetic data only.
- **Remediation:** fixed text per finding class for confirmed findings; CVE matches that are not rejected get "check the installed package version with the vendor, then upgrade".

## Added after the demo runs

`TESTED` (unit tests, and rendered against a real stored assessment). Markdown only; the dashboard's report view does not show these yet.

- **How Each Finding Was Found** (new section after Findings): per finding, the tool that detected it, a plain-language "What this means", each check that looked at it again (agent, tool, address, what it saw, from the evidence's tool call) and the fix.
- **Tools Used** (new section): one row per agent, tool, address and outcome, with a count. Only the URL or host name of a request is stored here; the rest of the stored request is never shown.
- The same data is in the JSON: `findings[].detected_by`, `plain`, `fix`; `evidence[].agent`, `tool`, `target`; `tools_used`. Reports stored before this lack them and render without these two sections.

## Formats

| Format | Kind | Status |
|---|---|---|
| JSON | Machine-readable | IMPLEMENTED |
| Markdown | Human-readable | IMPLEMENTED (golden-file tests) |
| PDF | Human-readable | TESTED (ADR-040): `GET /api/v1/reports/{id}/pdf`, drawn from the stored Markdown plus a colour-coded findings table; needs the optional `pdf` extra (reportlab), else that endpoint answers 503. Not checked in a PDF viewer by a person yet. |

SARIF, CycloneDX, DefectDojo and BloodHound files are available as exports, not as report formats (ADR-034 in [Decision.md](../Decision.md); status in [current-status.md](../roadmap/current-status.md), section "Wave 5").

## Honesty rules this stage enforces

- Deterministic sections (scope, attack surface, findings table, risk breakdown, attack-path list) are assembled directly from stored data, never paraphrased by an LLM — so they cannot drift from what was actually found.
- Every finding and evidence reference in a report links back to the real record behind it (see [../data/evidence-model.md](../data/evidence-model.md)); nothing in a report exists only as report prose.
- AI-authored prose (today only the executive summary; remediation is fixed text, ADR-038) is always labeled as AI-generated and must cite the evidence IDs it's grounded in — unchanged from the original LLM-analysis design (Guardrail §5).
- Reports are immutable snapshots; regenerating produces a new report rather than editing one in place.
- All evidence rendered into any format is treated as untrusted and escaped — an attacker-controlled response body must never become executable content in an HTML/PDF report.

## Provenance block

Every report carries: assessment ID, agent-run IDs that contributed (and the report's own `reporting` run), risk-model version, generation time, each finding's status at that moment, and for the AI summary the provider, model and prompt version. Tool versions and the attack-graph rule-set version are PLANNED, not recorded.
