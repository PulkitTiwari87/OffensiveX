# Evidence Model

Status: IMPLEMENTED for the kinds something writes; the others are listed under "What is built" — see [../roadmap/current-status.md](../roadmap/current-status.md)
Related: [../security/evidence.md](../security/evidence.md) · [findings.md](findings.md)

## Fields

| Field | Meaning |
|---|---|
| `id` | Stable identifier, citable from agent reasoning and reports (e.g. `EV-3fa9c2d1`). |
| `finding_id` | The finding this evidence supports. |
| `kind` | `request_response` \| `header` \| `screenshot` \| `source_location` \| `scanner_output` \| `command_output` \| `browser_observation` \| `validation_result`. |
| `tool_execution_id` | The specific tool call that produced it — links back to the audit trail. |
| `excerpt` | A size-capped, sanitized excerpt (never the full raw payload if it's large; never executed or rendered as anything but text). |
| `artifact_ref` | `sha256:<hex>` of the retained artifact, for cases the excerpt doesn't fully capture. May be empty (see below). |
| `captured_at` | Timestamp. |

## What is built

- **Kinds written:** `request_response` (Investigation), `validation_result` (Validation), `header` (CVE version match), `source_location` (source scans), `scanner_output` (cloud checks). `screenshot` and `browser_observation` wait for browser automation (P22) and `command_output` for a capability that produces it (ADR-039).
- **Citations:** the Investigation Agent is shown each row as `EV-` plus the first 8 hex digits of its ID and must cite the row of its own re-check; citing anything that is not this finding's evidence fails the run (ADR-036).
- **Artifacts (ADR-037):** stored under `OFFENSIVEX_ARTIFACT_DIR` (default `artifacts/evidence`; empty turns it off), only for adapters that say what may be kept. HTTP checks keep the pinned address, status and headers with secrets masked, **never the body**; the TLS certificate, TLS configuration and ZAP checks keep their JSON. Cloud, source, DNS, port-scan and CVE-match evidence has none. At most 2 MB each. No route serves the content, and nothing deletes it with the assessment.

## Why this shape

Keeping evidence as its own entity (rather than a free-text field on a finding) is what lets an agent — or a report — **cite** a specific piece of evidence by ID, rather than describing it in prose that can drift from what was actually observed. It is also what lets the grounding/validation discipline inherited from the original LLM-analysis design (Guardrail §5) apply to agent reasoning generally, not only to a final report-writing pass: any claim an agent makes should be traceable to an `EV-…` ID that actually exists for this finding.

## Evidence is untrusted content

Everything inside an evidence excerpt came from the target (a response body, a header value, a scanner's echo of an injected string) and must be treated as untrusted: rendered as text only, never interpreted as instructions by an agent and never rendered as executable content in a report (same rule as the original design's XSS/prompt-injection handling, Guardrail §3/§4).
