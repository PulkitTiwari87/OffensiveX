# Project Flow — one traced, executed run

Executed 2026-10-17 against the local lab fixture (`http://127.0.0.1:8099/`, a stdlib `http.server` page that sends no security headers). Commands, outputs and timings are in [LIVE_RUN_REPORT.md](../LIVE_RUN_REPORT.md).

| # | Step | Code path | Observed |
|---|---|---|---|
| 1 | Operator input | `offensivex target create --name audit-lab --type web_application --entry-point http://127.0.0.1:8099/` | target created |
| 2 | Parsing/validation | `cli.py` argparse → `POST /api/v1/targets`; `core/urls.py` rejects non-http(s) | `--entry-point not-a-url` → HTTP 422, exit 1 |
| 3 | Scope authorization | `cmd_auth_submit` → `POST …/authorizations` (rule `domain:127.0.0.1@8099`, attestation, 1 day) → `services/targets.py`, `services/scope.py` validate rules | pending |
| 4 | Separation of duties | analyst `approve` → `AUTHORIZATIONS_DECIDE` missing | HTTP 403, exit 4; admin approve → approved |
| 5 | Assessment | `POST /assessments` → `services/assessments.py` checks approved/unexpired authorization, non-empty scope | status `running`, 1 queued recon run |
| 6 | Run | `POST …/run` (202) → `BackgroundTasks` → `pipeline.run_assessment_in_background` | CLI polled every 3 s |
| 7 | Recon agent | `agents/recon.py` → `AgentSession` → Gemini picks `dns_resolution`/`http_probe` from the authorized scope → Registry → Scope Guard/Network Guard (private target allowed by `ALLOW_PRIVATE_TARGETS`) → adapters | succeeded |
| 8 | Vulnerability agent | `security_header_scan` (one real GET, evaluates 3 headers) → `observations/normalizer.py` creates Findings (agent can't) | 3 findings |
| 9 | Investigation ×3 | re-check each header; evidence rows; `discovered→suspected→investigating`; model's `still_present` cross-checked | 3 succeeded |
| 10 | Validation | skipped (`validation_enabled=False`) | not run |
| 11 | Attack graph | `attack_graph/engine.py`: finding "missing X-Frame-Options" → clickjacking rule | 1 path, evidence `potential` |
| 12 | Risk | `risk/engine.py`: `severity_weight×10 × confidence × (criticality+exposure)/2 × graph_factor` | HSTS 2.5, XCTO 2.5, XFO 2.88 (+ attack-graph bonus) |
| 13 | Persistence | each stage `commit()`s; rows in `agent_runs, tool_executions, assets, observations, findings, evidence, attack_*` | 5 agent runs succeeded; assessment `completed` in ~24 s |
| 14 | ML | **Not called** during the run. `GET /findings/{id}/ml-advisory` afterwards → `[]` | no CVE on finding |
| 15 | Report | `POST …/reports` → `reporting/builder.py` (deterministic sections + LLM "Executive Summary (AI-generated)" checked for grounding); finding statuses are not changed (ADR-035; at the time of this run they became `reported`) | JSON + Markdown generated |
| 16 | Delivery | CLI `finding list/show`, `report generate -o`; dashboard `/dashboard/` Overview & Findings read the same API/DB | verified in the in-app browser |

## Scoring, in plain terms

Severity of a header finding is fixed by the scanner (`medium`), confidence is 1.0 after a re-check, criticality/exposure default to the target's defaults (medium → 0.5 each), and a finding that causes an attack-graph edge gets a bonus (`1 + 0.5 × evidence weight`; `potential` = 0.3). Score 2.5 = 5.0 × 1.0 × 0.5 × 1.0; 2.88 for X-Frame-Options = 5.0 × 0.5 × 1.15. Bands: ≥7.5 critical, ≥5 high, ≥2.5 medium, else low. `heuristic_not_validated: true` is stored in every breakdown.

## What is conceptual only

Port scanning, CVE lookup, exploitation, cloud checks, multi-rule attack graphs, `path_risk`, ML-informed prioritisation, and the Docker sandbox as a tool runner are **not** part of any executed path.
