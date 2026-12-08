# OffensiveX trailer: fact sheet

Every claim on screen must come from a row below. Anything not here is left out.
Paths are relative to `D:\Claude Code\OffensiveX`.

## Look (design tokens), `frontend/src/styles.css`

| Token | Value | Line |
|---|---|---|
| background | `#12100d` | 10 |
| panel | `#181511` | 12 |
| raised / hover | `#1f1b16` / `#28231c` | 13-14 |
| hairline border / strong | `#2f2a22` / `#4a4338` | 15-16 |
| text (= `rgb(233 225 211)`) | `#e9e1d3` (secondary `#b3aa9b`, tertiary `#8f877a`) | 19-21 |
| accent (the one tint) | `#e9e1d3` | 24 |
| fonts | `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`; mono `ui-monospace, Cascadia Code, Consolas` | 61-62 |
| site ease | `cubic-bezier(0.2, 0, 0, 1)` (you asked for `.22,1,.36,1`; I will use yours) | 64 |

Severity colours exist (`--critical #ef6a55`, `--high #f0a04b`, `--medium #e3c565`, `--low #8fb4d6`, `--ok #8fc9a0`). Plan: **do not use them**. The trailer is the one-tint brief. Refusal and "inferred" are shown with line style, weight and opacity, not colour.

## Beats and the facts behind them

| Beat | On-screen claim | Source |
|---|---|---|
| 0-4 s | "Nothing runs without an approved, unexpired authorization and a non-empty scope." Fails closed. | `pages/Landing.tsx:109`, `:71`; `CLAUDE.md` safety rules |
| 0-4 s | Scope uses `domain:host@port` rules, an attestation and an expiry; example host only: `example.test` (my placeholder, not from the repo) | `Landing.tsx:154` |
| 0-4 s | Approval by a different admin (separation of duties) | `Landing.tsx:156`, `:196` |
| 4-9 s | Hero line from the site: "Know what an attacker could reach next." | `Landing.tsx:262` |
| 4-9 s | Three pills: "Default-deny scope", "Every call through the registry and the scope guard", "Validation is opt-in" | `Landing.tsx:195-199` |
| 4-9 s | "Authorized testing only" | `Landing.tsx:278`, `:428` |
| 9-17 s | **7 agents**, "each with its own toolset": Recon, Vulnerability, Investigation, Validation, Attack Graph, Risk, Reporting | `Landing.tsx:102`, `:110` |
| 9-17 s | Call path: Agent asks -> Tool Registry -> Scope Guard -> Sandbox -> Observation -> Finding with evidence | `ToolsSection.tsx:52` |
| 9-17 s | Out-of-scope call refused by the Scope Guard (default-deny, exclude wins) | `docs/Guardrail.md` section 2; `backend/tests/integration/test_phase6_recon_agent.py` (scope-escape test, `current-status.md` Phase 6) |
| 9-17 s | The site's own radial map shows finding classes, not agents, and its numbers are "illustrative sample data". I will **not** reuse its numbers. I draw an agent ring in the same visual style. | `Landing.tsx:80`, `:272` |
| 17-24 s | **17 capabilities** | `ToolsSection.tsx:18-36` (17 entries), `:71` ("Seventeen") |
| 17-24 s | Status tags per tool, verbatim: IMPLEMENTED x8, TESTED x5, VERIFIED x1, MOCKED x1, PARTIAL x1, EXPERIMENTAL x1 (sums to 17) | `ToolsSection.tsx:19-35` |
| 17-24 s | Engines ticker: Python standard library, Nmap, Katana, OWASP ZAP, testssl.sh, Hadolint, Checkov, Syft, boto3, NVD import, scikit-learn | `ToolsSection.tsx:50` |
| 17-24 s | Scan modes: quick = passive only, standard adds low, deep adds medium | `ToolsSection.tsx:53-57` |
| 17-24 s | "Planned, not integrated yet": Nuclei, Semgrep, Trivy, Playwright, mitmproxy | `ToolsSection.tsx:38` |
| 17-24 s | `aws_checks` shown as **MOCKED**, never live | `ToolsSection.tsx:32`; `current-status.md` Cloud Security row ("Never run against real AWS") |
| 24-31 s | Edge evidence levels: `inferred`, `potential`, `verified` | `docs/data/attack-graph.md:42-44` |
| 24-31 s | "A path that is not found is not proof that a target is safe." | `Landing.tsx:189` |
| 24-31 s | Risk is computed by a fixed formula, no LLM sets it | `Landing.tsx:112`, `:181`; `docs/security/risk-analysis.md` |
| 24-31 s | Worked example for the score ticking up: MEDIUM finding, confidence 1.0, criticality and exposure defaulted to 0.5 gives **2.5** (5 x 1.0 x 0.5 x 1.0) under `risk_model_v2`. Captioned as a unit-test example, not a scan result. | `backend/tests/unit/test_risk_engine.py:64-73` |
| 31-36 s | Exploit model: ROC-AUC **0.915**, PR-AUC **0.077** vs chance **0.0029**; at the chosen threshold recall **0.72**, precision **0.027** | `mlProof.data.ts:55-71` |
| 31-36 s | Exploit confusion matrix: TN 32,892, FP 2,695, FN 29, TP 75 (test set, 104 positives) | `mlProof.data.ts:138` |
| 31-36 s | Severity classifier confusion matrix (4x4, rows = official band) and macro-F1 **0.519** vs dummy **0.156** | `mlProof.data.ts:46,122-127` |
| 31-36 s | "ML is advisory. Off by default." Research results, experimental, not in the live scan path | `Landing.tsx:187`; `current-status.md` ML row; `ToolsSection.tsx:35` |
| 31-36 s | Contextual-risk model: suitability gate failed, no model trained | `mlProof.data.ts:108-113` |
| 40 s | "OffensiveX", "Authorized assessments only." (site footer says "authorized security testing only") | `Landing.tsx:505` |

## Two things you should know before I build

1. **ROC / PR curves are traced images, not recorded data.** `mlCurves.data.ts` lines 1-8: the curves were traced from the saved plot PNGs, "accurate to about +/-0.01", "not recomputed from model scores". A few points even sit slightly outside 0-1 (for example `[-0.002,0.028]`, `[1,1.003]`). The runs stored no curve data. I will clamp to the axes for drawing and put **"Traced from saved plots, +/-0.01"** in the frame. The per-metric numbers above are exact (from `metrics.json`).
2. **Training and learning curves do not exist**, as you said. I will not draw any.

## Left out because I cannot verify it

- **Test counts.** `current-status.md` quotes 614 / 647 / 739 / 1386 passed at different dates, each superseded, and I have not run the suite for this task. No test count goes on screen.
- Any real customer, IP, host or credential. Placeholder host is `example.test` (RFC 2606 reserved TLD); the one IP shown is `198.51.100.7` (RFC 5737 TEST-NET-2, documentation range). `@443` in the scope string is a placeholder port.
- The "5 agent runs in about 24 seconds, 3 findings" claim (`Landing.tsx:399`). I could not find its source run in the docs, so it is out.
- Any claim of the Anthropic provider working (`current-status.md`: never run).
- Real-model agent quality (`current-status.md`: pass mark not met; only local lab pages).
- Footer URL/repo: left as `[repo or URL]` placeholder for you.

## Status vocabulary: one decision for you

You asked for Planned / Scaffolded / Implemented / Experimental. The docs actually use `PLANNED, MOCKED, IMPLEMENTED, TESTED, VERIFIED, PARTIAL, EXPERIMENTAL, NOT STARTED` (`Guardrail.md:93-126`; there is no "Scaffolded" in the repo). Showing a status the product does not use would be an invention, so I will show the **repo's own tags verbatim**. Only tools tagged IMPLEMENTED, TESTED or VERIFIED are drawn as working; MOCKED, PARTIAL and EXPERIMENTAL are drawn visibly dimmed and labelled as such.

## As built: every on-screen claim not covered above, and what changed from the plan

Plan rows above that were superseded by the build: the 4-9 s beat shows the hero "Autonomous pentesting. On a leash." plus three pills **Scoped / Authorized / Sandboxed engines** (own wording, each backed by the Default-deny scope, Authorization and Sandbox rows above; "Sandboxed engines" rather than "Sandboxed" because only the engines are sandboxed). The "Know what an attacker could reach next." hero is not used. The 9-17 s path is Agent -> Tool Registry -> Scope Guard -> Sandbox (Observation/Finding steps omitted for length).

| On screen | Source |
|---|---|
| Graph: Unauthenticated access -> Clickjacking-assisted action | `backend/src/offensivex/attack_graph/engine.py:51` (`ENTRY_ACCESS_LEVEL = "unauthenticated_access"`), `:164-166` (X-Frame-Options rule, target `clickjacking_assisted_action`) |
| Graph: -> Data access, -> Code execution | `engine.py:87-92` (CWE-to-access-level map), `:141-169` (CVE rules). Tested with synthetic data only. |
| Solid = Verified, dashed = Potential | engine maps CONFIRMED to `verified`, SUSPECTED to `potential` (`engine.py:29-31`). The film's edge states are **schematic**, chosen to show both levels; it is not a scan result and is not labelled as such on screen. |
| Risk "2.5 / 10", "Unit-test example" | 2.5 = `test_risk_engine.py:64-73`. The `/10` ceiling: `risk/engine.py:178` clamps the score to `min(10.0, ...)`. That unit-test case has no graph edge, so the number is not the graph's score. |
| "Computed by a fixed formula, not a model." | `Landing.tsx:112`, `:181`; `risk/engine.py` is deterministic code. |
| "No path found is not proof of safety." | `Landing.tsx:189`. |
| "PR-AUC 0.077 / chance 0.003" | `mlProof.data.ts`: chance is 0.0029138998..., shown rounded to 0.003; PR-AUC 0.077 from the same file. |
| "Traced from saved plots, +/-0.01" (9:16: "Traced from plots, +/-0.01") | `mlCurves.data.ts:1-8`. |
| Tool grid statuses | `ToolsSection.tsx:19-35`. aws_checks = MOCKED (`:32`), validation_checks = PARTIAL (`:34`), ml_advisory = EXPERIMENTAL (`:35`); the first 14 entries are IMPLEMENTED/TESTED/VERIFIED, shown merged as "14 working: IMPLEMENTED, TESTED, VERIFIED". |
| "1 VERIFIED / Nmap" label | removed in the final cut (merged into the 14). |

Notes on honesty limits kept in the film: advisory ML is labelled "ML is advisory. Off by default."; AWS checks are labelled MOCKED; no training curves; no test counts.

## Build notes

- Hyperframes CLI 0.9.107, Node 22.12.0 and ffmpeg 9.0.2 are installed.
- Charts are re-rendered as SVG from the data files; no screenshots of the app unless a still is needed for reference.
- 40 s master at 1920x1080 / 30 fps; the 9:16 cut is a separate layout of the same timeline.
- Work folder: `D:\Claude Code\OffensiveX\deliverables\trailer\`. Nothing outside `deliverables/` is modified.
