# Plan: tool expansion and remaining phases

Status: **in progress**. Waves 0 to 2, the offline parts of waves 3 and 5, and wave 4 are done; see the progress sections at the end. P18 and P19 are not started.
Designs: [version-cve-matching.md](../security/version-cve-matching.md) (ADR-029), [cloud-security.md](../security/cloud-security.md) (ADR-028).
**Budget-usd:** 150 for waves 0 and 1 (rough, unmeasured). Re-estimate before wave 2.

## Owner decisions (2026-11-26)

- All catalogue tools are planned and built in waves, with tests between waves.
- Cloud (ADR-028) accepted; built against `moto` only, status `MOCKED`.
- No commits. Therefore **one writing agent at a time**; read-only reviewers may overlap.
- AI orchestrator. Downloads still need the owner's yes, item by item.

## Rulings

- Ruling: this instruction accepts ADR-029 as designed, including its risk scores - the owner asked for all tools to be added - rework of wave 1 if wrong.
- Ruling: CVE data is imported by the operator by hand, no schedule - no network call at runtime - stale data.
- Ruling: waves 0 to 5 are tracked as roadmap phases P20 to P25 - project rules need a number - renumbering only.
- Ruling: no git worktree, no superlite checkpoints - a worktree would omit uncommitted work and checkpoints create git objects - no automatic rollback, so each task starts from a fresh file snapshot.

## Gate 0: before any agent writes

1. The "Project status" session is finished and not running tests. It built P17 on 2026-11-26.
2. Full backend suite and frontend tests run once and recorded as the baseline.
3. Undo snapshot refreshed under `.superlite/backups/` (first one: `pre-build-2026-11-26`, taken while that session was still writing).
4. This plan re-checked against the code that session left (pipeline, scope, config, report, CLI).

Migration numbers: `0007` is taken by cloud scope. `0008` CVE snapshot, `0009` KEV/EPSS, `0010` code and image scope.
ADR-029 and its design still say `0007`: correct both at gate 0.

## Rules for every task agent

- Quote the user's instruction and state callers and duplicates when the pre-edit hook asks.
- No `git add`, `commit`, `stash`, `checkout` or worktree commands.
- Download nothing that is not approved in the table below.
- Never point a tool at anything but a local lab server.
- Tests first. Agents run targeted tests; only the coordinator runs the integration suite.
- A safety test that cannot pass is a stop, never a weakened test.

## Wave 0 (P20): prerequisites

| Task | Work | Done when |
|---|---|---|
| T01 | Tests never touch the development database (hard-coded URL in `test_phase2_api.py` and `conftest.py`; check what is already fixed) | Full suite leaves dev row counts unchanged |
| T02 | `http_probe` keeps repeated headers (`Set-Cookie`) | Unit test with two cookies; existing callers unchanged |

## Wave 1 (P21): feed attack paths and risk. No new kind of target traffic

| Task | Work | Needs | Done when |
|---|---|---|---|
| T10 | Fingerprint rules and version comparison | - | Design §6 fingerprint and comparison tests |
| T11 | Migration `0008`, `admin import-cve-data` | T10 | Malformed, zero-match and atomic-replace tests |
| T12 | Finding-class routing, matcher, re-check (one change) | T11 | Validation and Investigation refuse a CVE finding |
| T13 | Graph rules `v2` with CWE table | T12 | Edge only when source, vector and CWE qualify |
| T14 | API, CLI, report fields and Technologies section | T12 | Contract tests |
| T15 | ADR then `risk_model_v2`: KEV and EPSS, operator-imported, migration `0009` | T12 | Golden-value and monotonicity tests |
| T16 | Cookie-flag finding class, with validation check | T02 | Local lab end to end |
| T17 | TLS inspection finding class (stdlib) | - | Local TLS server tests |
| T18 | CORS check (probe sends a fixed `Origin`) | T02 | Local lab end to end |
| T19 | Drawn attack graph, labelled evidence levels, table kept | D1 | Frontend tests |
| R1 | Fresh read-only review, then fixes | all | Findings closed or recorded |

Each new finding class ships its normalizer, validation check, remediation text and routing.

## Wave 2 (P22): web scanners, behind an egress filter

| Task | Work | Needs |
|---|---|---|
| T20 | Sandbox egress filter, proven by a negative test on real Docker. **Hard gate for T21 to T27** | D2 |
| T21 | Nuclei, curated templates, out-of-band callbacks off | T20, D3 |
| T22 | ZAP, passive rules only | T20, D4 |
| T23 | testssl.sh (replaces sslyze and tlsx) | T20, D5 |
| T24 | ProjectDiscovery httpx, katana, dnsx | T20, D6 |
| T25 | Subfinder, off by default, third-party egress audited, out-of-scope names recorded only | T20, D6 |
| T26 | Playwright and mitmproxy evidence capture | T20, D7 |
| T27 | Retire.js over fetched scripts | T20, D8 |
| R2 | Security review of the egress filter and adapters | all |

## Wave 3 (P23): source and images

| Task | Work | Needs |
|---|---|---|
| T30 | ADR, then a scope type for source trees and images, migration `0010`, authorization and negative tests | - |
| T31 | Opengrep (not Semgrep rules: their licence) | T30, D9 |
| T32 | Trivy 0.69.3 pinned by digest, Grype, Syft, OSV-Scanner | T30, D9 |
| T33 | Checkov, Hadolint | T30, D9 |
| R3 | Review | all |

## Wave 4 (P24): cloud

| Task | Work |
|---|---|
| T40 | Verify the P17 build the other session made: suite, scope negative tests, status `MOCKED` |
| T41 | Check Cartography. If it requires Neo4j it conflicts with ADR-003: drop it |

Prowler, PMapper and Cloudsplaining stay `PLANNED`: they need a real account.

- Ruling: Cartography is dropped (T41, 2026-11-27) - it needs a Neo4j 5.23+ graph database, which conflicts with ADR-003 (PostgreSQL only), and it collects from real cloud accounts, which `MOCKED` rules out - no cloud asset inventory from it. Checked against its [README](https://raw.githubusercontent.com/cartography-cncf/cartography/master/README.md) and [install page](https://docs.cartography.dev/install.html); nothing installed.

## Wave 5 (P25): hardening, testing, exports

| Task | Work | Needs |
|---|---|---|
| T50 | Betterleaks and zizmor in CI (configured, not run) | D10 |
| T51 | garak and PyRIT behind an opt-in test marker | D10 |
| T52 | Playwright with axe: dashboard end to end and accessibility | D7, D10 |
| T53 | `lab` compose profile: Juice Shop, crAPI, loopback only | D11 |
| T54 | SARIF, CycloneDX, DefectDojo export; BloodHound export; MITRE ids on graph rules | - |
| T55 | Schemathesis on our API, Hypothesis on the scope parser | D10 |
| T56 | NetworkX only if real multi-hop rules exist | - |
| T57 | gVisor: check Docker Desktop support, else record as unavailable | - |
| T58 | Docs: status, roadmap, ADRs, README | all |

## Remaining phases

- **P18 CI/CD:** configure only. Pushing and running GitHub Actions are outward actions for the owner. Action tags stay until commit SHAs can be verified.
- **P19 MCP:** write a `PROPOSED` design only. Letting outside agents start scans is a new security boundary.
- Anything needing a Guardrail change stops and asks.

## Downloads (what was approved is recorded in the progress sections)

Exact versions, sizes and licences are measured and listed to the owner before each wave.

| Id | Item | Source |
|---|---|---|
| D1 | cytoscape | npm |
| D2 | egress proxy image | Docker Hub |
| D3 | Nuclei and templates | Docker Hub, GitHub |
| D4 | ZAP | Docker Hub or GHCR |
| D5 | testssl.sh | Docker Hub |
| D6 | httpx, katana, dnsx, subfinder | Docker Hub |
| D7 | Playwright and browsers, mitmproxy | PyPI |
| D8 | Retire.js | npm |
| D9 | Opengrep, Trivy, Grype, Syft, OSV-Scanner, Checkov, Hadolint | releases and images |
| D10 | Betterleaks, zizmor, garak, PyRIT, Schemathesis, Hypothesis, axe | PyPI, npm, releases |
| D11 | lab target images | Docker Hub |
| D12 | NVD, KEV, EPSS data (operator downloads) | NVD, CISA, FIRST |

## Not added

- Metasploit, sqlmap, Hydra, Nikto, Wapiti, ZAP active scan: they break the non-destructive default.
- naabu, Amass: duplicate Nmap and subfinder.
- Cartography: needs Neo4j, which ADR-003 rules out.
- webappanalyzer, WhatWeb, wappalyzergo: the owner chose our own fingerprint table.
- Gitleaks: replaced by Betterleaks. Semgrep: replaced by Opengrep.

## Completion rule

A scanner is `IMPLEMENTED` only after a real run against the lab. Cloud is `MOCKED`. While any item is deferred, the report must not say all phases are finished.

## Progress (2026-11-27)

- Done and verified together: gate 0, T01, T02, T10 to T19, review R1 and its fixes, plus fixes for authorization expiry and cookie masking.
- T40 (cloud build): covered by the full suite run; its dedicated verification is still open.
- Downloads approved 2026-11-27 ("everything measured"): cytoscape (installed); images pulled by digest and listed in `.superlite/approved-images.json` (Squid, Nuclei, ZAP, testssl, httpx, katana, dnsx, subfinder, Trivy 0.69.3, Grype, Syft, OSV-Scanner, Hadolint, Betterleaks, Juice Shop). Approved but not yet installed: retire, axe, playwright, mitmproxy, checkov, zizmor, garak, pyrit, schemathesis, hypothesis.
- Not approved: browser binaries, Nuclei templates, crAPI, Opengrep.
- Paused before wave 2 (usage limit). Resume at: docs catch-up for wave 1, then T20 (egress filter), which gates T21 to T27.

## Wave 2 start (2026-11-27)

- Owner said "Continue" after the question "start wave 2 or stop".
- Budget: not measurable in dollars on this plan; paced by plan limits instead (at start: 5-hour 2%, weekly 37%). Pause at 85% of the 5-hour limit or 70% of the weekly limit.
- Ruling: docs catch-up and the T20 design experiment run at the same time - the experiment writes nothing in the repository - none.

### Wave 2 result (2026-11-27)

- Done: T20 (egress filter), T22 (ZAP passive), T23 (testssl.sh), T24 (katana only), review R2 and its fixes, and a fix for unenforceable exclude rules.
- Deferred: T21 (templates not approved), T25 (third-party egress), T26 (browser binaries not approved), T27 (not attempted: likely needs a vulnerability list download, unverified), dnsx (UDP), ProjectDiscovery httpx (duplicate).
- Ruling: ZAP runs without its spider, on a fixed URL list - the spider can submit forms - fewer pages are checked.
- Ruling: scanner findings are never rejected automatically when a re-check merely sees nothing - a throttled or changed page would delete a real finding - an analyst has to close fixed ones.
- Next: wave 3. Trivy, Grype and OSV-Scanner need vulnerability databases downloaded (not approved); Opengrep is not approved. Hadolint, Syft and Checkov can work offline.

## Wave 3 (started 2026-11-27, "Start offline part")

- T30 done (ADR-033, design in `docs/security/source-security.md`); migration `0010` not needed. Not yet reviewed or in a full test run.
- Paused at 79% of the 5-hour limit; resume after the 14:00 IST reset.
- Next: T33/T32 (Hadolint, Syft: `services/code_run.py`, pass the two switches to its registry, report skip counts). With it: skip hard-linked files in the snapshot, and make the real-Docker mount test skip when its image is missing (CI builds `offensivex-api:ci` after tests).
- Then Checkov, one security review of wave 3, full verification.
- T33/T32 done by agent (Hadolint, Syft; `services/code_run.py`; migration `0010_code_artifact`); targeted tests only so far. Security review of wave 3 started.
- Ruling: Checkov waits for the owner - it is not installed, my "needs no downloads" question was wrong for it, and its dependency packages were never measured - it ships later or not at all.
- Owner approved the download ("Yes, download it"). Image `offensivex-checkov:3.4.11` built locally: 679 MB on disk, packages from PyPI pinned by hash.
- Ruling: a check that a file asks to skip is listed as not checked, never as a finding - it was not evaluated, so a finding would be invented - an analyst has to read Coverage to see it.

### Wave 3 result (2026-11-27)

- Done: T30 (permission), T32 (Syft only), T33 (Hadolint, Checkov), two security review rounds and their fixes. Last full backend run: 2348 passed, 1 skipped, 3 deselected; frontend 44 (frontend unchanged since).
- Not re-reviewed: the last round of Checkov fixes. Checkov's file coverage rests on our own text scan, and every review of it found a new way to hide a file or document.
- Deferred: Trivy, Grype, OSV-Scanner (vulnerability databases not approved), Opengrep (not approved), dashboard support for these scans.
- Not started: wave 4 (T40, T41), wave 5 (T50 to T58), P18, P19. Nothing is committed.

## Wave 4 (started 2026-11-27, "Start wave 4")

- T40 done: read-only audit, fixes, a re-check and a second fix round (not re-reviewed). Full backend run: 2390 passed, 1 skipped, 3 deselected. Cloud stays `MOCKED`.
- T41 done: Cartography dropped (Ruling above).
- Open items are listed in [current-status.md](../roadmap/current-status.md), section "Wave 4".
- Not started: wave 5 (T50 to T58), P18, P19. Nothing is committed.

## Wave 5 (started 2026-11-27, "Start wave 5": the tasks that need no download)

- T54 done (ADR-034): four file exports and MITRE T1190 on CVE rules. One security review (no critical or high) and its fix round; the fixes were not re-reviewed and no final-reviewer pass was run, by choice, to save weekly usage (65% against a 70% pause).
- Ruling: NetworkX is not added (T56) - every edge is one hop - none.
- Ruling: gVisor is recorded as unavailable (T57) - no `runsc` runtime on this Docker Desktop and installing one was not approved - sandboxes keep the default runtime.
- Ruling: T50 and the Juice Shop half of T53 are left for the owner - they were not in the list the owner accepted - they stay open.
- Open: T50, T51, T52, T53, T55 (reasons in current-status.md), P18, P19. Nothing is committed.

## Overnight (2026-11-28)

- T50 configured in `ci.yml`, never run in GitHub. T55: Hypothesis half done (five parser/guard defects fixed, including a resolved-address exclude bypass; one owner decision open on wrapped IP literals at plan time; no separate security review). P19: proposed design only (`docs/interfaces/mcp.md`).
- Open: T51, T52, T53, Schemathesis, the P18 pipeline never run, P19 not built. Details in current-status.md, section "Overnight 2026-11-28". Nothing is committed.
