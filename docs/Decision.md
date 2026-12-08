# OffensiveX — Architecture Decision Records

All ADRs are `PROPOSED` until the project owner approves the documentation set; then they become `ACCEPTED`. ADR status values: `PROPOSED`, `ACCEPTED`, `SUPERSEDED`, `DEPRECATED` (ADR-018).

Selection principle: **boring, maintainable technology unless a more complex choice is justified by a stated requirement.** Version numbers are intentionally omitted; the version of each dependency is pinned in the phase that introduces it.

Index

| ADR | Topic |
|---|---|
| 001 | Frontend framework |
| 002 | Backend framework |
| 003 | Database |
| 004 | Background jobs |
| 005 | Queue / cache |
| 006 | Tool execution architecture |
| 007 | Scanner adapter architecture |
| 008 | Cloud provider strategy |
| 009 | ML architecture |
| 010 | LLM abstraction |
| 011 | Attack graph representation |
| 012 | Authentication |
| 013 | Authorization |
| 014 | Observability |
| 015 | Testing |
| 016 | Deployment |
| 017 | Configuration & secrets |
| 018 | Status vocabulary |
| 019 | Risk scoring model |
| 020 | Scope enforcement |
| 021 | Agent-based execution architecture (pivot) |

---

# ADR-001

## Decision
Frontend: **React + TypeScript (strict) + Vite**, React Router, TanStack Query (server state) and TanStack Table, Tailwind CSS, Cytoscape.js for graphs. Types for the API client are generated from the backend OpenAPI schema.

## Context
The UI is an authenticated, data-dense analyst tool: large tables, filters, detail drawers, a graph view. It does not need SEO or server-side rendering. The developer already has Node 22.

## Alternatives
- Next.js (SSR/RSC): extra server runtime and complexity with no SSR requirement.
- Vue/Svelte: capable, but smaller ecosystem for data-grid and graph components; no advantage here.
- Server-rendered templates (Jinja + HTMX): simpler, but graph interaction and dense filtered tables would be awkward.

## Reasoning
A static SPA served by the API (or any static host) is the smallest deployable unit. TanStack Table/Query solve the exact hard parts (sorting/filtering/caching). Cytoscape.js is a mature graph library with layout algorithms and styling suited to evidence-level edge encoding. Generating types from OpenAPI keeps frontend and backend contracts in sync.

## Trade-offs
SPA means client-side routing and an API-only backend (fine). Tailwind couples styling to markup. Cytoscape's canvas rendering needs explicit accessibility work (a tabular path view is provided as an alternative).

## Consequences
Frontend lives in `frontend/`; built to static assets. No SSR concerns. Accessibility of the graph is a design requirement (see Design.md).

## Status
PROPOSED

---

# ADR-002

## Decision
Backend: **Python 3.12 + FastAPI**, Pydantic v2, SQLAlchemy 2 (**synchronous** sessions) + Alembic, psycopg 3. Layered modules: `api` → `services` → `db`/engines/adapters. Route handlers contain no business logic.

## Context
Domain is Python-friendly (subprocess tool orchestration, parsing, graph analysis, LLM SDKs, boto3). Python 3.12 is installed locally. Workloads are I/O- and subprocess-bound, not CPU-bound web traffic.

## Alternatives
- Django/DRF: batteries-included, but heavier; its ORM/admin add little here, and OpenAPI generation is weaker.
- Flask: lighter, but no built-in request validation/OpenAPI.
- Go/Node backend: weaker fit for the ML/LLM/boto3 ecosystem.
- Async SQLAlchemy: more concurrency but harder debugging and testing.

## Reasoning
FastAPI + Pydantic gives validated schemas and OpenAPI for free (feeds ADR-001's client generation). Sync SQLAlchemy keeps transactions and debugging simple; FastAPI runs sync handlers in a threadpool, which is adequate for MVP load. Long work runs in worker processes, not request handlers.

## Trade-offs
Sync handlers cap per-process concurrency; scale-out is by more processes. If measurements later demand async, services are isolated enough to migrate.

## Consequences
One `pyproject.toml`; `ruff` + `mypy` + `pytest`. Workers are a separate entrypoint of the same package.

## Status
PROPOSED

---

# ADR-003

## Decision
**PostgreSQL only.** Relational tables for everything, including the asset graph (`asset_relationships`) and persisted attack paths. JSONB for tool-specific attributes. No separate graph, document, or search database.

## Context
Requirements: durable transactional metadata; findings with relations to assets/evidence/scans; filtering/search; graph of assets with at most thousands of nodes per target; reproducibility and audit.

## Alternatives
- Neo4j / graph DB: natural for path queries, but adds an operational dependency; path search here is bounded and in-memory.
- MongoDB / document store: flexible, but weak for relational integrity and joins.
- SQLite: simple, but poor concurrent-writer story for workers (`SKIP LOCKED` queue) and weaker JSON/search.
- Elasticsearch: only justified by search scale that does not exist.

## Reasoning
The graph is small and bounded; storing edges as rows and loading a target's subgraph into memory (networkx) for path search is simple and fast enough. Postgres also provides the job queue (ADR-004/005), JSONB, full-text search (`tsvector`), and constraints that enforce data integrity.

## Trade-offs
Deep graph queries in SQL are awkward — so none are done in SQL. If graphs grow to hundreds of thousands of nodes, revisit (new ADR) with measurements.

## Consequences
Single storage technology to back up and secure. Migrations via Alembic. Integration tests need a real Postgres (docker compose).

## Status
PROPOSED

---

# ADR-004

## Decision
Background jobs: **Postgres-backed job table processed by separate worker processes** (`python -m offensivex.worker`). A job is claimed with `SELECT … FOR UPDATE SKIP LOCKED`, carries a lease (`lease_expires_at`) and bounded `attempts`. Scan pipeline steps are idempotent.

## Context
Scans run for minutes, drive subprocesses, must be cancellable, and must survive worker crashes without duplicating results.

## Alternatives
- Celery (+ Redis/RabbitMQ): mature, but adds a broker and a large operational surface.
- RQ/Arq (Redis): lighter, still needs Redis.
- FastAPI `BackgroundTasks`: tied to the web process; no durability or cancellation.
- Temporal etc.: far beyond MVP needs.

## Reasoning
The queue's durability, transactionality (enqueue in the same transaction as the scan row), and visibility come free with Postgres, which is already required. Expected throughput is low (scans, not millions of jobs).

## Trade-offs
Polling instead of push (short poll interval, optional `LISTEN/NOTIFY` later). Less tooling than Celery. We own lease/retry logic — kept small and heavily tested.

## Consequences
Phase 4 builds and tests the queue. Delivery is **at-least-once**; handlers must be idempotent. Retries are bounded; exhausted jobs fail visibly.

## Status
PROPOSED

---

# ADR-005

## Decision
**No separate queue or cache** in MVP. No Redis. Rate limiting and caching use in-process structures or Postgres where needed.

## Context
Redis is commonly added reflexively. Concrete needs: a job queue (ADR-004), API rate limiting, short-lived caches.

## Alternatives
Redis for queue/cache/rate limits; Memcached; Kafka/RabbitMQ.

## Reasoning
Single-process-per-role deployment at MVP scale does not need a distributed cache. API rate limiting is for auth endpoints and can be per-process. Fewer moving parts = fewer failure modes and a smaller attack surface.

## Trade-offs
Per-process rate limits are not globally exact with multiple API replicas. Acceptable for MVP; revisit if multiple replicas are deployed.

## Consequences
Postgres is the only stateful service. Adding Redis later requires a new ADR with a measured justification.

## Status
PROPOSED

---

# ADR-006

## Decision
Tool execution goes through one **Execution Engine** that: receives an `ExecutionPlan` from an adapter, validates every declared destination against the scope (ADR-020), pins resolved IPs, runs the tool as a **subprocess with an argv list (never a shell)**, enforces timeout, output-size cap, scrubbed environment, and process-tree termination, stores raw output as a content-addressed artifact, and returns it for parsing. In production, tools run **inside the worker container**.

## Context
Security tools are external binaries (Nmap, Nuclei). `nmap` is not installed on the developer's Windows machine; Docker is. Subprocess handling differs across OSes (process-tree kill).

## Alternatives
- Call tools directly from adapters (no shared engine): duplicates safety logic, easy to forget a check.
- Run each tool in its own ephemeral container: stronger isolation, but needs Docker-in-Docker/socket access — a bigger attack surface and more complexity.
- Library bindings (python-nmap etc.): thin wrappers over the same binaries, still need the binary.

## Reasoning
A single choke point makes scope enforcement, rate caps, timeouts, and auditing impossible to bypass accidentally. The worker image bundles the pinned tool binaries, giving Linux semantics everywhere; Windows developers use docker compose or fixture-replay mode.

## Trade-offs
All tools share the worker container's privileges (mitigated by non-root user, dropped capabilities, and egress restrictions in Phase 16). Native Windows execution of tools is unsupported.

## Consequences
`OFFENSIVEX_TOOL_FIXTURE_MODE` replays recorded outputs for development/CI. Tool binaries are versioned in the worker image and recorded in provenance.

## Status
PROPOSED

---

# ADR-007

## Decision
**Adapter interface** per tool: `plan(request) → ExecutionPlan`, `parse(raw_artifact) → ParsedResult`, plus static metadata (`name`, `version_probe`, `capabilities`, `intrusiveness`, `status`). The orchestrator depends only on the interface. A **Normalizer** converts `ParsedResult` into canonical assets/relationships/findings/evidence. Adapters are registered in a simple in-code registry (no plugin framework).

## Context
The product must not be coupled to one CLI tool; tools change output formats; each tool's integration status must be honest (`MOCKED` vs `IMPLEMENTED`).

## Alternatives
- Hard-code Nmap/Nuclei calls into services: fastest, but couples the product to them.
- Dynamic plugin discovery (entry points): flexible but speculative (YAGNI).

## Reasoning
Interface + registry gives replaceability with minimal machinery. Parsers are pure functions testable from recorded fixtures. Intrusiveness metadata lets the engine refuse adapters above the scan's profile.

## Trade-offs
Adding a tool requires a code change and release (acceptable).

## Consequences
Each adapter carries an integration status (Guardrail §7) shown in the UI settings page. MVP adapters: `dns`, `http_probe`, `nmap`, `web_baseline`, `nuclei`, plus the AWS cloud provider (ADR-008).

## Status
PROPOSED

---

# ADR-008

## Decision
Cloud security via a **`CloudProvider` interface**; **AWS is the only MVP provider**. Access is **read-only via an assumed role** (role ARN + external ID stored; no access keys stored). Check families in MVP: S3, network exposure (security groups/public instances), IAM subset. Azure/GCP are `PLANNED`, `FUTURE`.

## Context
Cloud security is a primary focus, but three providers would triple the surface and verification cost. AWS has the most mature tooling (boto3, `moto` for tests).

## Alternatives
- All three providers in MVP: breadth over depth, unverifiable without three accounts.
- Wrap an existing cloud scanner (e.g. Prowler/ScoutSuite) as an adapter: faster coverage, but heavier dependency and less control over normalization — may be reconsidered as an optional adapter later.

## Reasoning
Depth on one provider with a clean interface demonstrates the architecture; the interface test suite (contract tests) makes adding Azure/GCP mechanical.

## Trade-offs
MVP users on Azure/GCP get no cloud coverage. Verification against real AWS requires the owner to supply a sandbox account (open question).

## Consequences
Credentials come from the environment/role at runtime, never the DB or UI. A read-only IAM policy document ships with the docs. Until a real-account run, AWS status is `MOCKED`.

## Status
PROPOSED

---

# ADR-009

## Decision
**No ML model ships in the MVP critical path.** The "Analysis Engine" ML slot is a reserved, **optional** interface (`Predictor`) with no implementation until (a) analyst-labeled data exists and (b) an offline evaluation shows a model beats the deterministic risk engine. Candidate first uses: false-positive likelihood from analyst feedback; anomaly detection on scan-to-scan diffs.

## Context
The project's "AI" focus is delivered in the MVP by the LLM analysis layer plus deterministic engines. There is no labeled dataset. Training on public data and calling the result "prioritization" would be unverifiable.

## Alternatives
- Train a CVSS/EPSS-based classifier now: reproduces existing public scores; adds no information.
- Use an LLM as a "model" for scoring: violates Guardrail §5.

## Reasoning
"Do not add ML just for the sake of saying the project uses ML." The honest path collects feedback now (statuses, reasons) so a later model has data.

## Trade-offs
The project's ML story is weaker at MVP. Mitigated by designing feedback capture (FR-VUL-06) and keeping the interface ready.

## Consequences
`ml/` is not created until a phase needs it. This is an **open question** for the owner (is ML a required headline?).

**Research note (2026-10-14) — decision unchanged.** Offline research notebooks now live in `notebooks/` (not `ml/`) to test this ADR's reasoning on real public data: severity prediction (reconstruction benchmark vs metadata-only), exploit-likelihood ranking against CISA KEV, and a contextual-risk notebook whose suitability gate refuses to train because no public dataset contains environmental labels. They do not satisfy ADR-009's criteria (no analyst-labelled data; no offline win over the deterministic engine on the deployed task), nothing is integrated, and any future integration must follow [roadmap/ml-integration-contract.md](roadmap/ml-integration-contract.md).

## Status
PROPOSED

---

# ADR-010

## Decision
**`LLMProvider` interface** (`generate_structured(prompt, schema, params) → ProviderResult`) with providers: `FakeProvider` (deterministic, tests/offline) and `GeminiProvider` (`OPTIONAL`). The rest of the app depends only on the interface. A **Context Builder** assembles evidence-ID-bearing structured input; a **Grounding Validator** checks output; an **Analysis Service** orchestrates both. Provider/model names come from configuration — none hard-coded.

## Context
Requirement: vendor independence; hallucination controls; degraded operation; data-egress control.

## Alternatives
- Call a vendor SDK directly in services: simplest, locks in vendor.
- LangChain/agent frameworks: large dependency, hides prompts, and agentic loops conflict with "LLM has no agency".

## Reasoning
A thin interface plus our own validation keeps control of prompts and safety. Structured output (JSON schema) lets us validate mechanically.

## Trade-offs
We write a small amount of provider glue. Provider-specific features (tool calling, long context) are deliberately unused.

## Consequences
LLM features are off by default (`OFFENSIVEX_LLM_ENABLED=false`); per-target consent for external providers; all calls audit-logged. Gemini remains `MOCKED` until run with a real key.

## Status
PROPOSED

---

# ADR-011

## Decision
Attack graph: **nodes = (asset, access level)**; **edges** carry `cause` (finding or relationship), `rule_id`, and `evidence_level ∈ {observed, inferred, potential, verified}`. Edges come from (a) observed relationships and (b) a **curated, versioned rule set** mapping finding classes (CWE/tags) to access gained. The graph is **computed in memory (networkx)** from assets/relationships/findings; only resulting **paths** are persisted. Path search is bounded (max depth, max paths).

## Context
The graph must answer "if an attacker reaches X, what could they reach next?" without implying proof of exploitation.

## Alternatives
- Asset-only graph (no access levels): cannot express privilege progression.
- Graph DB: see ADR-003.
- ML/LLM-generated paths: unverifiable; violates grounding principles.

## Reasoning
(asset, access) nodes are the standard attack-graph formulation and make evidence labeling per edge natural. Rule-based edges are explainable and testable. Persisting only paths avoids duplicating relational state.

## Trade-offs
The rule set must be curated and will be incomplete; "no path found" never means "safe" (stated in UI/reports). Path enumeration is bounded, so some long paths are not shown.

## Consequences
Phase 9 delivers rules file + validator. Path evidence level = weakest edge on the path. `verified` is set only by analyst action in MVP.

## Status
PROPOSED

---

# ADR-012

## Decision
Authentication: **local accounts**, passwords hashed with **argon2id**, **server-side sessions** stored in Postgres, delivered as `HttpOnly; Secure; SameSite=Strict` cookies, with CSRF protection for state-changing requests. First admin created via CLI. SSO/OIDC and API tokens are `FUTURE`.

## Context
Single-organization MVP, browser SPA, no existing identity provider assumed.

## Alternatives
- JWT in localStorage: XSS-exfiltratable; revocation is awkward.
- JWT access + rotating refresh cookie: more code for the same outcome.
- OIDC only: forces an IdP dependency for every developer.

## Reasoning
Server-side sessions are boring, revocable, and avoid token storage in JS. Postgres-backed sessions need no cache (ADR-005).

## Trade-offs
Session lookup per request (indexed; negligible). Cookie auth needs CSRF handling and same-site deployment of UI and API (served from one origin).

## Consequences
Phase 2 implements auth + CSRF; Phase 16 adds rate limiting/lockout. Cookie flags relax only in explicit `development` mode.

**Implemented (Track A, after Phase 14):** exactly as decided — argon2id (`argon2-cffi`), Postgres sessions storing only the SHA-256 of the token, `HttpOnly; SameSite=Strict` cookie (`Secure` outside development/test), a per-session synchronizer CSRF token in `X-CSRF-Token`, first admin via `python -m offensivex.admin create-user`. Two deliberate deviations/additions: (1) a small login throttle (5 failures/username/15 min → 429, counted from the audit log) was pulled forward from Phase 16 because shipping password login with no brute-force limit was not acceptable; Phase 16 still owns IP-level rate limiting. (2) Wildcard CORS origins are rejected at startup because the API is cookie-authenticated. See [security/access-control.md](security/access-control.md).

## Status
ACCEPTED

---

# ADR-013

## Decision
Authorization has two layers. **(1) RBAC:** roles `admin` (everything incl. user management, scope approval), `analyst` (create targets/scans, triage findings, run analysis, generate reports), `viewer` (read-only). **(2) Target authorization:** a scan may run only against a target whose authorization is `approved`, unexpired, and not revoked, with a non-empty valid scope. Scope approval requires `admin`; self-approval is allowed only if `OFFENSIVEX_ALLOW_SELF_APPROVAL=true` (default false; intended for single-user lab setups).

## Context
Two different questions: "may this *user* do this?" and "may this *system* touch this *target*?" Conflating them leads to unsafe shortcuts.

## Alternatives
- Fine-grained per-resource ACLs/ABAC: not justified for a single org.
- Four-eyes approval always: safer, but blocks solo lab use; kept as config.

## Reasoning
Simple role checks in a FastAPI dependency plus a dedicated, heavily tested target-authorization gate satisfies the safety requirement without a policy engine.

## Trade-offs
Roles are coarse. Per-target ownership/ACLs are `FUTURE`.

## Consequences
An authorization-matrix test enumerates every endpoint × role (Phase 16). The target-authorization gate sits in the scan service **and** the execution engine (defense in depth).

**Implemented (Track A):** the matrix test ships now (`tests/integration/test_auth_rbac_audit.py`), not in Phase 16: every route is classified, an inventory test fails on any unclassified route, and each role is exercised against each. The model's output is never an authorization input — it is not given the user's identity or role, and tool calls are validated against the agent's toolset and the Scope Guard independently. Self-approval is tracked via `authorizations.submitted_by_id`/`decided_by_id`.

## Status
ACCEPTED

---

# ADR-014

## Decision
Observability: **structlog JSON logs** with correlation IDs (`request_id`, `scan_id`, `job_id`); `/healthz` (liveness) and `/readyz` (DB reachable, migrations current); per-scan step logs stored in the DB and shown in UI; a **Prometheus-format `/metrics`** endpoint added in Phase 16. OpenTelemetry tracing is `FUTURE`.

## Context
Need to debug distributed-ish scan runs, audit, and (later) operate the service. Logs must never contain secrets or raw evidence bodies.

## Alternatives
Full OTel from day one; ELK/Loki stack; plain `logging`.

## Reasoning
Structured logs with IDs give 90% of the value for MVP at minimal cost. Metrics come once there is something worth measuring.

## Trade-offs
No distributed tracing; no bundled log/metrics backend.

## Consequences
A log-redaction test is part of Phase 16. The audit log (ADR-020/Architecture §8) is separate from operational logs.

## Status
PROPOSED

---

# ADR-015

## Decision
Testing pyramid: **unit** (pure logic: scope, risk, graph, grounding, parsers, state machines) → **integration** (API + real Postgres via docker compose; worker/queue; migrations) → **E2E** (full pipeline in fixture mode in CI; real-tool run against a local lab target). Tools: pytest, hypothesis (scope validator only), moto (AWS), Vitest + Testing Library, Playwright. Negative tests are mandatory for safety-critical code. Coverage gates apply to safety modules (scope ≥ 95% branch).

## Context
A security tool with a wrong scope check is worse than no tool. LLM and tool outputs are nondeterministic or external.

## Alternatives
Mock the database (faster, hides SQL/locking bugs); skip E2E (misses integration); snapshot-only testing.

## Reasoning
Real Postgres is cheap with Docker and is required to test `SKIP LOCKED` queue behavior. Fixture replay + fake LLM makes E2E deterministic.

## Trade-offs
Integration tests need Docker running. hypothesis is a dev-only dependency, justified solely by scope-validator fuzzing.

## Consequences
CI runs lint, type check, unit, integration (Postgres service), and fixture-mode E2E. Lab-target runs are a separate, explicitly-triggered job that promotes `MOCKED` → `VERIFIED`.

## Status
PROPOSED

---

# ADR-016

## Decision
Deployment: **Docker Compose** (`api`, `worker`, `postgres`; frontend built to static assets served by the API or a minimal static server). Separate `lab` compose profile for deliberately vulnerable targets bound to loopback only. No Kubernetes, no service mesh. Containers: non-root, minimal capabilities, read-only root filesystem where feasible; egress restriction guidance for the worker.

## Context
Single-organization MVP; developer machine runs Docker Desktop; portfolio demonstrability matters.

## Alternatives
Kubernetes/Helm; PaaS (Render/Vercel); bare-metal scripts.

## Reasoning
Compose is reproducible, reviewable, and sufficient. PaaS hosting would put an active-scanning tool on shared infrastructure — undesirable, and may violate hosting provider policies.

## Trade-offs
No built-in HA or autoscaling. Hosted multi-user deployment is out of scope until a hardening review.

## Consequences
Hosted deployment is **not** a goal. Documentation includes a "running this safely" section.

## Status
PROPOSED

---

# ADR-017

## Decision
Configuration via **environment variables** parsed by pydantic-settings (`OFFENSIVEX_` prefix), validated at startup (fail fast). `.env` for local development only (git-ignored); `.env.example` committed with placeholders only. No secrets in the database. Cloud credentials come from the AWS credential chain/role at runtime. Secrets are never logged; settings objects redact secret fields in `repr`.

## Context
Guardrail: never hardcode or expose credentials. Different needs per environment (`development`, `test`, `production`).

## Alternatives
YAML config files with secrets; a secrets manager (Vault/SSM) from day one.

## Reasoning
Environment variables are the lowest-common-denominator, 12-factor approach and work with Docker secrets/compose. A secrets manager can be layered later without changing the application.

## Trade-offs
Env vars are visible to the process and `docker inspect`; production guidance recommends Docker/OS secrets mounted as files for the session secret and LLM key (supported via `*_FILE` variants).

## Consequences
Startup refuses to run in `production` with default/empty secret key or insecure cookie settings. Planned variable list lives in Memory.md.

## Status
PROPOSED

---

# ADR-018

## Decision
**One unified status vocabulary** (defined in Guardrail §7). Work items: `PLANNED`, `IN PROGRESS`, `IMPLEMENTED`, `TESTED`, `VERIFIED`, `BLOCKED`, `DEPRECATED`. Integrations additionally use `MOCKED` in the lifecycle and carry tags `OPTIONAL` and `FUTURE`. `DONE` is never used. ADR status is separate (`PROPOSED`/`ACCEPTED`/`SUPERSEDED`/`DEPRECATED`).

## Context
The initial project brief specified three overlapping status lists: one for development (`PLANNED … VERIFIED/BLOCKED/DEPRECATED`), one for tool integrations (`PLANNED/IMPLEMENTED/MOCKED/OPTIONAL/FUTURE`), and one in the guardrail section (`PLANNED/MOCKED/IMPLEMENTED/VERIFIED/DEPRECATED`). They conflict on meaning (e.g. `IMPLEMENTED` before/after `TESTED`; `OPTIONAL`/`FUTURE` are not lifecycle states).

## Alternatives
Keep three vocabularies (confusing); drop `MOCKED` (hides important honesty about unverified integrations).

## Reasoning
Lifecycle states and orthogonal tags remove ambiguity: `OPTIONAL` and `FUTURE` describe *scope*, not progress. `MOCKED` is retained because it is the honest state for fixture-only integrations.

## Trade-offs
Slightly longer definition; lifecycle for integrations differs a little from work items (adds `MOCKED`).

## Consequences
All docs, UI labels (Settings → Integrations), and code comments use this vocabulary. Reconciliation is reported to the owner in the session summary.

## Status
PROPOSED

---

# ADR-019

## Decision
Risk score v1 is a **project-defined, transparent, weighted heuristic**, explicitly **not scientifically validated**. It is deterministic, versioned (`risk_model_v1`), configurable by weights, and stored with a component breakdown. When an input is unknown, a documented neutral default is used and the breakdown flags it.

**Finalized, Phase 13:** the concrete weights (severity/confidence/asset-criticality/asset-exposure/attack-graph-evidence multipliers) are fixed in [../security/risk-analysis.md](../security/risk-analysis.md)'s "`risk_model_v1` (finalized, Phase 13)" section — the formula referenced here as "Architecture §11" lived in the superseded pre-pivot `Architecture.md`, which was gutted to a redirect stub (ADR-021) before any concrete numbers were ever recorded there; risk-analysis.md is now the sole source of truth for the actual weights, not this ADR.

## Context
Users need one sortable number, but there is no validated formula that combines scanner severity with environment context. CVSS alone ignores exposure and asset value; EPSS/KEV ignore environment.

## Alternatives
Use CVSS only (simple, context-blind); use an ML model (no labels; ADR-009); let the LLM score (non-deterministic; Guardrail §5).

## Reasoning
A transparent weighted sum with a confidence multiplier is easy to explain and test, and its breakdown prevents "black box" prioritization. Honest labeling avoids over-claiming.

## Trade-offs
Weights are judgment calls; two teams may want different weights (hence configuration + versioning). Heuristic scores can mislead if unknowns dominate — the breakdown surfaces this.

## Consequences
Golden-value tests with hand-computed expected scores; monotonicity property tests; re-scoring job when inputs change; reports print the model version and the "heuristic, not validated" note.

## Status
PROPOSED (weights of `risk_model_v1` superseded by ADR-030, `risk_model_v2`; the rest stands)

---

# ADR-020

## Decision
**Scope enforcement is a single, pure, default-deny `ScopeGuard`** used at four layers: (1) scan creation/preflight, (2) execution-plan validation for every tool invocation (with DNS pinning), (3) discovered-asset handling (`out_of_scope` assets are recorded, never scanned), (4) parsed-output filtering. Failures **fail closed**. Every decision (allow or deny, with rule ID) is audit-logged. The audit log is **hash-chained** (tamper-evident).

## Context
OffensiveX is an active-scanning platform. The worst failure mode is touching a system the operator was not authorized to touch, or doing so unaccountably.

## Alternatives
Check scope only at scan creation (misses redirects, DNS changes, discovered assets); rely on tool-native scope flags (inconsistent across tools); network-level egress filtering only (necessary but coarse, added in Phase 16 as an additional layer).

## Reasoning
Defense in depth with a single implementation avoids divergent logic; purity makes it exhaustively testable (including fuzzing). Hash-chaining is cheap and makes after-the-fact tampering detectable.

## Trade-offs
Some legitimate recon (e.g. following a redirect to a partner domain) is refused unless scoped. A hash chain proves tampering only if the chain head is retained elsewhere; external anchoring is `FUTURE`.

## Consequences
Scope module has the strictest test bar (≥95% branch coverage, negative and property tests). Adapters cannot reach the network except via the Execution Engine (HTTP probe included — it uses an engine-provided pinned-IP client).

## Status
PROPOSED

---

# ADR-021

## Decision
OffensiveX adopts an **agent-based execution architecture**: an orchestrator schedules seven specialized agents (recon, vulnerability discovery, investigation, validation, attack-graph, risk, reporting), each with a narrow toolset called through a single **Tool Registry**, itself sandboxed and scope-checked. The project's stated core differentiator becomes **attack-path intelligence and risk propagation** (not "we also have an LLM"). The architecture is **inspired by** the public architecture of projects such as Strix (orchestrator → specialized agents → tool abstraction → sandboxed execution); OffensiveX is an original implementation, does not reuse Strix code/prompts/branding, and is not described as a clone. This supersedes the "fixed deterministic pipeline + purely advisory, tool-less LLM" shape recorded in the original `docs/Architecture.md`/`docs/Design.md` (now superseded documents; see `docs/roadmap/` for the current tree).

## Context
The original design (ADR-002 through ADR-016) built a correct, safe, but rigid pipeline: fixed steps, fixed tool list per step, an LLM that could only explain and recommend over data the pipeline already produced (ADR-010; Guardrail §5 as originally written: "no tools and no agency"). That design cannot adapt its next recon/investigation action to what the last tool call actually returned, which is exactly the judgment-heavy work a human pentester does well and a fixed pipeline does poorly. The project owner has redirected OffensiveX toward an autonomous, agent-driven model, using Strix's publicly known architecture as a reference benchmark, while keeping attack-path/risk-propagation analysis — already present in the original design as one engine among several (ADR-011, ADR-019) — as the product's headline capability rather than a secondary feature.

## Alternatives
- **Keep the fixed pipeline, add more LLM "explain" calls at more steps:** does not address the core gap (no adaptive investigation) and risks the project reading as "an AI feature bolted onto a scanner" rather than an autonomous assessment platform.
- **Give agents unrestricted tool access ("full autonomy"):** rejected — directly violates the project's authorized-use and safety guardrails (Guardrail §1–§4); an agent's speed is exactly why its blast radius must stay bounded.
- **Copy Strix's architecture and terminology directly:** rejected per explicit project direction — OffensiveX must remain an original project with its own data model, risk logic, and attack-graph engine; Strix is a reference point, not a template to clone.

## Reasoning
Specialized agents over one tool abstraction, sandboxed and scope-checked, give the adaptability a fixed pipeline lacks while keeping every one of the original safety guarantees (default-deny scope, no-shell/argv-only execution, audit trail, non-destructive-by-default) intact — because those guarantees live in the Tool Registry/Scope Guard/Sandbox layer, which every agent must pass through regardless of what it "decided." Keeping the Attack Graph and Risk Agents **deterministic, non-agentic engines** (not LLM calls) preserves score reproducibility, which is non-negotiable for a report an operator will act on.

## Trade-offs
More moving parts than a fixed pipeline (seven agent definitions instead of one step list); agent behavior is less predictable turn-to-turn than a fixed step, which raises the bar on toolset-scoping, intrusiveness ceilings, and audit logging (addressed in `architecture/execution-model.md` and `architecture/security-boundary.md`). The project must be disciplined about not quietly over-claiming "autonomous" behavior where a stage is actually deterministic (attack graph, risk) — documents in `docs/agents/` say so explicitly per agent.

## Consequences
- `docs/Guardrail.md §5` rewritten from "no agency" to "bounded agency" (the one deliberate rule reversal from the original design — recorded there, not silently).
- `docs/PRD.md`, `docs/Architecture.md`, `docs/Design.md`, `docs/Plan.md`, `docs/Phases.md` marked superseded in place; their content is replaced by `docs/architecture/`, `docs/agents/`, `docs/security/`, `docs/data/`, `docs/tools/`, `docs/interfaces/`, `docs/reporting/`, `docs/deployment/`, `docs/roadmap/`.
- Validation (any state-changing/active-confirmation action) becomes an explicit, narrowly-scoped, opt-in agent capability (`agents/validation-agent.md`, `security/validation.md`) rather than something the original design excluded from MVP entirely — this is a scope **addition**, made consciously and bounded by the same non-destructive-by-default rule as everything else.
- `docs/roadmap/roadmap.md` replaces `docs/Phases.md`'s phase order with one built around the agent/tool-registry/observation model, with cloud security and CI/CD pushed later and MCP/external integrations deliberately last (P19 as of the implementation-blueprint renumbering; P17 at the time this ADR was written).

## Status
ACCEPTED

---

# ADR-022

## Decision
Security-relevant actions are recorded in a persistent, **append-only `audit_log` table**. A successful sensitive action writes its audit row **in the same transaction** as the change (`audit.record`); a denial or failure writes its row in a **separate, immediately-committed transaction** (`audit.record_independent`) so it survives the request's rollback. Append-only is enforced by the database (a trigger rejects `UPDATE`, `DELETE` and `TRUNCATE`), not just by the absence of an API route. `details` is scrubbed of secret-looking keys and truncated.

## Context
ADR-013 and `data/findings.md` require "audited" analyst overrides and scope approvals; until now the only trail was `AgentRun`/`ToolExecution`/`Evidence` rows, which say nothing about *who* did an administrative action or who was *refused*.

## Alternatives
- A hash-chained log (tamper-evident, like the original design's idea): stronger against a malicious DBA, but a hash chain serialises writers and needs a verifier; deferred. The trigger protects against the application and API users, which is the realistic threat for this stage.
- Audit rows only for successes: loses exactly the events (denials, failed logins) an investigator wants.
- Writing denial rows in the request transaction: they would roll back with the failed request.

## Reasoning
Same-transaction success rows can never describe a change that did not happen, nor miss one that did. Independent denial rows cannot be erased by the failure they record.

## Trade-offs
A database owner/superuser can still drop the trigger — the control is against the application, not against the DBA. Failed-login rows are written for unknown usernames too (needed for the throttle) and are therefore attacker-fillable; a retention policy is future work.

## Consequences
Covered events: `auth.login` (success/failure), `auth.login.throttled`, `auth.logout`, `authz.denied`, `authz.csrf_rejected`, `target.create`, `authorization.submit/approve/reject`, `assessment.create/cancel`, `finding.status_override` (with reason), `report.generate`, `user.create/update/set_password`, `pipeline.run`. Admin-only read API `GET /api/v1/audit-log`. See [security/access-control.md](security/access-control.md).

## Status
ACCEPTED

---

# ADR-023

## Decision
LLM access goes through the `LLMProvider` protocol (`generate_structured(prompt, schema) -> schema instance`); vendor code lives only in `llm/providers/`. A shared base (`llm/structured.py`) gives every provider the same validation, **bounded retries** (1 + `LLM_MAX_RETRIES` attempts, capped backoff, permanent errors not retried), prompt-size and output-token caps, and secret-free logging. Two providers ship: **Anthropic** (official SDK, forced tool use for structured output) and an **OpenAI-compatible** one (httpx; covers OpenAI, Gemini's compatibility endpoint, and local servers). Configuration uses the project's existing `OFFENSIVEX_LLM_*` variables. **The model proposes; deterministic code disposes:** it never writes rows, never sets a status the evidence contradicts, and is never an input to authorization.

## Context
Agents had been proven only against scripted doubles; ADR-010/021 left the vendor open. The risk of a real model is not that it is wrong but that a wrong or manipulated answer silently becomes a finding, a verdict or a report claim.

## Alternatives
- One vendor SDK called from agents directly: couples agents to a vendor and scatters retry/validation logic.
- A framework such as LangChain: a large dependency for one method call.
- Letting the model's `still_present`/`outcome` stand on its own: a model that is wrong or prompt-injected would move findings to CONFIRMED/REJECTED. Rejected — the conclusion must agree with what the tool observed or the run fails.

## Reasoning
The existing runtime already had the right seam (`AgentSession` + a typed `AgentStep`); the work was making the prompt carry real context, fencing untrusted data, cross-checking conclusions against tool results, and making failures loud. No silent fallback exists: an LLM failure fails the agent run (visible in `agent_runs`) or marks the report's `ai_summary` as `failed`.

## Trade-offs
A strict cross-check turns some model mistakes into failed runs instead of quietly "reasonable" results — intended. Prompt-injection defences (fencing, closing-tag neutralisation, size clipping) reduce but cannot eliminate the risk; the hard guarantees are structural (toolset, Scope Guard, deterministic normalizers, state machine, cross-checks), not prompt wording. Neither provider has been exercised against a real endpoint in CI; see `real_llm` tests.

## Consequences
Config validation fails at startup if the LLM is enabled but incomplete. Tests never call a real model (an autouse fixture forces it off); `pytest -m real_llm` is the explicit opt-in. See [architecture/llm-integration.md](architecture/llm-integration.md).

## Status
ACCEPTED

# ADR-024

## Decision
Two enforcement gaps in the Scope Guard are closed. **(1) Port scope:** scope rules gain an optional `ports` list; an include rule without it authorizes the web default ports (80, 443) only, an exclude rule without it excludes every port; the Scope Guard checks host *and* port for every connecting capability. **(2) Connection-time address policy:** a connecting adapter resolves a hostname once, validates every resolved address (`tools/network_guard.py`), connects to an approved IP literal, verifies the peer, and verifies TLS against the original hostname. Cloud-metadata addresses are never contacted; loopback/private/link-local/reserved/multicast/CGNAT addresses need `OFFENSIVEX_ALLOW_PRIVATE_TARGETS` **and** explicit scope coverage of the address. Redirects are reported, not followed. Full rules: [security/network-safety.md](security/network-safety.md).

## Context
The Scope Guard matched hostnames only. A rule `localhost` or `app.example.com` therefore authorized every port, and a public name that resolved (or was rebound) to `127.0.0.1`, `10.x` or `169.254.169.254` was not stopped at runtime: the probe pinned the IP it resolved but never checked it against anything. Guardrail §2.7/§2.8 promised both protections; only the IP-literal and creation-time halves existed. The project owner asked for both to be closed before the dashboard (P15).

## Alternatives
- Keep a host rule meaning "all ports" and add `ports` only as an optional narrowing: rejected — an authorization for a hostname would still silently cover SSH, databases and admin ports, which is the gap being closed.
- Backfill existing rules with `ports = '1-65535'` in the migration to preserve old behaviour: rejected — it would carry the unsafe breadth forward as data and the catch-all is rejected for new rules.
- Backfill existing targets' entry-point ports into their rules: rejected — a migration must not grant access the authorization never named; a new authorization version is the audited way to widen.
- Do a DNS lookup for validation and let an HTTP library connect by name: rejected — that is the check/use gap rebinding exploits; the standard-library `socket`/`ssl` probe already owns the connection, so pinning is exact.
- Follow redirects with per-hop checks: deferred — nothing needs it, and not following is the strictly safer behaviour.
- Reject only the *private* answers of a mixed DNS response and connect to the public ones: rejected — a mixed answer is itself the signature of a rebinding attempt; the whole resolution is refused.

## Reasoning
Port and address are authorization dimensions just as the hostname is, so they belong to the same default-deny, exclude-wins decision and are enforced where every tool passes (the registry, plus the adapter that opens the socket) rather than in an agent. Treating "no `ports`" as the web defaults for includes and as "all ports" for excludes makes every ambiguous legacy rule fail closed in both directions. Metadata addresses are the one class never permitted even with the deployment switch and an explicit rule: no legitimate assessment target is an instance-metadata service, and a rule naming one is far more likely a mistake or an attack. This is stricter than the literal Guardrail §2.7 text (which allowed it with both opt-ins); it strengthens, not weakens, the guardrail.

## Trade-offs
Existing authorizations now cover fewer ports: a target on a non-default port needs a new authorization version before its next assessment (fail-closed, documented, reversible). A lab that maps a public-looking name to a private address needs an explicit `cidr` include rule for it. `dns_resolution` still reports private answers as data. The probe still runs in-process, so there is no network-namespace egress filter underneath; and resolver honesty is out of scope.

## Consequences
Migration `0006_scope_rule_ports` (additive). `ExecutionPlan` gains `ports` and `network`; `ToolRegistry` takes `allow_private_targets`; a policy refusal at connect time is recorded `DENIED` and raised as `ScopeViolationError`. Existing local-lab tests now state their opt-ins explicitly (`ToolRegistry(allow_private_targets=True)` and a `ports` list). See [roadmap/current-status.md](roadmap/current-status.md#network-safety-port-scope-and-dns-pinning-verified-before-p15).

## Status
ACCEPTED


---

# ADR-025

## Decision
The operator interfaces are two clients of the one HTTP API. **CLI:** `offensivex` (`backend/src/offensivex/cli.py`) is a thin `httpx` client; it keeps a session token + CSRF token in an owner-only file and has no privileged path. Only `offensivex admin ...` touches the database directly (bootstrap of the first account). **Dashboard:** React + TypeScript + Vite (ADR-001), built to static files and served by the backend at `/dashboard`, so the browser has a single origin with the API. **Running a pipeline:** `POST /assessments/{id}/run` starts the existing pipeline as a background task of the API process; it returns 202 and clients poll `GET /assessments/{id}`.

## Context
P15/P16 needed a way to start the agent pipeline from a client (until now only `python -m offensivex.admin run-assessment` could), and a decision on how the browser reaches the API under cookie + CSRF authentication.

## Alternatives
- CLI that calls services directly against the database: rejected — it would bypass RBAC, CSRF and audit attribution and duplicate the API's rules.
- Dashboard on its own origin (Vite dev server / separate host) with CORS and credentialed requests: rejected for the default path — more surface (origin allow-list, `SameSite` tuning) for no benefit; `npm run dev` with a proxy remains available for UI work.
- A job queue/worker for assessments: deferred — nothing needs it yet (CLAUDE.md: no future-proofing).
- TanStack Query/Table, Tailwind, Cytoscape from ADR-001: deferred; plain React state, tables and CSS were enough for the MVP. Attack paths are shown as a table, not a drawn graph.

## Reasoning
Both interfaces then inherit authentication, RBAC, CSRF, scope enforcement and audit logging from one place, and a test of the API is a test of both.

## Trade-offs
The pipeline runs inside the API process: a restart mid-run leaves the assessment `running` with no worker (it can be cancelled only before it starts; there is no resume). A double-launch guard is in-process and persisted-state based, so it is not safe across multiple API workers. The pipeline now ends with the deterministic attack-graph and risk step (previously nothing invoked them outside tests).

## Consequences
New routes (see docs/interfaces/api.md), `AgentRun.error` (derived from `output_ref`, no migration), `Settings.dashboard_dir`, the `offensivex` console script. Tests must use a separate database (`OFFENSIVEX_TEST_DATABASE_URL`): the migration tests recreate the schema.

## Status
ACCEPTED


---

# ADR-026

## Decision
The two trained research models from the notebooks are integrated as an **optional, advisory-only ML layer** (`backend/src/offensivex/ml_advisory/`), exactly the shape [roadmap/ml-integration-contract.md](roadmap/ml-integration-contract.md) reserved under ADR-009: **severity estimator** (notebook 01; offered only for a CVE finding with no CVSS vector) and **exploit-likelihood ranker** (notebook 02; offered for a CVE finding as a calibrated KEV-within-90-days estimate). It is exposed only as `GET /findings/{id}/ml-advisory`, a separate read-only structure; it never reads or writes `Finding.severity`, `cvss_score`, `status`, `risk_score`, evidence or attack-graph state. **It is disabled by default** (`OFFENSIVEX_ML_ADVISORY_ENABLED`). An artifact is unpickled only if its SHA-256 equals the operator-pinned `OFFENSIVEX_ML_ARTIFACT_PINS` value, its scikit-learn major.minor equals the runtime's, and it was not trained in `fast_dev`; any failure (or missing optional `ml` extra, invalid input, inference error) yields "no estimate" and the pipeline continues unchanged. Notebook 03 trained no model (its suitability gate failed: no contextual labels exist), so there is no contextual-priority slot; `risk_model_v1` is untouched.

## Context
The project owner ran notebooks 01–03 at full scale on Kaggle (2026-10-14, `FAST_DEV=False`, dataset fingerprint `85bab2ed…`) and asked for the trained models to be used in the project. Results are modest: severity MAE 0.987 / R² 0.407 / macro-F1 0.519 (dummy 0.156); exploit-likelihood test PR-AUC 0.077 vs chance 0.0029, ROC-AUC 0.915, precision 0.027 at recall 0.72. ADR-009 forbids ML on the MVP critical path and the contract (§9) sets acceptance gates before any integration.

## Alternatives
- Do not integrate (contract §9 gates unmet): rejected by the owner's explicit request; mitigated instead by shipping it off by default, advisory-only and fail-closed.
- Persist advisories on `Finding` (new columns/migration): deferred — computing on request is a pure function of stored fields, needs no schema change, and avoids stale estimates; the contract's re-scoring job becomes relevant only if advisories are stored.
- Let the estimate fill `cvss_score`/`severity`, or feed `risk_score`: rejected — forbidden by the contract and Guardrail (risk scores only from the deterministic Risk Agent; the CVSS calculator is authoritative when a vector exists).
- Load artifacts without a checksum pin: rejected — joblib is pickle (code execution); the pin is the control.
- Add KEV/EPSS lookup so the exploit hint applies "only to CVEs not in KEV": deferred — needs its own ADR; until then every exploit advisory carries `known_exploited_check: "not_performed"`.

## Reasoning
An advisory layer that is inert unless an operator pins specific artifacts keeps ADR-009's "product behaves identically without a model" true while letting analysts see the estimates. Keeping the severity estimate to vector-less CVEs and labelling every output as an estimate with its meaning, version, dataset fingerprint and limitations prevents the estimates being read as scores, probabilities of compromise, or "safe".

## Trade-offs
**Contract §9 acceptance gates are not all met:** no out-of-time re-validation on CVEs after the training snapshot, no stakeholder sign-off on the exploit threshold (precision 2.7 % means ~97 of 100 flags are false positives), no independent security review of the loader. Hence EXPERIMENTAL and off by default; enabling it is the operator's explicit decision. Adds an optional `ml` extra pinned to the training versions (scikit-learn 1.6.1, numpy 2.1.3, pandas 2.3.3, scipy 1.16.3, joblib 1.6.0); artifacts live in the git-ignored `backend/models/` and must be re-pinned after every retrain. The loader keeps models in process memory after the first request. `trained_at` is the training run's dataset-load time (the notebooks record no later timestamp).

## Consequences
New `Settings` fields `ml_advisory_enabled`, `ml_models_dir`, `ml_artifact_pins`; new route (see [interfaces/api.md](interfaces/api.md)); new package `offensivex.ml_advisory` (`features.py` is a verbatim port of the notebooks' reference preprocessing, ruff E501 waived for its regex literals); tests in `tests/unit/test_ml_advisory.py` and `tests/integration/test_ml_advisory_api.py`. ADR-009 stands: nothing ML is on the critical path.

## Status
ACCEPTED (experimental; off by default)


---

# ADR-027

## Decision
Port discovery is added as the `port_scan` capability: Nmap **TCP connect scan only**, run in its own container image (`offensivex-nmap`, no NSE scripts), rated `MEDIUM` so only `deep` assessments may use it. The Scope Guard checks every requested port (at most 1024 per call); Nmap receives one approved IPv4 literal. Loopback and IPv6 are refused. The sandbox now always runs with `--pull never` and `--cap-drop ALL`.

## Context
The owner asked for the remaining phases to be finished and chose to add Nmap (2026-11-26), extending the MVP's "DNS + HTTP probing" recon surface. It is the first tool wired into the Phase 4 sandbox.

## Alternatives
- Stdlib socket connect loop: no new tool, but leaves the sandbox unused and was not what the owner chose.
- Version/OS detection or scripts: rejected (Guardrail §4 safe defaults).
- Reach the host's loopback via `host.docker.internal`: rejected, it would silently change the destination that was scope-checked.

## Trade-offs
The container is on Docker's bridge network with **no egress filter**: what confines the scan to the approved address is the argv this code builds. **The connected peer is not verified**, a departure from Guardrail §2.8 that the owner has not yet explicitly accepted: Nmap makes the connections, so `verify_peer` cannot run. Service names are Nmap's port-number guesses, not detections. Local-lab targets on `localhost` cannot be port-scanned. An API running inside a container cannot launch the sandbox; the tool then fails visibly.

## Consequences
New image to build (`backend/sandbox/nmap`). Without Docker or the image the capability fails as a tool error. `PORT` assets and `port_discovered` observations are now produced.

## Status
ACCEPTED


---

# ADR-028

## Decision
Cloud security starts with three deterministic, read-only AWS checks behind a new `aws_account` scope rule and a mandatory caller-identity check. Design: [security/cloud-security.md](security/cloud-security.md).

## Context
P17 had no design, and the current scope model cannot express a cloud account. The owner asked for the design first, then approved building it (2026-11-26).

## Alternatives
Building directly against `moto` without a reviewed scope rule: rejected, because it would invent a safety boundary silently (Guardrail §9).

## Reasoning
A wrong account is the cloud equivalent of an out-of-scope host, so the identity check comes before any other call.

## Trade-offs
Cloud findings cannot be confirmed (they stop at `SUSPECTED`). Only tested against `moto`, so the integration is `MOCKED`.

## Consequences
Migration `0007_cloud_scope`; optional `cloud` extra (`boto3`), `moto` for development; `OFFENSIVEX_CLOUD_ENABLED` (default off). Built differently from the first design: no `CloudProvider` interface (one implementation); no role-ARN setting, since `sts:AssumeRole` is not a read call and an AWS profile covers it; two read calls added (`s3:GetBucketLocation`, the account-level public access block); findings are not analyst-confirmable; the dashboard has no cloud asset filter.

## Status
ACCEPTED (integration `MOCKED`)


---

# ADR-029

## Decision
CVE findings come from software versions in HTTP response headers that Recon already fetches, matched against an operator-imported NVD snapshot in PostgreSQL. Fingerprint rules are written in this project (nginx, Apache httpd, PHP). Matching and its one-request re-check are deterministic pipeline steps, not agent capabilities. Findings are routed by class, so the header-only Investigation and Validation agents never receive them. Attack-graph rules gain a match condition and a per-rule confidence floor (`rules_version` `v2`). `risk_model_v1` is unchanged. Design: [security/version-cve-matching.md](security/version-cve-matching.md).

## Context
One finding class and one graph rule leave the attack-path and risk engines with little input, and no finding carries a CVE. The owner asked for the design (2026-11-26) and chose: version-only matches appear on the graph as `potential` when the CVE needs no login or user action; own fingerprint table rather than webappanalyzer.

## Alternatives
- webappanalyzer fingerprints: broader, but GPL-3.0 and third-party patterns; not chosen by the owner.
- Nmap version detection: excluded by ADR-027.
- OSV: found records for these servers only under operating-system package ecosystems.
- Live NVD API lookups: would send what was seen on a target to a third party.
- One Investigation Agent run per CVE: an LLM call for each match of a single banner.
- Version matches as observations only: honest, but adds nothing to the graph.

## Reasoning
A banner is already collected, so there is no new traffic class. A version claim is weak evidence, so it gets low confidence, a `potential` edge, no validation check and analyst-only confirmation.

## Trade-offs
Backported fixes give false positives. NVD no longer adds version data to every CVE, so coverage is partial. An unconfirmed critical match scores no higher than a missing `X-Frame-Options` header.

## Consequences
Migration `0008` (`0007` was taken by cloud scope), an `admin import-cve-data` command, and a deterministic step that takes over `discovered → investigating` for this finding class. Build order: [plans/2026-11-26-tool-expansion.md](plans/2026-11-26-tool-expansion.md), wave 1.

## Status
ACCEPTED (2026-11-26: the owner asked for all catalogue tools to be planned and built; recorded as a ruling in the plan, risk scores accepted as designed)

---

# ADR-030

## Decision
Risk score v2 (`risk_model_v2`) is the `risk_model_v1` expression times an exploitability factor, clamped to 0..10:

`risk = clamp(v1_expression * exploit_factor, 0, 10)`

`exploit_factor` is 1.5 if the finding's CVE is in the imported CISA KEV list; else `1 + 0.5 * epss_probability` if an imported FIRST EPSS score exists for it; else 1.0. No CVE or no data gives 1.0, flagged in `risk_breakdown.unknowns_defaulted`. The data is imported by the operator (`admin import-exploit-data`, migration `0009`); there is no network access. Supersedes the weights of ADR-019's v1; its other decisions (deterministic, versioned, stored breakdown, not validated) stand. This is a deterministic change, not an ML integration ([roadmap/ml-integration-contract.md](roadmap/ml-integration-contract.md) section 2). Formula and data rules: [security/risk-analysis.md](security/risk-analysis.md).

## Context
CVE findings exist (ADR-029) but `risk_model_v1` had no exploitability input because no data source existed. The owner asked for all catalogue tools to be planned and built (2026-11-26).

## Alternatives
- Keep v1 and show KEV/EPSS beside the score: honest, but a known-exploited CVE would sort like any other.
- An additive bonus: changes scores unevenly and could raise a zero-confidence finding.
- Live lookups: would send what was seen on a target to a third party.
- The ML exploit-likelihood estimate (ADR-026): advisory only; nothing but the deterministic Risk Agent's inputs may move a score.

## Reasoning
A multiplier of at least 1.0 keeps the score monotonic and leaves findings without a CVE exactly as before. Capping the EPSS part at 0.5 means no estimate outweighs a KEV listing.

## Trade-offs
The weights are judgment calls and not validated. Imported data goes stale; the breakdown and report carry its hashes and dates. A CVE absent from KEV is not shown to be unexploited. Stored scores change only when a finding is scored again.

## Consequences
`RISK_MODEL_VERSION = "risk_model_v2"`; golden-value and monotonicity tests; every breakdown records `kev` (true, false or "unknown"), `epss`, `exploit_factor` and the snapshots used; reports attribute EPSS to FIRST and KEV to CISA.

## Status
ACCEPTED (2026-11-26: the owner asked for all catalogue tools to be planned and built)

---

# ADR-031

## Decision
Sandboxed web scanners get a network-level egress filter (`sandbox/egress.py`, `EgressSandbox`). Each run gets a fresh `--internal` Docker network in **isolated** gateway mode, one Squid proxy (image pinned by digest) on that network and on an egress network, and a tool container on the internal network only. The proxy allows the approved (host, IPv4, port) triples, for plain HTTP and CONNECT only (no FTP gateway, no cache manager), and denies the rest. A tool that exits without reaching any approved destination, or a cut or rotated proxy log, is an error. The proxy log is bounded and the proxy has a hard lifetime. Names are pinned with `--add-host`, so the proxy asks no DNS. `approve_destinations` builds the triples from the plan with the resolved-address policy. Details: [security/network-safety.md](security/network-safety.md) section 4.

## Context
Wave 2 adds third-party web scanners that follow links and redirects on their own, so the argv cannot confine them as it confines Nmap (ADR-027). The owner approved the proxy image (`ubuntu/squid`) on 2026-11-27.

## Alternatives
- Plain `--internal` network: it still exposes the VM's gateway address.
- Scanner options and argv only: a redirect or a scanner bug leaves the scope.
- Host firewall rules: need privileges and differ per host (Docker Desktop, Linux).
- An own proxy in Python: new security-critical parsing code to maintain.

## Reasoning
The tool has no route anywhere, so the filter does not depend on the tool honouring proxy settings. Every failure (network not created or not really isolated, proxy not ready, proxy dead, cleanup failed) raises; a weaker network is never substituted.

## Trade-offs
Only HTTP and CONNECT get out. (Security review: the first config also served `ftp://`, which let a server's passive-mode reply open an unapproved port, and `cache_object://`; both are now denied.) A tool whose only legitimate outcome is contacting nothing cannot use this sandbox. `Destination`s built by hand are not checked against the scope (accepted: callers use `approve_destinations`). The content of an approved CONNECT tunnel (TLS SNI, `Host`) is not inspected, so another virtual host on an approved address can be reached. The connected peer is not verified by `verify_peer`; Squid makes the connections, to the pinned address. An engine could ignore the isolated-mode option, so the created network is inspected and refused if it has a gateway. Proven on Docker 29.7.2 with Docker Desktop only; not run on a native Linux engine. Each run costs several seconds and one extra container.

## Consequences
Hosts need the pinned Squid image locally (`--pull never`). `tls_configuration_scan` uses the filter; `port_scan` and the in-process adapters are unchanged. `ContainerSandbox` gained `env`, removes its container when waiting for it raises, and raises when killing a timed-out container fails or hangs.

## Status
ACCEPTED (2026-11-27: the owner approved the proxy image)

---

# ADR-032

## Decision
1. An exclude rule the Scope Guard could never match (unknown rule type, a domain pattern with a path or trailing dot, unreadable CIDR or ports) is refused when an authorization is submitted, and a stored one denies every tool call under that authorization.
2. A re-check by a TLS configuration or ZAP passive check can confirm a finding but never reject it: not seeing the condition is "cannot tell".
3. ZAP runs with no spider and no active scan, only GETs of a short list of in-scope URLs and its passive rules.

## Context
Wave 2 added the scanners (ADR-031). Review found that such exclude rules were accepted and silently ignored, that a throttled or changed page could make a real finding look absent, and ZAP's spider can submit forms.

## Alternatives
- Ignore or drop a bad exclude rule: contacts something the owner meant to exclude.
- Reject a finding when the re-check sees nothing: deletes real findings.
- Spider with form handling switched off: one wrong setting changes state on the target.

## Reasoning
Exclude wins (Guardrail section 2.2); a rule that cannot be honoured must stop the work, not be skipped. Absence of an observation is not evidence of absence. A fixed URL list is easy to verify from the proxy log.

## Trade-offs
A user with such a rule must submit a new authorization. Fixed issues from these two checks stay open until an analyst closes them. ZAP sees only pages already known.

## Consequences
Authorization submission can now answer 422 for an unusable exclude rule. `services/scope.py`, `tools/registry.py` and `tools/scope_guard.py` share one predicate.

## Status
ACCEPTED (2026-11-27: ruling made while the owner had left decisions to the orchestrator; not separately reviewed by the owner)

---

# ADR-033

## Decision
Source trees and container images become two new target and scope rule types, scanned by a deterministic run with no LLM. Source comes only from an operator-configured folder; images only from the local machine, by exact digest. Both are off by default. Tools see a filtered copy, read-only, with no network. Design: [security/source-security.md](security/source-security.md).

## Context
Wave 3 needs to read code and images. The scope model could express only hosts, networks and AWS accounts.

## Alternatives
- Upload through the API: needs safe unpacking, limits and storage.
- Git clone: needs network egress and credentials.
- Mounting the live folder: symlinks and later changes escape the check.
- Mounting the Docker socket for image scans: gives the scanner control of the host.

## Reasoning
The owner chose the operator folder (2026-11-27). A copy with no links and no network bounds what a scanner can see and do.

## Trade-offs
Copying and exporting cost disk and time. No vulnerability matching without databases.

## Consequences
New settings `OFFENSIVEX_SOURCE_ROOT` and `OFFENSIVEX_ALLOW_IMAGE_SCANS`, new Scope Guard namespaces `src:` and `img:`, `ContainerSandbox` gains read-only mounts.

## Amendment (2026-11-27, security review): the authorization binds the root
A relative path alone does not say what was approved: after `OFFENSIVEX_SOURCE_ROOT` changed, the same `app` named different files. A `source_tree` authorization now records the resolved root at submission (`authorizations.source_root`, migration `0011`), and whoever approves sees it. Approval, assessment creation, a run and every tool call refuse when the configured root resolves elsewhere, or when no root is recorded (fail closed). The compare is exact, ignoring case on Windows only. The binding is by path, not by folder identity.

Also from the review: `.git` is never a valid path segment; `ContainerSandbox` caps stdout and stderr while streaming and kills the container; downgrading `0010` cancels unfinished source and image assessments and revokes (approved) or rejects (pending) their authorizations, so that older code cannot hand them to LLM agents.

## Status
ACCEPTED (2026-11-27: the owner chose the source of code and asked for the offline part of wave 3). The amendment was made on the review's findings and was not separately reviewed by the owner.

## Amendment (2026-11-27): Checkov, a locally built image
Checkov 3.4.11 is added for Terraform and Kubernetes files. No suitable image was on the machine, so one is built from `backend/sandbox/checkov`: the local API image only for its Python 3.12, a separate venv, 96 wheels pinned by hash from PyPI (the owner approved this download). Not chosen: pulling a vendor image (not approved) and installing on the host (no sandbox). Trade-offs: 679 MB on disk, the API image's application layers ship inside it (not importable from Checkov's venv), the base is a local tag so rebuilding needs the API image first, and updates are manual. The tree must not steer the tool: see [security/source-security.md](security/source-security.md#checkov).

Also: the root comparison is now exact on every platform (this replaces "ignoring case on Windows only" above), and the copy resolves the root once and requires it to be the approved one.

---

# ADR-034

## Decision
Results are exported as files in four formats through `GET /api/v1/assessments/{id}/exports/{format}` and `offensivex report export`: SARIF 2.1.0, CycloneDX 1.6 (software inventory only, no vulnerabilities), DefectDojo Generic Findings Import, and BloodHound OpenGraph. Nothing is sent to another system. The CVE attack-graph rules carry the MITRE ATT&CK id [T1190](https://attack.mitre.org/techniques/T1190/); the header rule carries none.

## Context
Wave 5 (T54) asks for results that other tools can read. An export leaves OffensiveX, so its labels and limits have to travel with it.

## Alternatives
- New report formats: needs a change to `ReportFormat` and ties exports to a stored report.
- Pushing into a DefectDojo or BloodHound server: an outward action needing stored credentials.

## Reasoning
One module builds each file from the current database state. Rules: only a confirmed finding may look verified; nothing is invented; an unfinished or never-run assessment is refused; DefectDojo and BloodHound, which cannot show partial coverage, also refuse a run with a failed stage or a killed or timed-out tool call; BloodHound refuses a graph with no edges. Each refusal says it does not mean the target is safe.

## Trade-offs
- (Superseded by ADR-035: reports no longer change a status. The recovery below still applies to findings already `reported`.) Generating a report replaces a finding's status with `reported`. Reports and exports recover the earlier status from the map in each report's provenance (written for every format) and from stored JSON reports; reports that disagree prove nothing. When it cannot be recovered (reports from before the provenance map), reports say the verdict is not recorded, SARIF says unconfirmed and DefectDojo and BloodHound refuse.
- BloodHound treats these custom edge kinds as not traversable, so its pathfinding does not use them.
- A BloodHound file carries coverage gaps on its nodes only.
- None of the files was validated against an official schema or imported into the target tool.

## Consequences
New permission-checked, audited route. `mitre_attack` is added to attack-path hops. No migration, no new dependency, rules version unchanged because edges are unchanged.

## Status
ACCEPTED (2026-11-28: the owner asked for wave 5). The refusal rules were chosen during the build and were not separately reviewed by the owner.

---

# ADR-035

## Decision
Generating a report no longer changes any finding's status.

## Context
Report generation set every investigated finding to `reported`, which has no transitions. After a report an analyst could not confirm or reject a finding, the dashboard showed rejected findings as just `reported`, and later reports had to recover verdicts from earlier ones.

## Alternatives
- A separate `reported_at` column: needs a migration for a fact the `reports` table already records.
- Converting existing `reported` findings back: rewrites stored data, and not every verdict is recorded.

## Reasoning
A report is an immutable snapshot; the verdict belongs to the finding.

## Trade-offs
- `reported` stays in the enum and state machine for rows written before this change. Nothing in the application sets it.
- Findings already `reported` stay final.
- An override made after a report does not rebuild the attack graph or rescore.

## Consequences
Supersedes the first trade-off of ADR-034 for new reports. No migration, no API change.

## Status
ACCEPTED (2026-11-28, by the owner).

---

# ADR-036

## Decision
An Investigation Agent conclusion must cite evidence rows of its own finding, including the one written by the re-check it rests on, or the run fails.

## Context
The agent design required every claim to cite its evidence; the output was free text and nothing was checked, and the model was never shown an evidence ID.

## Alternatives
- Filling the citation in automatically: it would record grounding the model never did.
- Asking again instead of failing: a second chance inside the same run, more code for the same guarantee.

## Reasoning
The same fail-closed rule the verdict and the report summary already follow. An ID planted in a target's response is not one of the finding's rows, so citing it fails.

## Trade-offs
- A weak model that drops or garbles the ID fails the stage.
- Validation verdicts are not required to cite: they are already tied to what the check observed.

## Consequences
`InvestigationAgentOutput` gains `cited_evidence_ids` (short form `EV-` plus 8 hex digits). No migration.

## Status
ACCEPTED (2026-11-30: the owner asked for the listed work; the rule's details were chosen during the build and not separately reviewed).

---

# ADR-037

## Decision
`Evidence.artifact_ref` points to a local, content-addressed file holding only what an adapter explicitly marks as retainable. HTTP responses are kept without their body and with secrets in headers masked.

## Context
`artifact_ref` was never filled. A raw response holds cookie values, and other adapters' raw output holds cloud account data or source files.

## Alternatives
- Storing every raw artifact: writes secrets and third-party data to disk.
- Storing in PostgreSQL: grows the database with untrusted blobs for no query benefit.

## Reasoning
Default-deny: an adapter that says nothing has nothing stored. No route serves the content.

## Trade-offs
- The artifact is not the full raw response; `ToolExecution.artifact_hash` remains the hash of that.
- Cloud, source, DNS, port-scan and CVE-match evidence has no artifact.
- No retention or deletion job: removing an assessment does not remove its files.

## Consequences
`OFFENSIVEX_ARTIFACT_DIR` (default `artifacts/evidence`, git-ignored; empty turns it off). No migration.

## Status
ACCEPTED (2026-11-30: the owner asked for the listed work; what is retained was chosen during the build and not separately reviewed).

---

# ADR-038

## Decision
Remediation advice stays fixed, reviewed text per finding class. The Reporting Agent is recorded as an agent run but makes no model call of its own; the only model-written prose remains the executive summary.

## Context
The design allowed model-written remediation framing. The advice for each class is already known and fixed.

## Alternatives
- Model-written advice with citations: adds a model call that can state things no evidence shows, for advice we can write once and review.

## Reasoning
Deterministic text cannot invent a fix.

## Trade-offs
Advice is not tailored to the target's technology.

## Consequences
A report records one `reporting` agent run. It does not count toward whether an assessment has started, failed or finished (`Assessment.stage_runs`). `agents/reporting-agent.md` updated.

## Status
ACCEPTED (2026-11-30: offered to the owner as one of two options; the owner asked for the listed work without choosing, so the builder chose).

---

# ADR-039

## Decision
Screenshot and browser-observation evidence belong to the browser-automation work (P22), not to Phase 10. Command-output evidence waits for a capability that produces it.

## Context
Nothing in the product drives a browser or runs commands for evidence, so these kinds cannot be written, and Phase 10 could not close with them in it.

## Alternatives
Building browser automation inside Phase 10: a later phase's work, and a download.

## Reasoning
One phase at a time (`roadmap/roadmap.md`).

## Trade-offs
The evidence model keeps three unused kinds.

## Consequences
Phase 10's evidence scope is the kinds something writes.

## Status
ACCEPTED (2026-11-30: suggested to the owner, who asked for the listed work).

---

# ADR-040

## Decision
A stored report can be downloaded as a PDF (`GET /api/v1/reports/{id}/pdf`). The PDF is drawn from the report's own stored Markdown, with a findings table from its JSON, using reportlab as the optional `pdf` extra. Reports gain two sections, "How Each Finding Was Found" and "Tools Used", and each finding a plain-language "What this means". The dashboard report page shows the same.

## Context
The owner asked for a well-formatted PDF and for the report to explain, in simple words, what each finding means, which agent and tool found it, and what to fix. The database already links each piece of evidence to its tool call and agent run.

## Alternatives
A hand-written PDF writer (no dependency, plain layout); a new stored `pdf` report format (needs a database enum migration and stores bytes); rebuilding each section separately for the PDF (two sources that can disagree).

## Reasoning
One source of truth: the PDF cannot disagree with the Markdown, including its "not a clean result" wording. On-demand rendering needs no migration. An optional extra keeps the base install small, and the endpoint fails with a clear 503.

## Trade-offs
A new optional dependency (reportlab, Pillow). Characters outside the built-in PDF fonts print as `?`. The report shows only the scheme, host, port and path of a request, never credentials, query or fragment, because a query string can hold a secret.

## Consequences
Reports stored before this change have none of the new sections and say nothing about them. The PDF follows the Markdown's structure only (headings, bullets, code blocks), so a new Markdown construct needs a matching case in `reporting/pdf.py`.

## Status
ACCEPTED (2026-12-06: requested by the owner).
