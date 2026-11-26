# Architecture (as verified 2026-10-17)

Complements `docs/architecture/*` (design intent) and `docs/roadmap/current-status.md`. Everything here was traced in source and exercised live unless marked **hypothetical**.

## High-level

```mermaid
flowchart LR
  CLI[offensivex CLI] -->|HTTP + cookie/CSRF| API
  DASH[React dashboard /dashboard] -->|same origin| API
  subgraph Backend[FastAPI process]
    API[api/* routers] --> SVC[services/*]
    SVC --> DB[(PostgreSQL)]
    SVC -->|POST run: background thread| PIPE[services/pipeline.py]
    PIPE --> AG[agents: recon, vulnerability, investigation, validation]
    AG --> LLM[LLMProvider: Gemini via OpenAI-compatible API]
    AG --> REG[ToolRegistry]
    REG --> SG[Scope Guard + Network Guard]
    SG --> AD[adapters: dns, http_probe, header_scan, header_validation]
    AD -->|HTTP GET| TARGET[(authorized target)]
    PIPE --> NORM[observations/normalizer] --> DB
    PIPE --> AGR[attack_graph engine] --> DB
    PIPE --> RISK[risk_model_v1] --> DB
    SVC --> REP[reporting/builder] --> LLM
    API -. optional .-> ML[ml_advisory: sklearn joblib]
  end
```

Layering rule observed: routers contain transport only; business logic is in `services/`; deterministic engines have no LLM imports.

## Request/response flow (assessment run)

```mermaid
sequenceDiagram
  participant U as CLI/Dashboard
  participant A as API
  participant S as Services
  participant P as Pipeline thread
  participant L as LLM
  participant T as Tool Registry
  participant D as PostgreSQL
  U->>A: POST /assessments/{id}/run (cookie + CSRF)
  A->>S: permission check, audit entry
  A-->>U: 202-style acknowledgement
  A->>P: run_assessment_in_background
  loop each agent stage
    P->>L: trusted prompt + <untrusted_data> history
    L-->>P: schema-validated decision (capability + params)
    P->>T: execute (allowed set, scope, network guard)
    T->>D: ToolExecution row (allow/deny)
    T-->>P: parsed result
  end
  P->>D: assets/observations/findings/evidence
  P->>D: attack graph + risk scores
  U->>A: GET /assessments/{id} (poll)
  A-->>U: status + agent runs
```

## Vulnerability-analysis workflow

Recon (`dns_resolution`, `http_probe`) → Vulnerability (`security_header_scan`; normalizer creates a finding per missing header with fingerprint dedup) → Investigation per finding (re-check, evidence row, `discovered→suspected→investigating`) → Validation per investigating finding **only if** `validation_enabled` (`→ confirmed/rejected`) → attack graph (rule: missing X-Frame-Options → clickjacking-assisted action) → `risk_model_v1` → report.

## ML training / inference workflow

```mermaid
flowchart LR
  K[Kaggle: nvd_cve_records.parquet] --> N[notebooks 01/02 offline] --> A[joblib + metrics + schema]
  A -->|copied, SHA-256 pinned in env| M[backend/models/]
  M --> SVCML[ml_advisory.service.get_advisories]
  F[Finding with CVE+description] -. never produced by current scanners .-> SVCML
  SVCML --> EP[GET /findings/id/ml-advisory]
```
The dotted edge is the gap: **training is offline (verified from artifacts), inference works when called, but no current scan produces CVE findings.** Notebook 03 trained nothing.

## Persistence workflow

Each pipeline stage commits when it finishes (so a later failure keeps earlier findings); failures store `agent_runs.output_ref = {"error": …}`; reports are immutable snapshots; audit log is append-only. Schema: [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md).

## Deployment

Local: Docker postgres (host 5433) + `uvicorn` from `backend/.venv`; dashboard static build served by the same process. `docker-compose.yml` also defines an `api` service (**not used in this audit**). Sandbox container primitive exists but no adapter uses it (**hypothetical** for tool isolation).
