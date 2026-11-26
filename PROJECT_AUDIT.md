# OffensiveX — Project Audit

Audit date: 2026-10-17. Method: source inspection + live execution (see [LIVE_RUN_REPORT.md](LIVE_RUN_REPORT.md)).
Labels: **VERIFIED** (observed running or read in source), **DOCUMENTED** (claimed in docs only), **NOT IMPLEMENTED**.

## 1. Purpose

OffensiveX is a platform for **authorized** security assessments of web targets. An operator registers a target, submits a scope authorization (host + port rules), a *different* admin approves it, and an assessment then runs a pipeline of LLM-driven agents that can only call a small set of scope-checked tools. Findings, an attack graph and deterministic risk scores are stored in PostgreSQL and exposed through a REST API, a CLI and a React dashboard.

## 2. Reality check: what actually exists

| Claim in repo docs | Verified reality |
|---|---|
| `CLAUDE.md`: "documentation only, no code exists" | **Stale.** ~10.6k lines of Python backend, a React dashboard, a CLI, 6 migrations, ~740 tests. |
| `README.md` header: "dashboard, CLI … are still designs" | **Stale** (its own table says implemented). Both verified here. |
| Vulnerability coverage | Only **one finding class**: missing `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options` (`tools/adapters/security_header_scan.py`). No CVE matching, port scan or exploitation. |
| ML models "integrated" | **Dormant in the shipped flow** — see [ML_AI_AUDIT.md](ML_AI_AUDIT.md). The only finding class has no CVE, so the advisory endpoint returns `[]` for real scans. |
| Cloud security (P17), SARIF/PDF, graph drawing | NOT IMPLEMENTED |

## 3. Architecture (verified)

```
CLI (cli.py, stdlib urllib) ─┐
Dashboard (React/Vite)  ─────┼─► FastAPI /api/v1 (cookie session + CSRF + RBAC)
                             │      ├─ services/* (targets, scope gate, assessments, findings, reports, audit)
                             │      ├─ services/pipeline.py (sequential stages, background thread)
                             │      │    agents/{recon,vulnerability,investigation,validation}
                             │      │      └─ AgentSession (agents/runtime.py) ─► LLMProvider (llm/*)
                             │      │      └─ ToolRegistry ─► ScopeGuard/NetworkGuard ─► adapters
                             │      ├─ observations/normalizer.py (tool output → Asset/Observation/Finding; deterministic)
                             │      ├─ attack_graph/engine.py, risk/engine.py (deterministic, no LLM)
                             │      ├─ reporting/builder.py (JSON+Markdown; optional LLM summary, grounding-checked)
                             │      └─ ml_advisory/* (optional, advisory-only)
                             └─► PostgreSQL 16 (SQLAlchemy 2 + Alembic)
```

The dashboard is served by the backend at `/dashboard` from `frontend/dist` (`main.py:_mount_dashboard`), same origin as the API.

## 4. Repository tree

| Path | Contents |
|---|---|
| `backend/src/offensivex/` | application package |
| `backend/migrations/versions/` | `0001_baseline` … `0006_scope_rule_ports` |
| `backend/tests/{unit,integration}` | pytest; integration needs real PostgreSQL (+ Docker for the sandbox test) |
| `backend/models/` | git-ignored trained ML artifacts (`severity/`, `exploit_likelihood/`) |
| `backend/Dockerfile`, `backend/sandbox/Dockerfile` | API image; sandbox image (primitive only) |
| `frontend/` | React 19 + TypeScript + Vite 6 dashboard, vitest tests |
| `notebooks/` | 3 research notebooks (no saved outputs in the `.ipynb`) |
| `artifacts/ml-research/` | git-ignored Kaggle run outputs |
| `docs/` | design docs; `docs/roadmap/current-status.md` is the project's own status log |
| `reports/` | two `.docx` (synopsis, SRS) |
| `docker-compose.yml` | postgres:16 on host **5433** (+ api service) |
| `.github/workflows/ci.yml` | CI config (never observed running) |

Package `offensivex/`: `main.py` (app factory), `cli.py`, `admin.py` (local user mgmt), `api/`, `services/`, `agents/`, `tools/`, `llm/`, `db/`, `auth/`, `attack_graph/`, `risk/`, `reporting/`, `observations/`, `ml_advisory/`, `sandbox/`, `core/`.

## 5. Stack and dependencies

Python ≥3.12 (venv 3.12.6), Node 22. Backend: fastapi, uvicorn, pydantic(-settings), SQLAlchemy 2, psycopg 3, alembic, structlog, argon2-cffi, anthropic SDK, httpx (OpenAI-compatible provider). Optional `ml` extra: scikit-learn 1.6.1, numpy 2.1.3, pandas 2.3.3, scipy, joblib (pinned to the training versions). Dev: pytest, pytest-cov, ruff, mypy. Frontend: react, react-dom, react-router-dom; vite, vitest, testing-library, typescript.

## 6. Interfaces

- **API**: 33 operations ([docs/API_REFERENCE.md](docs/API_REFERENCE.md)). Everything except `/healthz`, `/readyz`, `/auth/login` needs a session and a permission.
- **CLI** `offensivex`: `status, login, logout, whoami, admin, target, authorization(auth), assessment, finding, report, audit`; exit codes 0–7.
- **Dashboard pages**: Login, Overview, Targets, Assessments, Findings, Reports, Audit, System.

## 7. Database

PostgreSQL, 17 application tables + `alembic_version` ([docs/DATABASE_SCHEMA.md](docs/DATABASE_SCHEMA.md)); dev DB at head `0006_scope_rule_ports` (VERIFIED).

## 8. Security design (verified)

- Default-deny scope; approval by a different user (`allow_self_approval=false`) — **VERIFIED live**: analyst approving own submission got HTTP 403 / CLI exit 4.
- Per-agent capability sets: recon → `dns_resolution`, `http_probe`; vulnerability, investigation → `security_header_scan`; validation → `security_header_validation_check` (only when the assessment opted in). Enforced in `agents/runtime.py` and again in the Tool Registry.
- Prompts fence tool/target text in `<untrusted_data>`; outputs are schema-validated; findings are created only by the deterministic normalizer.
- Private/loopback targets denied unless `OFFENSIVEX_ALLOW_PRIVATE_TARGETS=true`.
- HttpOnly SameSite=Strict cookie sessions, CSRF token, login throttle, audit log.

## 9. Configuration (names only)

Prefix `OFFENSIVEX_`. In root `.env`: `ENVIRONMENT, SECRET_KEY, DATABASE_URL, LOG_LEVEL`. In `backend/.env`: `LLM_ENABLED, LLM_PROVIDER, LLM_BASE_URL, LLM_MODEL, LLM_API_KEY` (configured; value not read), `LLM_MAX_OUTPUT_TOKENS, TEST_DATABASE_URL, ML_ADVISORY_ENABLED, ML_ARTIFACT_PINS`. Also supported: `ALLOW_PRIVATE_TARGETS, ALLOW_SELF_APPROVAL, API_CORS_ORIGINS, DASHBOARD_DIR, SESSION_TTL_MINUTES, LOGIN_MAX_FAILURES, LOGIN_FAILURE_WINDOW_MINUTES, LLM_TIMEOUT_SECONDS, LLM_MAX_RETRIES, LLM_MAX_PROMPT_CHARS, ML_MODELS_DIR, SANDBOX_IMAGE, TOOL_EXECUTION_TIMEOUT_SECONDS`. Production refuses weak `SECRET_KEY`.

## 10. Errors / logging

RFC-7807 problem+json with `request_id`; structlog JSON logs with secret redaction; prompts/completions never logged. Pipeline failures persist on `agent_runs.output_ref`.

## 11. Feature status

| Feature | Source | Entry | Status |
|---|---|---|---|
| Auth/RBAC/audit | `auth/*`, `api/auth.py`, `services/audit.py` | `POST /auth/login` | VERIFIED |
| Targets + scope authorizations | `services/targets.py`, `services/scope.py` | `/targets*` | VERIFIED |
| Assessment run | `services/pipeline.py` | `POST /assessments/{id}/run` | VERIFIED (real Gemini run; 5 agent runs succeeded) |
| Recon | `agents/recon.py` | pipeline | VERIFIED |
| Header scan finding | `tools/adapters/security_header_scan.py` | pipeline | VERIFIED (3 findings) |
| Investigation | `agents/investigation.py` | pipeline | VERIFIED |
| Validation (opt-in) | `agents/validation.py` | `assessment create --validate` | Implemented; **not run live** here |
| Attack graph | `attack_graph/engine.py` | pipeline | VERIFIED; one rule (missing X-Frame-Options → clickjacking), `path_risk` null |
| Risk scoring | `risk/engine.py` | pipeline | VERIFIED (2.5 / 2.5 / 2.88) |
| Reports | `reporting/builder.py` | `POST /assessments/{id}/reports` | VERIFIED incl. AI summary |
| ML advisory | `ml_advisory/*` | `GET /findings/{id}/ml-advisory` | Works with CVE text; **never triggered by real scans** |
| Docker sandbox | `sandbox/container.py` | none | Primitive only; no adapter uses it |
| Cloud security, SARIF/PDF | — | — | NOT IMPLEMENTED |

## 12. Limitations and debt

1. One finding class only.
2. Generating a report moves findings to `reported` (observed: CLI `investigating` → dashboard `Reported`).
3. Attack graph: one rule, `potential` evidence only.
4. `mypy src` reports 7 errors (missing pandas stubs in `ml_advisory/`); docs claim "clean".
5. **Tests write to the dev DB even with `OFFENSIVEX_TEST_DATABASE_URL` set**: `tests/integration/test_phase2_api.py:26` hardcodes the dev URL. Observed: running the suite added 7 users and 4 targets to the dev DB; it already held ~24 test-leaked users.
6. A server already on :8000 runs from the **global** Python (scikit-learn 1.3.2), so ML advisory fails closed there.
7. `README.md`, `CLAUDE.md` and `docs/roadmap/current-status.md` disagree about implementation state.
8. Anthropic provider and GitHub Actions workflow unverified.
9. `frontend/dist` is git-ignored: run `npm run build` after a fresh clone.
