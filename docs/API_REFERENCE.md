# API Reference

**Dated 2026-10-17.** For later changes (CVE finding fields, attack-path hops, events) see [interfaces/api.md](interfaces/api.md).

Source: live `GET /openapi.json` from the running backend (http://127.0.0.1:8001) on 2026-10-17, plus `backend/src/offensivex/api/*.py`. Interactive docs: `/docs` (FastAPI default; the OpenAPI JSON was fetched, the Swagger page was not opened).

**Auth:** `POST /api/v1/auth/login` returns a session cookie `ofx_session` (HttpOnly, SameSite=Strict) and a `csrf_token`; state-changing requests must send `X-CSRF-Token`. Roles: viewer (read), analyst (+ targets/assessments/reports/finding override), admin (+ approve authorizations, users, audit). Errors are RFC-7807 JSON with `request_id`.

| Method | Path | Purpose | Notes |
|---|---|---|---|
| GET | `/healthz` | liveness | **VERIFIED** `{"status":"ok"}` 200 |
| GET | `/readyz` | DB readiness | **VERIFIED** 200 |
| POST | `/api/v1/auth/login` | session | invalid body → 422 (**VERIFIED**) |
| POST | `/api/v1/auth/logout` | end session | 204 |
| GET | `/api/v1/auth/me` | current user + CSRF | 401 when not signed in (**VERIFIED**) |
| GET/POST | `/api/v1/users`, PATCH `/users/{id}` | user management | admin |
| GET | `/api/v1/audit-log` | audit entries | admin (path is `audit-log`, not `audit`) |
| GET/POST | `/api/v1/targets` | list/create target | body `name,type,entry_point,default_exposure,default_criticality`; bad URL → 422 (**VERIFIED**) |
| GET | `/api/v1/targets/{id}` | target | |
| GET/POST | `/api/v1/targets/{id}/authorizations` | list / submit (scope rules, attestation, valid days) | |
| POST | `/api/v1/targets/{id}/authorizations/{version}/approve` · `/reject` | decide | admin, different person than submitter (**VERIFIED** 403 otherwise) |
| GET/POST | `/api/v1/assessments` | list / create (`target`, `scan_mode`, `validation_enabled`) | create fails without approved authorization |
| GET | `/api/v1/assessments/{id}` | detail incl. agent runs | |
| POST | `/api/v1/assessments/{id}/run` | start the pipeline in the background | **VERIFIED** (via CLI `--wait`) |
| POST | `/api/v1/assessments/{id}/cancel` | cancel | |
| GET | `/api/v1/assessments/{id}/assets` | discovered assets | |
| GET | `/api/v1/assessments/{id}/findings` | findings (`status` filter) | |
| GET | `/api/v1/assessments/{id}/attack-paths` | attack paths | **VERIFIED**: 1 path, `evidence_level: potential`, `path_risk: null` |
| GET/POST | `/api/v1/assessments/{id}/reports` | list / generate (`formats`) | **VERIFIED** |
| GET | `/api/v1/reports/{id}` | report content | |
| GET | `/api/v1/assessments/{id}/exports/{format}` | file export: `sarif`, `cyclonedx`, `defectdojo`, `bloodhound` (ADR-034) | TESTED |
| GET | `/api/v1/findings` | all findings (filters `status`, `severity`) | |
| GET | `/api/v1/findings/{id}` | detail + evidence + risk breakdown | |
| GET | `/api/v1/findings/{id}/ml-advisory` | advisory ML estimates | **VERIFIED** returns `{"ml_advisory": []}` for header findings |
| PATCH | `/api/v1/findings/{id}/status` | analyst override to `confirmed`/`rejected` + reason; `confirmed` without evidence → 422 | |
| GET | `/api/v1/overview` | dashboard counts | |
| GET | `/api/v1/system/status` | environment, LLM provider/model, flags | **VERIFIED** (no secrets returned) |

Example verified response (`/system/status`, redacted of nothing — contains no secret):
`{"environment":"development","llm":{"enabled":true,"provider":"openai","model":"gemini-3.1-flash-lite"},"allow_private_targets":true,"allow_self_approval":false,"session_ttl_minutes":480}`

The dashboard (`frontend/src/api.ts`) and CLI (`cli.py`) both call these same routes with the same cookie/CSRF scheme.
