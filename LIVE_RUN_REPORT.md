# OffensiveX — Live Run Report

- **Date/time:** 2026-10-17, 11:25–11:42 IST (UTC+5:30)
- **Repository:** `D:\Claude Code\OffensiveX` · branch `main` · HEAD `39ec573`
- **Git status:** initial = clean. Final = only new untracked files (this documentation set); no tracked file modified. (One accidental overwrite of tracked `docs/Architecture.md` — case-insensitive filename clash with my `ARCHITECTURE.md` — was detected and restored from git; my content lives in `docs/CURRENT_ARCHITECTURE.md`.)
- **Versions:** Windows 11; Python 3.12.6 (venv `backend/.venv`: fastapi 0.142.2, uvicorn 0.54.0, SQLAlchemy 2.1.3, alembic 1.20.0, scikit-learn 1.6.1, numpy 2.1.3, pandas 2.3.3); Node 22.12.0, npm 11.19.0; Docker 29.7.2; PostgreSQL 16-alpine container.
- **Setup changes:** none to dependencies/venv (already installed); `frontend/dist` rebuilt with `npm run build` (git-ignored). No `.env` touched.

## Pre-existing processes (left alone)

| Port | PID | What | Note |
|---|---|---|---|
| 8000 | 14596 | `python -m uvicorn offensivex.main:app` from **global** Python 3.12 (scikit-learn 1.3.2) | started 11:16 by someone else; healthy; ML advisory would refuse to load there |
| 8099 | 44772 | `python -m http.server 8099` serving a lab page with no security headers | reused as the scan target |
| 5433 | 18228 | Docker `offensivex-postgres-1` (healthy) | dev DB |

## Services started by this audit

| Service | Working dir | Command | URL | Status |
|---|---|---|---|---|
| Backend (+ dashboard) | `D:\Claude Code\OffensiveX\backend` | `$env:OFFENSIVEX_ALLOW_PRIVATE_TARGETS='true'; & .\.venv\Scripts\python.exe -m uvicorn offensivex.main:app --host 127.0.0.1 --port 8001` (terminal tab "OffensiveX backend :8001", logs visible there) | API `http://127.0.0.1:8001`, dashboard `http://127.0.0.1:8001/dashboard/` | **Running**, PID 26144, rechecked 11:41: `/healthz` 200, `/readyz` 200, `/dashboard/` 200 |
| Vite dev server | — | not started (dashboard is served by the backend build) | — | NOT RUN |

## Tests

| # | Test | Result | Evidence |
|---|---|---|---|
| 1 | Backend `pytest` | **PASS** | 678 passed, 1 skipped, 3 deselected (real_llm), 1 warning, 511 s |
| 2 | `ruff check` / `ruff format --check` | PASS | clean / 145 files formatted |
| 3 | `mypy src` | **FAIL** | 7 errors in 2 files (pandas stubs missing for `ml_advisory`) |
| 4 | Frontend `tsc --noEmit`, `vitest run`, `vite build` | PASS | 29 tests in 2 files; build ok |
| 5 | Health / readiness | PASS | 200 / 200 |
| 6 | Unauthenticated `GET /api/v1/targets` | PASS | 401 problem+json |
| 7 | Invalid login body | PASS | 422 with field errors |
| 8 | CLI `--help`, `status` | PASS | exit 0; DB ok |
| 9 | CLI invalid input (`--entry-point not-a-url`) | PASS | HTTP 422, exit 1 |
| 10 | Separation of duties (analyst approves own scope) | PASS | HTTP 403, exit 4 |
| 11 | Admin approval, assessment create | PASS | approved; assessment `running` |
| 12 | **End-to-end run** (CLI `assessment run --wait`, real Gemini via configured key, lab target) | **PASS** | `completed` in ~24 s; recon, vulnerability, 3× investigation all `succeeded`; 3 findings (HSTS 2.5, X-Content-Type-Options 2.5, X-Frame-Options 2.88); evidence "still missing" |
| 13 | Finding detail, report generate (JSON+MD), report list, audit list, logout | PASS | outputs captured; AI summary present and consistent with findings |
| 14 | Attack paths API | PASS | 1 path, `evidence_level: potential`, `path_risk: null` |
| 15 | ML advisory for scanner finding | PASS (expected empty) | `{"ml_advisory": []}` — no CVE on finding |
| 16 | ML inference (direct service call, synthetic CVE text) | PASS | severity 9.1/CRITICAL, 6.5/MEDIUM; exploit probs 0.0–0.0012 (cold load 3.96 s, warm 55–396 ms) |
| 17 | ML artifact SHA-256 vs pins; metrics identical to Kaggle extract | PASS | 3/3 equal; 2/2 identical |
| 18 | Dashboard in built-in browser | PASS | login as `audit-analyst`; Overview (14 targets, new assessment listed) and Findings (6 rows incl. 3 new) rendered; only console error is the pre-login 401 from `/auth/me` |
| 19 | Dashboard network/console deep check, other pages (Targets, Assessments, Reports, Audit, System) | **NOT EXERCISED** | |
| 20 | Validation Agent (`--validate`) run | **NOT EXERCISED** | |
| 21 | Anthropic provider; GitHub Actions; Docker sandbox adapter; `real_llm` tests | **BLOCKED / NOT IMPLEMENTED / not run** | no key / never triggered / no adapter uses sandbox / costs money |
| 22 | Reproduce ML training / metrics | **BLOCKED** | dataset not on disk |
| 23 | Vite dev server, DB dump/restore | NOT EXERCISED | |

## Errors encountered and fixes

- `docs/Architecture.md` overwritten by a case-insensitive name collision → restored with `git checkout`, content moved to `docs/CURRENT_ARCHITECTURE.md`.
- Backend needed ~10 s before accepting connections (first probe returned no response); later probes fine.
- No application code was modified.

## Side effects on user data (dev DB `offensivex`)

Added by me: users `audit-admin`, `audit-analyst`; target `audit-lab`; 1 assessment, 3 findings, 1 report, audit rows. Added by the pytest run: ~7 users and ~4 targets (hardcoded dev URL in `tests/integration/test_phase2_api.py:26`). Test passwords were generated into temp files under `%TEMP%` (`ofx_pw_*`) and are not recorded here. LLM calls went to the provider configured in `backend/.env` with lab-fixture data only.

## Remaining blockers / issues

mypy errors; tests pollute dev DB; server on :8000 uses the wrong interpreter (user decision whether to replace it); ML not reachable from real scans; stale `README.md`/`CLAUDE.md` status text; Validation path and several dashboard pages unexercised.

## Still running?

Yes: backend on 8001 (checked 11:41), plus the pre-existing 8000, 8099 and Postgres 5433. Processes live in terminal tabs/sessions of this app and stop if the app or machine closes.

## Restart / stop

```powershell
# stop: Ctrl-C in the "OffensiveX backend :8001" tab, or Stop-Process -Id 26144
cd "D:\Claude Code\OffensiveX\backend"
$env:OFFENSIVEX_ALLOW_PRIVATE_TARGETS='true'; & .\.venv\Scripts\python.exe -m uvicorn offensivex.main:app --host 127.0.0.1 --port 8001
```
