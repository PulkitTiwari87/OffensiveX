# OffensiveX User Guide (current version, verified 2026-10-17)

Only commands and screens that were run or read in source are documented. Items marked *(not exercised)* exist but were not run. Text about cookie, TLS, CORS, CVE, KEV/EPSS and the drawn graph was added from source on 2026-11-27 and was not part of that verification.

## 1. Introduction

OffensiveX runs LLM-driven agents against a web target **you are authorized to test**. It does **not** exploit anything. Today it: resolves DNS, probes HTTP, scans ports (`deep` mode only), checks three security headers (`Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`), cookie flags, the TLS certificate and CORS, re-checks each gap, matches announced nginx/Apache/PHP versions against CVE data you import (unconfirmed leads, tested with synthetic data only), builds a rule-based attack graph, scores risk with a fixed formula, and writes a JSON/Markdown report. AWS checks exist but are tested against a mock only. Findings also export to SARIF, CycloneDX, DefectDojo and BloodHound files. Not implemented: PDF. Trained ML models are advisory only and off by default (§8).

## 2. Requirements

Windows/Linux/macOS with: Python ≥3.12, Node ≥20 (22 tested), Docker (for PostgreSQL 16; sandbox tests also need Docker), ~1 GB disk for the venv. Needed services: PostgreSQL (docker compose, host port **5433**) and — for agents to run — an LLM provider. Environment variable **names** (values not shown): `OFFENSIVEX_DATABASE_URL`, `OFFENSIVEX_ENVIRONMENT`, `OFFENSIVEX_SECRET_KEY` (required only in production), `OFFENSIVEX_LLM_ENABLED/PROVIDER/MODEL/API_KEY/BASE_URL`, `OFFENSIVEX_ALLOW_PRIVATE_TARGETS`, `OFFENSIVEX_ML_ADVISORY_ENABLED`, `OFFENSIVEX_ML_ARTIFACT_PINS`, `OFFENSIVEX_TEST_DATABASE_URL`. Templates: `.env.example`.

## 3. Installation

```bash
docker compose up -d postgres                      # repo root
cd backend
python -m venv .venv
.venv/Scripts/python.exe -m pip install -e ".[dev,ml]"   # Linux/macOS: .venv/bin/python
.venv/Scripts/alembic upgrade head                 # creates or upgrades the schema (head 0009)
cd ../frontend && npm ci && npm run build          # dashboard -> frontend/dist
```
Verify: `curl http://127.0.0.1:<port>/readyz` returns `{"status":"ok"}` once the backend runs. Do not commit `.env` files. There is **no default account** — create users with the admin command below.

## 4. Running

Backend (from `backend/`; private targets must be allowed to scan localhost):

```bash
OFFENSIVEX_ALLOW_PRIVATE_TARGETS=true .venv/Scripts/python.exe -m uvicorn offensivex.main:app --host 127.0.0.1 --port 8000
```
(PowerShell: `$env:OFFENSIVEX_ALLOW_PRIVATE_TARGETS='true'; & .\.venv\Scripts\python.exe -m uvicorn offensivex.main:app --host 127.0.0.1 --port 8000`.) **Always use the venv interpreter**: a global Python with another scikit-learn silently disables ML advisory. In this audit the backend ran on **8001** because 8000 was already taken by an older process.

Dashboard: served by the backend at `http://127.0.0.1:<port>/dashboard/` (no separate server). For frontend development only: `cd frontend && npm run dev` (Vite; proxies `/api` to `127.0.0.1:8000` — edit `vite.config.ts` if your backend is elsewhere; *dev server not exercised*).
CLI: `backend/.venv/Scripts/offensivex.exe --help` (set `OFFENSIVEX_API_URL=http://127.0.0.1:<port>` or `--api-url`; session stored in `~/.offensivex/session.json`, override with `OFFENSIVEX_CLI_HOME`).
Stop: Ctrl-C in the backend terminal. Restart: run the same command.

## 5. Dashboard walkthrough (`/dashboard/`)

Sign in with a user created via the admin command. Verified screens:
- **Overview** — counts of targets, running assessments, findings by severity/status, recent assessments; banner shows LLM provider/model and whether private targets are allowed.
- **Findings** — table with status/severity filters and search; columns severity, title, asset, status, confidence, risk, last seen; row opens evidence and risk breakdown. Risk = deterministic score (not ML).
- **Targets / Assessments / Reports / Audit / System** — present in `frontend/src/pages`; Targets, Assessments, Findings, Overview and System appear in an analyst's sidebar. Targets lets analysts create targets and submit scope (host + port); admins approve/reject; Assessments launches and shows live status/failure reasons. *(Not clicked through individually beyond Overview and Findings.)*
A drawn attack graph exists on the assessment page but has not yet been viewed in a browser.

## 6. CLI walkthrough (all verified unless noted)

```text
offensivex status                                    # health, DB, login state
offensivex admin create-user --username U --role {viewer|analyst|admin} --password-stdin
offensivex login --username U --password-stdin       # or interactive prompt
offensivex whoami | logout
offensivex target create --name N --type web_application --entry-point URL [--exposure L --criticality L]
offensivex target list | show N
offensivex authorization submit N --include domain:HOST@PORT --attestation "…" --valid-days D
offensivex authorization approve N VERSION           # a different admin than the submitter
offensivex scan N [--mode M] [--validate] [--report FILE]   # create + run + findings + report
offensivex assessment create N [--mode quick|standard|deep] [--validate]
offensivex assessment run ID --wait [--timeout S]    # exit 0 = completed, 7 = completed with errors
offensivex assessment show|list|cancel ID            # cancel not exercised
offensivex finding list --assessment ID [--status S --severity S]
offensivex finding show FID                          # finding override FID {confirmed|rejected} --reason … (not exercised)
offensivex report generate ID --format both -o report.md ; report list ID ; report get RID (get not exercised)
offensivex audit list --limit N                      # admin
```
Exit codes: 0 ok, 1 failed, 2 usage, 3 not logged in, 4 denied, 5 not found, 6 server unreachable/error, 7 run finished with errors. Add `--json` for machine output. Port rule: an include rule without `@PORTS` covers only 80/443.

## 7. How analysis works

Input is a target URL plus an approved scope. Agents decide *which in-scope host/URL to probe*; code does the probing. Findings arise only from deterministic scanner output. Severity is fixed per finding class (CVE matches use the CVSS v3 band); risk = severity × confidence × asset context × attack-graph bonus × exploit factor (`risk_model_v2`, marked `heuristic_not_validated`). Recommendations: the report states findings and evidence; the AI executive summary is prose and is checked for grounding. Data sources: the target's responses and DNS, plus offline files you import. No NVD/KEV/EPSS network lookups. Import them from `backend/` (the CVE import is refused if any of nginx, Apache httpd or PHP has no version range; the exploit import does not re-score stored findings):

```bash
.venv/Scripts/python.exe -m offensivex.admin import-cve-data FILE.json.gz [FILE...]
.venv/Scripts/python.exe -m offensivex.admin import-exploit-data --kev KEV.csv --epss EPSS.csv.gz
```

## 8. ML and AI in plain language

- **LLM** (Gemini `gemini-3.1-flash-lite` in this setup): chooses actions within a fixed toolset and writes the summary. It cannot create findings, change severity, or set risk.
- **Deterministic engines**: attack graph and risk score.
- **Trained ML** (3 artifacts in `backend/models/`: severity regressor/classifier, exploit-likelihood): trained offline on 187,943 / 178,466 NVD CVEs from Kaggle. They read a CVE *description* (+ CWE, CVSS vector) and output an estimated score/band or a calibrated "will be in CISA KEV within 90 days" probability. **They only run when a finding has a CVE id and description, which only `cve_version_match` findings have (after a CVE import). With the feature off (the default) or for other findings the advisory endpoint returns `[]`.** Quality is modest (severity R² 0.41; exploit precision 2.7 % at 72 % recall). An empty or low estimate never means "safe". Details: `ML_AI_AUDIT.md`.

## 9. Database

PostgreSQL `offensivex` in the `offensivex-postgres-1` container (volume `offensivex-postgres-data`). Inspect: `docker exec offensivex-postgres-1 psql -U offensivex -d offensivex -c "\dt"`. Schema: `docs/DATABASE_SCHEMA.md`. Initialize/upgrade: `alembic upgrade head`. Backup: `pg_dump` via `docker exec … > file.sql` *(not exercised)*. Running the test suite without a separate test database drops and recreates this schema (§11).

## 10. Troubleshooting

| Symptom | Check / fix |
|---|---|
| Port in use | `netstat -ano \| grep :8000`; identify the process before stopping it; or use another `--port` |
| CLI "unreachable / exit 6" | wrong `OFFENSIVEX_API_URL`; `curl <url>/healthz` |
| `/readyz` not ok | `docker ps`, start `docker compose up -d postgres`; check `OFFENSIVEX_DATABASE_URL` host port 5433 |
| Dashboard blank / 404 | run `npm run build`; confirm `frontend/dist` exists; use the trailing-slash URL `/dashboard/` |
| Dashboard 401 in console before login | expected (`/auth/me` probe) |
| Assessment fails immediately | LLM not enabled/keyed (`offensivex status` shows LLM); private target without `ALLOW_PRIVATE_TARGETS`; scope lacks the port (`domain:host@PORT`) |
| ML advisory always empty | expected for header findings; otherwise check `pip list` scikit-learn == 1.6.1 in the *running* interpreter and the SHA pins; see server log `ml_advisory.slot_unavailable` |
| 403 approving | approver must differ from submitter (unless `ALLOW_SELF_APPROVAL=true`) |
| 429 on login | login throttle (5 failures / 15 min) |

## 11. Testing

```bash
cd backend
.venv/Scripts/python.exe -m pytest -q          # 2467 passed, 1 skipped, 3 deselected, 1 xfailed (about 24 min, 2026-11-30)
.venv/Scripts/python.exe -m ruff check . ; ruff format --check . ; mypy src   # clean
cd ../frontend && npm run typecheck && npm test && npm run build   # 45 tests pass
pytest -m real_llm tests/integration/test_real_llm.py              # opt-in, costs money; not run here
```
Set `OFFENSIVEX_TEST_DATABASE_URL` in `backend/.env` to a separate database first: the integration tests drop and recreate the schema of whatever database they use.

## 12. Limitations and roadmap

Existing: sections above. Recommended next: a run with real NVD data, more attack-graph rules, reconcile `README.md`/`CLAUDE.md` with `docs/roadmap/current-status.md`.

## Reference table

| Kind | Items |
|---|---|
| CLI | scan, status, login, logout, whoami, admin create-user/set-password, target create/list/show, authorization submit/list/approve/reject, assessment create/run/show/list/cancel, finding list/show/override, report generate/list/get, audit list |
| Pages | `/dashboard/` (Overview), `/dashboard/findings`, Targets, Assessments, Reports, Audit, System, Login |
| API | `docs/API_REFERENCE.md` (33 operations) |
| Config files | `.env`, `backend/.env`, `.env.example`, `backend/pyproject.toml`, `backend/alembic.ini`, `docker-compose.yml`, `frontend/vite.config.ts` |
