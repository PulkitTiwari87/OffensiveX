# OffensiveX

> An autonomous, AI-assisted penetration-testing platform for **authorized** security assessments.

**Status: MVP.** The chain *authorized target → recon → finding → investigation → validation → evidence → attack graph → risk → report* runs end to end from both the CLI and the web dashboard, on local lab targets. Agent behaviour with a real model has been demonstrated only on small lab pages, not characterised. Nothing has run against real AWS. [docs/roadmap/current-status.md](docs/roadmap/current-status.md) is the single authoritative table of what exists.

## Demo in one command

Windows, with Docker Desktop running, from the repository root, after the [first-time setup](#first-time-setup):

```powershell
docker compose up -d postgres
backend\.venv\Scripts\python.exe scripts\demo.py --clean --rehearse
```

This serves a deliberately weak lab page on your machine, starts the API and dashboard, creates demo accounts (`.demo/credentials.txt`) and runs the whole operator flow through the CLI. `--clean` keeps the demo in its own database, so the dashboard lists only demo runs and your data is left alone. Add `--local-llm` to use a local Ollama model instead of the provider in `backend/.env`.

## What OffensiveX is

OffensiveX orchestrates specialized AI agents — reconnaissance, vulnerability discovery, investigation, validation, attack-graph construction, risk analysis, and reporting — over a controlled **Tool Registry**, running every tool call inside a sandboxed, scope-checked execution path. Raw tool output becomes structured observations, observations are correlated into evidence-backed findings, confirmed findings and asset relationships build an **attack graph**, and a deterministic **risk engine** scores findings by what they let an attacker reach next — not just by isolated severity. That combination, **attack-path intelligence and risk propagation**, is OffensiveX's core differentiator.

```
Target → Recon → Vulnerability Discovery → Investigation → Validation (opt-in)
       → Evidence → Confirmed Findings → Attack Graph → Risk Analysis → Report
```

The agent/tool-registry/sandbox shape is **inspired by the public architecture of projects such as Strix** (orchestrator → specialized agents → tool abstraction → sandboxed execution). OffensiveX is an original implementation — its data model, attack-graph engine, and risk-propagation logic are its own design — and is not a fork or clone of Strix.

## Architecture summary

| Layer | Role |
|---|---|
| Orchestrator | Owns the assessment lifecycle and schedules agents; no tool access itself. |
| Agents | Recon, Vulnerability, Investigation, Validation, Attack Graph, Risk, Reporting — each with a narrow toolset and one kind of output. |
| Tool Registry | The single abstraction every agent calls tools through. |
| Sandbox + Scope Guard | Every tool call is scope-checked (default-deny) and runs in an isolated, resource-limited container. |

Full detail: [docs/architecture/overview.md](docs/architecture/overview.md).

## Technology

Python 3.12 (FastAPI, SQLAlchemy, Alembic), PostgreSQL 16 (all persistent state), React + TypeScript + Vite (dashboard), Docker (database and sandboxed scanners). The LLM is any OpenAI-compatible endpoint, including a local one, or Anthropic (implemented, never run).

## Development status

| Area | Status |
|---|---|
| Backend: domain model, Tool Registry, Scope Guard, agents, findings lifecycle, attack graph, risk engine, reports | IMPLEMENTED, tested against real PostgreSQL |
| Authentication, RBAC, audit log | IMPLEMENTED and verified ([access control](docs/security/access-control.md)) |
| LLM agents (Recon, Vulnerability, Investigation, Validation) | PARTIAL: run end to end on lab pages with small models; quality not measured ([LLM integration](docs/architecture/llm-integration.md)) |
| CLI (`offensivex`) | IMPLEMENTED ([CLI](docs/interfaces/cli.md)) |
| Dashboard | IMPLEMENTED ([dashboard](docs/interfaces/dashboard.md)) |
| Cloud checks (three read-only AWS checks, off by default) | TESTED against fakes; integration `MOCKED` |
| CI/CD | CONFIGURED; results on GitHub not checked |
| MCP integrations | PROPOSED design only |

## First-time setup

PowerShell, from the repository root. There is no default account and no default password.

```powershell
Copy-Item .env.example .env
docker compose up -d postgres
cd backend
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\alembic.exe upgrade head
cd ..\frontend
npm ci
npm run build
cd ..
```

The agents need a model. Set it in `backend/.env` (never commit it; see [.env.example](.env.example)): `OFFENSIVEX_LLM_ENABLED=true` plus `OFFENSIVEX_LLM_PROVIDER`, `_MODEL`, `_API_KEY` and, for an OpenAI-compatible endpoint, `_BASE_URL`.

## Using it

Every command works against a target **you own or are authorized to test**. Run from `backend/` (PowerShell).

```powershell
# server, in its own window (localhost targets must be allowed explicitly)
$env:OFFENSIVEX_ALLOW_PRIVATE_TARGETS = "true"
.venv\Scripts\python.exe -m uvicorn offensivex.main:app --host 127.0.0.1 --port 8000
```

```powershell
# a lab page you own, in another window
python -m http.server 8099 --bind 127.0.0.1
```

```powershell
# in a third window; passwords are prompted, never arguments
.venv\Scripts\Activate.ps1
offensivex admin create-user --username admin1 --role admin
offensivex admin create-user --username analyst1 --role analyst

# analyst submits the scope, a different person approves it
offensivex login --username analyst1
offensivex target create --name lab --entry-point http://localhost:8099/
offensivex authorization submit lab --include domain:localhost@8099 --attestation "My own lab" --valid-days 1
offensivex login --username admin1
offensivex authorization approve lab 1

# one command: create, run, wait, list findings, write the report
offensivex login --username analyst1
offensivex scan lab --validate --report report.md
```

`--validate` opts in to the non-destructive Validation Agent; without it nothing is marked confirmed. The dashboard is at <http://127.0.0.1:8000/dashboard/> and uses the same accounts and data. Scope is host **and** port: an include rule without `@PORTS` covers only 80/443. The separate commands behind `scan`, and exports (`offensivex report export <id> --format sarif -o results.sarif`; also `cyclonedx`, `defectdojo`, `bloodhound`), are in [docs/interfaces/cli.md](docs/interfaces/cli.md).

## Tests

```bash
cd backend && ruff check . && ruff format --check . && mypy src && pytest
cd ../frontend && npm run typecheck && npm test && npm run build
```

Integration tests need PostgreSQL and drop and recreate the schema: set `OFFENSIVEX_TEST_DATABASE_URL` in `backend/.env` to a separate database first. The `real_llm` tests are opt-in (`pytest -m real_llm`) and cost money.

## Optional offline data: CVE matching and exploit data

Run `alembic upgrade head` first. You download the files yourself; the application makes no network call for them. Run from `backend/`:

```bash
python -m offensivex.admin import-cve-data FILE.json.gz [FILE...]        # NVD JSON 2.0 feeds; replaces the snapshot
python -m offensivex.admin import-exploit-data --kev KEV.csv --epss EPSS.csv.gz   # either option alone works
```

The CVE import is refused if nginx, Apache httpd or PHP ends up with no version range. The exploit import does not re-score stored findings. Both have only been tested with synthetic files (`MOCKED`). A match is an unconfirmed lead: see [docs/security/version-cve-matching.md](docs/security/version-cve-matching.md).

## Documentation

Start at [docs/README.md](docs/README.md). Read [docs/Guardrail.md](docs/Guardrail.md) first — it is the binding safety-rules document (authorized use, scope enforcement, sandboxing, AI/agent constraints) that every other document assumes.

## Security and authorization notice

OffensiveX is designed **only** for infrastructure you own, infrastructure you are explicitly authorized in writing to test, or controlled lab/educational environments where testing is permitted. It enforces default-deny scope and requires an approved authorization record before any assessment can run against a target. It performs no destructive, denial-of-service, brute-force, or exploitation actions by default; a narrow, non-destructive validation capability exists only as an explicit per-assessment opt-in. See [docs/Guardrail.md](docs/Guardrail.md) for the complete rules.
