# OffensiveX Quickstart

Verified 2026-10-17 on Windows 11 (Python 3.12.6, Node 22, Docker). Use only on targets you own or are authorized to test. Full detail: [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

```bash
# 1. Database + install
docker compose up -d postgres
cd backend && python -m venv .venv
.venv/Scripts/python.exe -m pip install -e ".[dev,ml]"
.venv/Scripts/alembic upgrade head
cd ../frontend && npm ci && npm run build && cd ../backend

# 2. Start the backend (dashboard is served at /dashboard/)
OFFENSIVEX_ALLOW_PRIVATE_TARGETS=true .venv/Scripts/python.exe -m uvicorn offensivex.main:app --host 127.0.0.1 --port 8000
curl http://127.0.0.1:8000/readyz

# 3. Users (password read from stdin) and a lab target you own
echo "<password>" | .venv/Scripts/python.exe -m offensivex.admin create-user --username admin1 --role admin --password-stdin
echo "<password>" | .venv/Scripts/python.exe -m offensivex.admin create-user --username analyst1 --role analyst --password-stdin
python -m http.server 8099 --bind 127.0.0.1            # a lab page with no security headers

# 4. Analyst submits, admin approves, analyst runs (needs the LLM configured in backend/.env)
OFX=.venv/Scripts/offensivex.exe; export OFFENSIVEX_API_URL=http://127.0.0.1:8000
echo "<pw>" | $OFX login --username analyst1 --password-stdin
$OFX target create --name lab --type web_application --entry-point http://127.0.0.1:8099/
$OFX authorization submit lab --include domain:127.0.0.1@8099 --attestation "My own lab" --valid-days 1
echo "<pw>" | $OFX login --username admin1 --password-stdin && $OFX authorization approve lab 1
echo "<pw>" | $OFX login --username analyst1 --password-stdin
$OFX assessment create lab            # prints the assessment id
$OFX assessment run <id> --wait
$OFX finding list --assessment <id>
$OFX report generate <id> --format both -o report.md
```
`$OFX scan lab --validate --report report.md` does the last four commands in one step (without `--validate` nothing is marked confirmed).

Expected for the lab page: `completed`, 3 findings (missing HSTS / X-Content-Type-Options / X-Frame-Options); with validation they are `confirmed`, risk 2.5 / 2.5 / 3.75. Open `http://127.0.0.1:8000/dashboard/` and sign in with the same account.
## Live demo (one command)

```bash
docker compose up -d postgres     # Docker Desktop must be running
backend/.venv/Scripts/python.exe scripts/demo.py --check      # preflight: DB, dashboard build, live LLM call
backend/.venv/Scripts/python.exe scripts/demo.py --clean --rehearse   # --clean: own demo database; starts lab + backend, runs the full CLI flow, verifies, stays up
backend/.venv/Scripts/python.exe scripts/demo.py              # same without the rehearsal; prints dashboard URL, accounts, lab scope
```
**Local model (no cloud, no key):** add `--local-llm` to any command above. It uses Ollama at `localhost:11434` with the tuned `ofx-hivedesk` model (built once from `scripts/ofx-hivedesk.Modelfile`; override with `--local-llm MODEL`), sends `reasoning_effort=none` so the model skips hidden thinking (about 10x fewer tokens), and sets a longer LLM timeout. Measured on an RTX 4060 8 GB: rehearsal 109 s without the Validation agent, 563 s with it (3 findings CONFIRMED). `backend/.env` is not modified. For another GPU re-measure `num_gpu` in the Modelfile.

Demo script (dashboard): sign in as `demo-analyst` -> Targets: create target with the lab entry point -> submit scope (`domain:127.0.0.1@<lab port>`) -> sign in as `demo-admin` and approve (shows separation of duties) -> back as analyst: create assessment, Start run -> watch live status -> Findings (3 header findings, evidence, risk) -> Reports -> Audit (admin). Passwords: `.demo/credentials.txt`. Run `--rehearse` first and keep its `.demo/rehearsal-report.md` as a fallback artifact. If the preflight LLM check fails (provider 5xx/404), do not present live; the run needs the model.

Notes: use the **venv** Python (ML pins); port 8000 may already be taken — pick another `--port` and set `OFFENSIVEX_API_URL`; set `OFFENSIVEX_TEST_DATABASE_URL` to a separate database before running `pytest`: the tests drop and recreate the schema of whatever database they use.

**Port discovery (deep scans only):** build the Nmap sandbox once with `docker build -t offensivex-nmap:latest backend/sandbox/nmap`, then create the assessment with `--mode deep`. It cannot scan `localhost` targets.
