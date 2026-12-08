# ruff: noqa: S603, S607 - local launcher: fixed argv lists, no shell, no untrusted input
"""One-command demo launcher for OffensiveX (local lab only).

Run with the backend venv (add --check or --rehearse):
  backend\\.venv\\Scripts\\python.exe scripts\\demo.py

  --check      preflight only (database, dashboard build, LLM config + live ping), then exit
  --clean      use a separate `<database>_demo` database (your data is left alone)
  (default)    preflight, start a local lab page + the backend, create demo accounts, keep running
  --rehearse   as default, then drive the whole operator flow through the CLI and verify the result

Everything runs against 127.0.0.1 targets the script itself serves. Demo passwords are random
per run and written to .demo/credentials.txt (git-ignored); nothing is hardcoded.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "backend"
DEMO = ROOT / ".demo"
EXE_DIR = Path(sys.executable).parent
CLI = str(EXE_DIR / ("offensivex.exe" if os.name == "nt" else "offensivex"))
ALEMBIC = str(EXE_DIR / ("alembic.exe" if os.name == "nt" else "alembic"))
FAILS: list[str] = []
SKIP_LLM_PING = False
# --local-llm: process-level override of backend/.env, never written to disk.
LLM_OVERRIDE: dict[str, str] = {}


def say(msg: str) -> None:
    print(msg, flush=True)


def check(name: str, ok: bool, detail: str = "") -> bool:
    say(
        f"  [{'OK' if ok else 'FAIL'}] {name}"
        + (
            f" - {detail}"
            if detail and (not ok or name.startswith(("LLM chat", "backend")))
            else ""
        )
    )
    if not ok:
        FAILS.append(name)
    return ok


def read_env() -> dict[str, str]:
    env: dict[str, str] = {}
    path = BACKEND / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, _, v = line.partition("=")
                env[k.strip()] = v.strip()
    # Shell variables win over .env (as they do for the backend), so a hosted-model key
    # can stay out of every file: set OFFENSIVEX_LLM_* in the shell, then run the demo.
    shell = {k: v for k, v in os.environ.items() if k.startswith("OFFENSIVEX_LLM_")}
    return {**env, **shell, **LLM_OVERRIDE}


def free_port(start: int) -> int:
    for port in range(start, start + 50):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    raise RuntimeError(f"no free port from {start}")


def http_ok(url: str, timeout: float = 3) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310 - local URLs only
            return r.status == 200
    except (urllib.error.URLError, OSError):
        return False


def use_demo_database() -> None:
    """--clean: run the demo in its own `<database>_demo`, so the dashboard shows only
    demo runs. It is created if missing and never dropped; the usual database is not
    touched. Every child process inherits the override."""
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    from offensivex.core.config import Settings

    key = "OFFENSIVEX_DATABASE_URL"
    base = os.environ.get(key) or read_env().get(key)
    url = make_url(base or str(Settings.model_fields["database_url"].default))
    name = f"{url.database}_demo"
    engine = create_engine(url, isolation_level="AUTOCOMMIT")
    with engine.connect() as conn:
        found = conn.scalar(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": name})
        if not found:
            quoted = engine.dialect.identifier_preparer.quote(name)
            conn.execute(text(f"CREATE DATABASE {quoted}"))
    engine.dispose()
    os.environ[key] = url.set(database=name).render_as_string(hide_password=False)
    say(f"Using the demo database {name!r}")


def preflight() -> dict[str, str]:
    say("Preflight")
    env = read_env()
    up = subprocess.run([ALEMBIC, "upgrade", "head"], cwd=BACKEND, capture_output=True, text=True)
    check(
        "database reachable + migrations at head",
        up.returncode == 0,
        "" if up.returncode == 0 else up.stderr[-200:],
    )
    check(
        "dashboard build present",
        (ROOT / "frontend" / "dist" / "index.html").exists(),
        "run: cd frontend && npm ci && npm run build",
    )
    llm_on = env.get("OFFENSIVEX_LLM_ENABLED", "").lower() == "true"
    check("LLM enabled in backend/.env", llm_on)
    check("LLM API key present", bool(env.get("OFFENSIVEX_LLM_API_KEY")))
    if SKIP_LLM_PING:
        say("  [SKIP] LLM chat call (--skip-llm-check): runs that need the model will fail")
    elif (
        llm_on
        and env.get("OFFENSIVEX_LLM_PROVIDER") == "openai"
        and env.get("OFFENSIVEX_LLM_API_KEY")
    ):
        ping = {
            "model": env.get("OFFENSIVEX_LLM_MODEL"),
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 16,
        }
        if env.get("OFFENSIVEX_LLM_REASONING_EFFORT"):
            ping["reasoning_effort"] = env["OFFENSIVEX_LLM_REASONING_EFFORT"]
        body = json.dumps(ping).encode()
        req = urllib.request.Request(  # noqa: S310 - configured LLM endpoint
            env["OFFENSIVEX_LLM_BASE_URL"].rstrip("/") + "/chat/completions",
            data=body,
            headers={
                "Authorization": f"Bearer {env['OFFENSIVEX_LLM_API_KEY']}",
                "Content-Type": "application/json",
                # Some providers (Groq, behind Cloudflare) refuse urllib's default agent.
                "User-Agent": "offensivex-demo-preflight",
            },
        )
        detail = ""
        # Providers return transient 5xx under load; a 404 means a wrong model name.
        for attempt in range(3):
            try:
                wait = 300 if LLM_OVERRIDE else 30  # a local model may cold-load
                with urllib.request.urlopen(req, timeout=wait) as r:  # noqa: S310
                    detail = "" if r.status == 200 else f"HTTP {r.status}"
                break
            except urllib.error.HTTPError as e:
                detail = f"HTTP {e.code} for model {env.get('OFFENSIVEX_LLM_MODEL')}"
                if e.code < 500:
                    break
            except OSError as e:
                detail = str(e)
            time.sleep(3 * (attempt + 1))
        check("LLM chat call works", not detail, detail or env.get("OFFENSIVEX_LLM_MODEL", ""))
    return env


def cli(
    api: str,
    *args: str,
    stdin: str | None = None,
    ok_codes: tuple[int, ...] = (0,),
    timeout: float = 1000,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [CLI, "--api-url", api, *args],
        input=stdin,
        capture_output=True,
        text=True,
        cwd=BACKEND,
        timeout=timeout,
    )
    if proc.returncode not in ok_codes:
        raise SystemExit(
            f"CLI failed ({proc.returncode}): {' '.join(args)}\n{proc.stdout}\n{proc.stderr}"
        )
    return proc


def ensure_user(name: str, role: str, password: str) -> None:
    base = [sys.executable, "-m", "offensivex.admin"]
    made = subprocess.run(
        [*base, "create-user", "--username", name, "--role", role, "--password-stdin"],
        input=password + "\n",
        capture_output=True,
        text=True,
        cwd=BACKEND,
    )
    if made.returncode != 0:  # already exists -> reset the password so this run's credentials work
        subprocess.run(
            [*base, "set-password", "--username", name, "--password-stdin"],
            input=password + "\n",
            capture_output=True,
            text=True,
            cwd=BACKEND,
            check=True,
        )


def start(
    cmd: list[str], cwd: Path, env: dict[str, str] | None, log: str
) -> subprocess.Popen[bytes]:
    DEMO.mkdir(exist_ok=True)
    out = open(DEMO / log, "wb")  # noqa: SIM115 - the child owns it until exit
    return subprocess.Popen(cmd, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT)


def rehearse(api: str, lab_url: str, lab_port: int, creds: dict[str, str]) -> None:
    say("\nRehearsal (CLI flow, throwaway target)")
    name = f"rehearsal-{int(time.time())}"
    cli(
        api,
        "login",
        "--username",
        "demo-analyst",
        "--password-stdin",
        stdin=creds["demo-analyst"] + "\n",
    )
    cli(
        api,
        "target",
        "create",
        "--name",
        name,
        "--type",
        "web_application",
        "--entry-point",
        lab_url,
    )
    cli(
        api,
        "authorization",
        "submit",
        name,
        "--include",
        f"domain:127.0.0.1@{lab_port}",
        "--attestation",
        "Demo lab served by scripts/demo.py on my own machine",
        "--valid-days",
        "1",
    )
    denied = cli(api, "authorization", "approve", name, "1", ok_codes=(4,))
    check("analyst cannot approve own scope (separation of duties)", denied.returncode == 4)
    cli(
        api,
        "login",
        "--username",
        "demo-admin",
        "--password-stdin",
        stdin=creds["demo-admin"] + "\n",
    )
    cli(api, "authorization", "approve", name, "1")
    cli(
        api,
        "login",
        "--username",
        "demo-analyst",
        "--password-stdin",
        stdin=creds["demo-analyst"] + "\n",
    )
    out = DEMO / "rehearsal-report.md"
    started = time.time()
    run = cli(
        api,
        "--json",
        "scan",
        name,
        "--validate",
        "--report",
        str(out),
        "--timeout",
        "2400",
        ok_codes=(0, 7),
        timeout=2500,
    )
    say(f"  scan took {int(time.time() - started)}s")
    check(
        "assessment completed cleanly",
        run.returncode == 0,
        "exit 7 = completed with errors" if run.returncode else "",
    )
    rows = json.loads(run.stdout)["findings"]
    check("findings produced", len(rows) >= 1, f"{len(rows)} findings")
    for row in rows:
        say(f"    {row['severity']:<8} {row['status']:<13} {row['risk_score']}  {row['title']}")
    check("report written", out.exists(), str(out))


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rehearse", action="store_true")
    ap.add_argument(
        "--skip-llm-check", action="store_true", help="bring the stack up without the live LLM call"
    )
    ap.add_argument(
        "--local-llm",
        nargs="?",
        const="ofx-hivedesk",
        metavar="MODEL",
        help="use a local Ollama model instead of the provider in backend/.env",
    )
    ap.add_argument(
        "--clean",
        action="store_true",
        help="use a separate demo database, so only demo runs are listed",
    )
    args = ap.parse_args()
    if args.clean:
        use_demo_database()
    global SKIP_LLM_PING
    SKIP_LLM_PING = args.skip_llm_check
    if args.local_llm:
        listed = subprocess.run(["ollama", "list"], capture_output=True, text=True).stdout
        if args.local_llm == "ofx-hivedesk" and "ofx-hivedesk" not in listed:
            say("Creating tuned local model ofx-hivedesk (one time)")
            subprocess.run(
                [
                    "ollama",
                    "create",
                    "ofx-hivedesk",
                    "-f",
                    str(ROOT / "scripts" / "ofx-hivedesk.Modelfile"),
                ],
                check=True,
            )
        LLM_OVERRIDE.update(
            {
                "OFFENSIVEX_LLM_ENABLED": "true",
                "OFFENSIVEX_LLM_PROVIDER": "openai",
                "OFFENSIVEX_LLM_BASE_URL": "http://localhost:11434/v1",
                "OFFENSIVEX_LLM_MODEL": args.local_llm,
                "OFFENSIVEX_LLM_API_KEY": "ollama",
                # Qwen3.x spends most tokens on hidden thinking; "none" is ~10x faster.
                "OFFENSIVEX_LLM_REASONING_EFFORT": "none",
                "OFFENSIVEX_LLM_TIMEOUT_SECONDS": "300",
                "OFFENSIVEX_LLM_MAX_OUTPUT_TOKENS": "2048",
            }
        )

    preflight()
    if args.check:
        say("\nPreflight " + ("FAILED: " + ", ".join(FAILS) if FAILS else "passed"))
        return 1 if FAILS else 0
    if FAILS:
        say("\nFix the failing preflight checks first (or run with --check to retest).")
        return 1

    DEMO.mkdir(exist_ok=True)
    lab = DEMO / "lab"
    lab.mkdir(exist_ok=True)
    (lab / "index.html").write_text(
        "<html><body><h1>Acme Corp internal portal (lab)</h1></body></html>", encoding="utf-8"
    )
    lab_port, api_port = free_port(8099), free_port(8000)
    procs = [
        start(
            [sys.executable, "-m", "http.server", str(lab_port), "--bind", "127.0.0.1"],
            lab,
            None,
            "lab.log",
        )
    ]
    benv = {**os.environ, "OFFENSIVEX_ALLOW_PRIVATE_TARGETS": "true", **LLM_OVERRIDE}
    procs.append(
        start(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "offensivex.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(api_port),
            ],
            BACKEND,
            benv,
            "backend.log",
        )
    )
    api, lab_url = f"http://127.0.0.1:{api_port}", f"http://127.0.0.1:{lab_port}/"
    try:
        for _ in range(60):
            if http_ok(f"{api}/readyz"):
                break
            time.sleep(1)
        check("backend ready", http_ok(f"{api}/readyz"), api)
        check("dashboard served", http_ok(f"{api}/dashboard/"))
        check("lab page up", http_ok(lab_url), lab_url)
        creds = {"demo-admin": secrets.token_urlsafe(12), "demo-analyst": secrets.token_urlsafe(12)}
        ensure_user("demo-admin", "admin", creds["demo-admin"])
        ensure_user("demo-analyst", "analyst", creds["demo-analyst"])
        (DEMO / "credentials.txt").write_text(
            "".join(f"{u} / {p}\n" for u, p in creds.items()), encoding="utf-8"
        )
        if FAILS:
            return 1
        if args.rehearse:
            rehearse(api, lab_url, lab_port, creds)
        say(f"\nREADY\n  Dashboard : {api}/dashboard/\n  API       : {api}")
        say(f"  Lab target: {lab_url}  (scope: domain:127.0.0.1@{lab_port})")
        say("  Accounts  : demo-admin, demo-analyst - passwords in .demo/credentials.txt")
        say(f"  CLI       : set OFFENSIVEX_API_URL={api}")
        say("Ctrl-C to stop everything.")
        if FAILS:
            return 1
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0
    finally:
        for p in procs:
            p.terminate()


if __name__ == "__main__":
    sys.exit(main())
