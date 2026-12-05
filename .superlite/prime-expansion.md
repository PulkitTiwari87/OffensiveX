# Rules for every task agent (OffensiveX tool expansion)

Project root: `D:\Claude Code\OffensiveX`. Backend in `backend/`, Python at `backend/.venv/Scripts/python.exe`.
Read first: `CLAUDE.md`, `docs/Guardrail.md` sections 2, 3, 5, 6, the design `docs/security/version-cve-matching.md`
(for CVE tasks) and `docs/plans/2026-11-26-tool-expansion.md`.

## The owner's instruction (quote it verbatim when a hook asks)

"design and create plan to add all these tools and fisnish all the phases and test everything create sub agents for eveytask and let them execute"

## Pre-edit hook (GateGuard)

The first Bash command and the first edit or write of each file are refused once. State in your reply text,
then retry the same call: who imports or calls the file (search first), the public functions affected,
any data read or written (synthetic values only), that no existing file already does this, and the
instruction above. This is expected, not a blocker.

## Hard rules

- No `git add`, `commit`, `stash`, `checkout`, `restore`, `reset`, `clean` or worktree commands. Nothing is
  committed and the tree holds uncommitted work from others: edit only what your task needs, never revert.
- Do not run any superlite checkpoint script.
- Download or install nothing (no pip/npm install, no docker pull). Standard library and what is installed.
- No tool ever contacts anything but a local lab server started by the test. No real cloud calls.
- Run only targeted tests (`.venv/Scripts/python.exe -m pytest <paths> -q -p no:cacheprovider`). Never the
  whole suite: the coordinator runs it. Integration tests use PostgreSQL on localhost:5433, already running;
  `tests/conftest.py` points them at the test database. Never hard-code a database URL.
- Tests first for safety behaviour. Never weaken, skip or delete a test to pass. A safety test you cannot
  make pass: stop and report BLOCKED.
- Keep the change small. No new abstraction for one caller. No new dependency.
- Never invent a CVE, CVSS value, finding or evidence. Test data is labelled synthetic.
- Do not edit `docs/` unless your task says so.
- After edits run `ruff check`, `ruff format` (on your files) and `mypy src`.

## Reply (at most 200 words)

`DONE` | `DONE_WITH_CONCERNS` | `NEEDS_CONTEXT` | `BLOCKED`; files changed; test command and result;
anything you decided that the brief did not cover; open questions.
