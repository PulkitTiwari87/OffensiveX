# A · tier 1 · round 1 · FIXED
Goal: only a complete, final response is a result; non-2xx never invents or clears a finding.
Where: backend/src/offensivex/tools/adapters/http_probe.py (_final_head, run, parse); agents/investigation.py (_is_2xx, condition functions, observe); agents/validation.py (on_tool_result); agents/vulnerability.py (_is_error_page, three normalizers, module docstring).
Changed: 1xx skipped; 101, no status line or unterminated headers raise IncompleteResponseError in run() (registry: KILLED ToolRunError). Discovery: 4xx/5xx none; 3xx cookie/CORS only; missing headers 2xx only. Re-check: non-2xx is None unless positively present; header class always None on non-2xx; redacted-query URL cannot clear. TLS unaffected (no HTTP status).
Tried and failed: none.
Evidence: backend/tests/unit/test_probe_hardening.py, tests/integration/test_probe_hardening_agents.py failed before, pass after; 1160 passed on final code (unit plus listed integration).
Next: none. CVE banner fingerprints are still taken from non-2xx responses (not in finding).
