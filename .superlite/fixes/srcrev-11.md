# srcrev-11 · tier 1 · round 1 · FIXED
Goal: downgrade leaves nothing runnable
Where: backend/migrations/versions/0010_code_artifact.py
Changed: cancel unfinished; revoke/reject authorizations
Tried and failed: none
Evidence: backend/tests/integration/test_code_run.py pass (targeted run, 2026-11-27)
Next: independent re-review
