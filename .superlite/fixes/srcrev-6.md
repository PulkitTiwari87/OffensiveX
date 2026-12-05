# srcrev-6 · tier 1 · round 1 · FIXED
Goal: no stuck source/image assessment
Where: backend/src/offensivex/services/assessments.py; pipeline.py end_unrunnable; api/assessments.py
Changed: checked at creation; run ends failed, committed before raising
Tried and failed: none
Evidence: backend/tests/integration/test_code_run.py, test_source_permission.py pass (targeted run, 2026-11-27)
Next: independent re-review
