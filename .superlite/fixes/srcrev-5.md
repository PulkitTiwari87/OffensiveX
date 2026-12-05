# srcrev-5 · tier 1 · round 1 · FIXED
Goal: output capped while streaming
Where: backend/src/offensivex/sandbox/container.py; egress.py; adapters' overflowed checks
Changed: reader threads, kill and rm on overflow
Tried and failed: none
Evidence: backend/tests/unit/test_source_review_fixes.py, test_egress_sandbox.py, integration/test_phase4_sandbox.py pass (targeted run, 2026-11-27)
Next: independent re-review
