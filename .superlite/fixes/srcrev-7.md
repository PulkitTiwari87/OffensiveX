# srcrev-7 · tier 1 · round 1 · FIXED
Goal: .git never in scope
Where: backend/src/offensivex/tools/scope_guard.py is_valid_source_path
Changed: any .git segment invalid
Tried and failed: none
Evidence: backend/tests/unit/test_source_review_fixes.py pass (targeted run, 2026-11-27)
Next: independent re-review
