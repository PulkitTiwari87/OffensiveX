# srcrev-8 · tier 1 · round 1 · FIXED
Goal: bound entries and copy time
Where: backend/src/offensivex/tools/source_snapshot.py _copy_tree
Changed: MAX_ENTRIES, MAX_COPY_SECONDS as skip reasons
Tried and failed: none
Evidence: backend/tests/unit/test_source_review_fixes.py pass (targeted run, 2026-11-27)
Next: independent re-review
