# srcrev-2 · tier 1 · round 1 · FIXED
Goal: no credential stored as a package field
Where: backend/src/offensivex/tools/adapters/syft_inventory.py _packages
Changed: allow-list on name, version, type; whole value replaced
Tried and failed: none
Evidence: backend/tests/unit/test_source_review_fixes.py, integration/test_code_run.py pass (targeted run, 2026-11-27)
Next: independent re-review
