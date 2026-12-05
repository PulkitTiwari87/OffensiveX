# srcrev-1 · tier 1 · round 1 · FIXED
Goal: approval bound to the source root
Where: backend/src/offensivex/tools/source_snapshot.py source_root_refusal; services/targets.py submit/approve; tools/registry.py _live_authorization; migrations/versions/0011_source_root.py
Changed: stored resolved root; refused at approval, creation, run, every call; shown in API, CLI, dashboard
Tried and failed: none
Evidence: backend/tests/integration/test_source_permission.py, unit/test_source_review_fixes.py pass (targeted run, 2026-11-27)
Next: independent re-review
