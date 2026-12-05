# srcrev-9 · tier 1 · round 1 · FIXED
Goal: no raw HTML in Markdown
Where: backend/src/offensivex/reporting/builder.py _escape_html
Changed: & and < as entities, rule_type too
Tried and failed: none
Evidence: backend/tests/unit/test_source_review_fixes.py pass (targeted run, 2026-11-27)
Next: independent re-review
