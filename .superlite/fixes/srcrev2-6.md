# srcrev2-6 · tier 1 · round 1 · FIXED
Goal: a file-requested skip is a coverage gap, never a finding
Where: backend/src/offensivex/tools/adapters/checkov_scan.py CheckovAdapter.run; backend/src/offensivex/services/code_run.py _record_hits, _iac_coverage
Changed: skipped_by_file list (rule, path, line); gap plus one note each; skip branch removed
Tried and failed: none
Evidence: unit skip test; test_checkov_results_become_suspected_findings_and_a_skip_is_not_a_pass; real-image marker test
Next: findings stored by earlier runs remain
