# srcrev2-3 · tier 1 · round 1 · FIXED
Goal: remote modules never escape the gap
Where: backend/src/offensivex/tools/adapters/checkov_scan.py _hcl_tokens, _read_terraform, _has_outside_module
Changed: comments, strings, templates, heredocs followed; bare labels; every source in a module block must be literal and local; unfollowable file is a gap
Tried and failed: keyword only on a new line missed two blocks on one line
Evidence: test_modules_are_read_past_comments_strings_and_bare_labels
Next: none
