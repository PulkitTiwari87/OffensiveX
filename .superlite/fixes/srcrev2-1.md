# srcrev2-1 · tier 1 · round 1 · FIXED
Goal: linear reading of hostile tree files in the server process
Where: backend/src/offensivex/tools/adapters/checkov_scan.py _manifest_documents, _hcl_tokens, _read_terraform
Changed: removed quadratic module regex and 4000-byte window; one-pass HCL tokenizer; linear YAML patterns. Hadolint, code_input, Syft needed no change (no tree contents / capped input)
Tried and failed: none
Evidence: test_a_hostile_file_is_read_in_bounded_time (16 inputs, 5 MB; old code hit a 60 s kill)
Next: no overall time cap across files
