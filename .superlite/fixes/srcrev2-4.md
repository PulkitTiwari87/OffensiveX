# srcrev2-4 · tier 1 · round 1 · FIXED
Goal: escaped YAML keys cannot hide a manifest
Where: backend/src/offensivex/tools/adapters/checkov_scan.py _decoded, _spelled_out
Changed: undo ASCII escapes and line continuations, UTF-16/32 BOM, then look for both words; no parser, no dependency
Tried and failed: none (heredoc collapsed backslashes in one test literal; rebuilt and checked)
Evidence: test_a_manifest_written_to_look_like_none_is_still_listed
Next: a non-manifest mentioning both words is listed
