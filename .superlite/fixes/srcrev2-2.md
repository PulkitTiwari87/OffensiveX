# srcrev2-2 · tier 1 · round 1 · FIXED
Goal: every k8s document and terraform resource block must have a result
Where: backend/src/offensivex/tools/adapters/checkov_scan.py _manifest_documents, _holds_one_object, _not_evaluated
Changed: one distinct result line per document; Lists/arrays never confirmed; resource blocks of covered or seen types need a result on their line
Tried and failed: range (marker, next marker]: real Checkov reports '--- {..}' on the marker line itself, false gap
Evidence: unit tests and the two real-image tests in tests/integration/test_code_run.py
Next: same-name documents report the last one's line; S3 ACL without bucket
