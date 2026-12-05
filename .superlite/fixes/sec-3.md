# sec-3 · tier 1 · round 1 · FIXED
Goal: re-check a URL that announced the version
Where: backend/src/offensivex/vuln_match/matcher.py match_assessment services dict
Changed: keyed by (asset, url); bounded to one URL per service and product
Tried and failed: none
Evidence: backend/tests/integration/test_cve_matching.py other-path test
Next: docs section 4.5 says one probe per service
