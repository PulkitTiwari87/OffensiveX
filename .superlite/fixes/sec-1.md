# sec-1 · tier 1 · round 1 · FIXED
Goal: cap fingerprints and findings; conflicting versions not matched
Where: backend/src/offensivex/fingerprint/rules.py fingerprint(); backend/src/offensivex/agents/recon.py _record_fingerprints; backend/src/offensivex/vuln_match/matcher.py match_assessment, recheck_service; backend/src/offensivex/reporting/builder.py _omitted_sentence
Changed: 3 versions per product per response and per service; conflict -> not_checked; 100 findings per service, most severe kept, omitted count recorded and rendered
Tried and failed: none
Evidence: backend/tests/integration/test_cve_matching.py caps section; backend/tests/unit/test_fingerprint.py
Next: docs version-cve-matching.md section 5 still says all matches are kept
