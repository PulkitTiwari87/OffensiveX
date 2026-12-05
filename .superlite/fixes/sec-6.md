# sec-6 · tier 1 · round 1 · FIXED
Goal: importer memory
Where: backend/src/offensivex/vuln_match/importer.py _JsonReader, _feed_cves; exploit_importer.py cap
Changed: incremental parse; exploit file and decompressed caps 50 MiB / 200 MiB -> 32 MiB; CSV parse peaks ~28x text (measured 113 MiB for 4 MiB of shortest rows), so ~0.9 GiB at the cap
Tried and failed: lower NVD cap: json.loads peaks near 4x file size, so any cap admitting real feeds stays multi-GB. Memory test failed until compressed cap lowered, since read(cap) preallocates
Evidence: backend/tests/unit/test_cve_importer.py; backend/tests/unit/test_exploit_importer.py
Next: run against real NVD feeds
