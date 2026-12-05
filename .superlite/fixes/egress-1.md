# egress-1 · tier 1 · round 1 · FIXED
Goal: FTP gateway must not escape the approved port
Where: backend/src/offensivex/sandbox/egress.py:204-244; backend/tests/integration/test_egress_filter.py (test_only_http_and_connect_pass_the_proxy)
Changed: deny manager and deny !tunnel !web before the allow lines
Tried and failed: none
Evidence: before: ftp GET 200, PUT 201, data on port 9099; after: 403, server saw nothing
Next: none
