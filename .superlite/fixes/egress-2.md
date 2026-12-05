# egress-2 · tier 1 · round 1 · FIXED
Goal: Squid cache manager must be closed
Where: backend/src/offensivex/sandbox/egress.py:204-244; same test as egress-1
Changed: same two deny lines; also refuses /squid-internal-mgr/ paths on targets
Tried and failed: none
Evidence: before: cache_object 200; after 403
Next: none
