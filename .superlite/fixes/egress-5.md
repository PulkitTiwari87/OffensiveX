# egress-5 · tier 1 · round 1 · FIXED
Goal: orphaned proxy must stop itself
Where: backend/src/offensivex/sandbox/egress.py:360-404; backend/tests/unit/test_egress_sandbox.py
Changed: entrypoint timeout --kill-after=10, ceil(ready+timeout)+90 s
Tried and failed: none
Evidence: test_an_orphaned_proxy_stops_by_itself on real Docker
Next: stopped container and network remain after an orchestrator kill
