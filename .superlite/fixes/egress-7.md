# egress-7 · tier 1 · round 1 · FIXED
Goal: timeout kill bounded and fail-closed
Where: backend/src/offensivex/sandbox/container.py:40, 128-193; backend/tests/unit/test_egress_sandbox.py (end of file)
Changed: _kill: timeouts on docker kill and communicate; kill error other than not running / No such container raises SandboxError; rm -f bounded
Tried and failed: none
Evidence: unit red then green; phase4 sandbox tests pass
Next: none
