# egress-3 · tier 1 · round 1 · FIXED
Goal: a blocked run must not read as nothing found
Where: backend/src/offensivex/sandbox/egress.py:179-201 (_read_log), 295-342 (_run)
Changed: log adds origin status and client address (stripped from proxy_log); raise when tool exited and no tunnel opened / origin answered; timeout and docker 125-127 exempt
Tried and failed: raising for 125-127 would break the existing failing-tool test; four existing real tests needed one approved control request (counts kept exact)
Evidence: unit + real-Docker red then green; testssl lab passes
Next: partial blocking stays the adapter's job
