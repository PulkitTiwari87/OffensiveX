# egress-4 · tier 1 · round 1 · FIXED
Goal: proxy log bounded, truncation not silent
Where: backend/src/offensivex/sandbox/egress.py:66-72, 179-185, 360-404
Changed: json-file max-size 10m max-file 1; raise if the 127.0.0.1 probe line is gone or log exceeds output cap
Tried and failed: none
Evidence: real test with max-size 2k raises
Next: none
