# C · tier 1 · round 1 · FIXED
Goal: a slow target cannot stall a probe past an overall deadline.
Where: tools/adapters/http_probe.py (time_left, op_timeout in run); tools/adapters/tls_certificate_scan.py (run, _connect).
Changed: total_timeout=30s per probe covers connect attempts, TLS handshake, send, every recv; raises TimeoutError.
Tried and failed: none.
Evidence: drip and shared-deadline tests in test_probe_hardening.py.
Next: DNS resolution (getaddrinfo) is not covered.
