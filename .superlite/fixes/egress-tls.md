# egress-tls · tier 1 · round 1 · FIXED
Goal: dropped handshakes must not read as not offered
Where: backend/src/offensivex/tools/adapters/tls_configuration_scan.py:70-142; backend/tests/unit/test_tls_configuration_adapter.py
Changed: require a cipher list offered and a cipher-<proto>_x entry for each offered TLS protocol
Tried and failed: cipher_order check alone: a server dropping after 40 connections gave exit 0 with TLS 1.1-1.3 never negotiated
Evidence: replayed real JSON: drop runs raise; strong, weak, no-order labs pass
Next: dropping only one option's handshakes remains indistinguishable
