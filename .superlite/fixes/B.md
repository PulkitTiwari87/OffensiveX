# B · tier 1 · round 1 · FIXED
Goal: no probe secret reaches prompts or storage; wire request unchanged.
Where: tools/adapters/http_probe.py (_mask_header, _redact_urls); core/urls.py (redact_url, redact_request); agents/runtime.py (_run_loop `shown`); tools/registry.py (argv).
Changed: body_excerpt dropped (only two tests read it); URL headers and secret-named headers masked; all folded lines dropped; probed URL query values/userinfo/fragment redacted in argv, history, normalizers.
Tried and failed: absolute-URL pattern with a scheme prefix was quadratic on a 64KB value; replaced by `://...`.
Evidence: test_probe_hardening*.py pass.
Next: stored URLs are redacted, so later scans/re-checks request the literal REDACTED values. Existing DB rows are not migrated. Path-embedded tokens are not redacted.
