# Validation

Status: the six checks below are IMPLEMENTED; see [../roadmap/current-status.md](../roadmap/current-status.md)
Related: [../agents/validation-agent.md](../agents/validation-agent.md) · [../architecture/security-boundary.md](../architecture/security-boundary.md) · [../data/findings.md](../data/findings.md)

## Why scanner output should not automatically become a confirmed vulnerability

A `DISCOVERED` finding is a hypothesis, not a fact. Automatically reporting every scanner hit as a confirmed vulnerability would flood a report with false positives and would violate the project's evidence-first principle (Guardrail §3/§6). Validation is the controlled step that turns a well-investigated hypothesis into either `CONFIRMED` (the condition was actually observed to hold) or `REJECTED` (it does not). It is **opt-in per assessment** — an operator must explicitly enable it, because even a "non-destructive" check still sends crafted, atypical traffic at a live target, which is a decision only the authorizing operator should make.

## Validation is non-destructive by design, not by promise

Every validation check is drawn from a small, pre-defined, reviewed set — one check per finding class — rather than improvised by the agent at run time. A check is written to **prove or disprove a specific condition** (e.g. "this parameter reflects unescaped input," "this header is actually missing") using the least intrusive request that can establish that fact, and is reviewed ahead of time for exactly this property before it is added to the registry. This is the same "no destructive, denial-of-service, brute-force, credential-guessing, or exploitation actions by default" guarantee the project has always made (Guardrail §3) — validation does not weaken it; it is the one reviewed, explicitly-opt-in capability that operates close to that line, and it never crosses into data modification, data exfiltration, or service disruption.

Checks built today (each repeats its scan's single request, under a capability that requires validation mode):

| Source | Check | Cannot decide when |
|---|---|---|
| `security_header_scan` | `security_header_validation_check` | the response is not 2xx |
| `cookie_flag_scan` | `cookie_flag_validation_check` | the cookie was not seen, or a non-2xx would clear it |
| `tls_certificate_scan` | `tls_certificate_validation_check` | another verification failure hides the condition |
| `cors_scan` | `cors_validation_check` | duplicate CORS headers, or a non-2xx would clear it |
| `tls_configuration_scan` | `tls_configuration_validation_check` | the option is not observed again (throttling can hide it): never rejects |
| `zap_passive_scan` | `zap_passive_validation_check` | the page answers 400 or above, or the condition is absent: never rejects |

The last two run once per URL and stage (for TLS, per origin) and are shared by its findings. A condition is also not cleared when the stored URL's query or path-parameter values were redacted. CVE version matches have **no** check: none could prove a CVE applies without exploiting it.

## Non-destructiveness review (2026-11-30)

A code review of the six checks by the implementing agent. **It is not an independent or human sign-off.** Facts are taken from the adapter code, not from design intent.

Common to all six: refused unless the assessment has validation enabled (agent and Tool Registry, independently); every destination and port passes the Scope Guard, and the address is resolved, checked and pinned before connecting; no cookies, credentials or request body are sent; a request cannot add or change a header or choose a method; a redirect is reported, not followed.

| Check | What it sends | Limits | Verdict | Residual risk |
|---|---|---|---|---|
| `security_header_validation_check` | One `GET` of the finding's URL with fixed `Host`, `Connection`, `User-Agent` | 64 KiB read, 30 s overall | Non-destructive | `GET` is assumed safe; a badly built application can change state on it |
| `cookie_flag_validation_check` | The same one `GET` | Same | Non-destructive | Same; the server may open a session for the request |
| `cors_validation_check` | The same one `GET` plus a constant `Origin` under the reserved `.invalid` domain | Same | Non-destructive | Same as the header check |
| `tls_certificate_validation_check` | One verifying TLS handshake; no HTTP request. Verification is never disabled | 10 s per operation, 30 s overall | Non-destructive | None identified beyond a log entry on the server |
| `tls_configuration_validation_check` | testssl.sh with `-p -s -P` only (protocols, cipher lists, preference): over a hundred handshakes; no vulnerability probes or client simulation | 180 s, behind the egress filter; deep assessments only | Non-destructive | Connection volume can trigger rate limiting or alerts on a fragile target |
| `zap_passive_validation_check` | ZAP `requestor` job: one `GET` per listed URL (at most 5, same origin, query values redacted), then passive rules only. No spider, active scan or fuzzer job | 240 s, behind the egress filter; deep assessments only; URLs that look state-changing are refused | Non-destructive | The state-changing test is a heuristic; ZAP does not verify TLS certificates |

Pinned by tests, so a change fails the suite and has to be reviewed again: `tests/unit/test_validation_nondestructive.py` (the list of checks, and the bytes of the first four), `test_tls_configuration_adapter.py` (testssl arguments) and `test_zap_passive_adapter.py` (ZAP job plan).

One thing the review makes plain: because a check repeats a `GET` of a discovered URL, safety here rests on `GET` being safe on the target. That is one reason validation stays opt-in per assessment.

## Scan modes and validation

| Mode | Recon / Vuln scanning | Investigation | Validation |
|---|---|---|---|
| **Quick** | Fast, narrow recon + common-vulnerability scan | Not run | Not run |
| **Standard** | Full recon + scanning | Runs on all candidates | Runs only if explicitly enabled for the assessment |
| **Deep** | Wider recon + scanning | Runs with a larger budget (more candidates pursued, more re-checks per candidate) | Runs only if explicitly enabled; wider validation budget |

None of these modes is implemented yet; this table describes the planned behavior that [../agents/orchestrator.md](../agents/orchestrator.md) will enforce. No mode, including `deep`, implies validation is on by default — validation is always a separate, explicit assessment setting.

## Validation outcomes

| Outcome | Meaning |
|---|---|
| `CONFIRMED` | The check positively established the condition; evidence attached. |
| `REJECTED` | The check positively established the condition does *not* hold. |
| *(unresolved)* | The check errored, timed out, or was blocked — the finding stays at its prior status rather than being forced to a conclusion either way. |

See the full status machine in [../data/findings.md](../data/findings.md).
