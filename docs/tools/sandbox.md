# Sandbox

Status: PARTIAL. `ContainerSandbox` is built (read-only filesystem, `--pull never`, `--cap-drop ALL`, resource limits, timeout kill) and used by `port_scan` (ADR-027), `hadolint_scan`, `checkov_scan` and `syft_inventory` (ADR-033). It passes no `--user` unless the adapter asks: otherwise the container runs as the image's own user. `checkov_scan` uses `offensivex-checkov:3.4.11`, built on this machine from `backend/sandbox/checkov` (hash-locked wheels) on top of `offensivex-api:latest`. The three ADR-033 adapters run as 65534 with a world-writable tmpfs `/tmp`, no network and one read-only input mount (`/in/src` or `/in/image.tar`). stdout and stderr are capped while they stream: a container that writes more than the cap on either is killed and removed, and the result is marked `overflowed`, which every adapter treats as a failure. The destination-level egress restriction in the table below is IMPLEMENTED for HTTP and CONNECT as `EgressSandbox` (ADR-031), used by `tls_configuration_scan`, `web_crawl` and `zap_passive_scan`; `port_scan` is not behind it.
Related: [../architecture/execution-model.md](../architecture/execution-model.md) · [../architecture/security-boundary.md](../architecture/security-boundary.md)

## Why tool execution needs isolation

Security tools run untrusted or semi-trusted code paths against a live target and, occasionally, parse hostile input back (a malicious response designed to exploit the scanner itself). An agent choosing *when* to run a tool adds a second reason for isolation: even a correctly-scoped, correctly-authorized tool call should never be able to affect anything other than the target it was aimed at and the one artifact it produces — not the OffensiveX host, not another assessment running concurrently, not the agent's own reasoning process.

## What the sandbox provides

| Control | Purpose |
|---|---|
| **Docker containerization** | Every tool execution runs in its own container, not in the API/orchestrator/agent-worker process. |
| **Process isolation** | One container per tool execution; no shared process space between concurrent tool calls, including across agents within the same assessment. |
| **Resource limits** | CPU/memory/output-size caps so a misbehaving tool or a hostile response (e.g. a decompression bomb) cannot exhaust host resources. |
| **Timeouts** | Every invocation has a wall-clock timeout; exceeding it terminates the whole process tree, not just the parent process. |
| **Filesystem boundaries** | Non-root user, minimal writable paths, no access to the OffensiveX codebase, database, or other assessments' artifacts. |
| **Network restrictions** | Egress limited to destinations the current `ExecutionPlan` already declared and the Scope Guard already approved — the sandbox is a second, independent enforcement point behind the Scope Guard, not a substitute for it. |
| **Command execution discipline** | Argv-list invocation only, no shell, scrubbed environment (no secrets passed to tool processes). |
| **Auditability** | Every container run is linked to its `ToolExecution` row: tool, version, arguments (secrets redacted), exit code, raw artifact hash, start/end time. |

## Egress filter (ADR-031)

`EgressSandbox(image, destinations).run(argv)` runs one tool container whose only way out is a per-run Squid proxy (`HTTP_PROXY`/`HTTPS_PROXY` = `http://egress-proxy:3128`, `HOME=/tmp`). The result carries the proxy's `OXLOG method host port status` lines, without paths or queries. Build destinations only with `approve_destinations(plan, resolver)`: hand-built ones are trusted as given (accepted limit).

Only plain HTTP and CONNECT pass (no FTP gateway, no cache manager). `run()` raises `SandboxError` instead of returning a result when the tool exited without reaching any approved destination, when the bounded proxy log was cut or rotated, or when the proxy died. The proxy stops by itself after a hard lifetime.

Needs the Squid image pinned in `sandbox/egress.py` to be present locally. What was proven, and what is not covered: [../security/network-safety.md](../security/network-safety.md) section 4. Proof: `backend/tests/integration/test_egress_filter.py`.

## Relationship to the Scope Guard

The sandbox does not replace scope enforcement — it backs it up. The Scope Guard is what decides *whether* a destination may be touched at all (described once, centrally, in [../Guardrail.md §2](../Guardrail.md#2-scope-mandatory-default-deny)); the sandbox is what limits the *blast radius* if a tool misbehaves even after being told to touch only approved destinations. Both are required; neither is sufficient alone.

## Ephemeral by default

A sandbox container exists for exactly one tool execution and is destroyed afterward — no state persists between tool calls inside the sandbox itself. Anything that needs to persist (an observation, a piece of evidence, a raw artifact) is written out to the database/artifact store before the container is torn down.
