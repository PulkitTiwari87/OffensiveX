# Network safety: port scope and connection-time address policy

**Status: IMPLEMENTED and VERIFIED** (Guardrail §7 vocabulary; the verification is listed in [../roadmap/current-status.md](../roadmap/current-status.md#network-safety-port-scope-and-dns-pinning-verified-before-p15)). Decision: [ADR-024](../Decision.md). Guardrail rules this implements: [§2.7 and §2.8](../Guardrail.md#2-scope-mandatory-default-deny).

A hostname is only a label. Authorizing `app.example.com` says nothing about *which address* it resolves to or *which port* may be contacted. Two enforcement points close that gap; both apply to **every** tool execution regardless of what the model asked for, because they live in the Tool Registry and the connecting adapter, not in an agent.

```
agent request ──► adapter.plan()  ── host + port from ONE strict URL parse
                       │
                       ▼
              Scope Guard (registry)  ── host rule AND port rule, default-deny, exclude wins
                       │ allowed
                       ▼
              adapter.run()  ── resolve ONCE ─► validate EVERY address ─► connect to the
                                IP literal ─► verify the peer ─► (TLS vs original hostname)
```

## 1. Port scope

`scope_rules.ports` (nullable) is a comma-separated list of ports and ranges, e.g. `80,443,8000-8100`. Each entry is within 1–65535; `1-65535` (every port) is rejected as a catch-all, like `0.0.0.0/0`. The list is validated and normalized when an authorization is submitted (`422 Invalid scope rule` otherwise) and stored canonical (`8443, 80,8000-8100` → `80,8000-8100,8443`).

| Rule | `ports` omitted (legacy / host-only) | `ports` given |
|---|---|---|
| **include** | the web defaults **80 and 443 only** | exactly those ports (the defaults are *not* added) |
| **exclude** | **every** port on the host | only those ports |

There is no "all ports" form for an include rule: a hostname grant never silently authorizes every port. Exclude still wins over include, per port.

The port that is checked is the one the adapter will connect to, taken from the same normalized URL as the host (`https://h/` → 443, `http://h/` → 80, explicit ports as written). `ExecutionPlan.ports` carries it; the registry passes it to the Scope Guard together with the host. A capability that never connects to the destination (DNS resolution) declares no port and is checked on the host only: includes match on the host, and only a host-wide exclusion applies.

**Where it is enforced:** `tools/scope_guard.py` (`check_destination(host, rules, port)`), called by `ToolRegistry.execute()` for every capability that declares destinations (including `http_probe`, the header, cookie, CORS and TLS scans and their validation checks); at authorization submission and at assessment creation for the target's entry point (`services/targets.py`).

**Exclude rules that cannot be enforced are refused** (`is_unenforceable_exclusion`): an unknown `rule_type` (`path`, `url`, …), a `domain` pattern that is not a bare normalized hostname or `*.` name (a path, port, trailing dot, space, underscore or non-ASCII), an unparseable `cidr` or an unparseable `ports`. Such a rule would silently never match. A new authorization is rejected (`422 Invalid scope rule`); a stored one refuses every tool call (`DENIED` row, `ScopeViolationError`) until a new authorization version replaces it. `aws_account` rules are unaffected. Unknown include rules still just match nothing. Tested with synthetic rules.

**Files and local images** (ADR-033, [source-security.md](source-security.md)) have their own destinations, `src:<path>` and `img:<reference>`. Only `source_tree` and `container_image` rules match them and those rules match nothing else; neither takes a port. A `source_tree` exclude covers its subfolders and ignores case; one with ports or an invalid path, and any `container_image` exclude, counts as unenforceable.

### Compatibility and migration (migration `0006_scope_rule_ports`)

- The migration is **additive**: one nullable column plus a shape CHECK. No row is rewritten, renamed or deleted, and downgrade keeps every rule (it only drops the port lists).
- Existing rules all get `ports = NULL`, so they keep their host but are **narrower** than before: includes now cover 80/443 only (before, the Scope Guard ignored ports, so they covered everything). Nothing is widened by the upgrade. Existing exclusions keep excluding the host everywhere.
- A target that is assessed on a non-default port (including any target whose `entry_point` has one) fails closed after the upgrade: assessment creation is refused with `Entry point outside authorized scope` and a probe is denied with a message naming the port. The fix is a **new authorization version** whose rule lists the port; the old version stays untouched as the audit record. The migration does not invent a port grant for existing authorizations.
- API: `POST /targets/{id}/authorizations` accepts an optional `ports` on each rule; clients that do not send it behave as the host-only form above. The audit row records the rules as submitted.

## 2. Connection-time address policy

Implemented in `tools/network_guard.py`, used by `tools/adapters/http_probe.py` (and, through it, the header, cookie and CORS capabilities) and by `tools/adapters/tls_certificate_scan.py`, which performs the same resolve, validate, pinned-connect and peer-check steps itself.

1. **Resolve once.** The hostname is resolved a single time per request. An IP-literal host is not resolved at all.
2. **Validate every answer** (`check_resolved_addresses`). One bad answer rejects the whole resolution; a mixed public/private answer is *not* filtered down to its public part.
   - **Never allowed, with any setting or rule:** cloud-metadata addresses (`169.254.169.254`, `169.254.170.2`, `168.63.129.16`, `100.100.100.200`, `192.0.0.192`, `fd00:ec2::254`) and IPv6 forms that wrap them; an unparseable answer; an empty answer.
   - **Denied by an exclude rule** matching the address and port (CIDR exclusions apply to the *resolved* address too).
   - **Allowed:** a globally routable unicast address — the hostname's own scope rule authorized the name.
   - **Everything else** (loopback, private, link-local, unspecified, multicast, reserved, carrier-grade NAT, documentation ranges, and `::ffff:a.b.c.d` / NAT64 / 6to4 forms that embed such an IPv4) is allowed **only if** the deployment sets `OFFENSIVEX_ALLOW_PRIVATE_TARGETS=true` **and** the scope explicitly covers that address: an include `cidr` rule matching address *and port*, or the destination *is* that exact IP literal, or it is a loopback-by-definition name (`localhost`, `*.localhost`) resolving to a loopback address. A public-looking hostname that resolves to `127.0.0.1` therefore needs an explicit `cidr` rule even in a lab.
3. **Connect to the approved IP literal, never the name.** The adapter calls `socket.create_connection((ip, port))`, so no second lookup exists that could be rebound. Candidates are tried in resolver order (dual-stack fallback) but only from the approved list.
4. **Verify the peer.** `getpeername()` must equal the approved address, else the connection is dropped and the request denied.
5. **TLS and Host.** For `https` the socket is wrapped with `server_hostname=<original hostname>` and a default verifying context (certificate chain **and** hostname checked; there is no way to turn verification off). The `Host:` header is the original name, with the port when it is not the scheme default.
6. **No context, no connection.** `ToolRegistry` attaches a `NetworkContext` (the authorization's rules and the deployment's private-target switch) after the Scope Guard passes; an adapter that is not given one refuses to connect.

A refusal at step 2 or 4 is a **scope refusal**: the `ToolExecution` row is recorded `DENIED` and `ScopeViolationError` is raised (the same outcome as an out-of-scope hostname), not a generic tool failure.

`OFFENSIVEX_ALLOW_PRIVATE_TARGETS` previously only governed what could be *written* into scope rules and entry points. It now also governs what the tools may *connect to*: `ToolRegistry(allow_private_targets=...)`, set from settings by the CLI pipeline (`build_default_registry`). A registry built without it denies non-public destinations (default-deny).

### Redirects

The HTTP probe **reports redirects and never follows them.** A `3xx` response and its `Location` header are returned as data. Because nothing is followed, a redirect cannot take the probe to a host, port or address that was not authorized. To contact the redirect target an agent must request it as a new `http_probe`, which passes the Scope Guard and the address policy like any other request (verified: a redirect to an unauthorized port or host is refused as a new request, and the target server records zero hits).

### Authorization is read on every call

Status: `TESTED` (wave 1, 2026-11-27); not part of the verification named at the top.

`ToolRegistry.execute()` reads the authorization's status, validity window and scope rules from the database on **every** call, not from the session's cached objects, so a revocation committed mid-run by another session takes effect on the next call. It refuses unless the authorization is `approved`, inside a complete validity window, has at least one include rule and no exclude rule that cannot be enforced; the refusal is a `DENIED` `ToolExecution` row and `ScopeViolationError`. There is still no API to revoke an authorization.

### Response handling and masking (`http_probe`)

Status: `TESTED` (wave 1, 2026-11-27); not part of the verification named at the top.

- **Only a complete, final response is a result.** 1xx blocks are skipped; no valid status line or no terminated header block is a tool error. The body is not returned; at most 64 KiB is read.
- **Deadline:** 30 s overall for connect, TLS, send and reads (10 s per blocking call). **DNS resolution is not covered.** `tls_certificate_scan` uses the same 30 s overall bound.
- **Masking at the source:** cookie values are masked (names and standard attributes kept); headers whose names look secret (`auth`, `token`, `key`, `session`, …) are masked, except `access-control-*`; userinfo, query and fragment are redacted in URL-bearing headers and in URLs inside other headers (`;name=value` path parameters are not). Folded continuation lines are dropped. All values of a repeated header are kept (`header_values`).
- **Requests as recorded:** the `url` stored in `tool_executions.argv`, and shown back to the model and normalizers, has userinfo, query values, `;name=value` path-parameter values and fragment redacted. The request that runs is untouched. **Other path tokens are not redacted**, and rows written earlier are not rewritten.
- **No caller-set headers.** The only `Origin` ever sent is the constant `https://offensivex-cors-check.invalid`, enabled in code for `cors_scan` and its validation check; no request can set or change a header.

## 3. Remaining limits (not hidden)

- **The in-process probes do not follow redirects.** (`web_crawl` requests a same-origin `Location` as a new GET behind the filter, after the same checks as any link; section 4.) If a probe capability needs it, each hop must re-run the Scope Guard (host and port), the address policy and the pinned connect; that is a deliberate future feature, not a one-line change.
- **`dns_resolution` is an observation, not a connection.** It reports whatever the resolver returned, including private or metadata addresses, as data; it connects to nothing. The policy bites when something connects.
- **In-process connections are made only by the HTTP probe family and `tls_certificate_scan`** (`port_scan` connects from the sandbox, below). Any future adapter that opens a connection must declare `ExecutionPlan.ports` and use `check_resolved_addresses` + `verify_peer`; the registry cannot infer that an adapter forgot. An adapter that omits `ports` is checked on the host only.
- **Resolver trust.** The system resolver answers the one lookup; a malicious resolver can return a wrong-but-public address, which stays inside the *hostname's* authorization (the address policy bounds *what class* of address, not that the resolver is honest). DNSSEC / DoH pinning is not implemented.
- **Port scope covers TCP ports of HTTP(S) requests.** There is no UDP, no per-path scope, and no scheme-vs-port check (`http` to 443 is allowed if 443 is in scope).
- **The HTTP and DNS adapters run in-process**, not inside the sandbox ([../tools/sandbox.md](../tools/sandbox.md)). The egress filter (section 4) does not apply to them.
- **Port scan (ADR-027)** runs Nmap inside the sandbox on Docker's bridge network. It applies the same resolved-address policy to every requested port and passes Nmap one approved IPv4 literal, but there is **no egress filter** on that network: the argv is the confinement. It also **cannot verify the connected peer** ([Guardrail §2.8](../Guardrail.md#2-scope-mandatory-default-deny), `verify_peer`): Nmap makes the connections. Loopback and IPv6 are refused, as tool errors rather than scope denials.
- **TLS tests need the `openssl` CLI** to generate a throwaway certificate; without it those three tests skip (they ran in the verification below).

## 4. Egress filter for sandboxed web scanners (ADR-031)

Status: IMPLEMENTED for the behaviour below, proven on real Docker 29.7.2 (Docker Desktop) by `backend/tests/integration/test_egress_filter.py` against local lab containers. Two tools use it: `tls_configuration_scan` (testssl.sh) and `web_crawl` (katana, below).

Per run: an `--internal` network in isolated gateway mode (inspected after creation; a gateway means refusal), a Squid proxy on it and on the egress network, the tool on the internal network only, all removed afterwards.

The proxy carries **plain HTTP and CONNECT only**, and plain HTTP only as **GET or HEAD**. Over CONNECT (https) the method is not seen and **not enforced**. Squid's FTP gateway is refused (confirmed by experiment: with one port approved, an `ftp://` URL followed the server's passive-mode reply to an unapproved port, reading and writing there), and so is its cache manager.

A run raises `SandboxError`, so it can never read as "nothing found", when:
- the tool exited and no approved destination was reached: no CONNECT tunnel opened and no origin answered (Squid's own 403 and 5xx do not count). A timed-out run, and docker's exit codes 125 to 127 (normally the tool never started), are returned as the failures they already are;
- the proxy log (bounded: `json-file`, 10 MB, one file) was rotated, lost its readiness-probe line, or exceeded the output cap;
- the proxy was no longer running when the tool finished.

The proxy runs under a hard lifetime (readiness + tool timeout + 90 s), so it stops by itself if the orchestrator dies. In `ContainerSandbox`, a `docker kill` of a timed-out tool that fails or hangs is also an error.

Proven:
- From the tool, a direct connection fails, even to the approved destination, and so do the Docker Desktop host address and names, external DNS, and a loose source route through the proxy.
- The proxy denies an off-scope address, an unapproved name or subdomain, a wrong port (plain and CONNECT) and the metadata address; the lab server saw no connection. An approved name and an approved IP literal succeed.
- A machine on the egress network cannot use the proxy, and two concurrent runs cannot reach each other.
- Nothing is left after success, a timeout or a failing tool.
- `ftp://` (GET and PUT), `cache_object://` and the manager path get 403, the FTP lab server sees no connection, and HTTP, CONNECT and IP-literal requests still pass.
- Plain-HTTP `POST`, `PUT`, `DELETE`, `PATCH` and `OPTIONS` to an approved destination get 403 and the lab server logs none of them; `GET` and `HEAD` pass.
- A run that reached nothing is an error; an origin's own 403 counts as reached; a rotated log is an error; a proxy nobody stops exits by itself.

Unit-tested only (fake Docker): refusal of unsafe destinations, no fallback when the network cannot be created, proxy not ready or dead, cleanup when the run is interrupted, a log over the output cap, a failing or hanging `docker kill`.

The proxy also runs with IP forwarding and source routing off. This is defence in depth: the source-route attempt failed without those settings too.

**Not covered:**
- `port_scan` (Nmap) and the in-process adapters are not behind this filter.
- Non-HTTP/CONNECT traffic (UDP, raw sockets) cannot go out through it at all.
- The content of an approved CONNECT tunnel is not inspected: TLS SNI or `Host` may name another virtual host on the approved address.
- `verify_peer` does not run; the pinned address in the proxy config stands in for it.
- Not run on a native Linux Docker engine.
- **Caller trust (accepted):** `EgressSandbox` checks the form of a `Destination` and refuses never-allowed address classes, but cannot tell whether the Scope Guard approved it. A hand-built destination skips the address policy; build them with `approve_destinations`.
- "Reached" means one approved destination answered at least once. Partial blocking is the adapter's job (`tls_configuration_scan` requires every connection carried).
- If the orchestrator is killed, the stopped proxy container and the network stay until removed by hand, and a tool container may keep running with no way out.
- testssl through the filter: a server that drops handshakes inside open tunnels makes options look absent. The scan raises unless a cipher list and each offered protocol's preference section completed handshakes; a server that drops only the handshakes for one option is still indistinguishable from one that does not offer it.

### Web crawl behind the filter (`web_crawl`)

Status: IMPLEMENTED, proven by `backend/tests/integration/test_web_crawl_lab.py` against a local lab site over http and https. The lab server's own log showed only the expected GETs: nothing to another port or host, no logout or delete URL (plain, encoded or via redirect), no form target, no htmx POST or PUT.

- The filter confines **destinations** (host, address, port) and, over plain HTTP, the **method** (GET, HEAD). It does not enforce **scheme** (an approved port accepts both a plain request and CONNECT) or **path**, and over HTTPS it sees neither path nor method. Those rest on the adapter choosing every URL and on katana, run with `-d 0`, requesting only those. The lab test is the evidence for that behaviour of the pinned image.
- katana also tries `http://burpsuite/`, which the proxy denies. Any carried request other than to the target (and, over http, anything but GET) fails the crawl, as does a katana record of a fetch that was not a requested GET.
- katana does not verify TLS certificates.
- Not requesting state-changing links is a name-based heuristic, not a guarantee.
