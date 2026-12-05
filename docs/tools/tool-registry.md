# Tool Registry

Status: PLANNED
Related: [../architecture/tool-architecture.md](../architecture/tool-architecture.md) · [sandbox.md](sandbox.md)

## Concept

Agents do not call tools directly. They request a **capability** (e.g. "discover open TCP ports on this host"), and the Tool Registry — a single abstraction every agent and every pipeline step goes through — resolves that to a concrete adapter, builds the concrete invocation, checks it against scope, and runs it in the sandbox. This keeps agents decoupled from specific tool implementations (swapping or adding a scanner never touches agent logic) and keeps the scope/audit checks in exactly one place, regardless of who's asking. Full detail on the contract every adapter implements is in [../architecture/tool-architecture.md](../architecture/tool-architecture.md).

## Registry entries (planned)

| Capability | Candidate implementation | Category | Status |
|---|---|---|---|
| DNS resolution (`dns_resolution`) | standard library | Reconnaissance | IMPLEMENTED |
| TCP port discovery (no service/version detection) | Nmap | Reconnaissance | VERIFIED (deep scans only, ADR-027) |
| AWS configuration checks: S3 public access block, open admin ports, root account | boto3 (read calls only) | Cloud | MOCKED (ADR-028) |
| HTTP request/response (`http_probe`) | standard library `socket` + `ssl` | Web | IMPLEMENTED |
| Web crawl (`web_crawl`, see below) | katana behind the egress filter | Web | IMPLEMENTED (local lab only) |
| Security headers, cookie flags, TLS certificate, CORS (see below) | own adapters | Vulnerability | TESTED (local lab servers) |
| Dockerfile checks (`hadolint_scan`, see [source security](../security/source-security.md)) | Hadolint, no network | Source | IMPLEMENTED (synthetic files) |
| Terraform and Kubernetes checks (`checkov_scan`, 12 chosen checks) | Checkov 3.4.11, locally built image, no network | Source | IMPLEMENTED (synthetic files) |
| Package inventory (`syft_inventory`) | Syft, no network | Source / image | IMPLEMENTED (synthetic files, one local image) |
| Browser automation | Playwright | Web | PLANNED |
| Proxy/interception | mitmproxy or equivalent | Web | PLANNED |
| Template-based web scanning | Nuclei | Vulnerability | PLANNED |
| Static analysis | Semgrep | Vulnerability | PLANNED |
| Dependency/container scanning | Trivy | Vulnerability | PLANNED |
| Sandboxed shell | containerized shell, no host access | Execution | PLANNED |
| Sandboxed Python | containerized interpreter, no host access | Execution | PLANNED |

For rows marked `PLANNED`, "Candidate implementation" names the tool the design expects to use; it is not a claim that integration exists. See [../roadmap/current-status.md](../roadmap/current-status.md) for the only authoritative status table.

## Web capabilities and intrusiveness

| Capability | Intrusiveness | Validation mode required | Traffic |
|---|---|---|---|
| `dns_resolution` | passive | no | DNS lookup |
| `http_probe` | low | no | one GET |
| `security_header_scan`, `cookie_flag_scan` | low | no | one GET |
| `cors_scan` | low | no | one GET with a fixed `Origin` |
| `tls_certificate_scan` | low | no | one verifying TLS handshake, no HTTP request |
| `security_header_validation_check`, `cookie_flag_validation_check`, `cors_validation_check`, `tls_certificate_validation_check` | low | **yes** | the same request as the scan |
| `port_scan` | medium | no | Nmap TCP connect scan |
| `tls_configuration_scan` | medium | no | testssl.sh `-p -s -P` (over a hundred handshakes), only behind the egress filter |
| `tls_configuration_validation_check` | medium | **yes** | the same run as the scan |
| `web_crawl` | medium | no | up to 20 GETs to one origin, only behind the egress filter |
| `zap_passive_scan` | medium | no | up to 5 GETs to one origin, read by ZAP's passive scanner, only behind the egress filter |
| `zap_passive_validation_check` | medium | **yes** | one GET of the finding's URL, scanned again |

Ceiling by scan mode: `quick` allows passive only, `standard` adds low, `deep` adds medium. CVE matching is deliberately **not** a capability: it contacts nothing, and registering it would let a model trigger it.

`tls_configuration_scan` is IMPLEMENTED (run against local lab servers only). It uses the digest-pinned `drwetter/testssl.sh` image, which must be present locally, with testssl's experimental `--proxy`. Configuration checks only: no vulnerability probes, no client simulation, 180 s wall clock. A timeout, a non-zero exit, any denied or failed proxy request, or incomplete or unrecognised JSON fails the execution; it never reads as a clean result. The Vulnerability Agent is offered it only in `deep` scans.

**Heavy scans are not repeated.** In code, the Vulnerability Agent may run `tls_configuration_scan` and `zap_passive_scan` once per origin (a failed attempt counts). In each of the investigation and validation stages, one re-check serves every finding with the same URL (for TLS that is the origin; for ZAP the finding's page), a failure included; later findings cite the same tool execution.

`web_crawl` is IMPLEMENTED (run against a local lab site only, over http and https). It uses the digest-pinned `projectdiscovery/katana` image, which must be present locally.

- **The adapter drives the crawl, not katana.** Recursing on its own, katana sent POST and PUT requests read from `hx-post`/`hx-put` attributes (observed in the lab), has no flag to stop that, and the filter cannot see methods inside an HTTPS tunnel. So each run uses `-d 0`: it GETs only the URLs on its command line and reports links, which are checked before the next run.
- **Requested:** `<a>`/`<area>`/`<iframe>`/`<frame>` links and redirect `Location`s of the same scheme, host and port that the Scope Guard allows. Never: forms, `formaction`, `ping`, htmx attributes, scripts and other resources, static files. No JavaScript execution, headless browser, form filling, known files, redirect following by katana, or update check.
- **State-changing links are a heuristic, not a guarantee.** URLs whose decoded path or query mentions logout, sign-out, delete, remove, destroy, disable, reset, purchase, buy, pay, cancel and similar words, or has update, add, create, edit, set, send, run, start, upload, import and similar verbs as a whole path segment, query name or value (lists in `web_crawl.py`; `?start=<number>` is allowed), are neither requested nor kept. A GET with an innocent name, such as `/add-user` or `/addUser`, can still change state.
- **Scope:** scope rules express host and port only. An exclude rule that cannot be enforced (an unknown rule type, a malformed pattern) refuses every capability, the crawl included ([../security/network-safety.md](../security/network-safety.md)). A `cidr` exclusion of the resolved address refuses it too.
- **Bounds:** depth 2, 20 requests, 2000 links examined, 500-character URLs, 512 KiB read per response, 10 requests/s, 5 at once, 120 s per depth level, 10 MB output per level. One crawl per origin and two per recon run.
- **Failure:** a timeout, a non-zero exit, unreadable or oversized output, an entry page with no answer or a 5xx, an unexpected proxy line, or a katana record of a non-GET or unrequested fetch fails the execution. Skipped (by reason), capped, truncated and unanswered counts are stored on the entry page's observation and listed in the report's Coverage section.
- **Further checks:** the Vulnerability Agent is offered at most 5 endpoints that only the crawl found (its 40-turn limit still applies). Query and path-parameter values are stored as `REDACTED`, so a later check of such a URL sends that literal value.

`zap_passive_scan` is IMPLEMENTED (run against a local lab server only, over http and https). It uses the digest-pinned `zaproxy/zap-stable` image, which must be present locally.

- **Passive only.** The automation plan has three jobs: `requestor` (GET), `passiveScan-wait`, `report`. No spider, AJAX spider, active scan or fuzzer; `-silent` stops add-on installs and updates. In the lab the proxy log showed only the listed requests, and redirects were not followed.
- **URLs:** `url` plus up to 4 `endpoints` of the same scheme, host and port, each already a discovered endpoint or the entry point. Query and path-parameter values are sent as `REDACTED`; URLs that look state-changing are refused (the crawler's heuristic). A URL with `[`, `]` or a `%` not followed by two hex digits in its path or query would spoil the whole batch: it is not requested and is counted (`unsupported`, in the tool result only), or refused when it is the entry URL. A re-check may name only the finding's own URL.
- **Bounds:** 240 s wall clock, 1536 MB memory (768 MB Java heap), 2 MB output.
- **Failure:** a timeout, an unexpected exit status, a URL with no answer or a gateway error, an unfinished scan or report, oversized or unreadable output, any unexpected proxy line, or (https) more tunnels than listed requests fails the execution; it never reads as a clean result. Offered only in `deep` scans.
- **Error pages are dropped:** no finding is recorded from a page with status 400 or above, for any of the three rules, including the private IP address (rule 2) and debug error message (rule 10023) ones. A re-check confirms only below 400 and never rejects ([../security/validation.md](../security/validation.md)).
- **Output:** only URLs, status codes and three fixed condition names are kept ([../data/findings.md](../data/findings.md)); no response text is stored. All other ZAP alerts are dropped. ZAP does not verify TLS certificates.

## Per-entry metadata

Every registry entry carries: `capability` name, `intrusiveness` (passive / low / medium), `requires_validation_mode` (bool — see [../security/validation.md](../security/validation.md)), and `status` (per [../Guardrail.md §7](../Guardrail.md#7-status-vocabulary)). The Tool Registry refuses a request whose intrusiveness exceeds the assessment's scan mode or whose `requires_validation_mode` is true while the assessment has validation disabled — before the Scope Guard is even consulted (see [../architecture/execution-model.md](../architecture/execution-model.md)).
