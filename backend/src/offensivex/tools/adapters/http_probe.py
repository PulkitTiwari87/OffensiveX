"""HTTP probe — the second Phase 6 adapter (docs/roadmap/implementation-
blueprint.md section 9's MVP recon surface: "DNS + HTTP probing").

docs/tools/tool-registry.md names "httpx (engine-provided client)" as the
candidate implementation. This adapter uses the standard library instead
(`socket` + `ssl`), for the same "Standard Library First" reason as the
DNS resolution adapter — and because owning the connection is what makes
Guardrail.md section 2.8's IP-pinning guarantee enforceable rather than hoped for
(an HTTP client that is handed a hostname resolves it itself, again, at connect time):

> "Destinations are resolved once, validated, and the tool is given the
> validated IP (pinned) to prevent DNS-rebinding / time-of-check-to-time-
> of-use escapes."

`run()` therefore does exactly this, in order (docs/security/network-safety.md):

1. resolves the hostname **once** (an IP-literal host is not resolved at all);
2. validates **every** returned address with `network_guard.check_resolved_addresses`
   (metadata / private / loopback / link-local / exclude-rule checks; one bad answer
   rejects the whole set);
3. connects to an approved **IP literal** — never the name — so no second lookup
   exists to be rebound, and checks `getpeername()` against that address;
4. for HTTPS, wraps that socket with `server_hostname=<original hostname>` and a
   verifying context, so the certificate is validated for the name the operator
   authorized while the bytes go to the validated IP; the `Host:` header carries the
   original name and port.

The hostname *and port* were already checked by the Scope Guard (`plan()` declares
both); a `run()` that is not handed a `NetworkContext` refuses to connect.

**Only a complete, final response is a result.** 1xx blocks are skipped; with no valid
status line or no terminated header block the call is a tool error. The body is not
returned, and secrets in headers are masked here, at the source. One overall deadline
bounds connect, TLS, send and every read (DNS resolution is not covered by it).

**Redirects are reported, never followed** (3xx responses are returned as data; the
`Location` header is just a header). So a redirect cannot move the probe to a host or
port that was not authorized: the only way to contact the target of a redirect is
for the agent to request it as a new `http_probe`, which goes back through the
Scope Guard and this adapter's address checks like any other request. Following
redirects with per-hop re-validation is a deliberate non-goal until a capability
needs it (Guardrail.md section 2.3).
"""

from __future__ import annotations

import re
import socket
import ssl
import time
from collections.abc import Callable
from typing import Any

from offensivex.core.urls import REDACTED, parse_http_url
from offensivex.tools.adapters.dns_resolution import Resolver
from offensivex.tools.adapters.dns_resolution import _default_resolver as _resolve_hostname
from offensivex.tools.network_guard import (
    NetworkPolicyError,
    check_resolved_addresses,
    verify_peer,
)
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)

Connector = Callable[[tuple[str, int], float], socket.socket]

_DEFAULT_CONNECT_TIMEOUT = 10
DEFAULT_TOTAL_TIMEOUT = 30
_DEFAULT_READ_CAP_BYTES = 65536
# The only `Origin` a probe can send (the CORS check). A constant: no request,
# from a model or a caller, can set, add or change a header. `.invalid` never resolves.
CORS_PROBE_ORIGIN = "https://offensivex-cors-check.invalid"

_COOKIE_HEADERS = ("set-cookie", "set-cookie2")
_REDACTED = "<redacted>"
_COOKIE_FLAGS = ("secure", "httponly", "partitioned")
_COOKIE_ATTRIBUTES = ("path", "domain", "expires", "max-age", "samesite", "priority")
# One `;`-delimited segment. A `;` inside quotes does not delimit, and an
# unterminated quote swallows the rest of the header (redact more, never less).
_COOKIE_SEGMENT = re.compile(r'(?:[^;"]|"(?:\\.|[^"\\])*(?:"|\\?$))+')

# `access-control-*` is exempt: the CORS scan reads it, and it carries no secret.
_SECRET_HEADER = re.compile(r"auth|token|key|secret|passw|credential|session|signature|jwt|cookie")
_URL_HEADERS = ("location", "content-location", "refresh", "link", "uri", "referer")
_HEADER_USERINFO = re.compile(r"//[^/\s]*@")
_URL_TAIL = re.compile(r"([?#])[^>]*")  # up to the end of a `Link` target
# No scheme in the pattern: matching one would be quadratic on a long hostile value.
_AFTER_SCHEME = re.compile(r"""://[^\s"'<>]*""")

_STATUS_LINE = re.compile(r"HTTP/1\.[0-9] ([1-5][0-9]{2})(?: .*)?")
_END_OF_HEADERS = re.compile(rb"\r?\n\r?\n")
_LINE_BREAK = re.compile(r"\r\n|\r|\n")


class IncompleteResponseError(RuntimeError):
    """No complete, final HTTP response: nothing was observed. The message is
    fixed text, because it reaches the model and must carry no response bytes."""


def _final_head(response: bytes) -> tuple[int, list[str]]:
    """Status code and header lines of the final response, past any 1xx block."""
    while True:
        end = _END_OF_HEADERS.search(response)
        if end is None:
            raise IncompleteResponseError("The response has no terminated header block.")
        # Bare CR/LF end a line too, so no cookie can hide inside another header's value.
        lines = _LINE_BREAK.split(response[: end.start()].decode("latin-1"))
        status_line = _STATUS_LINE.fullmatch(lines[0])
        # 101: never asked for, and what follows is not HTTP.
        if status_line is None or status_line[1] == "101":
            raise IncompleteResponseError("The response has no valid HTTP status line.")
        status = int(status_line[1])
        if status >= 200:
            return status, lines[1:]
        response = response[end.end() :]


def _redact_urls(value: str) -> str:
    value = _HEADER_USERINFO.sub(f"//{REDACTED}@", value)
    return _URL_TAIL.sub(rf"\g<1>{REDACTED}", value)


def _mask_header(name: str, value: str) -> str:
    """A header value as it may be stored or sent to the model."""
    if name in _COOKIE_HEADERS:
        return _mask_set_cookie(value)
    if name in _URL_HEADERS:
        return _redact_urls(value)
    if not name.startswith("access-control-") and _SECRET_HEADER.search(name):
        return _REDACTED
    return _AFTER_SCHEME.sub(lambda url: _redact_urls(url[0]), value)


def time_left(deadline: float) -> float:
    """Seconds until `deadline` (a `time.monotonic()` value), or `TimeoutError`."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("The overall deadline for this probe passed.")
    return left


def _mask_set_cookie(header: str) -> str:
    """Mask the cookie value, keeping its name and the standard attributes.
    Anything not recognized as one of those is masked as well."""
    segments = [s.strip() for s in _COOKIE_SEGMENT.findall(header)] or [""]
    name, equals, _ = segments[0].partition("=")
    # Without `=` (or with a quote before it) the whole segment may be the secret.
    masked = [f"{name}={_REDACTED}" if equals and '"' not in name else _REDACTED]
    for segment in segments[1:]:
        key, equals, value = segment.partition("=")
        attribute = key.strip().lower()
        if attribute in _COOKIE_FLAGS:
            masked.append(key.strip())
        elif attribute in _COOKIE_ATTRIBUTES:
            # `=`, `"` or `,` here can be a second cookie folded into this header.
            suspect = '="' if attribute == "expires" else '=",'
            masked.append(f"{key}={_REDACTED}" if any(c in value for c in suspect) else segment)
        elif segment:
            masked.append(_REDACTED)
    return "; ".join(masked)


class HttpProbeAdapter:
    """`request = {"url": "https://example.com/path"}`. Only `http`/
    `https` schemes are accepted; `plan()` raises `ValueError` otherwise
    (caught and surfaced as a normal application error by the Tool
    Registry's caller, same as any other bad-request condition)."""

    def __init__(
        self,
        resolver: Resolver = _resolve_hostname,
        *,
        connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
        total_timeout: float = DEFAULT_TOTAL_TIMEOUT,
        read_cap_bytes: int = _DEFAULT_READ_CAP_BYTES,
        connector: Connector = socket.create_connection,
        ssl_context: ssl.SSLContext | None = None,
        send_cors_origin: bool = False,
    ) -> None:
        # `resolver`, `connector` and `ssl_context` are injectable so tests can use a
        # deterministic DNS answer, observe exactly what is connected to, and trust a
        # test CA. Production uses the defaults: the system resolver, a plain TCP
        # connect (always given an IP literal), and a verifying default TLS context.
        self._resolver = resolver
        self._connector = connector
        self._ssl_context = ssl_context
        # A switch, not a value: set in code only (see `cors_scan`).
        self.send_cors_origin = send_cors_origin
        self._connect_timeout = connect_timeout
        self._total_timeout = total_timeout
        self._read_cap_bytes = read_cap_bytes
        self.meta = AdapterMeta(
            name="http_probe",
            capability="http_probe",
            # One step more intrusive than passive DNS resolution — it
            # sends one real request to the target — but still read-only
            # and non-exploitative, consistent with
            # docs/agents/recon-agent.md's "strictly read-only" recon
            # toolset.
            intrusiveness=Intrusiveness.LOW,
            requires_validation_mode=False,
            status=IntegrationStatus.IMPLEMENTED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        # The one strict parser (offensivex.core.urls): the host and port that go into
        # the plan for the Scope Guard are, by construction, the host and port `run()`
        # connects to — both come from the same normalized URL, and ambiguous forms
        # (userinfo, backslashes, 2130706433, ...) are refused here rather than
        # interpreted. InvalidUrlError is a ValueError.
        parsed = parse_http_url(request["url"], allow_query=True)
        return ExecutionPlan(
            capability=self.meta.capability,
            destinations=[parsed.host],
            request={**request, "url": parsed.url},
            ports=[parsed.port],
        )

    def run(self, plan: ExecutionPlan) -> bytes:
        if plan.network is None:
            raise NetworkPolicyError(
                "No network policy context was supplied; refusing to connect (fail-closed)."
            )
        parsed = parse_http_url(plan.request["url"], allow_query=True)
        hostname = parsed.host
        port = parsed.port
        path = parsed.path if not parsed.query else f"{parsed.path}?{parsed.query}"

        # Resolve ONCE, validate every answer, then connect only to approved IP
        # literals. Nothing below ever resolves `hostname` again.
        resolved = [hostname] if parsed.is_ip else self._resolver(hostname)
        approved = check_resolved_addresses(hostname, port, resolved, plan.network)

        # Try each approved address in order (e.g. a dual-stack host whose IPv6
        # address is not actually reachable) — still pinned: once one connects,
        # every byte of this request goes to that exact address.
        raw_sock: socket.socket | None = None
        pinned_ip: str | None = None
        last_error: OSError | None = None
        deadline = time.monotonic() + self._total_timeout

        def op_timeout() -> float:
            """For one blocking call: the idle timeout, never past the deadline."""
            return min(self._connect_timeout, time_left(deadline))

        for candidate in approved:
            timeout = op_timeout()
            try:
                candidate_sock = self._connector((candidate, port), timeout)
            except OSError as exc:
                last_error = exc
                continue
            try:
                verify_peer(candidate_sock, candidate)
            except NetworkPolicyError:
                candidate_sock.close()
                raise
            raw_sock, pinned_ip = candidate_sock, candidate
            break
        if raw_sock is None or pinned_ip is None:
            raise RuntimeError(
                f"Could not connect to any approved address for {hostname!r}: {approved}"
            ) from last_error

        sock: socket.socket = raw_sock
        try:
            if parsed.scheme == "https":
                context = self._ssl_context or ssl.create_default_context()
                raw_sock.settimeout(op_timeout())
                sock = context.wrap_socket(raw_sock, server_hostname=hostname)

            origin = f"Origin: {CORS_PROBE_ORIGIN}\r\n" if self.send_cors_origin else ""
            request_bytes = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {parsed.host_header}\r\n"
                "Connection: close\r\n"
                "User-Agent: OffensiveX-ReconAgent/0.1\r\n"
                f"{origin}"
                "\r\n"
            ).encode("ascii")
            sock.settimeout(op_timeout())
            sock.sendall(request_bytes)

            chunks: list[bytes] = []
            total = 0
            while total < self._read_cap_bytes:
                sock.settimeout(op_timeout())
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw_response = b"".join(chunks)
        finally:
            sock.close()
            raw_sock.close()

        _final_head(raw_response)  # raised here, the Tool Registry records a failed run

        # Prepend the pinned IP (not otherwise recoverable from the raw
        # HTTP response) so parse() can report exactly what was connected
        # to, without re-resolving.
        return pinned_ip.encode("ascii") + b"\n" + raw_response

    def retained(self, raw_artifact: bytes) -> bytes:
        """What may be kept on disk: the pinned address, the status and every
        header line, masked as in `parse`. The body is never kept."""
        pinned_ip_line, _, rest = raw_artifact.partition(b"\n")
        status_code, lines = _final_head(rest)
        kept = [pinned_ip_line.decode("ascii"), f"status {status_code}"]
        for line in lines:
            if line[:1] in (" ", "\t") or ":" not in line:
                continue  # a folded continuation may be part of a secret
            key, _, value = line.partition(":")
            kept.append(f"{key.strip()}: {_mask_header(key.strip().lower(), value.strip())}")
        return "\n".join([*kept, "", "(body not retained)", ""]).encode("utf-8")

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        pinned_ip_line, _, rest = raw_artifact.partition(b"\n")
        pinned_ip = pinned_ip_line.decode("ascii")
        status_code, lines = _final_head(rest)

        headers: dict[str, str] = {}
        # Every value of a repeated header. This data reaches LLM prompts and storage,
        # so secrets are masked here, at the source (docs/Guardrail.md section 3).
        header_values: dict[str, list[str]] = {}
        for line in lines:
            # A folded continuation may be part of a secret, and is not a header: drop it.
            if line[:1] in (" ", "\t") or ":" not in line:
                continue
            key, _, value = line.partition(":")
            name = key.strip().lower()
            value = _mask_header(name, value.strip())
            headers[name] = value
            header_values.setdefault(name, []).append(value)

        return ParsedResult(
            capability=self.meta.capability,
            data={
                "pinned_ip": pinned_ip,
                "status_code": status_code,
                "headers": headers,
                "header_values": header_values,
            },
        )
