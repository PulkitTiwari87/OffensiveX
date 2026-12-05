"""TLS certificate scan: does the certificate served at host:port verify, and
does it expire soon?

One verifying handshake, no HTTP request. The destination is handled exactly as
`HttpProbeAdapter` handles it (docs/security/network-safety.md): resolve once,
validate every address, connect to an approved IP literal, verify the peer, and
use the original hostname for SNI and certificate verification.

Verification is never disabled. A certificate that fails it is the result of the
scan, classified from OpenSSL's verify code. OpenSSL reports only the first
error, so one scan names at most one failure, and a failed handshake gives no
certificate to quote. Any other TLS or network error is a tool error. "Untrusted"
means untrusted by this machine's trust store (on Windows, a root the system has
not yet downloaded is absent from it).

NOT checked: weak protocol versions or cipher suites. The standard library cannot
test what a server accepts without further handshakes using settings the local
OpenSSL may itself refuse, so no claim about them is made.
"""

from __future__ import annotations

import json
import socket
import ssl
import time
from typing import Any

from offensivex.core.urls import parse_http_url
from offensivex.tools.adapters.dns_resolution import Resolver
from offensivex.tools.adapters.dns_resolution import _default_resolver as _resolve_hostname
from offensivex.tools.adapters.http_probe import DEFAULT_TOTAL_TIMEOUT, Connector, time_left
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

EXPIRING = "expires within 30 days"
_EXPIRING_SECONDS = 30 * 24 * 3600
# OpenSSL X509_V_ERR_* codes. A code that is not listed is a tool error.
_CONDITION_BY_VERIFY_CODE = {
    10: "expired",
    9: "not yet valid",
    62: "hostname mismatch",
    64: "hostname mismatch",  # IP address mismatch
    2: "untrusted chain",  # unable to get issuer certificate
    18: "untrusted chain",  # self-signed
    19: "untrusted chain",  # self-signed certificate in chain
    20: "untrusted chain",  # unable to get local issuer certificate
    21: "untrusted chain",  # unable to verify the first certificate
}
_MAX_SUBJECT_CHARS = 200
_TIMEOUT = 10


class TlsCertificateScanAdapter:
    """`request = {"url": "https://example.com/"}`. Only the origin is kept: a
    certificate belongs to a host and port, not to a path."""

    def __init__(
        self,
        resolver: Resolver = _resolve_hostname,
        *,
        connector: Connector = socket.create_connection,
        ssl_context: ssl.SSLContext | None = None,
        timeout: float = _TIMEOUT,
        total_timeout: float = DEFAULT_TOTAL_TIMEOUT,
    ) -> None:
        # Injectable for tests, as in `HttpProbeAdapter`; a context that does not
        # verify is refused.
        if ssl_context is not None and not (
            ssl_context.verify_mode is ssl.CERT_REQUIRED and ssl_context.check_hostname
        ):
            raise ValueError("The TLS context must verify the certificate chain and hostname.")
        self._resolver = resolver
        self._connector = connector
        self._ssl_context = ssl_context
        self._timeout = timeout
        self._total_timeout = total_timeout
        self.meta = AdapterMeta(
            name="tls_certificate_scan",
            capability="tls_certificate_scan",
            intrusiveness=Intrusiveness.LOW,  # one handshake
            requires_validation_mode=False,
            status=IntegrationStatus.IMPLEMENTED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        parsed = parse_http_url(request["url"], allow_query=True)
        if parsed.scheme != "https":
            raise ValueError("tls_certificate_scan takes an https URL only.")
        return ExecutionPlan(
            capability=self.meta.capability,
            destinations=[parsed.host],
            request={**request, "url": f"https://{parsed.host_header}/"},
            ports=[parsed.port],
        )

    def run(self, plan: ExecutionPlan) -> bytes:
        if plan.network is None:
            raise NetworkPolicyError(
                "No network policy context was supplied; refusing to connect (fail-closed)."
            )
        parsed = parse_http_url(plan.request["url"], allow_query=True)
        hostname, port = parsed.host, parsed.port
        resolved = [hostname] if parsed.is_ip else self._resolver(hostname)
        approved = check_resolved_addresses(hostname, port, resolved, plan.network)
        deadline = time.monotonic() + self._total_timeout
        sock, pinned_ip = self._connect(hostname, port, approved, deadline)

        result: dict[str, Any] = {
            "pinned_ip": pinned_ip,
            "tls_conditions": [],
            "verified": False,
            "verify_message": None,
            "subject": None,
            "not_before": None,
            "not_after": None,
        }
        context = self._ssl_context or ssl.create_default_context()
        try:
            # The socket timeout bounds the handshake as a whole.
            sock.settimeout(min(self._timeout, time_left(deadline)))
            try:
                tls = context.wrap_socket(sock, server_hostname=hostname)
            except ssl.SSLCertVerificationError as exc:
                condition = _CONDITION_BY_VERIFY_CODE.get(exc.verify_code)
                if condition is None:
                    raise
                result["tls_conditions"] = [condition]
                result["verify_message"] = exc.verify_message
            else:
                with tls:
                    certificate: Any = tls.getpeercert()
                result.update(_describe(certificate))
        finally:
            sock.close()
        return json.dumps(result).encode("utf-8")

    def _connect(
        self, hostname: str, port: int, approved: list[str], deadline: float
    ) -> tuple[socket.socket, str]:
        """The first approved address that accepts, with its peer verified."""
        last_error: OSError | None = None
        for candidate in approved:
            timeout = min(self._timeout, time_left(deadline))
            try:
                sock = self._connector((candidate, port), timeout)
            except OSError as exc:
                last_error = exc
                continue
            try:
                verify_peer(sock, candidate)
            except NetworkPolicyError:
                sock.close()
                raise
            return sock, candidate
        raise RuntimeError(
            f"Could not connect to any approved address for {hostname!r}: {approved}"
        ) from last_error

    def retained(self, raw_artifact: bytes) -> bytes:
        return raw_artifact  # our own JSON: address, conditions, subject and dates

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return ParsedResult(capability=self.meta.capability, data=json.loads(raw_artifact))


def _describe(certificate: dict[str, Any]) -> dict[str, Any]:
    """Of a verified certificate, only the subject and the validity dates."""
    subject = ", ".join(f"{key}={value}" for rdn in certificate["subject"] for key, value in rdn)
    not_after = certificate["notAfter"]
    expiring = ssl.cert_time_to_seconds(not_after) - time.time() <= _EXPIRING_SECONDS
    return {
        "tls_conditions": [EXPIRING] if expiring else [],
        "verified": True,
        "subject": subject[:_MAX_SUBJECT_CHARS],
        "not_before": certificate["notBefore"],
        "not_after": not_after,
    }
