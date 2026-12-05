"""TLS configuration check: which protocol versions and weak cipher categories a
server accepts, and whether it enforces its own cipher order. testssl.sh, run
only behind the egress filter (`EgressSandbox`, ADR-031). Certificates are not
looked at here; that is `tls_certificate_scan`.

Configuration checks only (`-p -s -P`): no vulnerability probes, no client
simulation. The argv is fixed; its one variable element is the https origin
built from the parsed host and port.

A scan that did not complete must never read as "TLS is fine", so `run()` raises
on: a timeout, a non-zero exit, a proxy request that was not carried, oversized or
unreadable JSON, a fatal entry, a missing or unrecognised check, a server that
offered no protocol at all, no cipher list offered, or an offered TLS protocol
for which the preference section negotiated no cipher.

testssl's output is hostile input. Only fixed condition names from this module
leave `parse()`; none of testssl's text does.

Limits: testssl marks `--proxy` experimental; a server that drops only some
handshakes after the tunnel is open (those for one option, while the rest
succeed) can still make an offered option look absent; only what testssl's own
checks cover is checked; IPv4 only.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable
from typing import Any, Protocol

from offensivex.core.urls import parse_http_url
from offensivex.sandbox.egress import (
    PROXY_URL,
    Destination,
    EgressResult,
    EgressSandbox,
    approve_destinations,
)
from offensivex.tools.adapters.dns_resolution import Resolver
from offensivex.tools.adapters.dns_resolution import _default_resolver as _resolve_hostname
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)

IMAGE = (
    "drwetter/testssl.sh@sha256:e42cb1ba9445ea861e8b6eec96b97f6f293ce4e5908eebc75c28bdd96d66108e"
)
TIMEOUT_SECONDS = 180
OUTPUT_CAP_BYTES = 1_000_000  # a full lab run writes about 40 KB

# testssl check id -> condition reported when the server offers it.
_OFFERED = {
    "SSLv2": "SSL 2 offered",
    "SSLv3": "SSL 3 offered",
    "TLS1": "TLS 1.0 offered",
    "TLS1_1": "TLS 1.1 offered",
    "cipherlist_NULL": "NULL ciphers offered",
    "cipherlist_aNULL": "anonymous ciphers offered",
    "cipherlist_EXPORT": "export ciphers offered",
    "cipherlist_LOW": "low-strength ciphers offered",
    "cipherlist_3DES_IDEA": "3DES or IDEA ciphers offered",
}
NO_SERVER_ORDER = "no server cipher order"
CONDITIONS = (*_OFFERED.values(), NO_SERVER_ORDER)
_PROTOCOLS = ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3")
# CBC suites are too common to report alone; they only make cipher order matter.
_CBC = "cipherlist_OBSOLETED"
# With the six above these cover every cipher a server could accept.
_CIPHER_LISTS = (
    *(check for check in _OFFERED if check.startswith("cipherlist_")),
    _CBC,
    "cipherlist_STRONG_NOFS",
    "cipherlist_STRONG_FS",
)
_HAS_ORDER = {"server", "server (TLS 1.3)"}
_LACKS_ORDER = "NOT a server cipher order configured"


class Sandbox(Protocol):
    def run(self, argv: list[str]) -> EgressResult: ...


def _conditions(raw: bytes) -> list[str]:
    """testssl's flat JSON -> our condition names. Raises on anything else."""
    try:
        entries = json.loads(raw)
        seen: dict[str, list[tuple[str, str]]] = {}
        for entry in entries:
            check, severity, finding = entry["id"], entry["severity"], entry["finding"]
            if severity == "FATAL" or check == "scanProblem":
                raise RuntimeError("testssl reported a fatal problem; the scan is unusable.")
            seen.setdefault(check, []).append((severity, finding))
        last = entries[-1]
        if last["id"] != "scanTime" or not str(last["finding"]).isdigit():
            raise RuntimeError("testssl did not finish the scan.")
    except (ValueError, KeyError, TypeError, IndexError, RecursionError) as exc:
        raise RuntimeError("testssl produced no readable JSON.") from exc

    def value(check: str) -> str:
        answers = seen.get(check, [])
        if len(answers) != 1 or answers[0][0] == "WARN" or not isinstance(answers[0][1], str):
            raise RuntimeError(f"testssl gave no single result for {check}.")
        return answers[0][1]

    def offered(check: str) -> bool:
        answer = value(check)
        if answer.startswith("not offered"):
            return False
        if answer.startswith("offered"):
            return True
        raise RuntimeError(f"testssl gave an unrecognised result for {check}.")

    protocols = {check: offered(check) for check in _PROTOCOLS}
    if not any(protocols.values()):
        raise RuntimeError("The server offered no TLS protocol; nothing was checked.")
    # A handshake dropped inside an open tunnel reads as "not offered", so absence
    # counts only when the sections that follow really completed handshakes.
    if not any([offered(check) for check in _CIPHER_LISTS]):
        raise RuntimeError("testssl completed no cipher list handshake; the scan is unusable.")
    for check, is_offered in protocols.items():
        # One `cipher-tls1_2_x...` entry per cipher negotiated in `-P`.
        negotiated = f"cipher-{check.lower()}_x"
        if (
            check.startswith("TLS")
            and is_offered
            and not any(i.startswith(negotiated) for i in seen)
        ):
            raise RuntimeError(f"testssl negotiated no cipher for {check}; the scan is unusable.")
    found = [condition for check, condition in _OFFERED.items() if offered(check)]
    weaker_choice = offered(_CBC) or any(c.endswith("ciphers offered") for c in found)
    order = value("cipher_order")
    if order == _LACKS_ORDER:
        if weaker_choice:
            found.append(NO_SERVER_ORDER)
    elif order not in _HAS_ORDER:
        raise RuntimeError("testssl gave an unrecognised result for cipher_order.")
    return found


def _check_proxy_log(result: EgressResult, destination: Destination) -> None:
    """Every connection testssl tried must have been carried: a refused or failed
    one would read as "not offered"."""
    carried = f"OXLOG CONNECT {destination.host} {destination.port} TCP_TUNNEL/200"
    failed = [line for line in result.proxy_log if line != carried]
    if failed or not result.proxy_log:
        raise RuntimeError(
            f"{len(failed)} of {len(result.proxy_log)} connections through the egress proxy "
            "were denied or failed; the scan is unusable."
        )


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


class TlsConfigurationScanAdapter:
    """`request = {"url": "https://example.com/"}`. Only the origin is kept."""

    def __init__(
        self,
        resolver: Resolver = _resolve_hostname,
        *,
        sandbox: Callable[[list[Destination]], Sandbox] | None = None,
        egress_network: str = "bridge",
    ) -> None:
        # `sandbox` and `egress_network` are test seams. The default is the only
        # production path: the egress filter.
        self._resolver = resolver
        self._sandbox = sandbox or (
            lambda destinations: EgressSandbox(
                IMAGE,
                destinations,
                timeout_seconds=TIMEOUT_SECONDS,
                output_cap_bytes=OUTPUT_CAP_BYTES,
                egress_network=egress_network,
            )
        )
        self.meta = AdapterMeta(
            name="testssl_configuration_scan",
            capability="tls_configuration_scan",
            # MEDIUM (deep assessments only): over a hundred handshakes.
            intrusiveness=Intrusiveness.MEDIUM,
            requires_validation_mode=False,
            status=IntegrationStatus.IMPLEMENTED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        parsed = parse_http_url(request["url"], allow_query=True)
        if parsed.scheme != "https":
            raise ValueError("tls_configuration_scan takes an https URL only.")
        return ExecutionPlan(
            capability=self.meta.capability,
            destinations=[parsed.host],
            request={"url": f"https://{parsed.host_header}/"},
            ports=[parsed.port],
        )

    def run(self, plan: ExecutionPlan) -> bytes:
        [destination] = approve_destinations(plan, self._resolver)
        parsed = parse_http_url(plan.request["url"], allow_query=False)
        argv = [
            "--quiet",
            "--color", "0",
            "--warnings", "batch",
            "--connect-timeout", "5",
            "--openssl-timeout", "5",
            "--disable-rating",
            "--proxy", PROXY_URL.removeprefix("http://"),
            # The tool container cannot resolve the target: the proxy does.
            # (`--nodns none` would also stop it resolving the proxy itself.)
            *([] if _is_ip(destination.host) else ["--ip", "proxy"]),
            "-p", "-s", "-P",
            # Screen output goes to stdout and is ignored.
            "--jsonfile", "/dev/stderr",
            f"https://{parsed.host_header}/",
        ]  # fmt: skip
        result = self._sandbox([destination]).run(argv)
        if result.overflowed:
            raise RuntimeError("testssl output exceeded the size cap.")
        if result.timed_out or result.exit_status != 0:
            reason = "timed out" if result.timed_out else f"exit status {result.exit_status}"
            raise RuntimeError(f"TLS configuration scan failed ({reason}).")
        _check_proxy_log(result, destination)
        if len(result.stderr) >= OUTPUT_CAP_BYTES:
            raise RuntimeError("testssl output exceeded the size cap.")
        _conditions(result.stderr)  # fail here, where the registry records the failure
        return result.stderr

    def retained(self, raw_artifact: bytes) -> bytes:
        return raw_artifact  # testssl's JSON: protocols, ciphers and certificate facts

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return ParsedResult(
            capability=self.meta.capability,
            data={"tls_config_conditions": _conditions(raw_artifact)},
        )
