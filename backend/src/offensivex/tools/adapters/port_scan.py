"""TCP port discovery with Nmap, run inside the container sandbox (ADR-027).

The first adapter that runs a real external tool. Safety, in order:

- `plan()` declares every requested port, so the Scope Guard checks host and
  port for each one. The host goes through the strict parser; the port list is
  re-serialized from parsed integers.
- `run()` resolves once, applies the resolved-address policy for every port,
  and hands Nmap one approved IPv4 literal, never a name.
- Connect scan only (`-sT`): no scripts, version or OS detection, no root, no
  capabilities. No reverse DNS.
- Loopback is refused: inside the container it is the container itself.
- IPv6 is refused: the container network has none.
- A failed, timed-out or unreadable scan raises. It never reads as "no open
  ports".

Not enforced here: an egress filter on the container network. What limits the
scan to the approved address is the argv built below (docs/security/
network-safety.md).
"""

from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from typing import Any, Protocol

from offensivex.core.ports import normalize_port_spec, parse_port_spec
from offensivex.core.urls import parse_host
from offensivex.sandbox.container import ContainerSandbox, SandboxResult
from offensivex.tools.adapters.dns_resolution import Resolver
from offensivex.tools.adapters.dns_resolution import _default_resolver as _resolve_hostname
from offensivex.tools.network_guard import NetworkPolicyError, check_resolved_addresses
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)

IMAGE = "offensivex-nmap:latest"
MAX_PORTS = 1024
_SCAN_TIMEOUT_SECONDS = 120


class Sandbox(Protocol):
    def run(self, argv: list[str]) -> SandboxResult: ...


def _parse_xml(raw: bytes) -> tuple[str, list[dict[str, Any]]]:
    """Nmap's XML -> (scanned address, open ports). Raises on anything else."""
    if b"<!ENTITY" in raw:
        raise RuntimeError("Refusing scan output that declares XML entities.")
    try:
        root = ET.fromstring(raw)  # noqa: S314 - Nmap's own output, entities refused above
    except ET.ParseError as exc:
        raise RuntimeError("Nmap produced no readable XML.") from exc
    host = root.find("host")
    address = None if host is None else host.find("address")
    if host is None or address is None or host.get("timedout") == "true":
        raise RuntimeError("Nmap did not complete a scan of the host.")
    open_ports: list[dict[str, Any]] = []
    for port in host.iterfind("ports/port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        open_ports.append(
            {
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol", "tcp"),
                # Nmap's port-number table, not a probe of what is really there.
                "service_guess": None if service is None else service.get("name"),
            }
        )
    return address.get("addr", ""), open_ports


class PortScanAdapter:
    def __init__(
        self, sandbox: Sandbox | None = None, resolver: Resolver = _resolve_hostname
    ) -> None:
        self._sandbox = sandbox or ContainerSandbox(
            IMAGE, network="bridge", timeout_seconds=_SCAN_TIMEOUT_SECONDS
        )
        self._resolver = resolver
        self.meta = AdapterMeta(
            name="nmap_connect_scan",
            capability="port_scan",
            # MEDIUM: only a `deep` assessment may use it (registry ceiling).
            intrusiveness=Intrusiveness.MEDIUM,
            requires_validation_mode=False,
            status=IntegrationStatus.IMPLEMENTED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        host = parse_host(request["host"])
        spec = normalize_port_spec(request["ports"])
        ranges = parse_port_spec(spec)
        if sum(high - low + 1 for low, high in ranges) > MAX_PORTS:
            raise ValueError(f"At most {MAX_PORTS} ports may be scanned in one call.")
        ports = [port for low, high in ranges for port in range(low, high + 1)]
        return ExecutionPlan(
            capability=self.meta.capability,
            destinations=[host] * len(ports),
            request={"host": host, "ports": spec},
            ports=list(ports),
        )

    def _approved_address(self, plan: ExecutionPlan) -> str:
        if plan.network is None:
            raise NetworkPolicyError(
                "No network policy context was supplied; refusing to scan (fail-closed)."
            )
        host = plan.request["host"]
        try:
            resolved = [str(ipaddress.ip_address(host))]
        except ValueError:
            resolved = self._resolver(host)
        # Every port must be allowed against every answer; any refusal raises.
        approved: list[str] = []
        for port in plan.ports or []:
            assert port is not None  # plan() always fills real port numbers
            approved = check_resolved_addresses(host, port, resolved, plan.network)
        for address in approved:
            parsed = ipaddress.ip_address(address)
            if parsed.is_loopback or parsed.is_unspecified:
                # A limit of this tool, not a scope refusal: RuntimeError, so the
                # agent is told and carries on. Scope refusals end the run.
                raise RuntimeError(
                    f"{host!r} is a loopback address; a sandboxed scan cannot reach it."
                )
        ipv4 = [a for a in approved if ipaddress.ip_address(a).version == 4]
        if not ipv4:
            raise RuntimeError(f"{host!r} has no approved IPv4 address to scan.")
        return ipv4[0]

    def run(self, plan: ExecutionPlan) -> bytes:
        address = self._approved_address(plan)
        argv = [
            "nmap",
            "-Pn",
            "-sT",
            "-n",
            "-T3",
            "--max-retries",
            "1",
            "--host-timeout",
            f"{_SCAN_TIMEOUT_SECONDS - 30}s",
            "-p",
            plan.request["ports"],
            "-oX",
            "-",
            address,
        ]
        result = self._sandbox.run(argv)
        if result.overflowed:
            raise RuntimeError("Port scan output exceeded the size cap.")
        if result.timed_out or result.exit_status != 0:
            reason = "timed out" if result.timed_out else f"exit status {result.exit_status}"
            raise RuntimeError(
                f"Port scan failed ({reason}): {result.stderr[-200:].decode(errors='replace')}"
            )
        _parse_xml(result.stdout)  # fail here, where the registry records the failure
        return result.stdout

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        address, open_ports = _parse_xml(raw_artifact)
        return ParsedResult(
            capability=self.meta.capability,
            data={"address": address, "open_ports": open_ports},
        )
