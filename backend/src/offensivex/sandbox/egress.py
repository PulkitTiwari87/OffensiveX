"""Network-level egress filter for sandboxed web scanners (ADR-031).

Per run: one `--internal` Docker network in *isolated* gateway mode (no route
out, no address on the host side), one Squid proxy attached to it and to an
egress network, and the tool container attached to the internal network only.
The proxy allows the declared (host, address, port) triples and nothing else.
Names are pinned with `--add-host`, so the proxy never asks DNS.

Everything fails closed: no weaker network is ever substituted, the tool does
not start unless the proxy is ready, and a proxy that died during the run, a
proxy log that was cut, or a tool that exited without reaching any approved
destination is an error, never an empty result.

Only plain HTTP and CONNECT can leave (no FTP gateway, no cache manager), so UDP
and raw sockets cannot. Plain HTTP is limited to GET and HEAD. The content of an
approved CONNECT tunnel (TLS SNI, `Host`, method) is not inspected, so over
CONNECT/https the method is not enforced. Design and limits:
docs/security/network-safety.md.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from offensivex.core.urls import InvalidUrlError, parse_host
from offensivex.sandbox.container import (
    ContainerSandbox,
    SandboxError,
    SandboxResult,
    SandboxUnavailableError,
)
from offensivex.tools.adapters.dns_resolution import Resolver
from offensivex.tools.network_guard import (
    NetworkPolicyError,
    check_resolved_addresses,
    is_metadata_address,
)
from offensivex.tools.registry import ExecutionPlan

PROXY_IMAGE = "ubuntu/squid@sha256:8fafd41d6ddceb295d26eea9938321d825ac5351c7e46cf6a8aa5d093b8ed1ce"
PROXY_URL = "http://egress-proxy:3128"
MAX_DESTINATIONS = 64

_PROXY_ALIAS = "egress-proxy"
_ISOLATED = "com.docker.network.bridge.gateway_mode_ipv4=isolated"
_NAME = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*")
_NETWORK_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")
# Positional on the docker command line: it must never read as a flag.
_IMAGE_REF = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_./:@-]*")
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_DOCKER_TIMEOUT_SECONDS = 60
_REMOVE_DEADLINE_SECONDS = 15.0
# The proxy stops by itself this long after readiness + tool timeout, so it does
# not outlive a killed orchestrator.
_PROXY_LIFETIME_MARGIN_SECONDS = 90  # covers a slow, bounded `docker kill`
_PROXY_LOG_MAX_SIZE = "10m"
# The readiness probe: a connection with no request, from the proxy's own
# loopback. It is the first line written, so a log without it lost its start.
_READY_LINE = "OXLOG - - - NONE_NONE/000 - 127.0.0.1"
# docker's own exit codes: the tool never ran, which cannot read as a result.
_NEVER_RAN = frozenset({125, 126, 127})

_log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Destination:
    """One thing a sandboxed tool may contact: the name (or IP literal) it will
    ask for, the approved IPv4 address behind it, and the TCP port."""

    host: str
    address: str
    port: int


@dataclass(frozen=True)
class EgressResult(SandboxResult):
    proxy_log: tuple[str, ...] = ()  # `OXLOG method host port status` lines


def _check(destination: Destination) -> None:
    """Refuse anything that is unsafe in the proxy config or on the command line."""
    host, address, port = destination.host, destination.address, destination.port

    def refuse(why: str) -> NetworkPolicyError:
        return NetworkPolicyError(f"Egress destination {destination!r} refused: {why}.")

    if not isinstance(host, str) or not isinstance(address, str):
        raise refuse("host and address must be strings")
    if type(port) is not int or not 1 <= port <= 65535:
        raise refuse("port must be an integer from 1 to 65535")
    try:
        parsed = ipaddress.IPv4Address(address)
    except ValueError:
        raise refuse("address must be an IPv4 literal") from None
    if (
        parsed.is_loopback
        or parsed.is_unspecified
        or parsed.is_multicast
        or parsed.is_link_local
        or parsed.is_reserved
        or parsed in _THIS_NETWORK
        or is_metadata_address(parsed)
    ):
        raise refuse("loopback, link-local, multicast, reserved and metadata are never allowed")
    try:
        normalized = parse_host(host)
    except InvalidUrlError as exc:
        raise refuse(str(exc)) from None
    if normalized != host or not _NAME.fullmatch(host):
        raise refuse("host must be a normalized DNS name or IPv4 literal")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # Names a container's own hosts file or this sandbox already define.
        if host.split(".")[-1] == "localhost" or host == _PROXY_ALIAS or host.startswith("ip6-"):
            raise refuse("reserved host name") from None
    else:
        if host != address:
            raise refuse("an IP-literal host must equal the address")


def _validated(destinations: Sequence[Destination]) -> tuple[Destination, ...]:
    unique = tuple(dict.fromkeys(destinations))
    if not unique or len(unique) > MAX_DESTINATIONS:
        raise NetworkPolicyError(f"Between 1 and {MAX_DESTINATIONS} destinations are required.")
    pinned: dict[str, str] = {}
    for destination in unique:
        _check(destination)
        if pinned.setdefault(destination.host, destination.address) != destination.address:
            raise NetworkPolicyError(f"{destination.host!r} cannot be pinned to two addresses.")
    return unique


def approve_destinations(plan: ExecutionPlan, resolver: Resolver) -> list[Destination]:
    """The way an adapter builds destinations: resolve each host once, apply the
    resolved-address policy for each of its ports, keep one approved IPv4."""
    if plan.network is None:
        raise NetworkPolicyError("No network policy context was supplied (fail-closed).")
    if plan.ports is None:
        raise NetworkPolicyError("The plan declares no ports (fail-closed).")
    answers: dict[str, list[str]] = {}
    approved: dict[Destination, None] = {}
    for host, port in zip(plan.destinations, plan.ports, strict=True):
        if port is None:
            raise NetworkPolicyError(f"The plan declares no port for {host!r} (fail-closed).")
        if host not in answers:
            try:
                answers[host] = [str(ipaddress.ip_address(host))]
            except ValueError:
                answers[host] = resolver(host)
        addresses = [
            ipaddress.ip_address(a)
            for a in check_resolved_addresses(host, port, answers[host], plan.network)
        ]
        if any(a.is_loopback or a.is_unspecified for a in addresses):
            # A limit of the sandbox, not a scope refusal (same as port_scan).
            raise RuntimeError(f"{host!r} is a loopback address; a sandbox cannot reach it.")
        ipv4 = [str(a) for a in addresses if a.version == 4]
        if not ipv4:
            raise RuntimeError(f"{host!r} has no approved IPv4 address.")
        destination = Destination(host, ipv4[0], port)
        _check(destination)
        approved[destination] = None
    return list(approved)


def _read_log(raw: bytes) -> tuple[tuple[str, ...], bool]:
    """The request lines (without the two evaluation-only fields), and whether any
    approved destination was actually reached. Squid's own 403 and 5xx do not
    count: they carry no origin status and open no tunnel."""
    lines = raw.decode(errors="replace").splitlines()
    if _READY_LINE not in lines:
        raise SandboxError("The egress proxy log was truncated or rotated; unusable.")
    requests: list[str] = []
    reached = False
    for line in lines:
        # "- - -" is a connection with no request.
        if not line.startswith("OXLOG ") or line.startswith("OXLOG - - - "):
            continue
        fields = line.split(" ")
        if len(fields) == 7:
            method, result, origin = fields[1], fields[4], fields[5]
            tag, _, status = result.partition("/")
            if "DENIED" not in tag:
                # A tunnel's 200 means Squid connected; otherwise the origin answered.
                answered = origin.isdigit() and origin != "000"
                reached |= status == "200" if method == "CONNECT" else answered
        requests.append(" ".join(fields[:5]))
    return tuple(requests), reached


def build_config(destinations: Sequence[Destination], client_subnet: str) -> str:
    """The Squid config. Inputs must already be validated. The log carries no
    paths or queries, and `logformat` must precede `access_log`."""
    lines = [
        "http_port 3128",
        "pid_filename none",
        # ... status sent, status from the origin, client address
        "logformat oxlog OXLOG %rm %>rd %>rP %Ss/%03>Hs %<Hs %>a",
        "access_log stdio:/dev/stdout oxlog",
        "cache_log /dev/null",
        "cache deny all",
        "cache_mem 0",
        "via off",
        "forwarded_for delete",
        "shutdown_lifetime 1 seconds",
        "dns_nameservers 127.0.0.1",
        f"acl client src {client_subnet}",
        "acl tunnel method CONNECT",
        "acl web proto HTTP HTTPS",
        "acl safe method GET HEAD",
        # Plain HTTP and CONNECT only. Squid's FTP gateway would follow the
        # server to any port; its cache manager answers for any destination.
        "http_access deny manager",
        "http_access deny !tunnel !web",
        # Plain HTTP reads only. Inside a CONNECT tunnel the method is unseen.
        "http_access deny !tunnel !safe",
    ]
    for i, destination in enumerate(destinations):
        # `-n`: never look a name up to make a request match.
        if destination.host == destination.address:
            lines += [
                f"acl n{i} dst -n {destination.address}/32",
                f"acl p{i} port {destination.port}",
                f"http_access allow client n{i} p{i}",
            ]
        else:
            lines += [
                f"acl n{i} dstdomain -n {destination.host}",
                f"acl p{i} port {destination.port}",
                f"acl a{i} dst {destination.address}/32",
                f"http_access allow client n{i} p{i} a{i}",
            ]
    lines.append("http_access deny all")
    return "\n".join(lines) + "\n"


class EgressSandbox:
    """Runs one tool container whose only way out is a proxy that allows
    `destinations`. Each `run()` creates and destroys its own network and proxy."""

    def __init__(
        self,
        image: str,
        destinations: Sequence[Destination],
        *,
        timeout_seconds: int = 60,
        memory_limit: str = "256m",
        cpu_limit: float = 1.0,
        pids_limit: int = 128,
        output_cap_bytes: int = 10_000_000,
        egress_network: str = "bridge",
        ready_timeout_seconds: float = 15,
        docker_binary: str = "docker",
    ) -> None:
        if not _IMAGE_REF.fullmatch(image):
            raise ValueError(f"Invalid image reference {image!r}.")
        if not _NETWORK_NAME.fullmatch(egress_network):
            raise ValueError(f"Invalid egress network name {egress_network!r}.")
        self.image = image
        self.destinations = _validated(destinations)
        self.timeout_seconds = timeout_seconds
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self.output_cap_bytes = output_cap_bytes
        self.egress_network = egress_network
        self.ready_timeout_seconds = ready_timeout_seconds
        self._docker_binary = docker_binary

    def run(self, argv: list[str]) -> EgressResult:
        token = uuid.uuid4().hex[:12]
        network = f"offensivex-egress-{token}"
        proxy = f"offensivex-egress-proxy-{token}"
        conf_dir = Path(tempfile.mkdtemp(prefix="offensivex-egress-"))
        try:
            result = self._run(argv, network, proxy, conf_dir)
        except BaseException:
            self._cleanup(network, proxy, conf_dir)  # failures are logged, not raised
            raise
        failures = self._cleanup(network, proxy, conf_dir)
        if failures:
            raise SandboxError(f"Could not remove sandbox objects: {'; '.join(failures)}")
        return result

    def _run(self, argv: list[str], network: str, proxy: str, conf_dir: Path) -> EgressResult:
        self._docker("network", "create", "--internal", "-o", _ISOLATED, network)
        subnet = self._isolated_subnet(network)
        for destination in self.destinations:
            if ipaddress.IPv4Address(destination.address) in subnet:
                raise NetworkPolicyError(f"{destination!r} is inside the sandbox's own network.")
        self._start_proxy(network, proxy, str(subnet), conf_dir)
        self._wait_until_ready(proxy)

        tool = ContainerSandbox(
            self.image,
            network=network,
            timeout_seconds=self.timeout_seconds,
            memory_limit=self.memory_limit,
            cpu_limit=self.cpu_limit,
            pids_limit=self.pids_limit,
            output_cap_bytes=self.output_cap_bytes,
            docker_binary=self._docker_binary,
            env={
                "HTTP_PROXY": PROXY_URL,
                "HTTPS_PROXY": PROXY_URL,
                "http_proxy": PROXY_URL,
                "https_proxy": PROXY_URL,
                "HOME": "/tmp",  # noqa: S108 - the tmpfs inside the container
            },
        )
        result = tool.run(argv)

        running = self._docker("inspect", "-f", "{{.State.Running}}", proxy)
        if running.strip() != b"true":
            raise SandboxError("The egress proxy stopped during the run; the result is unusable.")
        self._docker("stop", "-t", "5", proxy)  # so that every log line is written
        log = self._docker("logs", proxy)
        if len(log) > self.output_cap_bytes:
            raise SandboxError("The egress proxy log was truncated or rotated; unusable.")
        requests, reached = _read_log(log)
        if not (reached or result.timed_out or result.exit_status in _NEVER_RAN):
            raise SandboxError(
                "The tool exited but no approved destination was reached; nothing was checked."
            )
        return EgressResult(
            exit_status=result.exit_status,
            stdout=result.stdout,
            stderr=result.stderr,
            timed_out=result.timed_out,
            killed=result.killed,
            overflowed=result.overflowed,
            proxy_log=requests,
        )

    def _isolated_subnet(self, network: str) -> ipaddress.IPv4Network:
        """Check what was really created: an engine that silently ignored the
        isolated-gateway option would show a gateway here."""
        try:
            info = json.loads(self._docker("network", "inspect", network))[0]
            (config,) = info["IPAM"]["Config"]
            isolated = (
                info["Internal"] is True and not info["EnableIPv6"] and not config.get("Gateway")
            )
            subnet = ipaddress.IPv4Network(config["Subnet"])
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise SandboxError(f"Cannot verify the sandbox network: {exc!r}") from exc
        if not isolated:
            raise SandboxError("The sandbox network is not isolated; refusing to run.")
        return subnet

    def _start_proxy(self, network: str, proxy: str, subnet: str, conf_dir: Path) -> None:
        conf = conf_dir / "squid.conf"
        conf.write_bytes(build_config(self.destinations, subnet).encode("ascii"))
        # The proxy runs as uid 13 and must be able to read the mounted file.
        conf_dir.chmod(0o755)
        conf.chmod(0o644)
        pinned = dict.fromkeys(
            (d.host, d.address) for d in self.destinations if d.host != d.address
        )
        lifetime = (
            math.ceil(self.ready_timeout_seconds + self.timeout_seconds)
            + _PROXY_LIFETIME_MARGIN_SECONDS
        )
        self._docker(
            "create",
            "--pull", "never",
            "--name", proxy,
            "--network", network,
            "--network-alias", _PROXY_ALIAS,
            "--user", "proxy",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--tmpfs", "/tmp",  # noqa: S108 - inside the container
            "--tmpfs", "/var/run:mode=1777",
            "--tmpfs", "/var/spool/squid:mode=1777",
            "--tmpfs", "/var/log/squid:mode=1777",
            "--memory", "256m",
            "--pids-limit", "128",
            # Bounded: a log that outgrows this loses its start, and the run fails.
            "--log-driver", "json-file",
            "--log-opt", f"max-size={_PROXY_LOG_MAX_SIZE}",
            "--log-opt", "max-file=1",
            # The proxy sits on two networks: it must never route packets between
            # them (a tool could otherwise source-route through it).
            "--sysctl", "net.ipv4.ip_forward=0",
            "--sysctl", "net.ipv4.conf.all.accept_source_route=0",
            *(arg for host, address in pinned for arg in ("--add-host", f"{host}:{address}")),
            "-v", f"{conf}:/etc/squid/ox.conf:ro",
            "--entrypoint", "timeout",
            PROXY_IMAGE,
            "--kill-after=10", str(lifetime), "squid", "-N", "-f", "/etc/squid/ox.conf",
        )  # fmt: skip
        self._docker("network", "connect", self.egress_network, proxy)
        self._docker("start", proxy)

    def _wait_until_ready(self, proxy: str) -> None:
        deadline = time.monotonic() + self.ready_timeout_seconds
        while True:
            try:
                # Constant argv: nothing from any input reaches this shell.
                self._docker("exec", proxy, "bash", "-c", ": </dev/tcp/127.0.0.1/3128")
                return
            except SandboxError as exc:
                if time.monotonic() >= deadline:
                    raise SandboxError(f"The egress proxy did not become ready: {exc}") from exc
            time.sleep(0.2)

    def _docker(self, *args: str) -> bytes:
        """Run one docker command; return stdout, raise on any failure."""
        try:
            done = subprocess.run(  # noqa: S603 - argv list, never shell=True
                [self._docker_binary, *args],
                capture_output=True,
                check=False,
                timeout=_DOCKER_TIMEOUT_SECONDS,
            )
        except FileNotFoundError as exc:
            raise SandboxUnavailableError(
                f"Docker binary {self._docker_binary!r} not found."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"`docker {args[0]}` timed out.") from exc
        if done.returncode != 0:
            raise SandboxError(
                f"`docker {args[0]}` failed: {done.stderr[-300:].decode(errors='replace').strip()}"
            )
        return done.stdout

    def _remove(self, *args: str) -> str | None:
        """Retry one removal until a deadline; "not found" counts as removed."""
        deadline = time.monotonic() + _REMOVE_DEADLINE_SECONDS
        while True:
            try:
                self._docker(*args)
                return None
            except SandboxError as exc:
                if "not found" in str(exc) or "No such" in str(exc):
                    return None
                if time.monotonic() >= deadline:
                    return f"{args[-1]}: {exc}"
            time.sleep(0.5)

    def _cleanup(self, network: str, proxy: str, conf_dir: Path) -> list[str]:
        """Remove everything this run made. Every step runs whatever the others did."""
        failures = [self._remove("rm", "-f", "-v", proxy)]
        try:
            # A tool container that somehow outlived its run would pin the network.
            attached = self._docker("ps", "-aq", "--filter", f"network={network}").split()
            failures += [self._remove("rm", "-f", "-v", c.decode()) for c in attached]
        except SandboxError as exc:
            failures.append(f"listing containers on {network}: {exc}")
        failures.append(self._remove("network", "rm", network))
        shutil.rmtree(conf_dir, ignore_errors=True)
        remaining = [f for f in failures if f is not None]
        for failure in remaining:
            _log.error("egress cleanup failed: %s", failure)
        return remaining
