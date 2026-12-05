"""Scope Guard — Phase 3.

The per-tool-invocation-planning layer of docs/Guardrail.md section 2's
four-layer model (the "scan creation" layer is
offensivex.services.scope). Every destination an ExecutionPlan declares is
checked here before anything runs: "a destination is allowed only if an
include rule matches and no exclude rule matches. Exclude wins."
(Guardrail.md section 2.2)

Rule matching, by `rule_type` (the same free-string field
offensivex.services.scope.ScopeRuleInput uses — no closed vocabulary is
specified in the docs, so none is invented here either):

- `"domain"`: `pattern` matches a destination hostname exactly, or (if
  `pattern` starts with `"*."`) matches any strict subdomain of the rest
  (not the apex itself — the same convention as a TLS wildcard
  certificate).
- `"cidr"`: `pattern` is an IP network; matches a destination that parses
  as an IP/CIDR within it. A non-IP destination never matches a `cidr`
  rule (and vice versa) — resolving a hostname to check it against a
  `cidr` rule is a caller responsibility (e.g. a future HTTP-probe
  adapter checking the *resolved, pinned* IP, per Guardrail.md section
  2.8), not this function's.
- Any other `rule_type`: never matches anything (fail-closed on an
  unrecognized rule type, consistent with "default-deny"). That is fail-open
  for an exclude rule, so `is_unenforceable_exclusion` rules are refused.

Ports (offensivex.core.ports, ADR-024): when a destination carries a port, a
rule matches only if it also covers that port. An include rule with no `ports`
covers the web default ports (80, 443) only; an exclude rule with no `ports`
covers every port. A destination with no port (`port=None`) is a host-only
check, used by capabilities that never open a connection to the destination
(DNS resolution): include rules then match on the host alone, and an exclude
rule matches only if it is host-wide (no `ports`).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from offensivex.core.ports import DEFAULT_INCLUDE_PORTS, parse_port_spec, port_in_spec
from offensivex.core.urls import InvalidUrlError, parse_host


class ScopeRuleLike(Protocol):
    """Read-only view of a rule: satisfied by the ORM `ScopeRule` and by the
    frozen `ScopeRuleInput` alike (the guard never mutates a rule)."""

    @property
    def rule_type(self) -> str: ...
    @property
    def pattern(self) -> str: ...
    @property
    def is_exclusion(self) -> bool: ...
    @property
    def ports(self) -> str | None: ...


@dataclass(frozen=True)
class ScopeCheckResult:
    destination: str
    allowed: bool
    reason: str
    matched_rule_pattern: str | None = None
    port: int | None = None


def _is_normalized_host(destination: str) -> bool:
    try:
        return parse_host(destination) == destination.lower()
    except InvalidUrlError:
        return False


def _is_ip(destination: str) -> bool:
    try:
        ipaddress.ip_address(destination)
    except ValueError:
        return False
    return True


def _domain_rule_matches(pattern: str, destination: str, *, is_exclusion: bool) -> bool:
    # An include matches only a real host: not "evil.test/.example.com", and not
    # a look-alike that lower() would fold into the pattern. Excludes stay broad.
    if not is_exclusion and not _is_normalized_host(destination):
        return False
    destination = destination.lower()
    pattern = pattern.lower()
    if pattern.startswith("*."):
        if not is_exclusion and _is_ip(destination):
            return False  # "*.0.0.1" is not an address range
        suffix = pattern[1:]  # ".example.com"
        return destination.endswith(suffix) and destination != pattern[2:]
    return destination == pattern


def _cidr_rule_matches(pattern: str, destination: str) -> bool:
    try:
        network = ipaddress.ip_network(pattern, strict=False)
        address = ipaddress.ip_address(destination)
    except ValueError:
        return False
    return address in network


# Cloud destinations have their own namespace, `aws:<account>:<region|global>`
# (ADR-028). Only `aws_account` rules match it, and they match nothing else. A
# network host can never start with this: host parsing refuses colons.
CLOUD_PREFIX = "aws:"
CLOUD_RULE_TYPE = "aws_account"


def _cloud_rule_matches(rule: ScopeRuleLike, destination: str) -> bool:
    parts = destination.split(":")
    if len(parts) != 3 or parts[1] != rule.pattern:
        return False
    region = parts[2]
    regions: str | None = getattr(rule, "regions", None)
    if rule.is_exclusion:
        # No regions listed: the whole account is excluded.
        return regions is None or region in regions.split(",")
    return regions is not None and (region == "global" or region in regions.split(","))


# A source tree is `src:<path under OFFENSIVEX_SOURCE_ROOT>`, a local image is
# `img:<reference>` (ADR-033). As for the cloud, only the rule type of the same
# name matches, and it matches nothing else.
SOURCE_PREFIX = "src:"
SOURCE_RULE_TYPE = "source_tree"
IMAGE_PREFIX = "img:"
IMAGE_RULE_TYPE = "container_image"

_MAX_PATTERN = 500  # the width of scope_rules.pattern
_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
_DEVICE_NAMES = frozenset(
    ["con", "prn", "aux", "nul"] + [f"{p}{n}" for p in ("com", "lpt") for n in range(10)]
)
_COMPONENT = r"[a-z0-9]+(?:(?:\.|__|_|-+)[a-z0-9]+)*"
_IMAGE_REFERENCE = re.compile(
    rf"(?:(?:{_COMPONENT}(?::[0-9]{{1,5}})?/)?{_COMPONENT}(?:/{_COMPONENT})*@)?sha256:[0-9a-f]{{64}}"
)


def is_safe_path_name(name: str) -> bool:
    """A name that means the same thing on every system: Windows drops a trailing
    dot or space (this covers `.` and `..` too) and opens a device for `NUL`."""
    return not name.endswith((".", " ")) and name.split(".")[0].casefold() not in _DEVICE_NAMES


def is_valid_source_path(path: str) -> bool:
    """Relative, `/` separated, plain segments: nothing that could be rewritten.
    Never a `.git` folder: its config can hold credentials."""
    return len(path) <= _MAX_PATTERN and all(
        _SEGMENT.fullmatch(part) and is_safe_path_name(part) and part.casefold() != ".git"
        for part in path.split("/")
    )


def is_valid_image_reference(reference: str) -> bool:
    """`name@sha256:<64 hex>` or the image id `sha256:<64 hex>`. No tags."""
    return len(reference) <= _MAX_PATTERN and _IMAGE_REFERENCE.fullmatch(reference) is not None


def source_path_covers(parent: str, path: str) -> bool:
    """`path` is `parent` or inside it, by whole segments."""
    return path == parent or path.startswith(parent + "/")


def _local_rule_matches(rule: ScopeRuleLike, destination: str) -> bool:
    if destination.startswith(IMAGE_PREFIX):
        reference = destination.removeprefix(IMAGE_PREFIX)
        return (
            rule.rule_type == IMAGE_RULE_TYPE
            and rule.pattern == reference
            and is_valid_image_reference(reference)
        )
    path = destination.removeprefix(SOURCE_PREFIX)
    if rule.rule_type != SOURCE_RULE_TYPE:
        return False
    if not (is_valid_source_path(path) and is_valid_source_path(rule.pattern)):
        return False
    if rule.is_exclusion:
        # Windows ignores case in paths, so an exclude does too (fail-closed).
        return source_path_covers(rule.pattern.casefold(), path.casefold())
    return source_path_covers(rule.pattern, path)


def _host_matches(rule: ScopeRuleLike, destination: str) -> bool:
    if destination.startswith((SOURCE_PREFIX, IMAGE_PREFIX)):
        return _local_rule_matches(rule, destination)
    if destination.startswith(CLOUD_PREFIX):
        return rule.rule_type == CLOUD_RULE_TYPE and _cloud_rule_matches(rule, destination)
    if rule.rule_type == "domain":
        return _domain_rule_matches(rule.pattern, destination, is_exclusion=rule.is_exclusion)
    if rule.rule_type == "cidr":
        return _cidr_rule_matches(rule.pattern, destination)
    return False  # unrecognized rule_type: fail-closed, matches nothing


def _port_matches(rule: ScopeRuleLike, port: int | None) -> bool:
    if rule.ports is None:
        if rule.is_exclusion:
            return True  # host-wide exclusion: every port
        return port is None or port_in_spec(port, DEFAULT_INCLUDE_PORTS)
    if port is None:
        # Host-only check: an include is decided on the host alone; a
        # port-limited exclusion does not exclude the whole host.
        return not rule.is_exclusion
    return port_in_spec(port, rule.ports)


def _rule_matches(rule: ScopeRuleLike, destination: str, port: int | None) -> bool:
    if destination.startswith((SOURCE_PREFIX, IMAGE_PREFIX)) and port is not None:
        return False  # files and images have no ports
    return _host_matches(rule, destination) and _port_matches(rule, port)


def is_unenforceable_exclusion(rule: ScopeRuleLike) -> bool:
    """An exclude rule that would silently never match. "Exclude wins" cannot be
    honoured for it, so it is refused at creation and nothing runs under it."""
    if not rule.is_exclusion or rule.rule_type == CLOUD_RULE_TYPE:
        return False
    if rule.rule_type == SOURCE_RULE_TYPE:
        return rule.ports is not None or not is_valid_source_path(rule.pattern)
    try:
        if rule.ports is not None:
            parse_port_spec(rule.ports)
        if rule.rule_type == "cidr":
            ipaddress.ip_network(rule.pattern, strict=False)
            return False
        if rule.rule_type == "domain":
            host = rule.pattern.removeprefix("*.")
            return parse_host(host) != host.lower()
    except ValueError:  # InvalidPortSpecError and InvalidUrlError too
        return True
    return True


def _label(destination: str, port: int | None) -> str:
    return repr(destination) if port is None else f"{destination!r} port {port}"


def find_exclusion(
    destination: str, scope_rules: Sequence[ScopeRuleLike], port: int | None = None
) -> ScopeRuleLike | None:
    """The first exclude rule that matches the destination (and port), if any."""
    for rule in scope_rules:
        if rule.is_exclusion and _rule_matches(rule, destination, port):
            return rule
    return None


def check_destination(
    destination: str, scope_rules: list[ScopeRuleLike], port: int | None = None
) -> ScopeCheckResult:
    """Default-deny, exclude-wins (Guardrail.md section 2.2), port-aware."""
    include_matches = [
        r for r in scope_rules if not r.is_exclusion and _rule_matches(r, destination, port)
    ]
    excluded_by = find_exclusion(destination, scope_rules, port)
    label = _label(destination, port)

    if excluded_by is not None:
        return ScopeCheckResult(
            destination=destination,
            allowed=False,
            reason=f"Destination {label} matches exclude rule {excluded_by.pattern!r}.",
            matched_rule_pattern=excluded_by.pattern,
            port=port,
        )
    if include_matches:
        return ScopeCheckResult(
            destination=destination,
            allowed=True,
            reason=f"Destination {label} matches include rule {include_matches[0].pattern!r}.",
            matched_rule_pattern=include_matches[0].pattern,
            port=port,
        )
    host_only = [r for r in scope_rules if not r.is_exclusion and _host_matches(r, destination)]
    hint = (
        " The host is in scope but this port is not: a rule without `ports` covers only "
        f"{DEFAULT_INCLUDE_PORTS}; list the port explicitly to authorize it."
        if host_only and port is not None
        else ""
    )
    return ScopeCheckResult(
        destination=destination,
        allowed=False,
        reason=f"Destination {label} matches no include rule (default-deny).{hint}",
        port=port,
    )


def check_destinations(
    destinations: list[str],
    scope_rules: list[ScopeRuleLike],
    ports: list[int | None] | None = None,
) -> list[ScopeCheckResult]:
    """Checks every destination an ExecutionPlan declares — "all of them
    up front," per docs/architecture/tool-architecture.md. `ports`, when given,
    is parallel to `destinations`."""
    if ports is not None and len(ports) != len(destinations):
        raise ValueError("`ports` must be parallel to `destinations`.")
    port_list: list[int | None] = ports if ports is not None else [None] * len(destinations)
    return [
        check_destination(d, scope_rules, p) for d, p in zip(destinations, port_list, strict=True)
    ]
