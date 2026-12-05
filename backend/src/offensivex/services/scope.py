"""Scope rule validation — the "scan creation" layer of docs/Guardrail.md
section 2's four-layer defense-in-depth model.

The other three layers (per-tool-invocation planning, discovered-asset
handling, parsed-output filtering) belong to the Tool Registry's Scope
Guard (Phase 3) and are not implemented here. This module only validates a
scope rule at the point an Authorization is submitted — rejecting the
catch-all patterns Guardrail.md names explicitly, and private/loopback/
metadata destinations unless the deployment opts in.

Deliberately NOT implemented here (left to Phase 3, where the config value
would actually be exercised against a live tool call, not guessed at):
"CIDRs wider than the configured limit" (Guardrail.md section 2.6) — no
such limit is specified anywhere in the documentation, and inventing a
number now would be exactly the kind of unjustified decision CLAUDE.md
section 22 says to avoid.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from offensivex.core.errors import OffensiveXError
from offensivex.core.ports import InvalidPortSpecError, parse_port_spec
from offensivex.tools.scope_guard import (
    IMAGE_RULE_TYPE,
    SOURCE_RULE_TYPE,
    is_unenforceable_exclusion,
    is_valid_image_reference,
    is_valid_source_path,
)

# Exact catch-all patterns Guardrail.md section 2.6 names: "0.0.0.0/0,
# ::/0, TLD-only wildcards". A bare "*" is the degenerate TLD-only case for
# non-CIDR rule types.
_CATCH_ALL_CIDRS = {"0.0.0.0/0", "::/0"}
_CATCH_ALL_PATTERNS = {"*"}


class ScopeValidationError(OffensiveXError):
    status_code = 422
    title = "Invalid scope rule"


@dataclass(frozen=True)
class ScopeRuleInput:
    """What `validate_scope_rules` checks — a plain, pre-persistence shape
    rather than the ORM's `ScopeRule`, so this module needs no DB session.
    """

    rule_type: str
    pattern: str
    is_exclusion: bool = False
    # None = host-only rule: an include covers ports 80/443 only, an exclude
    # covers every port (offensivex.core.ports, ADR-024).
    ports: str | None = None
    # `aws_account` rules only (ADR-028): "eu-west-1,us-east-1".
    regions: str | None = None


_AWS_ACCOUNT = re.compile(r"\d{12}")
_AWS_REGION = re.compile(r"[a-z]{2}(-gov)?-[a-z]+-\d")


def normalize_regions(spec: str) -> str:
    """Canonical form of an explicit region list; no "all", no wildcard."""
    regions = [part.strip() for part in spec.split(",")]
    if not all(_AWS_REGION.fullmatch(region) for region in regions):
        raise ScopeValidationError(
            f"{spec!r} is not an explicit list of AWS regions such as 'eu-west-1,us-east-1'."
        )
    return ",".join(sorted(set(regions)))


def _validate_cloud_rule(rule: ScopeRuleInput) -> None:
    if not _AWS_ACCOUNT.fullmatch(rule.pattern):
        raise ScopeValidationError(
            f"An aws_account rule needs a 12-digit account id, not {rule.pattern!r}."
        )
    if rule.ports is not None:
        raise ScopeValidationError("An aws_account rule has no ports.")
    if rule.regions is not None:
        normalize_regions(rule.regions)
    elif not rule.is_exclusion:
        raise ScopeValidationError("An aws_account include rule must list its regions.")


def _validate_local_rule(rule: ScopeRuleInput) -> None:
    """`source_tree` and `container_image` (ADR-033)."""
    if rule.ports is not None or rule.regions is not None:
        raise ScopeValidationError(f"A {rule.rule_type} rule has no ports or regions.")
    if rule.rule_type == SOURCE_RULE_TYPE:
        if not is_valid_source_path(rule.pattern):
            raise ScopeValidationError(
                f"{rule.pattern!r} is not a relative path under the source root: '/' separated "
                "segments of letters, digits, '.', '_' and '-', never '.', '..', '.git', a "
                "trailing dot or a Windows device name."
            )
        return
    if rule.is_exclusion:
        raise ScopeValidationError(
            "A container_image rule cannot exclude: nothing smaller than an image can be left out."
        )
    if not is_valid_image_reference(rule.pattern):
        raise ScopeValidationError(
            f"{rule.pattern!r} is not an exact image: use 'name@sha256:<64 hex>' or "
            "'sha256:<64 hex>'. Tags are not accepted."
        )


def _is_tld_only_wildcard(pattern: str) -> bool:
    """`*.com`, `*.io`, ... — a wildcard whose remainder has no further
    dot is effectively "anything on the public internet in this TLD".
    A domain like `*.example.com` is fine; `*.com` is not.
    """
    if not pattern.startswith("*."):
        return False
    remainder = pattern[2:]
    return "." not in remainder


def _is_private_or_reserved(pattern: str) -> bool:
    """True if `pattern` parses as an IP/CIDR and falls in a private,
    loopback, link-local, or reserved range (which includes the cloud
    metadata address 169.254.169.254 — it's link-local). Non-IP patterns
    (domains) return False here; a domain resolving to a private address
    is a runtime (Scope Guard / DNS-pinning) concern, not a creation-time
    one, since the IP isn't known yet at authorization-submission time.
    """
    try:
        network = ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return False
    return (
        network.is_private
        or network.is_loopback
        or network.is_link_local
        or network.is_reserved
        or network.is_multicast
    )


def is_private_or_loopback_host(host: str) -> bool:
    """For a validated host from `offensivex.core.urls`: an IP literal in a
    private/loopback/link-local/reserved range, or a name that is loopback by
    definition (`localhost`, `*.localhost`). Other DNS names return False —
    where they resolve is a runtime concern (see `_is_private_or_reserved`)."""
    return _is_private_or_reserved(host) or host == "localhost" or host.endswith(".localhost")


def validate_scope_rules(rules: list[ScopeRuleInput], *, allow_private_targets: bool) -> None:
    """Raise ScopeValidationError on the first rule that fails Guardrail.md
    section 2's creation-time checks. Does not mutate `rules`.

    An empty `rules` list is also rejected here: "every scan has an
    explicit scope. No scope -> no scan" (Guardrail.md section 2.1) applies
    to the authorization that will back a scan, not only to the scan
    itself.
    """
    if not rules:
        raise ScopeValidationError("An authorization must have at least one scope rule.")

    for rule in rules:
        if rule.rule_type == "aws_account":
            _validate_cloud_rule(rule)
            continue
        if rule.rule_type in (SOURCE_RULE_TYPE, IMAGE_RULE_TYPE):
            _validate_local_rule(rule)
            continue
        if rule.regions is not None:
            raise ScopeValidationError("Only aws_account rules take regions.")
        if rule.ports is not None:
            try:
                parse_port_spec(rule.ports)
            except InvalidPortSpecError as exc:
                raise ScopeValidationError(
                    f"Scope rule {rule.pattern!r} has invalid ports {rule.ports!r}: {exc}"
                ) from None
        if rule.pattern in _CATCH_ALL_CIDRS or rule.pattern in _CATCH_ALL_PATTERNS:
            raise ScopeValidationError(
                f"Scope rule {rule.pattern!r} is a catch-all and is never allowed "
                "(Guardrail.md section 2.6)."
            )
        if _is_tld_only_wildcard(rule.pattern):
            raise ScopeValidationError(
                f"Scope rule {rule.pattern!r} is a TLD-only wildcard and is never "
                "allowed (Guardrail.md section 2.6)."
            )
        if (
            not rule.is_exclusion
            and not allow_private_targets
            and _is_private_or_reserved(rule.pattern)
        ):
            raise ScopeValidationError(
                f"Scope rule {rule.pattern!r} targets a private/loopback/link-local/"
                "reserved address. Set OFFENSIVEX_ALLOW_PRIVATE_TARGETS=true to permit "
                "this for lab/development use (Guardrail.md section 2.7)."
            )
        if is_unenforceable_exclusion(rule):
            raise ScopeValidationError(
                f"Exclude rule {rule.rule_type!r} {rule.pattern!r} cannot be enforced: use a "
                "'domain' rule with a bare hostname (or '*.' name) or a 'cidr' rule "
                "(Guardrail.md section 2.2, exclude wins)."
            )

    if all(rule.is_exclusion for rule in rules):
        raise ScopeValidationError(
            "An authorization needs at least one include rule — scope is "
            "default-deny (Guardrail.md section 2.2)."
        )
