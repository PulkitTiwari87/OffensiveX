"""The `aws_account` scope rule (ADR-028): default-deny, and no crossover
between network rules and cloud rules in either direction."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from offensivex.services.scope import ScopeRuleInput, ScopeValidationError, validate_scope_rules
from offensivex.tools.scope_guard import check_destination

ACCOUNT = "123456789012"


def _aws(
    pattern: str = ACCOUNT, regions: str | None = "eu-west-1", exclude: bool = False
) -> ScopeRuleInput:
    return ScopeRuleInput("aws_account", pattern, exclude, regions=regions)


def _allowed(destination: str, *rules: ScopeRuleInput, port: int | None = None) -> bool:
    return check_destination(destination, list(rules), port).allowed


def test_listed_account_and_region_are_allowed_and_nothing_else() -> None:
    assert _allowed(f"aws:{ACCOUNT}:eu-west-1", _aws())
    assert _allowed(f"aws:{ACCOUNT}:global", _aws())
    assert not _allowed(f"aws:{ACCOUNT}:us-east-1", _aws())
    assert not _allowed("aws:999999999999:eu-west-1", _aws())
    assert not _allowed(f"aws:{ACCOUNT}:eu-west-1")


def test_exclusion_wins() -> None:
    include = _aws(regions="eu-west-1,us-east-1")

    one_region = _aws(regions="us-east-1", exclude=True)
    assert _allowed(f"aws:{ACCOUNT}:eu-west-1", include, one_region)
    assert not _allowed(f"aws:{ACCOUNT}:us-east-1", include, one_region)

    whole_account = _aws(regions=None, exclude=True)
    for region in ("eu-west-1", "global"):
        assert not _allowed(f"aws:{ACCOUNT}:{region}", include, whole_account)


@pytest.mark.parametrize(
    "rule",
    [
        ScopeRuleInput("domain", f"aws:{ACCOUNT}:eu-west-1"),  # the exact string
        ScopeRuleInput("domain", ACCOUNT),
        ScopeRuleInput("cidr", "10.0.0.0/8"),
    ],
)
def test_network_rules_never_authorize_cloud_calls(rule: ScopeRuleInput) -> None:
    assert not _allowed(f"aws:{ACCOUNT}:eu-west-1", rule)
    assert not _allowed(f"aws:{ACCOUNT}:global", rule)


@pytest.mark.parametrize("destination", [ACCOUNT, "localhost", "10.0.0.1", "example.com"])
def test_cloud_rules_never_authorize_network_destinations(destination: str) -> None:
    assert not _allowed(destination, _aws())
    assert not _allowed(destination, _aws(), port=443)


def test_a_valid_cloud_rule_passes_validation() -> None:
    validate_scope_rules(
        [_aws(regions="eu-west-1,us-gov-west-1"), _aws(regions=None, exclude=True)],
        allow_private_targets=False,
    )


@pytest.mark.parametrize(
    "rule",
    [
        _aws(pattern="12345678901"),
        _aws(pattern="*"),
        _aws(pattern="12345678901*"),
        _aws(regions=None),  # an include must name its regions
        _aws(regions=""),
        _aws(regions="all"),
        _aws(regions="eu-west-*"),
        ScopeRuleInput("aws_account", ACCOUNT, ports="443", regions="eu-west-1"),
        ScopeRuleInput("domain", "example.com", regions="eu-west-1"),
    ],
)
def test_malformed_rules_are_rejected(rule: ScopeRuleInput) -> None:
    with pytest.raises(ScopeValidationError):
        validate_scope_rules([rule], allow_private_targets=False)


def test_only_the_cloud_adapter_imports_the_aws_sdk() -> None:
    """Every AWS call must pass its allowlist, so nothing else may hold the SDK."""
    package = Path(__file__).resolve().parents[2] / "src" / "offensivex"
    importers = set()
    for path in package.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module or ""]
            else:
                continue
            if any(module.split(".")[0] in ("boto3", "botocore") for module in modules):
                importers.add(path.relative_to(package).as_posix())
    assert importers == {"tools/adapters/cloud_aws.py"}
