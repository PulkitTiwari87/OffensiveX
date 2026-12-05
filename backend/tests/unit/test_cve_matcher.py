"""Pure matcher rules (docs/security/version-cve-matching.md sections 4.3, 4.4).
Every record here is synthetic."""

from __future__ import annotations

from typing import Any

import pytest

from offensivex.agents.investigation import INVESTIGATION_AGENT_DEFINITION
from offensivex.agents.recon import RECON_AGENT_DEFINITION, recon_definition
from offensivex.agents.validation import VALIDATION_AGENT_DEFINITION
from offensivex.agents.vulnerability import VULNERABILITY_AGENT_DEFINITION
from offensivex.db import models
from offensivex.services.pipeline import build_default_registry
from offensivex.vuln_match.matcher import evaluate, severity_for


def row(number: int, **range_fields: Any) -> tuple[models.CveRecord, models.CveProductRange]:
    cve_id = f"CVE-2099-{number:04d}"
    return (
        models.CveRecord(cve_id=cve_id, description="synthetic"),
        models.CveProductRange(cve_id=cve_id, product="nginx", **range_fields),
    )


def ids(records: list[models.CveRecord]) -> list[str]:
    return [r.cve_id for r in records]


def test_unchecked_reason_wins_over_bounds_that_would_match() -> None:
    result = evaluate("1.18.0", [row(1, end_excluding="2.0.0", unchecked_reason="negated")])
    assert (result.matched, result.unchecked, result.cleared) == ([], 1, 0)


def test_unreadable_bound_is_unchecked() -> None:
    result = evaluate("1.18.0", [row(1, end_excluding="2.0-beta")])
    assert (result.matched, result.unchecked, result.cleared) == ([], 1, 0)


def test_one_matching_range_matches_the_cve_once() -> None:
    rows = [
        row(1, unchecked_reason="negated"),
        row(1, end_excluding="2.0.0"),
        row(1, start_including="1.0.0"),
    ]
    result = evaluate("1.18.0", rows)
    assert ids(result.matched) == ["CVE-2099-0001"]
    assert (result.unchecked, result.cleared) == (0, 0)


def test_a_cve_with_an_unreadable_range_is_not_cleared_by_another_range() -> None:
    rows = [row(1, end_excluding="1.0.0"), row(1, unchecked_reason="negated")]
    result = evaluate("1.18.0", rows)
    assert (result.matched, result.unchecked, result.cleared) == ([], 1, 0)


def test_bounds_are_applied_at_their_edges() -> None:
    rows = [
        row(1, end_excluding="1.18.0"),
        row(2, end_including="1.18.0"),
        row(3, start_excluding="1.18.0"),
        row(4, start_including="1.18.0"),
        row(5, exact="1.18"),
    ]
    result = evaluate("1.18.0", rows)
    assert ids(result.matched) == ["CVE-2099-0002", "CVE-2099-0004", "CVE-2099-0005"]
    assert (result.unchecked, result.cleared) == (0, 2)


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (10.0, "critical"),
        (9.0, "critical"),
        (8.9, "high"),
        (7.0, "high"),
        (6.9, "medium"),
        (4.0, "medium"),
        (3.9, "low"),
        (0.1, "low"),
        (0.0, "info"),
    ],
)
def test_severity_bands(score: float, severity: str) -> None:
    assert severity_for(score).value == severity


def test_matching_is_not_callable_by_a_model() -> None:
    definitions = [
        RECON_AGENT_DEFINITION,
        recon_definition(models.ScanMode.DEEP),
        VULNERABILITY_AGENT_DEFINITION,
        INVESTIGATION_AGENT_DEFINITION,
        VALIDATION_AGENT_DEFINITION,
    ]
    offered = set().union(*(d.allowed_capabilities for d in definitions))
    registered = set(build_default_registry()._adapters)
    assert not {name for name in offered | registered if "cve" in name or "match" in name}
