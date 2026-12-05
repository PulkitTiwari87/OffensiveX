"""Unit tests for the Phase 12 engine's pure evidence-level mapping —
no database needed; bare, unpersisted Finding instances suffice."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from offensivex.attack_graph.engine import (
    RULES,
    RULES_VERSION,
    _evidence_level_for_finding,
    _rule_for,
    mitre_attack_for,
)
from offensivex.db import models
from offensivex.risk.engine import compute_risk


def _finding(status: models.FindingStatus, confidence: float = 1.0) -> models.Finding:
    return models.Finding(
        title="x",
        severity=models.FindingSeverity.MEDIUM,
        confidence=confidence,
        source="security_header_scan",
        affected_component="X-Frame-Options",
        status=status,
    )


def test_confirmed_maps_to_verified() -> None:
    assert _evidence_level_for_finding(_finding(models.FindingStatus.CONFIRMED)) is (
        models.EvidenceLevel.VERIFIED
    )


def test_rejected_produces_no_edge() -> None:
    assert _evidence_level_for_finding(_finding(models.FindingStatus.REJECTED)) is None


def test_discovered_produces_no_edge() -> None:
    """A bare scanner hit is not enough to claim even a 'potential'
    attack-graph edge — it hasn't been investigated at all yet."""
    assert _evidence_level_for_finding(_finding(models.FindingStatus.DISCOVERED)) is None


def test_well_evidenced_suspected_maps_to_potential() -> None:
    finding = _finding(models.FindingStatus.SUSPECTED, confidence=0.9)
    assert _evidence_level_for_finding(finding) is models.EvidenceLevel.POTENTIAL


def test_low_confidence_suspected_produces_no_edge() -> None:
    finding = _finding(models.FindingStatus.SUSPECTED, confidence=0.5)
    assert _evidence_level_for_finding(finding) is None


def test_investigating_at_the_floor_maps_to_potential() -> None:
    finding = _finding(models.FindingStatus.INVESTIGATING, confidence=0.8)
    assert _evidence_level_for_finding(finding) is models.EvidenceLevel.POTENTIAL


# --- rules v2: the CVE rule (docs/security/version-cve-matching.md 4.7) -------
# All data below is synthetic.

_QUALIFYING = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _cve_finding(
    *,
    vector: str | None = _QUALIFYING,
    cwe: str | None = "CWE-94",
    source: str = "cve_version_match",
    status: models.FindingStatus = models.FindingStatus.SUSPECTED,
    confidence: float = 0.5,
) -> models.Finding:
    return models.Finding(
        title="synthetic",
        severity=models.FindingSeverity.CRITICAL,
        confidence=confidence,
        source=source,
        affected_component="CVE-2099-0001 (nginx 1.18.0)",
        status=status,
        cvss_vector=vector,
        cwe=cwe,
    )


@pytest.mark.parametrize(
    ("cwe", "access_level"),
    [
        ("CWE-77", "code_execution"),
        ("CWE-78", "code_execution"),
        ("CWE-94", "code_execution"),
        ("CWE-502", "code_execution"),
        ("CWE-89", "data_access"),
        ("CWE-22", "file_access"),
        ("CWE-287", "authentication_bypass"),
        ("CWE-306", "authentication_bypass"),
        ("CWE-918", "internal_request"),
    ],
)
def test_each_listed_cwe_leads_to_its_access_level(cwe: str, access_level: str) -> None:
    rule = _rule_for(_cve_finding(cwe=cwe))
    assert rule is not None
    assert rule.target_access_level == access_level
    assert rule.relationship is models.AttackRelationship.EXPLOITS
    assert rule.confidence_floor == 0.3
    assert rule.rule_id == f"cve-network-unauth-{access_level.replace('_', '-')}-v1"


@pytest.mark.parametrize("cwe", [None, "CWE-79", "CWE-940", "NVD-CWE-Other", "94", "cwe-94", ""])
def test_unlisted_cwe_has_no_rule(cwe: str | None) -> None:
    assert _rule_for(_cve_finding(cwe=cwe)) is None


@pytest.mark.parametrize("source", ["security_header_scan", "port_scan", ""])
def test_cve_rule_requires_the_cve_match_source(source: str) -> None:
    assert _rule_for(_cve_finding(source=source)) is None


@pytest.mark.parametrize(
    "vector",
    [
        None,
        "",
        "garbage",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # no version prefix
        "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.9/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",  # availability only
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/I:H/A:H",  # C missing
        "CVSS:3.1/AV:N/PR:N/UI:N/C:H/I:H",  # incomplete base metrics
        "CVSS:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h",
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AV:N",  # duplicate
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:X/I:H/A:H",  # illegal value
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1",  # unknown metric
        "CVSS:3.1/AV:N:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ],
)
def test_non_qualifying_or_unparseable_vector_has_no_rule(vector: str | None) -> None:
    assert _rule_for(_cve_finding(vector=vector)) is None


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:L/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C",  # temporal
    ],
)
def test_qualifying_vector_variants_have_a_rule(vector: str) -> None:
    assert _rule_for(_cve_finding(vector=vector)) is not None


@pytest.mark.parametrize(
    ("status", "confidence", "expected"),
    [
        (models.FindingStatus.SUSPECTED, 0.5, models.EvidenceLevel.POTENTIAL),
        (models.FindingStatus.INVESTIGATING, 0.3, models.EvidenceLevel.POTENTIAL),
        (models.FindingStatus.SUSPECTED, 0.29, None),
        (models.FindingStatus.DISCOVERED, 0.5, None),
        (models.FindingStatus.REJECTED, 0.5, None),
        (models.FindingStatus.CONFIRMED, 0.5, models.EvidenceLevel.VERIFIED),
    ],
)
def test_cve_evidence_level_uses_the_status_mapping_with_its_own_floor(
    status: models.FindingStatus, confidence: float, expected: models.EvidenceLevel | None
) -> None:
    finding = _cve_finding(status=status, confidence=confidence)
    rule = _rule_for(finding)
    assert rule is not None
    assert _evidence_level_for_finding(finding, rule.confidence_floor) is expected


def test_header_rule_is_unchanged() -> None:
    rule = _rule_for(_finding(models.FindingStatus.CONFIRMED))
    assert rule is not None
    assert rule.rule_id == "missing-x-frame-options-clickjacking-v1"
    assert rule.target_access_level == "clickjacking_assisted_action"
    assert rule.confidence_floor == 0.8


def test_rules_version_is_v2() -> None:
    assert RULES_VERSION == "v2"


@pytest.mark.parametrize(
    ("severity", "confidence", "score"),
    [
        (models.FindingSeverity.CRITICAL, 0.5, 2.88),
        (models.FindingSeverity.HIGH, 0.5, 2.16),
        (models.FindingSeverity.MEDIUM, 0.5, 1.44),
        (models.FindingSeverity.CRITICAL, 0.3, 1.72),
    ],
)
def test_risk_scores_match_the_design(
    severity: models.FindingSeverity, confidence: float, score: float
) -> None:
    """Design section 4.8: medium criticality and exposure, potential edge."""
    target = models.Target(
        name="synthetic",
        type="web_application",
        default_criticality=models.ImpactLevel.MEDIUM,
        default_exposure=models.ImpactLevel.MEDIUM,
    )
    finding = _cve_finding(confidence=confidence)
    finding.severity = severity
    finding.assessment = models.Assessment()
    finding.assessment.target = target
    finding.asset = models.Asset(asset_type=models.AssetType.SERVICE, canonical_key="x")
    session = MagicMock()
    session.scalars.return_value.all.return_value = [
        MagicMock(evidence_level=models.EvidenceLevel.POTENTIAL)
    ]
    assert compute_risk(session, finding).score == score


def test_only_the_cve_network_rules_carry_a_mitre_id() -> None:
    for rule in RULES:
        expected = ["T1190"] if rule.rule_id.startswith("cve-network-unauth-") else []
        assert mitre_attack_for(rule.rule_id) == expected
    assert mitre_attack_for("retired-rule") == []
    assert mitre_attack_for(None) == []
    assert RULES_VERSION == "v2"
