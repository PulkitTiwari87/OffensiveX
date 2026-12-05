"""Integration test for the Phase 12 Attack Graph engine: a CONFIRMED
missing-X-Frame-Options finding produces exactly one AttackEdge (verified
evidence level) and one AttackPath, against real Postgres; an unrelated
or rejected finding produces none. Also proves the graph is deterministic
(rebuilding twice doesn't duplicate) and reads back through
GET /api/v1/assessments/{id}/attack-paths.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from offensivex.attack_graph.engine import build_attack_graph, find_attack_paths
from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.observations.normalizer import get_or_create_asset, get_or_create_finding
from offensivex.services import targets as targets_service
from offensivex.services.scope import ScopeRuleInput
from tests.integration.auth_support import authenticated_client

pytestmark = pytest.mark.integration


@pytest.fixture
def settings() -> Settings:
    return Settings(environment="test")


@pytest.fixture
def db_engine(settings: Settings):
    url = settings.test_database_url or settings.database_url
    engine = create_engine(
        url, pool_pre_ping=True, future=True, connect_args={"connect_timeout": 2}
    )
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL not reachable at {url!r} ({exc.__class__.__name__}).")
    yield engine
    engine.dispose()


@pytest.fixture
def session(db_engine):
    with Session(db_engine) as s:
        yield s
        s.rollback()


def _make_assessment(session: Session) -> models.Assessment:
    name = f"phase12-{uuid.uuid4().hex[:8]}.test"
    target = targets_service.create_target(session, name=name, type_="web_application")
    now = datetime.now(UTC)
    authorization = targets_service.submit_authorization(
        session,
        target_id=target.id,
        scope_rules=[ScopeRuleInput(rule_type="domain", pattern="localhost")],
        attestation="attestation",
        valid_from=now,
        valid_until=now + timedelta(days=1),
        allow_private_targets=True,
    )
    targets_service.approve_authorization(
        session, target_id=target.id, version=authorization.version
    )
    assessment = models.Assessment(
        target_id=target.id,
        authorization_id=authorization.id,
        status=models.AssessmentStatus.RUNNING,
    )
    session.add(assessment)
    session.flush()
    return assessment


def test_confirmed_finding_produces_one_verified_edge_and_path(session: Session) -> None:
    assessment = _make_assessment(session)
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.ENDPOINT,
        canonical_key="http://localhost:1/",
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="Missing security header: X-Frame-Options",
        severity=models.FindingSeverity.MEDIUM,
        confidence=1.0,
        source="security_header_scan",
        affected_component="X-Frame-Options",
    )
    finding.status = models.FindingStatus.CONFIRMED
    session.flush()

    edges = build_attack_graph(session, assessment)
    assert len(edges) == 1
    assert edges[0].evidence_level is models.EvidenceLevel.VERIFIED
    assert edges[0].cause_id == finding.id
    assert edges[0].rule_id == "missing-x-frame-options-clickjacking-v1"

    paths = find_attack_paths(session, assessment)
    assert len(paths) == 1
    assert paths[0].evidence_level is models.EvidenceLevel.VERIFIED
    assert paths[0].edge_ids == [str(edges[0].id)]

    # Deterministic + idempotent: rebuilding doesn't duplicate anything.
    edges_again = build_attack_graph(session, assessment)
    assert len(edges_again) == 1
    assert edges_again[0].id == edges[0].id
    node_count = session.query(models.AttackNode).filter_by(assessment_id=assessment.id).count()
    assert node_count == 2  # entry + target, not re-created

    session.commit()
    api_settings = Settings(
        environment="test",
        secret_key="test-secret-key-not-used-for-anything-real",
        database_url=session.get_bind().engine.url.render_as_string(hide_password=False),
    )
    client = authenticated_client(api_settings)
    response = client.get(f"/api/v1/assessments/{assessment.id}/attack-paths")
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["evidence_level"] == "verified"


def test_rejected_finding_produces_no_edge(session: Session) -> None:
    assessment = _make_assessment(session)
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.ENDPOINT,
        canonical_key="http://localhost:1/",
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="x",
        severity=models.FindingSeverity.MEDIUM,
        confidence=1.0,
        source="security_header_scan",
        affected_component="X-Frame-Options",
    )
    finding.status = models.FindingStatus.REJECTED
    session.flush()

    edges = build_attack_graph(session, assessment)
    assert edges == []
    paths = find_attack_paths(session, assessment)
    assert paths == []


def test_finding_class_with_no_curated_rule_produces_no_edge(session: Session) -> None:
    assessment = _make_assessment(session)
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.ENDPOINT,
        canonical_key="http://localhost:1/",
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="x",
        severity=models.FindingSeverity.MEDIUM,
        confidence=1.0,
        source="security_header_scan",
        affected_component="Strict-Transport-Security",  # no rule for this one
    )
    finding.status = models.FindingStatus.CONFIRMED
    session.flush()

    edges = build_attack_graph(session, assessment)
    assert edges == []


def test_well_evidenced_suspected_finding_produces_potential_edge(session: Session) -> None:
    assessment = _make_assessment(session)
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.ENDPOINT,
        canonical_key="http://localhost:1/",
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="x",
        severity=models.FindingSeverity.MEDIUM,
        confidence=0.9,
        source="security_header_scan",
        affected_component="X-Frame-Options",
    )
    finding.status = models.FindingStatus.SUSPECTED
    session.flush()

    edges = build_attack_graph(session, assessment)
    assert len(edges) == 1
    assert edges[0].evidence_level is models.EvidenceLevel.POTENTIAL


def test_a_finding_that_stops_qualifying_keeps_no_edge_or_path(session: Session) -> None:
    assessment = _make_assessment(session)
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.SERVICE,
        canonical_key="http://localhost:1",
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="synthetic",
        severity=models.FindingSeverity.CRITICAL,
        confidence=0.5,
        source="cve_version_match",
        affected_component="CVE-2099-0001 (nginx 1.18.0)",
    )
    finding.cwe = "CWE-94"
    finding.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    finding.status = models.FindingStatus.SUSPECTED
    session.flush()

    (edge,) = build_attack_graph(session, assessment)
    assert edge.evidence_level is models.EvidenceLevel.POTENTIAL
    assert edge.rule_id == "cve-network-unauth-code-execution-v1"
    (path,) = find_attack_paths(session, assessment)
    assert path.rules_version == "v2"
    assert [e.id for e in build_attack_graph(session, assessment)] == [edge.id]

    # A changed CWE moves the edge: the old one must not survive.
    finding.cwe = "CWE-89"
    session.flush()
    (moved,) = build_attack_graph(session, assessment)
    assert moved.rule_id == "cve-network-unauth-data-access-v1"
    assert [e.id for e in _edges_caused_by(session, finding)] == [moved.id]

    finding.status = models.FindingStatus.REJECTED
    session.flush()
    assert build_attack_graph(session, assessment) == []
    assert _edges_caused_by(session, finding) == []
    assert find_attack_paths(session, assessment) == []


def _edges_caused_by(session: Session, finding: models.Finding) -> list[models.AttackEdge]:
    return session.query(models.AttackEdge).filter_by(cause_id=finding.id).all()


def test_attack_paths_api_returns_the_ordered_hops(session: Session) -> None:
    """Synthetic two-hop chain: the engine derives one-hop edges only, so the
    second edge is stored by hand."""
    assessment = _make_assessment(session)
    # Stored already redacted; the API must return it unchanged.
    key = "http://localhost:1/?token=REDACTED"
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.ENDPOINT,
        canonical_key=key,
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="synthetic",
        severity=models.FindingSeverity.MEDIUM,
        confidence=1.0,
        source="security_header_scan",
        affected_component="X-Frame-Options",
    )
    finding.status = models.FindingStatus.CONFIRMED
    session.flush()
    (first,) = build_attack_graph(session, assessment)
    other = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.SERVICE,
        canonical_key="http://localhost:2",
        attributes={},
    )
    node = models.AttackNode(
        assessment_id=assessment.id, asset_id=other.id, access_level="data_access"
    )
    session.add(node)
    session.flush()
    second = models.AttackEdge(
        src_node_id=first.dst_node_id,
        dst_node_id=node.id,
        relationship_type=models.AttackRelationship.EXPLOITS,
        cause_type=models.AttackEdgeCauseType.RELATIONSHIP,
        cause_id=uuid.uuid4(),  # not a finding, so never reported as one
        rule_id=None,
        evidence_level=models.EvidenceLevel.INFERRED,
    )
    session.add(second)
    session.flush()
    find_attack_paths(session, assessment)
    session.commit()

    client = authenticated_client(
        Settings(
            environment="test",
            secret_key="test-secret-key-not-used-for-anything-real",
            database_url=session.get_bind().engine.url.render_as_string(hide_password=False),
        )
    )
    url = f"/api/v1/assessments/{assessment.id}/attack-paths"
    paths = {len(p["edge_ids"]): p for p in client.get(url).json()}
    entry = {
        "node_id": str(first.src_node_id),
        "asset": key,
        "access_level": "unauthenticated_access",
    }
    middle = {
        "node_id": str(first.dst_node_id),
        "asset": key,
        "access_level": "clickjacking_assisted_action",
    }
    end = {"node_id": str(node.id), "asset": "http://localhost:2", "access_level": "data_access"}
    hop_one = {
        "edge_id": str(first.id),
        "source": entry,
        "destination": middle,
        "relationship": "exploits",
        "evidence_level": "verified",
        "rule_id": "missing-x-frame-options-clickjacking-v1",
        "finding_id": str(finding.id),
        "mitre_attack": [],
    }
    hop_two = {
        "edge_id": str(second.id),
        "source": middle,
        "destination": end,
        "relationship": "exploits",
        "evidence_level": "inferred",
        "rule_id": None,
        "finding_id": None,
        "mitre_attack": [],
    }
    assert paths[1]["hops"] == [hop_one]
    assert paths[2]["hops"] == [hop_one, hop_two]
    assert paths[2]["evidence_level"] == "inferred"
    assert paths[2]["entry_node_id"] == entry["node_id"]
    assert paths[2]["target_node_id"] == end["node_id"]

    # A path whose edge is gone is still listed; the missing hop is not invented.
    session.delete(session.get(models.AttackEdge, second.id))
    session.commit()
    after = {len(p["edge_ids"]): p for p in client.get(url).json()}
    assert after[2]["hops"] == [hop_one]
