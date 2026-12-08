"""Integration test for Phase 14 Reporting against real Postgres: generate
a report over HTTP, read it back, and confirm it is an immutable snapshot
that leaves every finding's status alone (ADR-035).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.observations.normalizer import get_or_create_asset, get_or_create_finding
from offensivex.reporting.builder import build_report
from offensivex.reporting.export import ExportRefusedError, build_export
from offensivex.services import targets as targets_service
from offensivex.services.assessments import assert_runnable, cancel_assessment
from offensivex.services.findings import mark_finding_reported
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


@pytest.fixture
def client(db_engine) -> TestClient:
    api_settings = Settings(
        environment="test",
        secret_key="test-secret-key-not-used-for-anything-real",
        database_url=db_engine.url.render_as_string(hide_password=False),
    )
    return authenticated_client(api_settings)


def _assessment_with_finding(session: Session) -> tuple[models.Assessment, models.Finding]:
    target = targets_service.create_target(
        session, name=f"phase14-{uuid.uuid4().hex[:8]}.test", type_="web_application"
    )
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
        title="# Missing security header: X-Frame-Options",
        severity=models.FindingSeverity.MEDIUM,
        confidence=1.0,
        source="security_header_scan",
        affected_component="X-Frame-Options",
    )
    finding.status = models.FindingStatus.CONFIRMED
    agent_run = models.AgentRun(
        assessment_id=assessment.id,
        agent_type=models.AgentType.VALIDATION,
        status=models.AgentRunStatus.QUEUED,
    )
    session.add(agent_run)
    session.flush()
    tool_execution = models.ToolExecution(
        agent_run_id=agent_run.id,
        tool_name="security_header_validation_check",
        capability="security_header_validation_check",
        scope_decision=models.ScopeDecision.ALLOWED,
    )
    session.add(tool_execution)
    session.flush()
    session.add(
        models.Evidence(
            finding_id=finding.id,
            kind=models.EvidenceKind.VALIDATION_RESULT,
            tool_execution_id=tool_execution.id,
            excerpt="```\n# Owned",
        )
    )
    session.commit()
    return assessment, finding


def test_generate_and_fetch_report(session: Session, client: TestClient) -> None:
    assessment, finding = _assessment_with_finding(session)

    response = client.post(f"/api/v1/assessments/{assessment.id}/reports")
    assert response.status_code == 201
    body = response.json()
    assert body["formats"] == ["json", "markdown"]
    assert body["provenance"]["ai_generated_executive_summary"] is False
    assert body["content_json"]["executive_summary"] is None  # no provider -> none fabricated
    assert str(finding.id) in body["content_json"]["confirmed_vulnerabilities"]
    assert len(body["content_json"]["evidence"]) == 1
    assert body["content_json"]["remediation"][0]["affected_component"] == "X-Frame-Options"
    assert "\n# Owned" not in body["content_markdown"]
    assert "\\# Missing security header" in body["content_markdown"]

    fetched = client.get(f"/api/v1/reports/{body['id']}")
    assert fetched.status_code == 200
    assert fetched.json() == body

    session.expire_all()
    assert session.get(models.Finding, finding.id).status is models.FindingStatus.CONFIRMED


def test_failed_tool_calls_and_crawl_gaps_are_reported(
    session: Session, client: TestClient
) -> None:
    """The agent runtime absorbs a failed tool call, so its stage succeeds."""
    assessment, finding = _assessment_with_finding(session)
    run = models.AgentRun(
        assessment_id=assessment.id,
        agent_type=models.AgentType.RECON,
        status=models.AgentRunStatus.SUCCEEDED,
    )
    session.add(run)
    session.flush()

    def execution(capability: str, status: models.ToolExecutionStatus) -> models.ToolExecution:
        row = models.ToolExecution(
            agent_run_id=run.id,
            tool_name=capability,
            capability=capability,
            scope_decision=models.ScopeDecision.ALLOWED,
            status=status,
            argv={"request": {"url": "http://localhost:1/x?q=SYNTHQUERY"}},
        )
        session.add(row)
        session.flush()
        return row

    execution("cors_scan", models.ToolExecutionStatus.KILLED)
    execution("cors_scan", models.ToolExecutionStatus.KILLED)
    execution("port_scan", models.ToolExecutionStatus.DENIED)
    crawl = execution("web_crawl", models.ToolExecutionStatus.COMPLETED)
    quiet = {"skipped": {}, "capped": 0, "not_fetched": 0, "truncated": 0}
    gaps = {"skipped": {"state_changing": 2}, "capped": 3, "not_fetched": 1, "truncated": 0}
    for url, data in (("http://localhost:1/", gaps), ("http://localhost:2/", quiet)):
        asset = get_or_create_asset(
            session,
            assessment_id=assessment.id,
            asset_type=models.AssetType.ENDPOINT,
            canonical_key=url,
            attributes={},
        )
        session.add(
            models.Observation(
                type=models.ObservationType.ENDPOINT_DISCOVERED,
                source="web_crawl",
                asset_id=asset.id,
                tool_execution_id=crawl.id,
                confidence=1.0,
                data={"url": url, "status_code": 200, "depth": 0, "crawl": data},
            )
        )
    session.commit()

    body = client.post(f"/api/v1/assessments/{assessment.id}/reports").json()

    coverage = body["content_json"]["coverage"]
    assert coverage["unsuccessful_tool_executions"] == [
        {"capability": "cors_scan", "status": "killed", "count": 2},
        {"capability": "port_scan", "status": "denied", "count": 1},
    ]
    assert coverage["crawl_gaps"] == [{"url": "http://localhost:1/", **gaps}]
    assert "SYNTHQUERY" not in str(coverage) + body["content_markdown"]
    assert "## Coverage" in body["content_markdown"]


def test_regenerating_creates_a_new_report(session: Session, client: TestClient) -> None:
    assessment, _ = _assessment_with_finding(session)
    first = client.post(f"/api/v1/assessments/{assessment.id}/reports").json()
    second = client.post(f"/api/v1/assessments/{assessment.id}/reports").json()
    assert first["id"] != second["id"]
    assert client.get(f"/api/v1/reports/{first['id']}").status_code == 200


def test_markdown_only_format_omits_json(session: Session, client: TestClient) -> None:
    assessment, _ = _assessment_with_finding(session)
    body = client.post(
        f"/api/v1/assessments/{assessment.id}/reports", json={"formats": ["markdown"]}
    ).json()
    assert body["content_json"] is None
    assert body["content_markdown"]


def test_unknown_report_and_assessment_are_404(client: TestClient) -> None:
    assert client.get(f"/api/v1/reports/{uuid.uuid4()}").status_code == 404
    assert client.post(f"/api/v1/assessments/{uuid.uuid4()}/reports").status_code == 404


def test_report_includes_a_discovered_finding_without_changing_it(
    session: Session, client: TestClient
) -> None:
    """The pipeline can fail after discovery, leaving a finding `discovered`."""
    assessment, confirmed = _assessment_with_finding(session)
    discovered, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=confirmed.asset_id,
        title="Synthetic finding never investigated",
        severity=models.FindingSeverity.LOW,
        confidence=0.5,
        source="security_header_scan",
        affected_component="X-Content-Type-Options",
    )
    discovered.status = models.FindingStatus.DISCOVERED
    session.commit()

    response = client.post(f"/api/v1/assessments/{assessment.id}/reports")
    assert response.status_code == 201
    body = response.json()
    items = {item["id"]: item for item in body["content_json"]["findings"]}
    assert items[str(discovered.id)]["status"] == "discovered"
    assert items[str(discovered.id)]["status_note"] == "discovered, not investigated"
    assert items[str(confirmed.id)]["status_note"] is None
    assert str(discovered.id) not in body["content_json"]["confirmed_vulnerabilities"]
    assert "[DISCOVERED] Synthetic" in body["content_markdown"]
    assert "Status: discovered, not investigated" in body["content_markdown"]

    assert client.post(f"/api/v1/assessments/{assessment.id}/reports").status_code == 201
    session.expire_all()
    assert session.get(models.Finding, discovered.id).status is models.FindingStatus.DISCOVERED
    assert session.get(models.Finding, confirmed.id).status is models.FindingStatus.CONFIRMED


def test_an_analyst_can_still_decide_after_a_report(session: Session, client: TestClient) -> None:
    assessment, finding = _assessment_with_finding(session)
    finding.status = models.FindingStatus.INVESTIGATING
    session.commit()
    url = f"/api/v1/assessments/{assessment.id}/reports"

    first = client.post(url).json()
    override = client.patch(f"/api/v1/findings/{finding.id}/status", json={"status": "rejected"})
    assert override.status_code == 200
    second = client.post(url).json()

    assert first["content_json"]["findings"][0]["status"] == "investigating"
    assert second["content_json"]["findings"][0]["status"] == "rejected"
    assert second["content_json"]["findings"][0]["status_note"] is None
    assert second["content_json"]["remediation"] == []
    assert client.get(f"/api/v1/reports/{first['id']}").json() == first  # still a snapshot
    session.expire_all()
    assert session.get(models.Finding, finding.id).status is models.FindingStatus.REJECTED


def test_a_legacy_reported_finding_keeps_its_recorded_verdict(
    session: Session, client: TestClient
) -> None:
    """A finding left `reported` by a report generated before ADR-035."""
    assessment, finding = _assessment_with_finding(session)
    url = f"/api/v1/assessments/{assessment.id}/reports"

    first = client.post(url).json()
    mark_finding_reported(session, finding.id)
    session.commit()
    second = client.post(url, json={"formats": ["markdown"]}).json()
    third = client.post(url).json()

    assert first["provenance"]["finding_statuses"] == {str(finding.id): "confirmed"}
    assert second["provenance"]["finding_statuses"] == {str(finding.id): "confirmed"}
    content = third["content_json"]
    assert content["confirmed_vulnerabilities"] == [str(finding.id)]
    assert content["remediation"] == first["content_json"]["remediation"] != []
    assert content["findings"][0]["status"] == "confirmed"
    assert "before a report was generated" in content["findings"][0]["status_note"]
    assert content["confirmed_vulnerabilities_note"] is None
    assert content["remediation_note"] is None
    markdown = second["content_markdown"]
    section = markdown.split("## Confirmed Vulnerabilities\n")[1].split("\n## ")[0]
    assert "Missing security header" in section
    assert "**X-Frame-Options**" in markdown.split("## Remediation\n")[1].split("\n## ")[0]


def test_a_report_records_a_reporting_run_that_changes_nothing_else(session: Session) -> None:
    """The Reporting Agent's run must not look like the assessment started,
    count as one of its stages, or make a never-run assessment exportable."""
    assessment, _ = _assessment_with_finding(session)
    stage = session.query(models.AgentRun).filter_by(assessment_id=assessment.id).one()

    first = build_report(session, assessment)
    second = build_report(session, assessment)
    session.refresh(assessment)

    runs = [r for r in assessment.agent_runs if r.agent_type is models.AgentType.REPORTING]
    assert [r.status for r in runs] == [models.AgentRunStatus.SUCCEEDED] * 2
    assert runs[0].output_ref == {"output": {"ai_summary": "skipped"}}
    assert second.provenance["reporting_agent_run_id"] in {str(r.id) for r in runs}
    assert first.provenance["reporting_agent_run_id"] != second.provenance["reporting_agent_run_id"]
    # Neither report lists a reporting run among the assessment's own.
    assert second.content_json["technical_appendix"]["agent_run_ids"] == [str(stage.id)]
    assert assessment.stage_runs == [stage]
    assert_runnable(assessment)  # the stage is still queued: it may be started

    cancel_assessment(session, assessment_id=assessment.id)
    with pytest.raises(ExportRefusedError):
        build_export(session, assessment, "sarif")


def test_a_report_can_be_downloaded_as_a_pdf(session: Session, client: TestClient) -> None:
    assessment, _ = _assessment_with_finding(session)
    body = client.post(f"/api/v1/assessments/{assessment.id}/reports").json()

    response = client.get(f"/api/v1/reports/{body['id']}/pdf")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert f"report-{body['id']}.pdf" in response.headers["content-disposition"]
    assert response.content.startswith(b"%PDF-")
    assert response.content.rstrip().endswith(b"%%EOF")


def test_a_markdown_only_report_still_has_a_pdf(session: Session, client: TestClient) -> None:
    assessment, _ = _assessment_with_finding(session)
    body = client.post(
        f"/api/v1/assessments/{assessment.id}/reports", json={"formats": ["markdown"]}
    ).json()
    response = client.get(f"/api/v1/reports/{body['id']}/pdf")
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF-")


def test_the_pdf_of_an_unknown_report_is_404(client: TestClient) -> None:
    assert client.get(f"/api/v1/reports/{uuid.uuid4()}/pdf").status_code == 404
