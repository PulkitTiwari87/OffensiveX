"""The TLS certificate finding class end to end: local TLS server with a synthetic
certificate, real Postgres, scripted stand-in for the model.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.agents.investigation import run_investigation_agent
from offensivex.agents.validation import run_validation_agent
from offensivex.agents.vulnerability import run_vulnerability_agent
from offensivex.db import models
from offensivex.observations.normalizer import get_or_create_asset, get_or_create_finding
from offensivex.reporting.builder import build_report
from offensivex.services import pipeline
from offensivex.tools.registry import ScopeViolationError, ValidationModeRequiredError
from tests.integration.citing import citing
from tests.integration.test_llm_agent_safety import (
    Scripted,
    call,
    db_engine,  # noqa: F401 - fixture
    finish,
    make_assessment,
    new_run,
    session,  # noqa: F401 - fixture
    settings,  # noqa: F401 - fixture
)
from tests.unit.test_http_probe_pinning import server_context
from tests.unit.test_tls_certificate_adapter import TlsLab, make_certificate

pytestmark = pytest.mark.integration

SCAN = "tls_certificate_scan"
CHECK = "tls_certificate_validation_check"


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[Any]:
    """A server on localhost whose certificate no trust store knows."""
    started: list[TlsLab] = []

    def start() -> tuple[TlsLab, str]:
        started.append(TlsLab(server_context(*make_certificate(tmp_path, "localhost"))))
        return started[-1], f"https://localhost:{started[-1].port}/"

    yield start
    for item in started:
        item.close()


def registry(*, allow_private: bool = True) -> Any:
    return pipeline.build_default_registry(allow_private_targets=allow_private)


def findings(session: Session, assessment: models.Assessment) -> list[models.Finding]:  # noqa: F811
    return list(
        session.scalars(select(models.Finding).where(models.Finding.assessment_id == assessment.id))
    )


def decisions(session: Session, capability: str) -> list[models.ScopeDecision]:  # noqa: F811
    return list(
        session.scalars(
            select(models.ToolExecution.scope_decision)
            .where(models.ToolExecution.capability == capability)
            .order_by(models.ToolExecution.started_at.desc().nulls_first())
        )
    )


@pytest.mark.parametrize("capability", [SCAN, CHECK])
def test_out_of_scope_host_or_port_opens_no_connection(
    session: Session,  # noqa: F811
    lab: Any,
    capability: str,
) -> None:
    server, _ = lab()
    assessment = make_assessment(session, validation_enabled=True)
    for url in (f"https://example.org:{server.port}/", "https://localhost:443/"):
        with pytest.raises(ScopeViolationError):
            registry().execute(
                session, capability=capability, request={"url": url}, assessment=assessment
            )
    assert server.accepts == 0


def test_a_network_policy_refusal_is_a_denied_execution(
    session: Session,  # noqa: F811
    lab: Any,
) -> None:
    server, url = lab()
    assessment = make_assessment(session)
    run = new_run(session, assessment, models.AgentType.VULNERABILITY)
    with pytest.raises(ScopeViolationError, match="ALLOW_PRIVATE_TARGETS"):
        registry(allow_private=False).execute(
            session,
            capability=SCAN,
            request={"url": url},
            assessment=assessment,
            agent_run_id=run.id,
        )
    row = session.scalar(
        select(models.ToolExecution).where(models.ToolExecution.agent_run_id == run.id)
    )
    assert row.status is models.ToolExecutionStatus.DENIED
    assert row.scope_decision is models.ScopeDecision.DENIED
    assert server.accepts == 0


def test_check_is_refused_without_validation_opt_in(
    session: Session,  # noqa: F811
    lab: Any,
) -> None:
    server, url = lab()
    with pytest.raises(ValidationModeRequiredError):
        registry().execute(
            session,
            capability=CHECK,
            request={"url": url},
            assessment=make_assessment(session),
        )
    assert server.accepts == 0


def test_one_deduplicated_finding_from_the_scan_only(
    session: Session,  # noqa: F811
    lab: Any,
) -> None:
    _, url = lab()
    assessment = make_assessment(session)
    run_vulnerability_agent(
        session,
        llm_provider=Scripted(
            [
                call(SCAN, url=url),
                call(SCAN, url=url + "another/path"),
                finish(findings_discovered=9, summary="invented"),
            ]
        ),
        tool_registry=registry(),
        assessment=assessment,
        agent_run=new_run(session, assessment, models.AgentType.VULNERABILITY),
    )
    assert [
        (f.source, f.affected_component, f.severity, f.confidence)
        for f in findings(session, assessment)
    ] == [(SCAN, "untrusted chain", models.FindingSeverity.MEDIUM, 1.0)]


def test_a_failure_hidden_by_another_stays_unresolved(
    session: Session,  # noqa: F811
    lab: Any,
) -> None:
    _, url = lab()
    assessment = make_assessment(session, validation_enabled=True)
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.ENDPOINT,
        canonical_key=url,
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="TLS certificate: expired",
        severity=models.FindingSeverity.MEDIUM,
        confidence=1.0,
        source=SCAN,
        affected_component="expired",
    )
    for runner, kind, capability, verdict in (
        (
            run_investigation_agent,
            models.AgentType.INVESTIGATION,
            SCAN,
            {"still_present": False},
        ),
        (run_validation_agent, models.AgentType.VALIDATION, CHECK, {"outcome": "unresolved"}),
    ):
        finding.status = (
            models.FindingStatus.DISCOVERED
            if kind is models.AgentType.INVESTIGATION
            else models.FindingStatus.INVESTIGATING
        )
        session.flush()
        before = finding.status
        runner(
            session,
            llm_provider=Scripted([call(capability, url=url), finish(notes="n", **verdict)]),
            tool_registry=registry(),
            assessment=assessment,
            agent_run=new_run(session, assessment, kind),
            finding=finding,
        )
        assert finding.status is (
            models.FindingStatus.SUSPECTED if kind is models.AgentType.INVESTIGATION else before
        )
    session.refresh(finding)
    excerpts = [e.excerpt for e in finding.evidence]
    assert len(excerpts) == 2
    assert all("not checkable" in e and "cookie" not in e for e in excerpts)


@citing
class PipelineModel:
    name = "scripted"

    def __init__(self, url: str) -> None:
        self.url = url
        self.prompts: list[str] = []

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        self.prompts.append(prompt)
        if prompt.startswith("Write an executive summary"):
            cited = re.findall(r'"evidence_id": "([0-9a-f-]{36})"', prompt)
            return schema(summary="Certificate is not trusted.", cited_evidence_ids=cited[:1])
        turn = int(re.search(r"\(turn (\d+) of", prompt).group(1))  # type: ignore[union-attr]
        if prompt.startswith("You are the Recon Agent"):
            # Fails verification: Recon discovers no endpoint here.
            plan = [call("http_probe", url=self.url), finish(assets_discovered=0, summary="ok")]
        elif prompt.startswith("You are the Vulnerability Agent"):
            plan = [call(SCAN, url=self.url), finish(findings_discovered=0, summary="ok")]
        else:
            capability = re.search(r'"capability": "(tls_[a-z_]+)"', prompt)
            assert capability is not None
            done = (
                finish(still_present=True, notes="ok")
                if prompt.startswith("You are the Investigation Agent")
                else finish(outcome="confirmed", notes="ok")
            )
            plan = [call(capability.group(1), url=self.url), done]
        return plan[turn - 1]


def test_pipeline_end_to_end(session: Session, lab: Any) -> None:  # noqa: F811
    _, url = lab()
    assessment = make_assessment(session, validation_enabled=True)
    assessment.target.entry_point = url
    session.flush()
    model = PipelineModel(url)

    result = pipeline.run_assessment(
        session, assessment=assessment, llm_provider=model, allow_private_targets=True
    )
    assert result.final_status is models.AssessmentStatus.COMPLETED, result.failures
    [finding] = findings(session, assessment)
    assert finding.affected_component == "untrusted chain"
    assert finding.status is models.FindingStatus.CONFIRMED
    # An https target Recon could not probe is still named to the Vulnerability Agent.
    vuln_prompt = next(p for p in model.prompts if p.startswith("You are the Vulnerability"))
    assert f'"entry_point": "{url}"' in vuln_prompt
    report = build_report(session, assessment, llm_provider=model)  # type: ignore[arg-type]
    assert report.content_json["confirmed_vulnerabilities"]
    [advice] = report.content_json["remediation"]
    assert "trusted certificate authority" in advice["advice"]
    assert not report.content_json["attack_paths"]
