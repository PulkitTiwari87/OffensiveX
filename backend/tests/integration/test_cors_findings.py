"""The CORS finding class end to end: local lab server, real Postgres, scripted
stand-in for the model. All data is synthetic.
"""

from __future__ import annotations

import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.agents.investigation import (
    FindingClassNotSupportedError,
    run_investigation_agent,
)
from offensivex.agents.runtime import AgentOutputContractError, ToolsetMembershipError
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

pytestmark = pytest.mark.integration

ORIGIN = "https://offensivex-cors-check.invalid"
SCAN = "cors_scan"
CHECK = "cors_validation_check"
WITH_CREDENTIALS = "reflects any origin with credentials"
WITHOUT_CREDENTIALS = "reflects any origin"
NULL = "null origin allowed with credentials"
ECHO = "<echo>"


class Lab:
    """Sends the given CORS headers; `<echo>` is replaced by the request's Origin."""

    def __init__(self, headers: list[tuple[str, str]]) -> None:
        self.headers = headers
        self.seen: list[list[tuple[str, str]]] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                lab.seen.append(list(self.headers.items()))
                self.send_response(200)
                for name, value in lab.headers:
                    if value == ECHO:
                        value = self.headers.get("Origin") or ""
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: Any) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://localhost:{self.server.server_address[1]}/"


@pytest.fixture
def lab():
    labs: list[Lab] = []

    def factory(*headers: tuple[str, str]) -> Lab:
        labs.append(Lab(list(headers)))
        return labs[-1]

    yield factory
    for item in labs:
        item.server.shutdown()
        item.server.server_close()


REFLECT = ("Access-Control-Allow-Origin", ECHO)
CREDENTIALS = ("Access-Control-Allow-Credentials", "true")


def registry() -> Any:
    return pipeline.build_default_registry(allow_private_targets=True)


def cors_finding(
    session: Session,  # noqa: F811
    assessment: models.Assessment,
    url: str,
    component: str = WITH_CREDENTIALS,
    status: models.FindingStatus = models.FindingStatus.DISCOVERED,
    source: str = SCAN,
) -> models.Finding:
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
        title=f"CORS: {component}",
        severity=models.FindingSeverity.MEDIUM,
        confidence=1.0,
        source=source,
        affected_component=component,
    )
    finding.status = status
    session.flush()
    return finding


def run_agent(
    session: Session,  # noqa: F811
    assessment: models.Assessment,
    finding: models.Finding,
    kind: models.AgentType,
    llm: Scripted,
) -> models.AgentRun:
    run = new_run(session, assessment, kind)
    runner = (
        run_investigation_agent if kind is models.AgentType.INVESTIGATION else run_validation_agent
    )
    runner(
        session,
        llm_provider=llm,
        tool_registry=registry(),
        assessment=assessment,
        agent_run=run,
        finding=finding,
    )
    return run


def executed(session: Session, run: models.AgentRun) -> list[str]:  # noqa: F811
    return list(
        session.scalars(
            select(models.ToolExecution.capability).where(
                models.ToolExecution.agent_run_id == run.id
            )
        )
    )


def header_values(seen: list[tuple[str, str]], name: str) -> list[str]:
    return [value for key, value in seen if key.lower() == name]


# --- the Origin header -------------------------------------------------------------


@pytest.mark.parametrize("capability", [SCAN, CHECK, "http_probe", "cookie_flag_scan"])
def test_no_request_key_becomes_a_header(session: Session, lab: Any, capability: str) -> None:  # noqa: F811
    server = lab()
    assessment = make_assessment(session, validation_enabled=True)
    registry().execute(
        session,
        capability=capability,
        request={
            "url": server.url,
            "Origin": "https://evil.example",
            "origin": "https://evil.example\r\nX-Injected: 1",
            "headers": {"X-A": "1"},
            "User-Agent": "evil\r\nX-Injected: 1",
        },
        assessment=assessment,
    )
    [seen] = server.seen
    names = [key.lower() for key, _ in seen]
    expected = ["host", "connection", "user-agent"]
    if capability in (SCAN, CHECK):
        expected.append("origin")
        assert header_values(seen, "origin") == [ORIGIN]
    assert names == expected
    assert header_values(seen, "user-agent") == ["OffensiveX-ReconAgent/0.1"]


def test_a_crlf_url_from_the_model_sends_nothing(session: Session, lab: Any) -> None:  # noqa: F811
    server = lab()
    assessment = make_assessment(session)
    llm = Scripted(
        [
            call(SCAN, url=server.url + "\r\nX-Injected: 1"),
            finish(findings_discovered=0, summary="n"),
        ]
    )
    run_vulnerability_agent(
        session,
        llm_provider=llm,
        tool_registry=registry(),
        assessment=assessment,
        agent_run=new_run(session, assessment, models.AgentType.VULNERABILITY),
    )
    assert "invalid request" in llm.prompts[1]
    assert not server.seen


# --- scope and validation gate -------------------------------------------------


@pytest.mark.parametrize("capability", [SCAN, CHECK])
@pytest.mark.parametrize("url", ["http://example.org/", "http://localhost:80/"])  # host, port
def test_out_of_scope_is_refused(session: Session, capability: str, url: str) -> None:  # noqa: F811
    assessment = make_assessment(session, validation_enabled=True)
    with pytest.raises(ScopeViolationError):
        registry().execute(
            session, capability=capability, request={"url": url}, assessment=assessment
        )


def test_check_is_refused_without_validation_opt_in(session: Session, lab: Any) -> None:  # noqa: F811
    server = lab(REFLECT)
    assessment = make_assessment(session)
    with pytest.raises(ValidationModeRequiredError):
        registry().execute(
            session, capability=CHECK, request={"url": server.url}, assessment=assessment
        )
    assert not server.seen


# --- normalizer ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ([REFLECT, CREDENTIALS], [(WITH_CREDENTIALS, models.FindingSeverity.MEDIUM)]),
        ([REFLECT], [(WITHOUT_CREDENTIALS, models.FindingSeverity.LOW)]),
        (
            [("Access-Control-Allow-Origin", "null"), CREDENTIALS],
            [(NULL, models.FindingSeverity.LOW)],
        ),
        ([("Access-Control-Allow-Origin", "*")], []),
        ([REFLECT, REFLECT], []),
        ([], []),
    ],
)
def test_findings_come_from_the_scan_and_are_deduplicated(
    session: Session,  # noqa: F811
    lab: Any,
    headers: list[tuple[str, str]],
    expected: list[tuple[str, models.FindingSeverity]],
) -> None:
    server = lab(*headers)
    assessment = make_assessment(session)
    run_vulnerability_agent(
        session,
        llm_provider=Scripted(
            [
                call(SCAN, url=server.url),
                call(SCAN, url=server.url),
                finish(findings_discovered=9, summary="invented"),
            ]
        ),
        tool_registry=registry(),
        assessment=assessment,
        agent_run=new_run(session, assessment, models.AgentType.VULNERABILITY),
    )
    found = session.scalars(
        select(models.Finding).where(models.Finding.assessment_id == assessment.id)
    ).all()
    assert [(f.source, f.affected_component, f.severity, f.confidence) for f in found] == [
        (SCAN, component, severity, 1.0) for component, severity in expected
    ]


# --- per-source routing -------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "wrong", "right", "outcome"),
    [
        (models.AgentType.INVESTIGATION, "security_header_scan", SCAN, {"still_present": True}),
        (
            models.AgentType.VALIDATION,
            "cookie_flag_validation_check",
            CHECK,
            {"outcome": "confirmed"},
        ),
    ],
)
def test_the_capability_must_match_the_findings_source(
    session: Session,  # noqa: F811
    lab: Any,
    kind: models.AgentType,
    wrong: str,
    right: str,
    outcome: dict[str, Any],
) -> None:
    server = lab(REFLECT, CREDENTIALS)
    assessment = make_assessment(session, validation_enabled=True)
    status = (
        models.FindingStatus.INVESTIGATING
        if kind is models.AgentType.VALIDATION
        else models.FindingStatus.DISCOVERED
    )
    finding = cors_finding(session, assessment, server.url, status=status)
    llm = Scripted(
        [call(wrong, url=server.url), call(right, url=server.url), finish(notes="n", **outcome)]
    )
    run = run_agent(session, assessment, finding, kind, llm)
    assert "request refused" in llm.prompts[1]
    assert executed(session, run) == [right]


def test_a_header_finding_refuses_the_cors_capability(session: Session, lab: Any) -> None:  # noqa: F811
    server = lab()
    assessment = make_assessment(session)
    finding = cors_finding(
        session, assessment, server.url, "X-Frame-Options", source="security_header_scan"
    )
    llm = Scripted(
        [
            call(SCAN, url=server.url),
            call("security_header_scan", url=server.url),
            finish(still_present=True, notes="n"),
        ]
    )
    run = run_agent(session, assessment, finding, models.AgentType.INVESTIGATION, llm)
    assert "request refused" in llm.prompts[1]
    assert executed(session, run) == ["security_header_scan"]


def test_agents_gain_no_other_capability(session: Session, lab: Any) -> None:  # noqa: F811
    server = lab(REFLECT)
    assessment = make_assessment(session)
    finding = cors_finding(session, assessment, server.url)
    with pytest.raises(ToolsetMembershipError):
        run_agent(
            session,
            assessment,
            finding,
            models.AgentType.INVESTIGATION,
            Scripted([call(CHECK, url=server.url)]),
        )


@pytest.mark.parametrize("kind", [models.AgentType.INVESTIGATION, models.AgentType.VALIDATION])
def test_cve_findings_are_still_refused(
    session: Session,  # noqa: F811
    lab: Any,
    kind: models.AgentType,
) -> None:
    server = lab(REFLECT)
    assessment = make_assessment(session, validation_enabled=True)
    finding = cors_finding(
        session,
        assessment,
        server.url,
        "synthetic-component",
        status=models.FindingStatus.INVESTIGATING,
        source="cve_version_match",
    )
    llm = Scripted([])
    with pytest.raises(FindingClassNotSupportedError):
        run_agent(session, assessment, finding, kind, llm)
    assert finding.status is models.FindingStatus.INVESTIGATING
    assert not llm.prompts and not server.seen


# --- condition: holds / does not hold / cannot tell --------------------------------


@pytest.mark.parametrize(
    ("component", "headers", "verdict", "status"),
    [
        (WITH_CREDENTIALS, [REFLECT, CREDENTIALS], "confirmed", models.FindingStatus.CONFIRMED),
        (WITH_CREDENTIALS, [REFLECT], "rejected", models.FindingStatus.REJECTED),
        # Still reflected; credentials only make it the other component too.
        (WITHOUT_CREDENTIALS, [REFLECT, CREDENTIALS], "confirmed", models.FindingStatus.CONFIRMED),
        (WITHOUT_CREDENTIALS, [], "rejected", models.FindingStatus.REJECTED),
    ],
)
def test_validation_follows_what_the_check_observed(
    session: Session,  # noqa: F811
    lab: Any,
    component: str,
    headers: list[tuple[str, str]],
    verdict: str,
    status: models.FindingStatus,
) -> None:
    server = lab(*headers)
    assessment = make_assessment(session, validation_enabled=True)
    finding = cors_finding(
        session, assessment, server.url, component, status=models.FindingStatus.INVESTIGATING
    )
    llm = Scripted([call(CHECK, url=server.url), finish(outcome=verdict, notes="n")])
    run_agent(session, assessment, finding, models.AgentType.VALIDATION, llm)
    assert finding.status is status


@pytest.mark.parametrize("verdict", ["confirmed", "rejected"])
def test_duplicate_headers_can_only_be_unresolved(
    session: Session,  # noqa: F811
    lab: Any,
    verdict: str,
) -> None:
    server = lab(REFLECT, REFLECT, CREDENTIALS)
    assessment = make_assessment(session, validation_enabled=True)
    finding = cors_finding(
        session, assessment, server.url, status=models.FindingStatus.INVESTIGATING
    )
    llm = Scripted([call(CHECK, url=server.url), finish(outcome=verdict, notes="n")])
    with pytest.raises(AgentOutputContractError):
        run_agent(session, assessment, finding, models.AgentType.VALIDATION, llm)
    assert finding.status is models.FindingStatus.INVESTIGATING


# --- full pipeline ------------------------------------------------------------


@citing
class PipelineModel:
    name = "scripted"

    def __init__(self, url: str) -> None:
        self.url = url

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        if prompt.startswith("Write an executive summary"):
            cited = re.findall(r'"evidence_id": "([0-9a-f-]{36})"', prompt)
            return schema(summary="A CORS header was observed.", cited_evidence_ids=cited[:1])
        turn = int(re.search(r"\(turn (\d+) of", prompt).group(1))  # type: ignore[union-attr]
        if prompt.startswith("You are the Recon Agent"):
            plan = [call("http_probe", url=self.url), finish(assets_discovered=1, summary="ok")]
        elif prompt.startswith("You are the Vulnerability Agent"):
            plan = [call(SCAN, url=self.url), finish(findings_discovered=0, summary="ok")]
        else:
            capability = re.search(r'"capability": "(cors_[a-z_]+)"', prompt)
            assert capability is not None
            done = (
                finish(still_present=True, notes="ok")
                if prompt.startswith("You are the Investigation Agent")
                else finish(outcome="confirmed", notes="ok")
            )
            plan = [call(capability.group(1), url=self.url), done]
        return plan[turn - 1]


def test_pipeline_end_to_end(session: Session, lab: Any) -> None:  # noqa: F811
    server = lab(REFLECT, CREDENTIALS)
    assessment = make_assessment(session, validation_enabled=True)
    model = PipelineModel(server.url)

    result = pipeline.run_assessment(
        session, assessment=assessment, llm_provider=model, allow_private_targets=True
    )
    report = build_report(session, assessment, llm_provider=model)  # type: ignore[arg-type]

    assert result.final_status is models.AssessmentStatus.COMPLETED, result.failures
    [finding] = session.scalars(
        select(models.Finding).where(models.Finding.assessment_id == assessment.id)
    ).all()
    assert (finding.source, finding.affected_component) == (SCAN, WITH_CREDENTIALS)
    assert "Access-Control-Allow-Origin" in finding.title
    session.refresh(finding)
    assert finding.evidence and all(e.tool_execution_id for e in finding.evidence)
    assert report.content_json["confirmed_vulnerabilities"]
    [advice] = report.content_json["remediation"]
    assert "Access-Control-Allow-Origin" in advice["advice"]
    assert not report.content_json["attack_paths"]
