"""Version-match CVE findings end to end (docs/security/version-cve-matching.md
sections 4.3-4.6): finding-class routing, the fingerprint observation, the
matcher step and the re-check, against real Postgres and a local lab server.

Every CVE record, score and description here is synthetic.
"""

from __future__ import annotations

import re
import threading
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, delete, func, select, text
from sqlalchemy.orm import Session

from offensivex.agents.investigation import FindingClassNotSupportedError, run_investigation_agent
from offensivex.agents.recon import run_recon_agent
from offensivex.agents.runtime import AgentStep
from offensivex.agents.validation import run_validation_agent
from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.fingerprint.rules import MAX_VERSIONS_PER_PRODUCT
from offensivex.observations.normalizer import (
    get_or_create_asset,
    get_or_create_finding,
    write_observation,
)
from offensivex.reporting.builder import build_report_data, render_markdown
from offensivex.services import pipeline
from offensivex.services import targets as targets_service
from offensivex.services.events import list_assessment_events
from offensivex.services.scope import ScopeRuleInput
from offensivex.tools.adapters.http_probe import HttpProbeAdapter
from offensivex.tools.adapters.security_header_scan import SecurityHeaderScanAdapter
from offensivex.tools.adapters.security_header_validation import SecurityHeaderValidationCheck
from offensivex.tools.registry import ToolRegistry
from offensivex.vuln_match import importer, matcher
from tests.integration.citing import citing
from tests.unit.test_cve_importer import APACHE, NGINX, PHP, cve, match, node, write_feed

pytestmark = pytest.mark.integration

LAB_PORTS = "1024-65535"
CHECK = "security_header_validation_check"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


# --- synthetic CVE data -----------------------------------------------------


def metrics(score: float) -> dict[str, Any]:
    data = {"vectorString": VECTOR, "baseScore": score}
    return {"cvssMetricV31": [{"type": "Primary", "cvssData": data}]}


def synthetic_feed(path: Path) -> Path:
    """nginx 1.18.0 matches two scored records and one unscored one."""
    old = {"versionEndExcluding": "1.0.0"}
    new = {"versionEndExcluding": "2.0.0"}
    cwe = [{"type": "Primary", "description": [{"lang": "en", "value": "CWE-94"}]}]
    return write_feed(
        path,
        cve(1, match(NGINX, **new), metrics=metrics(9.8), weaknesses=cwe),
        cve(2, match(NGINX, **new), metrics=metrics(5.3)),
        cve(3, match(NGINX, **new)),  # no CVSS: unscored, no finding
        cve(4, match(NGINX, **old), metrics=metrics(9.8)),  # not affected
        cve(  # negated: never evaluated, whatever its bound says
            6,
            configurations=[
                {"negate": True, "nodes": [node(match(NGINX, versionEndExcluding="9.0.0"))]}
            ],
            metrics=metrics(9.8),
        ),
        cve(5, match(APACHE, **old), match(PHP, **old)),
    )


# --- fixtures and helpers ---------------------------------------------------


@pytest.fixture
def db_engine() -> Generator[Any, None, None]:
    settings = Settings(environment="test")
    url = settings.test_database_url or settings.database_url
    engine = create_engine(url, connect_args={"connect_timeout": 2})
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL is not reachable ({exc.__class__.__name__}).")
    yield engine
    engine.dispose()


def _clear_snapshot(engine: Any) -> None:
    with Session(engine) as db:
        db.execute(delete(models.CveSnapshot))
        db.commit()


@pytest.fixture
def session(db_engine: Any) -> Generator[Session, None, None]:
    _clear_snapshot(db_engine)  # the snapshot is global
    with Session(db_engine) as s:
        yield s
        s.rollback()
    _clear_snapshot(db_engine)


@pytest.fixture
def cve_data(session: Session, tmp_path: Path) -> models.CveSnapshot:
    parsed = importer.parse_feeds([synthetic_feed(tmp_path / "synthetic.json.gz")])
    snapshot = importer.replace_snapshot(session, parsed, actor_username="cli:synthetic")
    session.commit()
    return snapshot


class Lab:
    """A local server. `banner` and `powered_by` can be changed mid-test."""

    def __init__(self, banner: str | None) -> None:
        self.banner = banner
        self.powered_by: str | None = None
        # path -> (banner, X-Powered-By), overriding the two above
        self.by_path: dict[str, tuple[str | None, str | None]] = {}
        self.paths: list[str] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def version_string(self) -> str:
                return lab.by_path.get(self.path, (lab.banner, None))[0] or "lab"

            def do_GET(self) -> None:  # noqa: N802
                lab.paths.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Set-Cookie", "sid=synthetic-secret; HttpOnly")
                powered_by = lab.by_path.get(self.path, (None, lab.powered_by))[1]
                if powered_by:
                    self.send_header("X-Powered-By", powered_by)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: Any) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def url(self, path: str = "/") -> str:
        return f"http://localhost:{self.port}{path}"


@pytest.fixture
def lab() -> Generator[Any, None, None]:
    labs: list[Lab] = []

    def factory(banner: str | None = "nginx/1.18.0") -> Lab:
        labs.append(Lab(banner))
        return labs[-1]

    yield factory
    for item in labs:
        item.server.shutdown()
        item.server.server_close()


def make_assessment(session: Session, *, validation_enabled: bool = False) -> models.Assessment:
    target = targets_service.create_target(
        session, name=f"cve-{uuid.uuid4().hex[:8]}.test", type_="web_application"
    )
    now = datetime.now(UTC)
    authorization = targets_service.submit_authorization(
        session,
        target_id=target.id,
        scope_rules=[ScopeRuleInput(rule_type="domain", pattern="localhost", ports=LAB_PORTS)],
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
        validation_enabled=validation_enabled,
    )
    session.add(assessment)
    session.flush()
    return assessment


def new_run(
    session: Session, assessment: models.Assessment, kind: models.AgentType
) -> models.AgentRun:
    run = models.AgentRun(
        assessment_id=assessment.id, agent_type=kind, status=models.AgentRunStatus.QUEUED
    )
    session.add(run)
    session.flush()
    return run


def call(capability: str, **request: Any) -> AgentStep:
    return AgentStep(action="call_tool", capability=capability, request=request)


def finish(**output: Any) -> AgentStep:
    return AgentStep(action="finish", output=output)


@citing
class Scripted:
    name = "scripted"

    def __init__(self, steps: list[AgentStep]) -> None:
        self.steps = list(steps)
        self.prompts: list[str] = []

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        self.prompts.append(prompt)
        return self.steps.pop(0)


@citing
class PipelineModel:
    """Plays each agent by reading the prompt. `urls=[]` probes nothing."""

    name = "scripted"

    def __init__(self, urls: list[str]) -> None:
        self._urls = urls

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        found = re.search(r"\(turn (\d+) of", prompt)
        assert found is not None
        turn = int(found.group(1))
        url = self._urls[0] if self._urls else ""
        if prompt.startswith("You are the Recon Agent"):
            plan = [call("http_probe", url=item) for item in self._urls]
            plan.append(finish(assets_discovered=1, summary="mapped"))
        elif prompt.startswith("You are the Vulnerability Agent"):
            plan = [call("security_header_scan", url=url)] if url else []
            plan.append(finish(findings_discovered=3, summary="scanned"))
        elif prompt.startswith("You are the Investigation Agent"):
            plan = [
                call("security_header_scan", url=url),
                finish(still_present=True, notes="rechecked"),
            ]
        else:
            plan = [call(CHECK, url=url), finish(outcome="confirmed", notes="holds")]
        return plan[turn - 1]


def run_pipeline(
    session: Session, assessment: models.Assessment, urls: list[str]
) -> pipeline.PipelineResult:
    return pipeline.run_assessment(
        session,
        assessment=assessment,
        llm_provider=PipelineModel(urls),
        allow_private_targets=True,
    )


def findings(
    session: Session, assessment: models.Assessment, source: str = "cve_version_match"
) -> list[models.Finding]:
    return list(
        session.scalars(
            select(models.Finding)
            .where(
                models.Finding.assessment_id == assessment.id,
                models.Finding.source == source,
            )
            .order_by(models.Finding.affected_component)
        )
    )


def observations(
    session: Session, assessment: models.Assessment, source: str
) -> list[models.Observation]:
    return list(
        session.scalars(
            select(models.Observation)
            .join(models.Asset)
            .where(
                models.Asset.assessment_id == assessment.id,
                models.Observation.type == models.ObservationType.TECHNOLOGY_DISCOVERED,
                models.Observation.source == source,
            )
        )
    )


def step_run(session: Session, result: pipeline.PipelineResult) -> models.AgentRun:
    (outcome,) = [s for s in result.stages if s.agent == "cve_match"]
    run = session.get(models.AgentRun, uuid.UUID(outcome.agent_run_id))
    assert run is not None
    return run


def executions(session: Session, run: models.AgentRun) -> list[models.ToolExecution]:
    return list(
        session.scalars(
            select(models.ToolExecution).where(models.ToolExecution.agent_run_id == run.id)
        )
    )


# --- routing: the agents refuse any other finding class -----------------------


def make_cve_finding(
    session: Session,
    assessment: models.Assessment,
    url: str,
    status: models.FindingStatus,
) -> models.Finding:
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.SERVICE,
        canonical_key=url,
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="CVE-2099-0001: nginx 1.18.0",
        severity=models.FindingSeverity.CRITICAL,
        confidence=0.5,
        source="cve_version_match",
        affected_component="CVE-2099-0001 (nginx 1.18.0)",
    )
    finding.status = status
    session.flush()
    return finding


@pytest.mark.parametrize(
    "status",
    [
        models.FindingStatus.DISCOVERED,
        models.FindingStatus.SUSPECTED,
        models.FindingStatus.INVESTIGATING,  # the one that could really be demoted
    ],
)
def test_investigation_refuses_a_cve_finding_before_any_call(
    session: Session, lab: Any, status: models.FindingStatus
) -> None:
    url = lab().url()
    assessment = make_assessment(session)
    finding = make_cve_finding(session, assessment, url, status)
    run = new_run(session, assessment, models.AgentType.INVESTIGATION)
    llm = Scripted([])
    registry = ToolRegistry(allow_private_targets=True)
    registry.register(SecurityHeaderScanAdapter())

    with pytest.raises(FindingClassNotSupportedError):
        run_investigation_agent(
            session,
            llm_provider=llm,
            tool_registry=registry,
            assessment=assessment,
            agent_run=run,
            finding=finding,
        )

    assert llm.prompts == []
    assert executions(session, run) == []
    assert run.status is models.AgentRunStatus.QUEUED
    assert finding.status is status
    assert finding.evidence == []


def test_validation_refuses_a_cve_finding_before_any_call(session: Session, lab: Any) -> None:
    url = lab().url()
    assessment = make_assessment(session, validation_enabled=True)
    finding = make_cve_finding(session, assessment, url, models.FindingStatus.INVESTIGATING)
    run = new_run(session, assessment, models.AgentType.VALIDATION)
    llm = Scripted([])
    registry = ToolRegistry(allow_private_targets=True)
    registry.register(SecurityHeaderValidationCheck())

    with pytest.raises(FindingClassNotSupportedError):
        run_validation_agent(
            session,
            llm_provider=llm,
            tool_registry=registry,
            assessment=assessment,
            agent_run=run,
            finding=finding,
        )

    assert llm.prompts == []
    assert executions(session, run) == []
    assert run.status is models.AgentRunStatus.QUEUED
    assert finding.status is models.FindingStatus.INVESTIGATING
    assert finding.evidence == []


# --- recon normalizer -------------------------------------------------------


def test_recon_writes_a_fingerprint_observation_and_no_finding(session: Session, lab: Any) -> None:
    server = lab()
    server.powered_by = "PHP"  # named, version unreadable
    url = server.url("/status")
    assessment = make_assessment(session)
    run = new_run(session, assessment, models.AgentType.RECON)
    registry = ToolRegistry(allow_private_targets=True)
    registry.register(HttpProbeAdapter())

    run_recon_agent(
        session,
        llm_provider=Scripted(
            [call("http_probe", url=url), finish(assets_discovered=1, summary="done")]
        ),
        tool_registry=registry,
        assessment=assessment,
        agent_run=run,
    )

    (execution,) = executions(session, run)
    found = {o.data["product"]: o for o in observations(session, assessment, "http_probe")}
    assert set(found) == {"nginx", "php"}
    nginx = found["nginx"]
    assert nginx.data == {
        "url": url,
        "product": "nginx",
        "version": "1.18.0",
        "distro_marker": False,
        "header": "server",
        "raw": "nginx/1.18.0",
    }
    assert found["php"].data["version"] is None
    assert nginx.tool_execution_id == execution.id
    assert nginx.asset.asset_type is models.AssetType.SERVICE
    assert nginx.asset.canonical_key == f"http://localhost:{server.port}"
    assert all("synthetic-secret" not in str(o.data) for o in found.values())
    assert findings(session, assessment) == []


# --- the pipeline step ------------------------------------------------------


def test_pipeline_end_to_end_matches_rechecks_and_leaves_header_findings_alone(
    session: Session, lab: Any, cve_data: models.CveSnapshot
) -> None:
    server = lab()
    url = server.url("/status")
    assessment = make_assessment(session, validation_enabled=True)

    result = run_pipeline(session, assessment, [url])

    assert result.final_status is models.AssessmentStatus.COMPLETED, result.failures
    assert [s.agent for s in result.stages][:3] == ["recon", "vulnerability", "cve_match"]

    # Header findings behave as before, and only they reach the two agents.
    header = findings(session, assessment, "security_header_scan")
    assert [f.status for f in header] == [models.FindingStatus.CONFIRMED] * 3
    header_ids = sorted(str(f.id) for f in header)
    for agent in ("investigation", "validation"):
        assert sorted(s.subject or "" for s in result.stages if s.agent == agent) == header_ids

    critical, medium = findings(session, assessment)
    assert critical.affected_component == "CVE-2099-0001 (nginx 1.18.0)"
    assert (critical.cve, critical.cwe) == ("CVE-2099-0001", "CWE-94")
    assert (critical.cvss_score, critical.cvss_vector) == (9.8, VECTOR)
    assert critical.description == "synthetic record 1"
    assert critical.severity is models.FindingSeverity.CRITICAL
    assert medium.severity is models.FindingSeverity.MEDIUM
    assert medium.cwe is None
    assert critical.confidence == medium.confidence == 0.5
    assert critical.source_reference == cve_data.sha256
    assert critical.asset.canonical_key == f"http://localhost:{server.port}"

    run = step_run(session, result)
    assert run.agent_type is models.AgentType.VULNERABILITY
    assert run.status is models.AgentRunStatus.SUCCEEDED and run.error is None
    assert run.started_at is not None and run.finished_at is not None

    (probe,) = executions(session, run)  # one request, not one per CVE
    assert probe.capability == "http_probe" and probe.argv["request"]["url"] == url
    (fingerprinted,) = observations(session, assessment, "http_probe")
    for finding in (critical, medium):
        assert finding.status is models.FindingStatus.INVESTIGATING
        seen = {e.tool_execution_id: e for e in finding.evidence}
        assert set(seen) == {fingerprinted.tool_execution_id, probe.id}
        assert {e.kind for e in finding.evidence} == {models.EvidenceKind.HEADER}
        assert all("nginx/1.18.0" in e.excerpt for e in finding.evidence)

    (outcome,) = observations(session, assessment, "cve_version_match")
    assert outcome.tool_execution_id == fingerprinted.tool_execution_id
    assert outcome.data == {
        "url": url,
        "product": "nginx",
        "version": "1.18.0",
        "distro_marker": False,
        "result": "matched",
        "reason": None,
        "matched": 3,
        "unscored": 1,
        "unchecked": 1,
        "snapshot_sha256": cve_data.sha256,
    }

    feed = list_assessment_events(session, assessment_id=assessment.id)
    assert any(
        e.type == "tool.started" and e.payload["tool_execution_id"] == str(probe.id) for e in feed
    )


def test_distribution_marker_lowers_confidence(
    session: Session, lab: Any, cve_data: models.CveSnapshot
) -> None:
    server = lab("nginx/1.18.0 (Ubuntu)")
    assessment = make_assessment(session)
    run_pipeline(session, assessment, [server.url()])
    matched = findings(session, assessment)
    assert [f.confidence for f in matched] == [0.3, 0.3]


@pytest.mark.parametrize(
    ("banner", "powered_by", "expected", "reason"),
    [
        ("nginx/2.5.0", None, "not_checked", "some CVE records could not be evaluated"),
        ("Apache/2.4.1", None, "no_match", None),
        (None, "PHP", "not_checked", "version unknown"),
    ],
)
def test_nothing_matched_creates_no_finding_and_no_recheck(
    session: Session,
    lab: Any,
    cve_data: models.CveSnapshot,
    banner: str | None,
    powered_by: str | None,
    expected: str,
    reason: str | None,
) -> None:
    server = lab(banner)
    server.powered_by = powered_by
    assessment = make_assessment(session)

    result = run_pipeline(session, assessment, [server.url()])

    assert result.final_status is models.AssessmentStatus.COMPLETED
    (outcome,) = observations(session, assessment, "cve_version_match")
    assert (outcome.data["result"], outcome.data["reason"]) == (expected, reason)
    assert findings(session, assessment) == []
    assert executions(session, step_run(session, result)) == []


def test_no_snapshot_is_not_checked_and_header_scanning_is_unaffected(
    session: Session, lab: Any
) -> None:
    server = lab()
    assessment = make_assessment(session)

    result = run_pipeline(session, assessment, [server.url()])

    assert result.final_status is models.AssessmentStatus.COMPLETED
    assert findings(session, assessment) == []
    (outcome,) = observations(session, assessment, "cve_version_match")
    assert outcome.data["result"] == "not_checked"
    assert outcome.data["reason"] == "no CVE data"
    assert outcome.data["snapshot_sha256"] is None
    assert executions(session, step_run(session, result)) == []
    header = findings(session, assessment, "security_header_scan")
    assert [f.status for f in header] == [models.FindingStatus.INVESTIGATING] * 3


def test_a_version_not_seen_again_stays_suspected(
    session: Session, lab: Any, cve_data: models.CveSnapshot, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = lab()
    assessment = make_assessment(session)
    original = matcher.match_assessment

    def match_then_upgrade(*args: Any) -> Any:
        services = original(*args)
        server.banner = "nginx/1.26.0"
        return services

    monkeypatch.setattr(matcher, "match_assessment", match_then_upgrade)

    result = run_pipeline(session, assessment, [server.url()])

    assert result.final_status is models.AssessmentStatus.COMPLETED
    assert step_run(session, result).status is models.AgentRunStatus.SUCCEEDED
    matched = findings(session, assessment)
    assert [f.status for f in matched] == [models.FindingStatus.SUSPECTED] * 2
    assert [len(f.evidence) for f in matched] == [1, 1]


def plant_fingerprint(session: Session, assessment: models.Assessment, url: str) -> None:
    """A fingerprint observation whose URL the scope does not cover."""
    run = new_run(session, assessment, models.AgentType.RECON)
    run.status = models.AgentRunStatus.SUCCEEDED
    execution = models.ToolExecution(
        agent_run_id=run.id,
        tool_name="http_probe",
        capability="http_probe",
        scope_decision=models.ScopeDecision.ALLOWED,
        status=models.ToolExecutionStatus.COMPLETED,
    )
    session.add(execution)
    session.flush()
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.SERVICE,
        canonical_key=url.rstrip("/"),
        attributes={},
    )
    write_observation(
        session,
        observation_type=models.ObservationType.TECHNOLOGY_DISCOVERED,
        source="http_probe",
        asset=asset,
        tool_execution_id=execution.id,
        confidence=1.0,
        data={
            "url": url,
            "product": "nginx",
            "version": "1.18.0",
            "distro_marker": False,
            "header": "server",
            "raw": "nginx/1.18.0",
        },
    )


def test_an_out_of_scope_recheck_is_denied_and_visible(
    session: Session, lab: Any, cve_data: models.CveSnapshot
) -> None:
    server = lab()
    assessment = make_assessment(session)  # scope names `localhost`, not 127.0.0.1
    plant_fingerprint(session, assessment, f"http://127.0.0.1:{server.port}/")

    result = run_pipeline(session, assessment, [])

    assert result.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert server.paths == []  # nothing was sent
    run = step_run(session, result)
    assert run.status is models.AgentRunStatus.FAILED
    assert run.error is not None and "ScopeViolationError" in run.error
    (probe,) = executions(session, run)
    assert probe.status is models.ToolExecutionStatus.DENIED
    matched = findings(session, assessment)
    assert [f.status for f in matched] == [models.FindingStatus.SUSPECTED] * 2
    assert [len(f.evidence) for f in matched] == [1, 1]


def test_a_failing_recheck_request_leaves_findings_suspected(
    session: Session, cve_data: models.CveSnapshot
) -> None:
    import socket

    with socket.socket() as probe_socket:  # a port that is certainly closed
        probe_socket.bind(("127.0.0.1", 0))
        port = probe_socket.getsockname()[1]
    assessment = make_assessment(session)
    plant_fingerprint(session, assessment, f"http://localhost:{port}/")

    result = run_pipeline(session, assessment, [])

    assert result.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    run = step_run(session, result)
    assert run.status is models.AgentRunStatus.FAILED and "ToolRunError" in (run.error or "")
    (execution,) = executions(session, run)
    assert execution.status is models.ToolExecutionStatus.KILLED
    assert {f.status for f in findings(session, assessment)} == {models.FindingStatus.SUSPECTED}


def test_a_match_step_that_raises_completes_with_errors(
    session: Session, lab: Any, cve_data: models.CveSnapshot, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = lab()
    assessment = make_assessment(session)
    original = matcher.match_assessment

    def match_then_fail(*args: Any) -> Any:
        original(*args)
        raise RuntimeError("synthetic matcher failure")

    monkeypatch.setattr(matcher, "match_assessment", match_then_fail)

    result = run_pipeline(session, assessment, [server.url()])

    assert result.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert [s.agent for s in result.failures] == ["cve_match"]
    run = step_run(session, result)
    assert run.status is models.AgentRunStatus.FAILED and run.error == "RuntimeError"
    assert findings(session, assessment) == []  # the half-done match was rolled back
    header = findings(session, assessment, "security_header_scan")
    assert [f.status for f in header] == [models.FindingStatus.INVESTIGATING] * 3


def test_no_fingerprint_means_no_step(
    session: Session, lab: Any, cve_data: models.CveSnapshot
) -> None:
    server = lab(banner=None)
    assessment = make_assessment(session)
    result = run_pipeline(session, assessment, [server.url()])
    assert "cve_match" not in [s.agent for s in result.stages]
    assert (
        session.scalar(
            select(func.count())
            .select_from(models.AgentRun)
            .where(
                models.AgentRun.assessment_id == assessment.id,
                models.AgentRun.agent_type == models.AgentType.VULNERABILITY,
            )
        )
        == 1
    )


# --- caps and conflicting versions --------------------------------------------


def test_conflicting_versions_across_paths_are_capped_and_not_checked(
    session: Session, lab: Any, cve_data: models.CveSnapshot
) -> None:
    server = lab()
    urls = []
    for index in range(1, 6):
        server.by_path[f"/v{index}"] = (f"nginx/1.0.{index}", None)
        urls.append(server.url(f"/v{index}"))
    assessment = make_assessment(session)

    result = run_pipeline(session, assessment, urls)

    seen = observations(session, assessment, "http_probe")
    assert len({o.data["version"] for o in seen}) == MAX_VERSIONS_PER_PRODUCT
    outcomes = observations(session, assessment, "cve_version_match")
    assert [(o.data["result"], o.data["reason"]) for o in outcomes] == [
        ("not_checked", "conflicting versions announced")
    ] * MAX_VERSIONS_PER_PRODUCT
    assert findings(session, assessment) == []
    assert executions(session, step_run(session, result)) == []


def test_a_recheck_announcing_two_versions_moves_nothing(
    session: Session, lab: Any, cve_data: models.CveSnapshot, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = lab()
    assessment = make_assessment(session)
    original = matcher.match_assessment

    def match_then_conflict(*args: Any) -> Any:
        services = original(*args)
        server.banner = "nginx/1.18.0 nginx/1.26.0"
        return services

    monkeypatch.setattr(matcher, "match_assessment", match_then_conflict)

    run_pipeline(session, assessment, [server.url()])

    matched = findings(session, assessment)
    assert [f.status for f in matched] == [models.FindingStatus.SUSPECTED] * 2


def test_findings_per_service_are_capped_by_severity_and_the_omission_is_reported(
    session: Session, lab: Any, cve_data: models.CveSnapshot, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(matcher, "MAX_FINDINGS_PER_SERVICE", 1)
    server = lab()
    assessment = make_assessment(session)

    run_pipeline(session, assessment, [server.url()])

    (kept,) = findings(session, assessment)
    assert kept.severity is models.FindingSeverity.CRITICAL
    (outcome,) = observations(session, assessment, "cve_version_match")
    assert (outcome.data["matched"], outcome.data["omitted"]) == (3, 1)
    data = build_report_data(session, assessment)
    assert data["technologies"][0]["omitted"] == 1
    markdown = render_markdown(data)
    for title in ("Technologies", "Findings"):
        section = markdown.split(f"## {title}\n", 1)[1].split("\n## ", 1)[0]
        assert "1 further version match(es)" in section


def test_a_version_seen_only_on_another_path_is_rechecked_there(
    session: Session, lab: Any, tmp_path: Path
) -> None:
    feed = write_feed(
        tmp_path / "synthetic.json.gz",
        cve(1, match(NGINX, versionEndExcluding="2.0.0"), metrics=metrics(9.8)),
        cve(2, match(PHP, versionEndExcluding="2.0.0"), metrics=metrics(7.5)),
        cve(3, match(APACHE, versionEndExcluding="1.0.0")),
    )
    importer.replace_snapshot(session, importer.parse_feeds([feed]), actor_username="cli:synthetic")
    session.commit()
    server = lab()
    server.by_path["/a"] = ("nginx/1.18.0", None)
    server.by_path["/b"] = (None, "PHP/1.5.0")
    assessment = make_assessment(session)

    result = run_pipeline(session, assessment, [server.url("/a"), server.url("/b")])

    matched = findings(session, assessment)
    assert [f.status for f in matched] == [models.FindingStatus.INVESTIGATING] * 2
    probes = executions(session, step_run(session, result))
    assert sorted(p.argv["request"]["url"] for p in probes) == [
        server.url("/a"),
        server.url("/b"),
    ]
