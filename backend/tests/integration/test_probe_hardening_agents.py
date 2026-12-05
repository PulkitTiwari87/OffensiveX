"""Security-review regressions end to end: local raw-socket lab, real Postgres,
scripted stand-in for the model. All secrets are synthetic.
"""

from __future__ import annotations

import json
import re
import socketserver
import threading
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.agents.investigation import run_investigation_agent
from offensivex.agents.recon import run_recon_agent
from offensivex.agents.runtime import AgentOutputContractError
from offensivex.agents.validation import run_validation_agent
from offensivex.agents.vulnerability import run_vulnerability_agent
from offensivex.db import models
from offensivex.observations.normalizer import get_or_create_asset, get_or_create_finding
from offensivex.services import pipeline
from offensivex.tools.adapters.tls_configuration_scan import TlsConfigurationScanAdapter
from offensivex.tools.adapters.tls_configuration_validation import TlsConfigurationValidationCheck
from offensivex.tools.adapters.zap_passive_scan import ZapPassiveScanAdapter
from offensivex.tools.registry import ParsedResult, ScopeViolationError, ToolRegistry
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

SECRET = "SYNTHSECRET"
HEADER_SCAN = "security_header_scan"
HEADER_CHECK = "security_header_validation_check"
HSTS = "Strict-Transport-Security"


def response(status: str, *headers: str, body: str = "ok") -> bytes:
    head = "".join(f"{header}\r\n" for header in headers)
    return f"HTTP/1.1 {status}\r\n{head}\r\n{body}".encode()


class Lab:
    def __init__(self, reply: bytes) -> None:
        self.request_lines: list[str] = []
        lab = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                lab.request_lines.append(self.rfile.readline().decode("latin-1").strip())
                while self.rfile.readline() not in (b"\r\n", b""):
                    pass
                self.wfile.write(reply)

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://localhost:{self.server.server_address[1]}/"


@pytest.fixture
def lab():
    labs: list[Lab] = []

    def factory(reply: bytes) -> Lab:
        labs.append(Lab(reply))
        return labs[-1]

    yield factory
    for item in labs:
        item.server.shutdown()
        item.server.server_close()


def registry() -> Any:
    return pipeline.build_default_registry(allow_private_targets=True)


def scan_all(session: Session, assessment: models.Assessment, url: str) -> Scripted:  # noqa: F811
    llm = Scripted(
        [
            call(HEADER_SCAN, url=url),
            call("cookie_flag_scan", url=url),
            call("cors_scan", url=url),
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
    return llm


def findings(session: Session, assessment: models.Assessment) -> set[tuple[str, str]]:  # noqa: F811
    rows = session.scalars(
        select(models.Finding).where(models.Finding.assessment_id == assessment.id)
    )
    return {(row.source, row.affected_component) for row in rows}


def executions(
    session: Session,  # noqa: F811
    assessment: models.Assessment,
) -> list[models.ToolExecution]:
    return list(
        session.scalars(
            select(models.ToolExecution)
            .join(models.AgentRun, models.ToolExecution.agent_run_id == models.AgentRun.id)
            .where(models.AgentRun.assessment_id == assessment.id)
        )
    )


def header_finding(
    session: Session,  # noqa: F811
    assessment: models.Assessment,
    url: str,
    status: models.FindingStatus,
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
        title=f"Missing security header: {HSTS}",
        severity=models.FindingSeverity.MEDIUM,
        confidence=1.0,
        source=HEADER_SCAN,
        affected_component=HSTS,
    )
    finding.status = status
    session.flush()
    return finding


TLS_SCAN = "tls_configuration_scan"
TLS_CHECK = "tls_configuration_validation_check"
ZAP_SCAN = "zap_passive_scan"
TLS_URLS = ("https://localhost:8443/", "https://localhost:9443/")
TLS_CONDITIONS = ["TLS 1.0 offered", "TLS 1.1 offered"]


class FakeTls(TlsConfigurationScanAdapter):
    """The real plan; synthetic results, and every run is counted."""

    def __init__(self, conditions: list[str] = TLS_CONDITIONS, *, fails: bool = False) -> None:
        super().__init__()
        self.conditions, self.fails = conditions, fails
        self.runs: list[str] = []

    def run(self, plan: Any) -> bytes:
        self.runs.append(plan.request["url"])
        if self.fails:
            raise RuntimeError("synthetic scan failure")
        return json.dumps({"tls_config_conditions": self.conditions}).encode()

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return ParsedResult(capability=self.meta.capability, data=json.loads(raw_artifact))


class FakeZap(ZapPassiveScanAdapter):
    def __init__(self) -> None:
        super().__init__()
        self.runs: list[str] = []

    def run(self, plan: Any) -> bytes:
        url = plan.request["url"]
        self.runs.append(url)
        pages = [{"url": url, "status_code": 200, "conditions": []}]
        return json.dumps({"pages": pages}).encode()


def tls_registry(tls: FakeTls, *more: Any) -> ToolRegistry:
    tool_registry = ToolRegistry(allow_private_targets=True)
    for adapter in (tls, TlsConfigurationValidationCheck(tls), *more):
        tool_registry.register(adapter)
    return tool_registry


def deep_assessment(session: Session) -> models.Assessment:  # noqa: F811
    assessment = make_assessment(session, validation_enabled=True)
    assessment.scan_mode = models.ScanMode.DEEP
    session.flush()
    return assessment


def tls_finding(
    session: Session,  # noqa: F811
    assessment: models.Assessment,
    url: str,
    component: str,
    status: models.FindingStatus,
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
        title=f"TLS configuration: {component}",
        severity=models.FindingSeverity.LOW,
        confidence=1.0,
        source=TLS_SCAN,
        affected_component=component,
    )
    finding.status = status
    session.flush()
    return finding


@pytest.mark.parametrize("verdict", ["rejected", "confirmed", "unresolved"])
def test_a_tls_condition_missing_on_a_re_run_never_rejects_the_finding(
    session: Session,  # noqa: F811
    verdict: str,
) -> None:
    assessment = deep_assessment(session)
    url = TLS_URLS[0]
    finding = tls_finding(
        session, assessment, url, "TLS 1.0 offered", models.FindingStatus.INVESTIGATING
    )

    def validate() -> None:
        run_validation_agent(
            session,
            llm_provider=Scripted([call(TLS_CHECK, url=url), finish(outcome=verdict, notes="n")]),
            tool_registry=tls_registry(FakeTls([])),  # throttled: nothing observed
            assessment=assessment,
            agent_run=new_run(session, assessment, models.AgentType.VALIDATION),
            finding=finding,
        )

    if verdict == "unresolved":
        validate()
        session.refresh(finding)
        assert "not checkable" in finding.evidence[0].excerpt
    else:
        with pytest.raises(AgentOutputContractError):
            validate()
    assert finding.status is models.FindingStatus.INVESTIGATING


@citing
class Pipelined:
    """Stands in for the model across a whole pipeline run."""

    name = "scripted"

    def __init__(self, vulnerability: list[Any]) -> None:
        self.vulnerability = vulnerability

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        if prompt.startswith("You are the Recon"):
            return finish(assets_discovered=0, summary="n")
        if prompt.startswith("You are the Vulnerability"):
            return self.vulnerability.pop(0)
        url = re.search(r'"endpoint_url": "([^"]+)"', prompt)[1]
        capability = re.search(r'"capability": "(\w+)"', prompt)[1]
        if "(turn 1 of" in prompt:
            return call(capability, url=url)
        if prompt.startswith("You are the Investigation"):
            return finish(still_present=True, notes="n")
        return finish(outcome="confirmed", notes="n")


def test_a_pipeline_runs_the_tls_scan_once_per_origin_and_stage(
    session: Session,  # noqa: F811
) -> None:
    assessment = deep_assessment(session)
    tls = FakeTls()
    # The model asks twice for each origin, and once more under another path.
    asked = [*TLS_URLS, *TLS_URLS, f"{TLS_URLS[0]}other"]
    llm = Pipelined(
        [call(TLS_SCAN, url=url) for url in asked] + [finish(findings_discovered=0, summary="n")]
    )

    result = pipeline.run_assessment(
        session, assessment=assessment, llm_provider=llm, tool_registry=tls_registry(tls)
    )

    assert not result.failures, result.failures
    # scan, investigation and validation: once per origin each
    assert sorted(tls.runs) == sorted([*TLS_URLS] * 3)
    rows = session.scalars(
        select(models.Finding).where(models.Finding.assessment_id == assessment.id)
    ).all()
    assert len(rows) == len(TLS_URLS) * len(TLS_CONDITIONS)
    for finding in rows:
        assert len(finding.evidence) == 2
        assert all(e.tool_execution_id and "observed" in e.excerpt for e in finding.evidence)


def test_a_failed_re_check_is_not_repeated_for_the_next_finding(
    session: Session,  # noqa: F811
) -> None:
    assessment = deep_assessment(session)
    url = TLS_URLS[0]
    tls = FakeTls(fails=True)
    rechecks: dict[Any, Any] = {}
    for component in TLS_CONDITIONS:
        finding = tls_finding(session, assessment, url, component, models.FindingStatus.DISCOVERED)
        with pytest.raises(AgentOutputContractError):
            run_investigation_agent(
                session,
                llm_provider=Scripted(
                    [call(TLS_SCAN, url=url), finish(still_present=False, notes="n")]
                ),
                tool_registry=tls_registry(tls),
                assessment=assessment,
                agent_run=new_run(session, assessment, models.AgentType.INVESTIGATION),
                finding=finding,
                rechecks=rechecks,
            )
    assert tls.runs == [url]


def test_the_vulnerability_agent_runs_zap_once_per_origin(
    session: Session,  # noqa: F811
) -> None:
    assessment = deep_assessment(session)
    entry = "https://localhost:8443/a;jsessionid=SYNTHSECRET"
    assessment.target.entry_point = entry
    other = "https://localhost:9443/"
    page = "https://localhost:8443/page"
    for url in (page, other):
        get_or_create_asset(
            session,
            assessment_id=assessment.id,
            asset_type=models.AssetType.ENDPOINT,
            canonical_key=url,
            attributes={},
        )
    zap = FakeZap()
    llm = Scripted(
        [
            call(ZAP_SCAN, url=f"{page}-guess"),  # refused, and does not use up the origin
            call(ZAP_SCAN, url=entry),
            call(ZAP_SCAN, url=page),  # same origin: refused
            call(ZAP_SCAN, url=other),
            finish(findings_discovered=0, summary="n"),
        ]
    )
    run_vulnerability_agent(
        session,
        llm_provider=llm,
        tool_registry=tls_registry(FakeTls(), zap),
        assessment=assessment,
        agent_run=new_run(session, assessment, models.AgentType.VULNERABILITY),
    )
    assert zap.runs == ["https://localhost:8443/a;jsessionid=REDACTED", other]
    assert "already ran" in llm.prompts[3]


@pytest.mark.parametrize(
    ("rule_type", "pattern", "ports"),
    [
        ("path", "/admin", None),
        ("domain", "localhost.", None),
        ("cidr", "not-a-network", None),
        ("domain", "localhost", "90-80"),  # passes the column's shape check
    ],
)
def test_a_stored_exclusion_that_cannot_be_enforced_refuses_every_tool(
    session: Session,  # noqa: F811
    rule_type: str,
    pattern: str,
    ports: str | None,
) -> None:
    """Stored before creation-time validation rejected it (exclude wins)."""
    assessment = deep_assessment(session)
    session.add(
        models.ScopeRule(
            authorization_id=assessment.authorization_id,
            rule_type=rule_type,
            pattern=pattern,
            is_exclusion=True,
            ports=ports,
        )
    )
    session.flush()
    tls = FakeTls()
    run = new_run(session, assessment, models.AgentType.VULNERABILITY)
    with pytest.raises(ScopeViolationError, match="cannot be enforced"):
        tls_registry(tls).execute(
            session,
            capability=TLS_SCAN,
            request={"url": TLS_URLS[0]},
            assessment=assessment,
            agent_run_id=run.id,
        )
    assert tls.runs == []
    [execution] = executions(session, assessment)
    assert execution.status is models.ToolExecutionStatus.DENIED


@pytest.mark.parametrize("reply", [b"", b"HTTP/1.1 200 OK\r\n"])
def test_no_complete_response_is_a_tool_error_and_no_finding(
    session: Session,  # noqa: F811
    lab: Any,
    reply: bytes,
) -> None:
    server = lab(reply)
    assessment = make_assessment(session)
    llm = scan_all(session, assessment, server.url)
    assert findings(session, assessment) == set()
    assert "IncompleteResponseError" in llm.prompts[1]
    assert [e.status for e in executions(session, assessment)] == [
        models.ToolExecutionStatus.KILLED
    ] * 3


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("403 Forbidden", set()),
        ("503 Service Unavailable", set()),
        # A redirect's own cookie counts; its missing headers do not.
        ("302 Found", {("cookie_flag_scan", "sid: HttpOnly")}),
    ],
)
def test_discovery_on_a_non_2xx_response(
    session: Session,  # noqa: F811
    lab: Any,
    status: str,
    expected: set[tuple[str, str]],
) -> None:
    server = lab(response(status, "Set-Cookie: sid=x; SameSite=Lax"))
    assessment = make_assessment(session)
    scan_all(session, assessment, server.url)
    assert findings(session, assessment) == expected


@pytest.mark.parametrize("verdict", ["confirmed", "rejected"])
@pytest.mark.parametrize("status", ["503 Service Unavailable", "301 Moved Permanently"])
def test_a_header_finding_cannot_be_decided_on_a_non_2xx_response(
    session: Session,  # noqa: F811
    lab: Any,
    verdict: str,
    status: str,
) -> None:
    server = lab(response(status))
    assessment = make_assessment(session, validation_enabled=True)
    finding = header_finding(session, assessment, server.url, models.FindingStatus.INVESTIGATING)
    llm = Scripted([call(HEADER_CHECK, url=server.url), finish(outcome=verdict, notes="n")])
    with pytest.raises(AgentOutputContractError):
        run_validation_agent(
            session,
            llm_provider=llm,
            tool_registry=registry(),
            assessment=assessment,
            agent_run=new_run(session, assessment, models.AgentType.VALIDATION),
            finding=finding,
        )
    assert finding.status is models.FindingStatus.INVESTIGATING


def investigate(
    session: Session,  # noqa: F811
    assessment: models.Assessment,
    finding: models.Finding,
    url: str,
    still_present: bool,
) -> Scripted:
    llm = Scripted([call(HEADER_SCAN, url=url), finish(still_present=still_present, notes="n")])
    run_investigation_agent(
        session,
        llm_provider=llm,
        tool_registry=registry(),
        assessment=assessment,
        agent_run=new_run(session, assessment, models.AgentType.INVESTIGATION),
        finding=finding,
    )
    return llm


def test_investigation_leaves_a_finding_unconfirmed_on_an_error_page(
    session: Session,  # noqa: F811
    lab: Any,
) -> None:
    server = lab(response("403 Forbidden"))
    assessment = make_assessment(session)
    finding = header_finding(session, assessment, server.url, models.FindingStatus.DISCOVERED)
    investigate(session, assessment, finding, server.url, still_present=False)
    assert finding.status is models.FindingStatus.SUSPECTED


def test_a_probed_urls_secrets_are_neither_stored_nor_sent_to_the_model(
    session: Session,  # noqa: F811
    lab: Any,
) -> None:
    server = lab(
        response(
            "200 OK",
            f"Location: /next?code={SECRET}",
            f"X-Auth-Token: {SECRET}",
            "Server: nginx/1.18.0",
            body=SECRET,
        )
    )
    assessment = make_assessment(session)
    url = f"{server.url}p?token={SECRET}"
    llm = Scripted(
        [
            call("http_probe", url=url),
            call("http_probe", url=f"{server.url}#access_token={SECRET}"),  # refused
            finish(assets_discovered=1, summary="n"),
        ]
    )
    run = new_run(session, assessment, models.AgentType.RECON)
    run_recon_agent(
        session,
        llm_provider=llm,
        tool_registry=registry(),
        assessment=assessment,
        agent_run=run,
    )
    # The request on the wire is unchanged.
    assert server.request_lines == [f"GET /p?token={SECRET} HTTP/1.1"]
    assert all(SECRET not in prompt for prompt in llm.prompts)
    assets = session.scalars(
        select(models.Asset).where(models.Asset.assessment_id == assessment.id)
    ).all()
    assert f"{server.url}p?token=REDACTED" in {asset.canonical_key for asset in assets}
    observations = session.scalars(
        select(models.Observation)
        .join(models.Asset)
        .where(models.Asset.assessment_id == assessment.id)
    ).all()
    assert observations
    stored = [[a.canonical_key, a.attributes] for a in assets]
    stored += [o.data for o in observations]
    stored += [
        e.argv
        for e in session.scalars(
            select(models.ToolExecution).where(models.ToolExecution.agent_run_id == run.id)
        )
    ]
    assert SECRET not in json.dumps(stored)


@pytest.mark.parametrize("headers", [(), (f"{HSTS}: max-age=1",)])
def test_a_re_check_of_a_redacted_url_runs_but_cannot_clear_the_finding(
    session: Session,  # noqa: F811
    lab: Any,
    headers: tuple[str, ...],
) -> None:
    server = lab(response("200 OK", *headers))
    assessment = make_assessment(session, validation_enabled=True)
    url = f"{server.url}p?token=REDACTED"
    finding = header_finding(session, assessment, url, models.FindingStatus.INVESTIGATING)
    present = not headers
    llm = Scripted(
        [
            call(HEADER_CHECK, url=url),
            finish(outcome="confirmed" if present else "rejected", notes="n"),
        ]
    )

    def validate() -> None:
        run_validation_agent(
            session,
            llm_provider=llm,
            tool_registry=registry(),
            assessment=assessment,
            agent_run=new_run(session, assessment, models.AgentType.VALIDATION),
            finding=finding,
        )

    if present:  # positively observed: still counts
        validate()
        assert finding.status is models.FindingStatus.CONFIRMED
    else:  # the original request cannot be repeated: absence proves nothing
        with pytest.raises(AgentOutputContractError):
            validate()
        assert finding.status is models.FindingStatus.INVESTIGATING
    assert server.request_lines == ["GET /p?token=REDACTED HTTP/1.1"]
