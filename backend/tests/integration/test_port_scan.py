"""Port discovery end to end: real Docker, real Nmap, real PostgreSQL, and a
throwaway lab container this test starts itself. Skips if Docker or the
`offensivex-nmap:latest` image is missing."""

from __future__ import annotations

import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from offensivex.agents.recon import recon_definition, run_recon_agent
from offensivex.agents.runtime import AgentStep, ToolsetMembershipError
from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.services import targets as targets_service
from offensivex.services.pipeline import build_default_registry
from offensivex.services.scope import ScopeRuleInput
from offensivex.tools.registry import IntrusivenessExceededError, ScopeViolationError

pytestmark = pytest.mark.integration

IMAGE = "offensivex-nmap:latest"


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)


@pytest.fixture(scope="module")
def lab_ip():
    """A container listening on TCP 8080 on Docker's default bridge."""
    try:
        if _docker("image", "inspect", IMAGE).returncode != 0:
            pytest.skip(f"{IMAGE} is not built.")
    except FileNotFoundError:
        pytest.skip("Docker is not installed.")
    name = f"offensivex-lab-{uuid.uuid4().hex[:8]}"
    started = _docker(
        "run", "-d", "--rm", "--pull", "never", "--name", name, IMAGE,
        "nc", "-lk", "-p", "8080", "-e", "/bin/cat",
    )  # fmt: skip
    assert started.returncode == 0, started.stderr
    try:
        time.sleep(1)
        yield _docker(
            "inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", name
        ).stdout.strip()
    finally:
        _docker("kill", name)


@pytest.fixture
def session():
    settings = Settings(environment="test")
    url = settings.test_database_url or settings.database_url
    engine = create_engine(url, connect_args={"connect_timeout": 2}, future=True)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL not reachable ({exc.__class__.__name__}).")
    with Session(engine) as s:
        yield s
        s.rollback()
    engine.dispose()


class _Scripted:
    name = "scripted"

    def __init__(self, steps: list[AgentStep]) -> None:
        self._steps = list(steps)

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        return self._steps.pop(0)


def _assessment(session: Session, ip: str, mode: models.ScanMode) -> models.Assessment:
    target = targets_service.create_target(
        session, name=f"ports-{uuid.uuid4().hex[:8]}.test", type_="web_application"
    )
    now = datetime.now(UTC)
    authorization = targets_service.submit_authorization(
        session,
        target_id=target.id,
        scope_rules=[ScopeRuleInput(rule_type="cidr", pattern=f"{ip}/32", ports="8080-8081")],
        attestation="Throwaway lab container started by this test",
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
        scan_mode=mode,
    )
    session.add(assessment)
    session.flush()
    return assessment


def _run(session: Session, assessment: models.Assessment, ip: str, ports: str) -> None:
    run = models.AgentRun(
        assessment_id=assessment.id,
        agent_type=models.AgentType.RECON,
        status=models.AgentRunStatus.QUEUED,
    )
    session.add(run)
    session.flush()
    run_recon_agent(
        session,
        llm_provider=_Scripted(
            [
                AgentStep(
                    action="call_tool", capability="port_scan", request={"host": ip, "ports": ports}
                ),
                AgentStep(action="finish", output={"assets_discovered": 1, "summary": "done"}),
            ]
        ),
        tool_registry=build_default_registry(allow_private_targets=True),
        assessment=assessment,
        agent_run=run,
    )


def test_deep_scan_records_the_open_port_only(session: Session, lab_ip: str) -> None:
    assessment = _assessment(session, lab_ip, models.ScanMode.DEEP)

    _run(session, assessment, lab_ip, "8080-8081")

    assets = session.query(models.Asset).filter_by(assessment_id=assessment.id).all()
    assert sorted((a.asset_type.value, a.canonical_key) for a in assets) == [
        ("host", lab_ip),
        ("port", f"{lab_ip}:8080"),
    ]
    port_asset = next(a for a in assets if a.asset_type is models.AssetType.PORT)
    observation = session.query(models.Observation).filter_by(asset_id=port_asset.id).one()
    assert observation.type is models.ObservationType.PORT_DISCOVERED
    assert observation.tool_execution_id is not None


def test_a_port_outside_scope_is_denied_and_nothing_is_scanned(
    session: Session, lab_ip: str
) -> None:
    assessment = _assessment(session, lab_ip, models.ScanMode.DEEP)

    with pytest.raises(ScopeViolationError):
        _run(session, assessment, lab_ip, "8080-8082")
    assert session.query(models.Asset).filter_by(assessment_id=assessment.id).count() == 0


def test_a_target_the_sandbox_cannot_reach_does_not_fail_the_run(session: Session) -> None:
    """Loopback is a limit of the tool, not a scope violation: the agent is told
    and carries on, and the audit row must not say scope denied it."""
    assessment = _assessment(session, "127.0.0.1", models.ScanMode.DEEP)

    _run(session, assessment, "127.0.0.1", "8080")  # raised ScopeViolationError before the fix

    execution = (
        session.query(models.ToolExecution)
        .join(models.AgentRun)
        .filter(models.AgentRun.assessment_id == assessment.id)
        .one()
    )
    assert execution.scope_decision is models.ScopeDecision.ALLOWED
    assert execution.status is models.ToolExecutionStatus.KILLED


def test_standard_scans_do_not_offer_port_scanning(session: Session, lab_ip: str) -> None:
    assessment = _assessment(session, lab_ip, models.ScanMode.STANDARD)

    with pytest.raises(ToolsetMembershipError):
        _run(session, assessment, lab_ip, "8080")
    # ...and the registry refuses it independently of the agent's toolset.
    with pytest.raises(IntrusivenessExceededError):
        build_default_registry(allow_private_targets=True).execute(
            session,
            capability="port_scan",
            request={"host": lab_ip, "ports": "8080"},
            assessment=assessment,
        )
    assert "port_scan" not in recon_definition(models.ScanMode.STANDARD).allowed_capabilities
    assert "port_scan" not in recon_definition(models.ScanMode.QUICK).allowed_capabilities
    assert "port_scan" in recon_definition(models.ScanMode.DEEP).allowed_capabilities
