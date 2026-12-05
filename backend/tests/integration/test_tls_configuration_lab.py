"""The TLS configuration check end to end: real testssl.sh behind the real egress
filter, against TLS servers in containers on a throwaway lab network. Nothing
public is contacted. Needs Docker, the pinned testssl.sh and Squid images,
`offensivex-api:latest` (the lab server) and Postgres; skips without them.
"""

from __future__ import annotations

import subprocess
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.agents.investigation import run_investigation_agent
from offensivex.agents.validation import run_validation_agent
from offensivex.agents.vulnerability import run_vulnerability_agent
from offensivex.db import models
from offensivex.sandbox.egress import PROXY_IMAGE
from offensivex.services import targets as targets_service
from offensivex.services.targets import ScopeRuleInput
from offensivex.tools.adapters.tls_configuration_scan import IMAGE, TlsConfigurationScanAdapter
from offensivex.tools.adapters.tls_configuration_validation import TlsConfigurationValidationCheck
from offensivex.tools.registry import ToolRegistry
from tests.integration.test_llm_agent_safety import (
    Scripted,
    call,
    db_engine,  # noqa: F401 - fixture
    finish,
    new_run,
    session,  # noqa: F401 - fixture
    settings,  # noqa: F401 - fixture
)

pytestmark = pytest.mark.integration

SCAN = "tls_configuration_scan"
CHECK = "tls_configuration_validation_check"
HOST = "tls-lab.example.test"
URL = f"https://{HOST}:8443/"
_LAB_IMAGE = "offensivex-api:latest"

# Synthetic lab server with a throwaway certificate made inside the container.
_SERVER = """
import socket, ssl, subprocess, sys, threading, warnings
warnings.simplefilter("ignore")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/tmp/k",
                "-out", "/tmp/c", "-days", "30", "-subj", "/CN=tls-lab.example.test"],
               check=True, capture_output=True)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
if sys.argv[1] == "weak":
    c.set_ciphers("ALL:@SECLEVEL=0")
    c.minimum_version = ssl.TLSVersion.TLSv1
else:
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
c.load_cert_chain("/tmp/c", "/tmp/k")
s = socket.create_server(("0.0.0.0", 8443), backlog=128)
def serve(conn):
    try:
        conn.settimeout(5)
        with c.wrap_socket(conn, server_side=True) as t:
            t.recv(1024)
    except OSError:
        pass
    finally:
        conn.close()
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
"""


def _docker(*args: str) -> str:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["docker", *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return done.stdout.strip()


@pytest.fixture(scope="module", autouse=True)
def _require_docker_and_images() -> None:
    try:
        _docker("info")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"Docker is not reachable ({exc.__class__.__name__}).")
    for image in (IMAGE, PROXY_IMAGE, _LAB_IMAGE):
        try:
            _docker("image", "inspect", image)
        except subprocess.CalledProcessError:
            pytest.skip(f"{image!r} is not present locally.")


@pytest.fixture(scope="module")
def lab() -> Iterator[tuple[str, str, dict[str, str]]]:
    """(network name, its subnet, {mode: server address})."""
    token = uuid.uuid4().hex[:8]
    network = f"ox-tlsconf-lab-{token}"
    names = {mode: f"ox-tlsconf-{mode}-{token}" for mode in ("weak", "strong")}
    try:
        _docker("network", "create", network)
        addresses = {}
        for mode, name in names.items():
            _docker(
                "run", "-d", "--pull", "never", "--name", name, "--network", network,
                _LAB_IMAGE, "python", "-c", _SERVER, mode,
            )  # fmt: skip
            addresses[mode] = _docker(
                "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name
            )
        for name in names.values():
            _docker(
                "exec", name, "python", "-c",
                "import socket,time\n"
                "for _ in range(50):\n"
                "    try: socket.create_connection(('127.0.0.1', 8443), 1).close(); break\n"
                "    except OSError: time.sleep(0.2)\n"
                "else: raise SystemExit(1)",
            )  # fmt: skip
        subnet = _docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Subnet}}", network)
        yield network, subnet, addresses
    finally:
        for args in (
            *(("rm", "-f", "-v", n) for n in names.values()),
            ("network", "rm", network),
        ):
            subprocess.run(["docker", *args], capture_output=True, check=False)  # noqa: S603, S607


def _assessment(session: Session, subnet: str) -> models.Assessment:  # noqa: F811
    """A deep assessment whose scope names the lab host and its private subnet."""
    target = targets_service.create_target(
        session, name=f"tlsconf-{uuid.uuid4().hex[:8]}.test", type_="web_application"
    )
    now = datetime.now(UTC)
    authorization = targets_service.submit_authorization(
        session,
        target_id=target.id,
        scope_rules=[
            ScopeRuleInput(rule_type="domain", pattern=HOST, ports="8443"),
            ScopeRuleInput(rule_type="cidr", pattern=subnet, ports="8443"),
        ],
        attestation="synthetic local lab",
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
        scan_mode=models.ScanMode.DEEP,
        validation_enabled=True,
    )
    session.add(assessment)
    session.flush()
    return assessment


def _registry(network: str, address: str) -> ToolRegistry:
    scanner = TlsConfigurationScanAdapter(lambda _host: [address], egress_network=network)
    registry = ToolRegistry(allow_private_targets=True)
    registry.register(scanner)
    registry.register(TlsConfigurationValidationCheck(scanner))
    return registry


def _scan(
    session: Session,  # noqa: F811
    assessment: models.Assessment,
    registry: ToolRegistry,
) -> list[models.Finding]:
    run_vulnerability_agent(
        session,
        llm_provider=Scripted([call(SCAN, url=URL), finish(findings_discovered=0, summary="ok")]),
        tool_registry=registry,
        assessment=assessment,
        agent_run=new_run(session, assessment, models.AgentType.VULNERABILITY),
    )
    execution = session.scalars(
        select(models.ToolExecution)
        .join(models.AgentRun)
        .where(models.AgentRun.assessment_id == assessment.id)
    ).one()
    # Otherwise "no findings" could mean the scan failed.
    assert execution.status is models.ToolExecutionStatus.COMPLETED
    return list(
        session.scalars(select(models.Finding).where(models.Finding.assessment_id == assessment.id))
    )


def test_weak_server_yields_findings_with_evidence_and_validates(
    session: Session,  # noqa: F811
    lab: tuple[str, str, dict[str, str]],
) -> None:
    network, subnet, addresses = lab
    assessment = _assessment(session, subnet)
    registry = _registry(network, addresses["weak"])
    findings = {f.affected_component: f for f in _scan(session, assessment, registry)}
    assert {k: f.severity for k, f in findings.items()} == {
        "TLS 1.0 offered": models.FindingSeverity.LOW,
        "TLS 1.1 offered": models.FindingSeverity.LOW,
        "anonymous ciphers offered": models.FindingSeverity.MEDIUM,
    }
    finding = findings["TLS 1.0 offered"]
    # As for every class, evidence arrives with the investigation re-check.
    for runner, kind, capability, answer, status in (
        (
            run_investigation_agent,
            models.AgentType.INVESTIGATION,
            SCAN,
            {"still_present": True},
            models.FindingStatus.INVESTIGATING,
        ),
        (
            run_validation_agent,
            models.AgentType.VALIDATION,
            CHECK,
            {"outcome": "confirmed"},
            models.FindingStatus.CONFIRMED,
        ),
    ):
        runner(
            session,
            llm_provider=Scripted([call(capability, url=URL), finish(notes="n", **answer)]),
            tool_registry=registry,
            assessment=assessment,
            agent_run=new_run(session, assessment, kind),
            finding=finding,
        )
        assert finding.status is status
    session.refresh(finding)
    assert len(finding.evidence) == 2
    assert all("observed" in e.excerpt and e.tool_execution_id for e in finding.evidence)


def test_strong_server_yields_no_finding(
    session: Session,  # noqa: F811
    lab: tuple[str, str, dict[str, str]],
) -> None:
    network, subnet, addresses = lab
    registry = _registry(network, addresses["strong"])
    assert _scan(session, _assessment(session, subnet), registry) == []
