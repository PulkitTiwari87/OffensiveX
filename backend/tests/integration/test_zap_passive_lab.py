"""The ZAP passive scan end to end: real ZAP behind the real egress filter, against
a lab web server in a container on a throwaway lab network. Every page and value is
SYNTHETIC; nothing public is contacted. Needs Docker, the pinned ZAP and Squid
images, `offensivex-api:latest` (the lab server) and Postgres; skips without them.
"""

from __future__ import annotations

import re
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
from offensivex.sandbox.egress import PROXY_IMAGE, Destination, EgressResult
from offensivex.services import targets as targets_service
from offensivex.services.targets import ScopeRuleInput
from offensivex.tools.adapters.zap_passive_scan import IMAGE, ZapPassiveScanAdapter
from offensivex.tools.adapters.zap_passive_validation import ZapPassiveValidationCheck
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

SCAN = "zap_passive_scan"
CHECK = "zap_passive_validation_check"
HOST = "zap-lab.example.test"
HTTP = f"http://{HOST}:8080/"
HTTPS = f"https://{HOST}:8443/"
_LAB_IMAGE = "offensivex-api:latest"
_CONDITIONS = {
    "private IP address in the response",
    "debug error message in the response",
    "application error message in the response",
}

# Synthetic lab server; its stderr is the record of what really arrived. The
# planted page also offers a link and a form that nothing may use.
_SERVER = """
import http.server, ssl, subprocess, threading
PLANTED = (b"<html><body>SYNTHETIC backend 10.11.12.13<br>PHP Warning: SYNTHETIC<br>"
           b"You have an error in your SQL syntax; check the manual<br>"
           b"<a href='/spidered'>x</a><form method=post action=/posted><input name=a></form>"
           b"</body></html>")
CLEAN = b"<html><body>SYNTHETIC clean page</body></html>"
MOVED = {"/moved": "/logout", "/away": "http://zap-off.example.test:8080/"}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.partition("?")[0]
        body = {"/": PLANTED, "/clean": CLEAN}.get(path, b"")
        self.send_response(302 if path in MOVED else 200 if body else 404)
        if path in MOVED:
            self.send_header("Location", MOVED[path])
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/tmp/k",
                "-out", "/tmp/c", "-days", "30", "-subj", "/CN=zap-lab.example.test"],
               check=True, capture_output=True)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain("/tmp/c", "/tmp/k")
tls = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), H)
tls.socket = c.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=tls.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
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
def lab() -> Iterator[tuple[str, str, str, str]]:
    """(network name, its subnet, server address, server container)."""
    token = uuid.uuid4().hex[:8]
    network, name = f"ox-zap-lab-{token}", f"ox-zap-server-{token}"
    try:
        _docker("network", "create", network)
        _docker(
            "run", "-d", "--pull", "never", "--name", name, "--network", network,
            _LAB_IMAGE, "python", "-u", "-c", _SERVER,
        )  # fmt: skip
        address = _docker(
            "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name
        )
        _docker(
            "exec", name, "python", "-c",
            "import socket,time\n"
            "for _ in range(50):\n"
            "    try: socket.create_connection(('127.0.0.1', 8080), 1).close(); break\n"
            "    except OSError: time.sleep(0.2)\n"
            "else: raise SystemExit(1)",
        )  # fmt: skip
        subnet = _docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Subnet}}", network)
        yield network, subnet, address, name
    finally:
        for args in (("rm", "-f", "-v", name), ("network", "rm", network)):
            subprocess.run(["docker", *args], capture_output=True, check=False)  # noqa: S603, S607


def _requests(container: str) -> list[str]:
    """The request lines the lab server logged, in order."""
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["docker", "logs", container],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return re.findall(r'"(\S+ \S+) HTTP/[\d.]+"', done.stderr)


def _assessment(session: Session, subnet: str, urls: list[str]) -> models.Assessment:  # noqa: F811
    """A deep assessment whose scope names the lab host, with `urls` discovered."""
    target = targets_service.create_target(
        session, name=f"zap-{uuid.uuid4().hex[:8]}.test", type_="web_application"
    )
    now = datetime.now(UTC)
    authorization = targets_service.submit_authorization(
        session,
        target_id=target.id,
        scope_rules=[
            ScopeRuleInput(rule_type="domain", pattern=HOST, ports="8080,8443"),
            ScopeRuleInput(rule_type="cidr", pattern=subnet, ports="8080,8443"),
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
    for url in urls:
        session.add(
            models.Asset(
                assessment_id=assessment.id,
                asset_type=models.AssetType.ENDPOINT,
                canonical_key=url,
                attributes={},
            )
        )
    session.flush()
    return assessment


class _Recording:
    """The adapter's own production sandbox, keeping each run's proxy log."""

    def __init__(self, network: str, address: str) -> None:
        self.proxy_logs: list[tuple[str, ...]] = []
        self.adapter = ZapPassiveScanAdapter(lambda _host: [address], egress_network=network)
        real = self.adapter._sandbox

        def sandbox(destinations: list[Destination]) -> _Recording:
            self._real = real(destinations)
            return self

        self.adapter._sandbox = sandbox
        self.registry = ToolRegistry(allow_private_targets=True)
        self.registry.register(self.adapter)
        self.registry.register(ZapPassiveValidationCheck(self.adapter))

    def run(self, argv: list[str]) -> EgressResult:
        result = self._real.run(argv)
        self.proxy_logs.append(result.proxy_log)
        return result


def _scan(
    session: Session,  # noqa: F811
    assessment: models.Assessment,
    registry: ToolRegistry,
    **request: object,
) -> list[models.Finding]:
    run_vulnerability_agent(
        session,
        llm_provider=Scripted([call(SCAN, **request), finish(findings_discovered=0, summary="ok")]),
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


def test_planted_leaks_are_found_validated_and_only_listed_gets_arrive(
    session: Session,  # noqa: F811
    lab: tuple[str, str, str, str],
) -> None:
    network, subnet, address, server = lab
    others = [f"{HTTP}{p}" for p in ("clean", "moved", "away", "clean?token=REDACTED")]
    assessment = _assessment(session, subnet, [HTTP, *others])
    lab_tool = _Recording(network, address)
    before = len(_requests(server))

    findings = _scan(session, assessment, lab_tool.registry, url=HTTP, endpoints=others)

    # Only the planted page; the clean page, the redirects and the query page
    # (which serves the clean body) have nothing.
    assert {f.affected_component for f in findings} == _CONDITIONS
    keys = {session.get_one(models.Asset, f.asset_id).canonical_key for f in findings}
    assert keys == {HTTP}
    assert {f.severity for f in findings} == {models.FindingSeverity.LOW}
    # No spider, no form, no followed redirect, nothing but GET.
    assert sorted(_requests(server)[before:]) == sorted(
        ["GET /", "GET /clean", "GET /moved", "GET /away", "GET /clean?token=REDACTED"]
    )
    # And ZAP tried nothing else at all: one carried GET each, nothing denied.
    [log] = lab_tool.proxy_logs
    assert [line.split(" ")[1:4] for line in log] == [["GET", HOST, "8080"]] * 5
    assert not any("DENIED" in line for line in log)

    finding = next(f for f in findings if f.affected_component.startswith("private IP"))
    before = len(_requests(server))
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
            llm_provider=Scripted([call(capability, url=HTTP), finish(notes="n", **answer)]),
            tool_registry=lab_tool.registry,
            assessment=assessment,
            agent_run=new_run(session, assessment, kind),
            finding=finding,
        )
        assert finding.status is status
    assert _requests(server)[before:] == ["GET /", "GET /"]
    session.refresh(finding)
    assert len(finding.evidence) == 2
    for evidence in finding.evidence:
        assert "observed" in evidence.excerpt and evidence.tool_execution_id
        assert "10.11.12.13" not in evidence.excerpt


@pytest.mark.parametrize(("path", "expected"), [("", _CONDITIONS), ("clean", set())])
def test_https_goes_through_the_tunnel(
    session: Session,  # noqa: F811
    lab: tuple[str, str, str, str],
    path: str,
    expected: set[str],
) -> None:
    network, subnet, address, server = lab
    url = f"{HTTPS}{path}"
    lab_tool = _Recording(network, address)
    before = len(_requests(server))
    findings = _scan(session, _assessment(session, subnet, [url]), lab_tool.registry, url=url)
    assert {f.affected_component for f in findings} == expected
    assert _requests(server)[before:] == [f"GET /{path}"]
    [log] = lab_tool.proxy_logs
    assert {line.rsplit(" ", 1)[0] for line in log} == {f"OXLOG CONNECT {HOST} 8443"}
    assert len(log) == 1


def test_https_opens_no_more_tunnels_than_there_are_requests(
    session: Session,  # noqa: F811
    lab: tuple[str, str, str, str],
) -> None:
    """The adapter's tunnel limit, against what real ZAP does for a full list."""
    network, subnet, address, server = lab
    others = [f"{HTTPS}{p}" for p in ("clean", "moved", "away", "clean?token=REDACTED")]
    lab_tool = _Recording(network, address)
    before = len(_requests(server))
    assessment = _assessment(session, subnet, [HTTPS, *others])
    _scan(session, assessment, lab_tool.registry, url=HTTPS, endpoints=others)
    assert len(_requests(server)[before:]) == 5
    [log] = lab_tool.proxy_logs
    assert 1 <= len(log) <= 5
