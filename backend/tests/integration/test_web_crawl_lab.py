"""The web crawl end to end: real katana behind the real egress filter, against a
synthetic multi-page site in a container on a throwaway lab network. The proof of
what was (not) requested is the lab server's own log. Nothing public is
contacted. Needs Docker, the pinned katana and Squid images,
`offensivex-api:latest` (the lab server) and Postgres; skips without them.
"""

from __future__ import annotations

import json
import subprocess
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.agents.recon import run_recon_agent
from offensivex.agents.vulnerability import _endpoints_to_scan
from offensivex.db import models
from offensivex.sandbox.egress import PROXY_IMAGE, Destination, EgressResult, EgressSandbox
from offensivex.services import targets as targets_service
from offensivex.services.targets import ScopeRuleInput
from offensivex.tools.adapters import web_crawl as crawl
from offensivex.tools.registry import ToolRegistry, ToolRunError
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

HOST = "crawl-lab.example.test"
_LAB_IMAGE = "offensivex-api:latest"

# Synthetic site. Every request to either port is logged with method and Host.
_SERVER = r"""
import json, ssl, subprocess, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
HOST = 'crawl-lab.example.test'
HOME = f'''<html><head><meta http-equiv="refresh" content="0;url=/meta">
<script src="/app.js"></script><link rel="stylesheet" href="/s.css"></head><body>
<a href="/page1">1</a> <a href="/q?token=SYNTHETIC-SECRET">q</a>
<a href="/logout">out</a> <a href="/items/1/delete">d</a> <a href="/log%6Fut?x=1">e</a>
<a href="/LogOut">u</a> <a href="/go-off">r</a> <a href="/go-account">r</a> <a href="/go-ok">r</a>
<a href="http://other.example.test:8080/x">host</a> <a href="http://{HOST}:9090/port">port</a>
<a href="https://{HOST}:8080/scheme">scheme</a> <a href="/p" ping="/ping">p</a>
<a href="/a,b">comma</a> <iframe src="/frame"></iframe> <map><area href="/area"></map>
<form action="/submit-get" method="get"><input name="q" value="1"><button>go</button></form>
<form action="/submit-post" method="post"><input name="u"><button formaction="/formaction">go
</button></form>
<div hx-get="/hx-get"></div><div hx-post="/hx-post"></div><div hx-put="/hx-put"></div>
<div hx-delete="/hx-delete"></div><div hx-patch="/hx-patch"></div></body></html>'''
PAGES = {'/': HOME, '/page1': '<a href="/page1/c">c</a> <a href="/">home</a>',
         '/page1/c': '<a href="/page1/c/deep">too deep</a>'}
REDIRECT = {'/go-off': 'http://other.example.test:8080/landed', '/go-account': '/logout?r=1',
            '/go-ok': '/redirected'}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def answer(self):
        print('LAB', json.dumps([self.command, self.headers.get('Host'), self.path]), flush=True)
        path = self.path.split('?')[0]
        body = PAGES.get(path, '<p>leaf</p>').encode()
        self.send_response(302 if path in REDIRECT else 200)
        if path in REDIRECT:
            self.send_header('Location', REDIRECT[path])
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = answer

subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', '/tmp/k',
                '-out', '/tmp/c', '-days', '30', '-subj', '/CN=' + HOST],
               check=True, capture_output=True)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('/tmp/c', '/tmp/k')
servers = [ThreadingHTTPServer(('0.0.0.0', port), Handler) for port in (8080, 9090, 8443)]
servers[2].socket = context.wrap_socket(servers[2].socket, server_side=True)
for server in servers:
    threading.Thread(target=server.serve_forever).start()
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
    for image in (crawl.IMAGE, PROXY_IMAGE, _LAB_IMAGE):
        try:
            _docker("image", "inspect", image)
        except subprocess.CalledProcessError:
            pytest.skip(f"{image!r} is not present locally.")


@pytest.fixture
def lab() -> Iterator[tuple[str, str, str, str]]:
    """(network, subnet, server address, container name)."""
    token = uuid.uuid4().hex[:8]
    network, name = f"ox-crawl-lab-{token}", f"ox-crawl-site-{token}"
    try:
        _docker("network", "create", network)
        _docker(
            "run", "-d", "--pull", "never", "--name", name, "--network", network,
            _LAB_IMAGE, "python", "-c", _SERVER,
        )  # fmt: skip
        deadline = time.monotonic() + 30
        probe = (
            "import socket\n"
            "for p in (8080, 9090, 8443): socket.create_connection(('127.0.0.1', p), 1)"
        )
        while True:
            try:
                _docker("exec", name, "python", "-c", probe)
                break
            except subprocess.CalledProcessError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.3)
        address = _docker(
            "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name
        )
        subnet = _docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Subnet}}", network)
        yield network, subnet, address, name
    finally:
        for args in (("rm", "-f", "-v", name), ("network", "rm", network)):
            subprocess.run(["docker", *args], capture_output=True, check=False)  # noqa: S603, S607


def _requests(name: str) -> list[tuple[str, str, str]]:
    """What the lab server received, from its own log (the readiness probe sends none)."""
    return [
        tuple(json.loads(line.removeprefix("LAB ")))
        for line in _docker("logs", name).splitlines()
        if line.startswith("LAB ")
    ]


def _assessment(session: Session, subnet: str, ports: str) -> models.Assessment:  # noqa: F811
    target = targets_service.create_target(
        session, name=f"crawl-{uuid.uuid4().hex[:8]}.test", type_="web_application"
    )
    now = datetime.now(UTC)
    authorization = targets_service.submit_authorization(
        session,
        target_id=target.id,
        scope_rules=[
            ScopeRuleInput(rule_type="domain", pattern=HOST, ports=ports),
            ScopeRuleInput(rule_type="cidr", pattern=subnet, ports=ports),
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
    )
    session.add(assessment)
    session.flush()
    return assessment


def _registry(network: str, address: str, seen: list[EgressResult]) -> ToolRegistry:
    """The production adapter; the sandbox is the real one, with its results kept."""

    class Recording(EgressSandbox):
        def run(self, argv: list[str]) -> EgressResult:
            seen.append(super().run(argv))
            return seen[-1]

    def sandbox(destinations: list[Destination]) -> Recording:
        return Recording(
            crawl.IMAGE,
            destinations,
            timeout_seconds=crawl.TIMEOUT_SECONDS,
            output_cap_bytes=crawl.OUTPUT_CAP_BYTES,
            egress_network=network,
        )

    registry = ToolRegistry(allow_private_targets=True)
    registry.register(crawl.WebCrawlAdapter(lambda _host: [address], sandbox=sandbox))
    return registry


@pytest.mark.parametrize(("scheme", "port"), [("http", 8080), ("https", 8443)])
def test_crawl_requests_only_safe_in_scope_pages(
    session: Session,  # noqa: F811
    lab: tuple[str, str, str, str],
    scheme: str,
    port: int,
) -> None:
    network, subnet, address, name = lab
    assessment = _assessment(session, subnet, str(port))
    seen: list[EgressResult] = []
    origin = f"{scheme}://{HOST}:{port}"
    run_recon_agent(
        session,
        llm_provider=Scripted(
            [call("web_crawl", url=f"{origin}/"), finish(assets_discovered=0, summary="ok")]
        ),
        tool_registry=_registry(network, address, seen),
        assessment=assessment,
        agent_run=new_run(session, assessment, models.AgentType.RECON),
    )
    execution = session.scalars(
        select(models.ToolExecution)
        .join(models.AgentRun)
        .where(models.AgentRun.assessment_id == assessment.id)
    ).one()
    assert execution.status is models.ToolExecutionStatus.COMPLETED

    # The server's own account: exactly these, all GET, all to the approved origin.
    expected = {
        "/", "/page1", "/page1/c", "/q?token=SYNTHETIC-SECRET", "/p", "/frame", "/area",
        "/go-off", "/go-account", "/go-ok", "/redirected",
    }  # fmt: skip
    received = _requests(name)
    assert {path for _, _, path in received} == expected
    assert len(received) == len(expected)
    assert {(method, host) for method, host, _ in received} == {("GET", f"{HOST}:{port}")}

    # The filter's account: nothing else was even attempted (katana probes `burpsuite`).
    method = "CONNECT" if scheme == "https" else "GET"
    lines = [line for result in seen for line in result.proxy_log]
    carried = [line for line in lines if "burpsuite" not in line]
    assert all(line.startswith(f"OXLOG {method} {HOST} {port} ") for line in carried), carried
    assert len(seen) == crawl.MAX_DEPTH + 1

    assets = {
        a.canonical_key: a
        for a in session.scalars(
            select(models.Asset).where(models.Asset.assessment_id == assessment.id)
        )
    }
    assert set(assets) == {
        origin + path.replace("SYNTHETIC-SECRET", "REDACTED") for path in expected
    }
    assert {a.asset_type for a in assets.values()} == {models.AssetType.ENDPOINT}
    observations = session.scalars(
        select(models.Observation).where(models.Observation.tool_execution_id == execution.id)
    ).all()
    assert "SYNTHETIC-SECRET" not in json.dumps([o.data for o in observations])
    (summary,) = [o.data["crawl"] for o in observations if "crawl" in o.data]
    # /logout, /items/1/delete, /log%6Fut, /LogOut, the /go-account redirect.
    assert summary["skipped"]["state_changing"] == 5
    # other host, other port, other scheme, the /go-off redirect.
    assert summary["skipped"]["off_origin"] == 4
    assert summary["skipped"]["unsupported"] == 1  # the comma URL
    assert summary["skipped"]["not_a_link"] >= 6
    assert summary["capped"] == 1  # /page1/c/deep
    assert summary["not_fetched"] == 0
    # Pages only the crawl found are scanned further up to a fixed number.
    assert len(_endpoints_to_scan(session, assessment)) == 5 < len(assets)


def test_a_crawl_that_reaches_nothing_fails(
    session: Session,  # noqa: F811
    lab: tuple[str, str, str, str],
) -> None:
    network, subnet, address, name = lab
    assessment = _assessment(session, subnet, "8099")  # nothing listens there
    registry = _registry(network, address, [])
    with pytest.raises(ToolRunError):
        registry.execute(
            session,
            capability="web_crawl",
            request={"url": f"http://{HOST}:8099/"},
            assessment=assessment,
        )
    assert _requests(name) == []
