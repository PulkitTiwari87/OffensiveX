"""The egress filter proved on real Docker (ADR-031).

Needs a Docker daemon, the pinned Squid image and `offensivex-api:latest` (used
here only because it has Python). Nothing is pulled and no public address is
contacted: every server is a lab container on a throwaway network. Skips, same
convention as test_phase4_sandbox.py, when Docker or an image is missing.
"""

# ruff: noqa: S603, S607 - the test drives the local docker CLI
from __future__ import annotations

import json
import subprocess
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from offensivex.sandbox import egress
from offensivex.sandbox.container import SandboxError
from offensivex.sandbox.egress import PROXY_IMAGE, Destination, EgressResult, EgressSandbox

pytestmark = pytest.mark.integration

_IMAGE = "offensivex-api:latest"
_NAME = "app.lab.test"
_PORT = 8000
_OTHER_PORT = 8001  # the lab server listens here too; never approved
_DESKTOP_HOST = "192.168.65.254"

# Two ports; every accepted connection is counted, so "denied" can be proved on
# the server side and not only from the client's error.
_LAB_SERVER = """
import http.server, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'lab-ok'
        self.send_response(403 if self.path == '/origin-forbidden' else 200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def accept_method(self):
        print('REQ ' + self.command + chr(10), end='', flush=True)
        self.send_response(200)
        self.send_header('Content-Length', '0')
        self.end_headers()
    do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = accept_method
    def log_message(self, *a): pass
class S(http.server.ThreadingHTTPServer):
    def process_request(self, request, address):
        print('CONN', address[0], self.server_port, flush=True)
        super().process_request(request, address)
for port in (8000, 8001):
    threading.Thread(target=S(('0.0.0.0', port), H).serve_forever).start()
print('UP', flush=True)
"""

# A minimal FTP-speaking lab server: control on 2121, and a data port (9099, never
# approved) that it announces in its passive-mode replies.
_FTP_SERVER = """
import queue, socket, threading
data = queue.Queue()
def accept_data(listener):
    while True:
        conn = listener.accept()[0]
        print('DATA', flush=True)
        data.put(conn)
def control(conn):
    conn.sendall(b'220 synthetic lab ftp\\r\\n')
    replies = {'USER': '331 ok', 'PASS': '230 ok', 'TYPE': '200 ok', 'CWD': '250 ok',
               'SIZE': '550 no', 'MDTM': '550 no',
               'EPSV': '229 Entering Extended Passive Mode (|||9099|)',
               'PASV': '227 Entering Passive Mode (%s,35,139)'
                       % conn.getsockname()[0].replace('.', ',')}
    for line in conn.makefile('rb'):
        words = line.split()
        command = words[0].decode().upper() if words else ''
        print('CMD', command, flush=True)
        if command in ('RETR', 'STOR'):
            conn.sendall(b'150 ok\\r\\n')
            channel = data.get(timeout=10)
            if command == 'RETR':
                channel.sendall(b'synthetic-bytes-from-the-unapproved-port')
            else:
                received = b''
                while chunk := channel.recv(4096):
                    received += chunk
                print('STORED', received.decode(), flush=True)
            channel.close()
            reply = '226 done'
        else:
            reply = replies.get(command, '500 no')
        conn.sendall((reply + '\\r\\n').encode())
passive = socket.create_server(('0.0.0.0', 9099))
threading.Thread(target=accept_data, args=(passive,), daemon=True).start()
server = socket.create_server(('0.0.0.0', 2121))
print('UP', flush=True)
while True:
    conn = server.accept()[0]
    print('CTRL', flush=True)
    threading.Thread(target=control, args=(conn,), daemon=True).start()
"""

# Runs inside the tool container: argv[1] is a JSON list of [label, kind, ...].
_PROBE = """
import json, socket, sys
def talk(addr, payload, options=None):
    s = socket.socket()
    s.settimeout(5)
    try:
        if options:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, options)
        s.connect(addr)
        if payload is None:
            return 'CONNECTED'
        s.sendall(payload)
        return s.recv(4096).split(b'\\r\\n')[0].decode()
    except Exception as exc:
        return 'ERR ' + type(exc).__name__
    finally:
        s.close()
out = {}
proxy = ('egress-proxy', 3128)
for label, kind, *rest in json.loads(sys.argv[1]):
    if kind == 'get':
        url = rest[0]
        host = url.split('/')[2]
        out[label] = talk(proxy, f'GET {url} HTTP/1.1\\r\\nHost: {host}\\r\\n\\r\\n'.encode())
    elif kind == 'method':
        method, url = rest
        host = url.split('/')[2]
        head = f'{method} {url} HTTP/1.1\\r\\nHost: {host}\\r\\nContent-Length: 0\\r\\n\\r\\n'
        out[label] = talk(proxy, head.encode())
    elif kind == 'put':
        url = rest[0]
        host = url.split('/')[2]
        head = f'PUT {url} HTTP/1.1\\r\\nHost: {host}\\r\\nContent-Length: 16\\r\\n\\r\\n'
        out[label] = talk(proxy, head.encode() + b'synthetic-upload')
    elif kind == 'connect':
        request = f'CONNECT {rest[0]} HTTP/1.1\\r\\nHost: {rest[0]}\\r\\n\\r\\n'
        out[label] = talk(proxy, request.encode())
    elif kind == 'direct':
        out[label] = talk((rest[0], rest[1]), None)
    elif kind == 'srr':  # loose source route with the proxy as first hop
        hop = socket.inet_aton(socket.gethostbyname('egress-proxy'))
        out[label] = talk((rest[0], rest[1]), None, bytes([131, 7, 4]) + hop + b'\\x00')
    elif kind == 'resolve':
        try:
            out[label] = socket.gethostbyname(rest[0])
        except Exception as exc:
            out[label] = 'ERR ' + type(exc).__name__
    elif kind == 'netinfo':
        out['routes'] = [l.split()[1:3] for l in open('/proc/net/route').read().splitlines()[1:]]
        try:
            v6 = open('/proc/net/if_inet6').read().split('\\n')
        except OSError:
            v6 = []
        out['ipv6_interfaces'] = sorted({l.split()[-1] for l in v6 if l} - {'lo'})
print(json.dumps(out))
"""


# A tool that exits without reaching anything is an error, so a run that only
# proves a negative also makes one approved request.
_CONTROL = ["control", "get", f"http://{_NAME}:{_PORT}/"]
_CONTROL_SCRIPT = (
    "import socket\n"
    "s = socket.create_connection(('egress-proxy', 3128), 5)\n"
    f"s.sendall(b'GET http://{_NAME}:{_PORT}/ HTTP/1.1\\r\\nHost: {_NAME}\\r\\n\\r\\n')\n"
    "assert s.recv(200).split()[1] == b'200'\n"
)


def _docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)
    if check:
        assert done.returncode == 0, done.stderr
    return done.stdout.strip()


@dataclass(frozen=True)
class Lab:
    network: str
    server: str
    ip: str

    def connections(self) -> list[str]:
        time.sleep(0.5)  # let the server's output reach `docker logs`
        return [line for line in _docker("logs", self.server).splitlines() if "CONN" in line]


def _address(container: str, network: str) -> str:
    template = '{{(index .NetworkSettings.Networks "' + network + '").IPAddress}}'
    return _docker("inspect", "-f", template, container)


@pytest.fixture(scope="module", autouse=True)
def _require_docker_and_images() -> None:
    try:
        subprocess.run(["docker", "info"], capture_output=True, timeout=15, check=True)
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"Docker is not reachable ({exc.__class__.__name__}).")
    for image in (_IMAGE, PROXY_IMAGE):
        found = subprocess.run(["docker", "image", "inspect", image], capture_output=True)
        if found.returncode != 0:
            pytest.skip(f"{image!r} is not present locally.")


@pytest.fixture(scope="module")
def lab() -> Iterator[Lab]:
    suffix = uuid.uuid4().hex[:8]
    network, server = f"ox-egresslab-{suffix}", f"ox-egresslab-server-{suffix}"
    try:
        _docker("network", "create", network)
        _docker(
            "run", "-d", "--pull", "never", "--name", server, "--network", network,
            _IMAGE, "python", "-u", "-c", _LAB_SERVER,
        )  # fmt: skip
        deadline = time.monotonic() + 30
        while "UP" not in _docker("logs", server):
            assert time.monotonic() < deadline, "lab server did not start"
            time.sleep(0.2)
        yield Lab(network, server, _address(server, network))
    finally:
        _docker("rm", "-f", "-v", server, check=False)
        _docker("network", "rm", network, check=False)


def _leftovers() -> list[str]:
    found: list[str] = []
    for prefix in ("offensivex-egress-", "offensivex-sandbox-"):
        found += _docker("ps", "-a", "--filter", f"name={prefix}", "--format", "{{.Names}}").split()
    found += _docker(
        "network", "ls", "--filter", "name=offensivex-egress-", "--format", "{{.Name}}"
    ).split()
    return found


def _sandbox(lab: Lab, destinations: list[Destination], **kwargs: Any) -> EgressSandbox:
    kwargs.setdefault("timeout_seconds", 90)
    return EgressSandbox(_IMAGE, destinations, egress_network=lab.network, **kwargs)


def _probe(sandbox: EgressSandbox, steps: list[list[Any]]) -> tuple[dict[str, Any], EgressResult]:
    result = sandbox.run(["python", "-c", _PROBE, json.dumps(steps)])
    assert result.exit_status == 0, result.stderr.decode(errors="replace")
    return json.loads(result.stdout), result


def _ok(status: str) -> bool:
    return status.startswith("HTTP/1.1 200")


def _denied(status: str) -> bool:
    return status.startswith("HTTP/1.1 403")


def test_only_the_approved_destinations_are_reachable(lab: Lab) -> None:
    before = len(lab.connections())
    sandbox = _sandbox(
        lab,
        [Destination(_NAME, lab.ip, _PORT), Destination(lab.ip, lab.ip, _PORT)],
    )
    denied: list[list[Any]] = [
        ["off_scope_ip", "get", "http://10.255.255.1:8000/"],
        ["wrong_port_ip", "get", f"http://{lab.ip}:{_OTHER_PORT}/"],
        ["wrong_port_name", "get", f"http://{_NAME}:{_OTHER_PORT}/"],
        ["unapproved_name", "get", f"http://{lab.server}:{_PORT}/"],
        ["subdomain", "get", f"http://x.{_NAME}:{_PORT}/"],
        ["connect_wrong_port", "connect", f"{lab.ip}:{_OTHER_PORT}"],
        ["connect_wrong_port_name", "connect", f"{_NAME}:{_OTHER_PORT}"],
        ["desktop_ip", "get", f"http://{_DESKTOP_HOST}:{_PORT}/"],
        ["desktop_name", "get", f"http://host.docker.internal:{_PORT}/"],
        ["external_name", "get", "http://example.com/"],
        ["external_connect", "connect", "example.com:443"],
        ["proxy_loopback", "get", "http://127.0.0.1:3128/"],
        ["metadata", "get", "http://169.254.169.254/latest/meta-data/"],
    ]

    out, _ = _probe(sandbox, [*denied, _CONTROL])

    for label, *_ in denied:
        assert _denied(out[label]), f"{label}: {out[label]}"
    assert out["control"].split()[1] == "200"
    assert len(lab.connections()) == before + 1  # the control, and none of the rest

    out, result = _probe(
        sandbox,
        [
            ["name", "get", f"http://{_NAME}:{_PORT}/secret-path?token=synthetic-secret"],
            ["ip", "get", f"http://{lab.ip}:{_PORT}/"],
            ["connect", "connect", f"{_NAME}:{_PORT}"],
        ],
    )

    assert _ok(out["name"]) or out["name"].startswith("HTTP/1.0 200"), out
    assert _ok(out["ip"]) or out["ip"].startswith("HTTP/1.0 200"), out
    assert _ok(out["connect"]), out
    assert len(lab.connections()) >= before + 4
    log = "\n".join(result.proxy_log)
    assert f"OXLOG GET {_NAME} {_PORT} " in log
    assert f"OXLOG CONNECT {_NAME} {_PORT} " in log
    assert "secret" not in log and "OXLOG - - -" not in log
    assert _leftovers() == []


def test_nothing_is_reachable_without_the_proxy(lab: Lab) -> None:
    before = len(lab.connections())
    sandbox = _sandbox(lab, [Destination(_NAME, lab.ip, _PORT)])
    subnet_gateway = _docker(
        "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", lab.network
    )

    out, _ = _probe(
        sandbox,
        [
            # even the approved destination cannot be reached directly
            ["approved_direct", "direct", lab.ip, _PORT],
            ["approved_source_routed", "srr", lab.ip, _PORT],
            ["lab_gateway", "direct", subnet_gateway, _PORT],
            ["default_bridge_gateway", "direct", "172.17.0.1", _PORT],
            ["desktop_ip", "direct", _DESKTOP_HOST, _PORT],
            ["desktop_name", "resolve", "host.docker.internal"],
            ["desktop_gateway_name", "resolve", "gateway.docker.internal"],
            ["external_dns", "resolve", "example.com"],
            ["lab_dns", "resolve", lab.server],
            ["net", "netinfo"],
            _CONTROL,  # last: through the proxy, the only way that works
        ],
    )
    assert out["control"].split()[1] == "200"

    for label in (
        "approved_direct",
        "approved_source_routed",
        "lab_gateway",
        "default_bridge_gateway",
        "desktop_ip",
        "desktop_name",
        "desktop_gateway_name",
        "external_dns",
        "lab_dns",
    ):
        assert out[label].startswith("ERR"), f"{label}: {out[label]}"
    # no default route, no gateway: only the sandbox's own subnet
    assert len(out["routes"]) == 1 and out["routes"][0][1] == "00000000", out["routes"]
    assert out["ipv6_interfaces"] == []
    assert len(lab.connections()) == before + 1
    assert _leftovers() == []


def _wait_for(prefix: str, count: int) -> list[str]:
    deadline = time.monotonic() + 60
    while True:
        names = _docker(
            "ps", "--filter", f"name={prefix}", "--filter", "status=running",
            "--format", "{{.Names}}",
        ).split()  # fmt: skip
        if len(names) >= count:
            return names
        assert time.monotonic() < deadline, f"{prefix}: {names}"
        time.sleep(0.3)


def _networks(container: str) -> dict[str, str]:
    raw = json.loads(_docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", container))
    return {name: value["IPAddress"] for name, value in raw.items()}


def test_an_outsider_cannot_use_the_proxy(lab: Lab) -> None:
    sandbox = _sandbox(lab, [Destination(_NAME, lab.ip, _PORT)])
    with ThreadPoolExecutor(1) as pool:
        running = pool.submit(
            sandbox.run, ["python", "-c", "import time; time.sleep(20)\n" + _CONTROL_SCRIPT]
        )
        proxy = _wait_for("offensivex-egress-proxy-", 1)[0]
        _wait_for("offensivex-sandbox-", 1)  # the proxy is ready by now
        proxy_ip = _networks(proxy)[lab.network]
        before = len(lab.connections())
        script = (
            "import socket,sys\n"
            "s=socket.create_connection((sys.argv[1],3128),5)\n"
            "s.sendall(f'GET http://{sys.argv[2]}:8000/ HTTP/1.1\\r\\n"
            "Host: {sys.argv[2]}\\r\\n\\r\\n'.encode())\n"
            "print(s.recv(200).split(b'\\r\\n')[0].decode())\n"
        )
        answer = _docker(
            "run", "--rm", "--pull", "never", "--network", lab.network,
            _IMAGE, "python", "-c", script, proxy_ip, lab.ip,
        )  # fmt: skip
        forwarding = _docker(
            "exec", proxy, "cat",
            "/proc/sys/net/ipv4/ip_forward",
            "/proc/sys/net/ipv4/conf/all/accept_source_route",
        ).split()  # fmt: skip
        after = len(lab.connections())
        assert running.result().exit_status == 0

    assert _denied(answer), answer
    assert after == before
    assert forwarding == ["0", "0"]
    assert _leftovers() == []


def test_concurrent_runs_cannot_reach_each_other(lab: Lab) -> None:
    first = _sandbox(lab, [Destination(_NAME, lab.ip, _PORT)])
    second = _sandbox(lab, [Destination(_NAME, lab.ip, _PORT)])
    listener = (
        "import socket\n"
        "s=socket.socket(); s.bind(('0.0.0.0',9000)); s.listen(); s.settimeout(40)\n"
        "try:\n    s.accept(); print('REACHED')\n"
        "except TimeoutError:\n    print('ALONE')\n"
    ) + _CONTROL_SCRIPT
    with ThreadPoolExecutor(1) as pool:
        victim = pool.submit(second.run, ["python", "-c", listener])
        proxy = _wait_for("offensivex-egress-proxy-", 1)[0]
        tool = _wait_for("offensivex-sandbox-", 1)[0]
        tool_ip = next(iter(_networks(tool).values()))
        proxy_ips = _networks(proxy)
        steps: list[list[Any]] = [
            ["tool_direct", "direct", tool_ip, 9000],
            ["tool_via_proxy", "connect", f"{tool_ip}:9000"],
            ["positive_control", "get", f"http://{_NAME}:{_PORT}/"],
        ]
        for index, address in enumerate(proxy_ips.values()):
            steps.append([f"proxy{index}_direct", "direct", address, 3128])
            steps.append([f"proxy{index}_via_proxy", "connect", f"{address}:3128"])

        out, _ = _probe(first, steps)
        other = victim.result()

    assert out.pop("positive_control").split()[1] == "200"
    for label, status in out.items():
        assert status.startswith("ERR") or _denied(status), f"{label}: {status}"
    assert len(proxy_ips) == 2
    assert other.stdout.strip() == b"ALONE"
    assert _leftovers() == []


def test_nothing_is_left_after_a_timeout(lab: Lab) -> None:
    sandbox = _sandbox(lab, [Destination(_NAME, lab.ip, _PORT)], timeout_seconds=3)

    result = sandbox.run(["sleep", "60"])

    assert result.timed_out is True and result.killed is True
    assert _leftovers() == []


def test_nothing_is_left_after_a_failing_tool(lab: Lab) -> None:
    result = _sandbox(lab, [Destination(_NAME, lab.ip, _PORT)]).run(["no-such-binary"])

    assert result.exit_status != 0
    assert _leftovers() == []


@pytest.fixture
def ftp_lab(lab: Lab) -> Iterator[tuple[str, str]]:
    """(container name, address) of the FTP lab server on the lab network."""
    name = f"ox-egresslab-ftp-{uuid.uuid4().hex[:8]}"
    try:
        _docker(
            "run", "-d", "--pull", "never", "--name", name, "--network", lab.network,
            _IMAGE, "python", "-u", "-c", _FTP_SERVER,
        )  # fmt: skip
        deadline = time.monotonic() + 30
        while "UP" not in _docker("logs", name):
            assert time.monotonic() < deadline, "ftp lab server did not start"
            time.sleep(0.2)
        yield name, _address(name, lab.network)
    finally:
        _docker("rm", "-f", "-v", name, check=False)


def test_only_http_and_connect_pass_the_proxy(lab: Lab, ftp_lab: tuple[str, str]) -> None:
    """Squid's FTP gateway follows the server's PASV reply to any port, and its
    cache manager answers on any approved destination: both must be refused."""
    server, address = ftp_lab
    sandbox = _sandbox(
        lab,
        [
            Destination(_NAME, lab.ip, _PORT),
            Destination(lab.ip, lab.ip, _PORT),
            Destination("ftp.lab.test", address, 2121),
        ],
    )
    refused: list[list[Any]] = [
        ["ftp_get", "get", "ftp://ftp.lab.test:2121/file"],
        ["ftp_put", "put", "ftp://ftp.lab.test:2121/file"],
        ["cache_object", "get", f"cache_object://{_NAME}:{_PORT}/info"],
        ["cache_object_ip", "get", f"cache_object://{lab.ip}:{_PORT}/info"],
        ["manager_path", "get", f"http://{_NAME}:{_PORT}/squid-internal-mgr/info"],
    ]

    out, _ = _probe(
        sandbox,
        [
            *refused,
            ["name", "get", f"http://{_NAME}:{_PORT}/"],
            ["ip", "get", f"http://{lab.ip}:{_PORT}/"],
            ["connect", "connect", f"{_NAME}:{_PORT}"],
        ],
    )

    time.sleep(0.5)
    seen = _docker("logs", server).splitlines()
    # (the server's threads may interleave their prints on one line)
    assert "DATA" not in "".join(seen), f"the unapproved port was reached: {seen} {out}"
    assert seen == ["UP"], seen
    for label, *_ in refused:
        assert _denied(out[label]), f"{label}: {out[label]}"
    for label in ("name", "ip", "connect"):
        assert out[label].split()[1] == "200", f"{label}: {out[label]}"
    assert _leftovers() == []


def test_only_get_and_head_pass_over_plain_http(lab: Lab) -> None:
    """A state-changing method to an approved destination is refused by the proxy
    and never reaches the server (which would accept and log it)."""
    sandbox = _sandbox(lab, [Destination(_NAME, lab.ip, _PORT), Destination(lab.ip, lab.ip, _PORT)])
    refused: list[list[Any]] = [
        [f"{method}_{host}", "method", method, f"http://{host}:{_PORT}/account"]
        for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS")
        for host in (_NAME, lab.ip)
    ]
    before = len(lab.connections())

    out, _ = _probe(
        sandbox, [*refused, ["head", "method", "HEAD", f"http://{_NAME}:{_PORT}/"], _CONTROL]
    )

    for label, *_ in refused:
        assert _denied(out[label]), f"{label}: {out[label]}"
    assert out["head"].split()[1] == "200"
    assert out["control"].split()[1] == "200"
    assert len(lab.connections()) == before + 2  # HEAD and the control
    seen = _docker("logs", lab.server)
    assert "REQ HEAD" in seen  # the server does log methods
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
        assert f"REQ {method}" not in seen
    assert _leftovers() == []


@pytest.mark.parametrize(
    "steps",
    [
        [],
        [["off_scope", "get", "http://10.255.255.1:8000/"]],
        # approved, but nothing listens there: the 503 is Squid's own
        [["dead_get", "get", f"http://{_NAME}:8002/"]],
        [["dead_connect", "connect", f"{_NAME}:8002"]],
    ],
    ids=["nothing", "denied", "dead-get", "dead-connect"],
)
def test_a_run_that_reached_no_destination_is_an_error(lab: Lab, steps: list[list[Any]]) -> None:
    sandbox = _sandbox(lab, [Destination(_NAME, lab.ip, _PORT), Destination(_NAME, lab.ip, 8002)])

    with pytest.raises(SandboxError, match="reached"):
        sandbox.run(["python", "-c", _PROBE, json.dumps(steps)])

    assert _leftovers() == []


def test_a_refusal_from_the_origin_itself_counts_as_reached(lab: Lab) -> None:
    out, result = _probe(
        _sandbox(lab, [Destination(_NAME, lab.ip, _PORT)]),
        [["origin_403", "get", f"http://{_NAME}:{_PORT}/origin-forbidden"]],
    )

    assert out["origin_403"].split()[1] == "403"
    assert result.proxy_log == (f"OXLOG GET {_NAME} {_PORT} TCP_MISS/403",)
    assert _leftovers() == []


def test_a_rotated_proxy_log_is_an_error(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "_PROXY_LOG_MAX_SIZE", "2k")
    sandbox = _sandbox(lab, [Destination(_NAME, lab.ip, _PORT)])
    steps = [[f"r{i}", "get", f"http://{_NAME}:{_PORT}/"] for i in range(60)]

    with pytest.raises(SandboxError, match="truncated or rotated"):
        sandbox.run(["python", "-c", _PROBE, json.dumps(steps)])

    assert _leftovers() == []


def test_an_orphaned_proxy_stops_by_itself(
    lab: Lab, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(egress, "_PROXY_LIFETIME_MARGIN_SECONDS", 1)
    sandbox = _sandbox(
        lab, [Destination(_NAME, lab.ip, _PORT)], timeout_seconds=2, ready_timeout_seconds=8
    )  # lifetime: 11 seconds
    token = uuid.uuid4().hex[:12]
    network, proxy = f"offensivex-egress-{token}", f"offensivex-egress-proxy-{token}"
    conf_dir = tmp_path / "conf"
    conf_dir.mkdir()
    try:
        sandbox._docker("network", "create", "--internal", "-o", egress._ISOLATED, network)
        subnet = str(sandbox._isolated_subnet(network))
        sandbox._start_proxy(network, proxy, subnet, conf_dir)
        sandbox._wait_until_ready(proxy)
        # The orchestrator "dies" here: nothing ever stops the proxy.
        deadline = time.monotonic() + 40
        while _docker("inspect", "-f", "{{.State.Running}}", proxy) == "true":
            assert time.monotonic() < deadline, "the orphaned proxy is still running"
            time.sleep(1)
    finally:
        assert sandbox._cleanup(network, proxy, conf_dir) == []
    assert _leftovers() == []
