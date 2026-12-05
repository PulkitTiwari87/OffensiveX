"""Unit tests for the egress filter (ADR-031): no Docker. All data is synthetic;
the real-network proof is tests/integration/test_egress_filter.py."""

# ruff: noqa: S104, S108 - synthetic addresses and in-container paths
from __future__ import annotations

import io
import json
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from offensivex.sandbox import container, egress
from offensivex.sandbox.container import ContainerSandbox, SandboxError, SandboxResult
from offensivex.sandbox.egress import (
    PROXY_URL,
    Destination,
    EgressSandbox,
    approve_destinations,
)
from offensivex.tools.network_guard import NetworkContext, NetworkPolicyError
from offensivex.tools.registry import ExecutionPlan

_NAMED = Destination("app.example.test", "93.184.216.34", 443)
_LITERAL = Destination("10.1.2.3", "10.1.2.3", 8080)
_SUBNET = "172.30.0.0/16"
# Lines as Squid writes them: ... tag/status, origin status, client address.
_PROBE_LINE = "OXLOG - - - NONE_NONE/000 - 127.0.0.1"  # the readiness probe
_REACHED = "OXLOG GET app.example.test 443 TCP_MISS/200 200 172.30.0.3"
_LOG = f"{_PROBE_LINE}\n{_REACHED}\nsome other line\n".encode()


# --- conf ---------------------------------------------------------------


def test_conf_for_a_name_and_an_ip_literal() -> None:
    conf = egress.build_config([_NAMED, _LITERAL], _SUBNET)

    assert conf == (
        "http_port 3128\n"
        "pid_filename none\n"
        "logformat oxlog OXLOG %rm %>rd %>rP %Ss/%03>Hs %<Hs %>a\n"
        "access_log stdio:/dev/stdout oxlog\n"
        "cache_log /dev/null\n"
        "cache deny all\n"
        "cache_mem 0\n"
        "via off\n"
        "forwarded_for delete\n"
        "shutdown_lifetime 1 seconds\n"
        "dns_nameservers 127.0.0.1\n"
        "acl client src 172.30.0.0/16\n"
        "acl tunnel method CONNECT\n"
        "acl web proto HTTP HTTPS\n"
        "acl safe method GET HEAD\n"
        "http_access deny manager\n"
        "http_access deny !tunnel !web\n"
        "http_access deny !tunnel !safe\n"
        "acl n0 dstdomain -n app.example.test\n"
        "acl p0 port 443\n"
        "acl a0 dst 93.184.216.34/32\n"
        "http_access allow client n0 p0 a0\n"
        "acl n1 dst -n 10.1.2.3/32\n"
        "acl p1 port 8080\n"
        "http_access allow client n1 p1\n"
        "http_access deny all\n"
    )


# --- validation ----------------------------------------------------------


@pytest.mark.parametrize(
    "destinations",
    [
        [],
        [Destination("a.example.test", "93.184.216.34", 80 + i) for i in range(65)],
        [Destination("a.example.test\nhttp_access allow all", "93.184.216.34", 80)],
        [Destination("a.example.test x.example.test", "93.184.216.34", 80)],
        [Destination("a.example.test\n", "93.184.216.34", 80)],
        [Destination("A.example.test", "93.184.216.34", 80)],
        [Destination("a.example.test.", "93.184.216.34", 80)],
        [Destination(".example.test", "93.184.216.34", 80)],
        [Destination("a_b.example.test", "93.184.216.34", 80)],
        [Destination("localhost", "93.184.216.34", 80)],
        [Destination("x.localhost", "93.184.216.34", 80)],
        [Destination("ip6-localhost", "93.184.216.34", 80)],
        [Destination("egress-proxy", "93.184.216.34", 80)],
        [Destination("93.184.216.35", "93.184.216.34", 80)],
        [Destination("2606:2800::1", "2606:2800::1", 80)],
        [Destination("a.example.test", "2606:2800::1", 80)],
        [Destination("a.example.test", "::ffff:93.184.216.34", 80)],
        [Destination("a.example.test", "93.184.216.34\n", 80)],
        [Destination("a.example.test", "93.184.216.34/0", 80)],
        [Destination("a.example.test", "b.example.test", 80)],
        [Destination("a.example.test", "127.0.0.1", 80)],
        [Destination("a.example.test", "0.0.0.0", 80)],
        [Destination("a.example.test", "0.1.2.3", 80)],
        [Destination("a.example.test", "224.0.0.1", 80)],
        [Destination("a.example.test", "255.255.255.255", 80)],
        [Destination("a.example.test", "169.254.1.1", 80)],
        [Destination("a.example.test", "169.254.169.254", 80)],
        [Destination("a.example.test", "168.63.129.16", 80)],
        [Destination("a.example.test", "100.100.100.200", 80)],
        [Destination("a.example.test", "93.184.216.34", 0)],
        [Destination("a.example.test", "93.184.216.34", 65536)],
        [Destination("a.example.test", "93.184.216.34", True)],
        [Destination("a.example.test", "93.184.216.34", "80")],  # type: ignore[arg-type]
        [Destination("a.example.test", 1572395042, 80)],  # type: ignore[arg-type]
        [
            Destination("a.example.test", "93.184.216.34", 80),
            Destination("a.example.test", "93.184.216.35", 443),
        ],
    ],
)
def test_unsafe_destinations_are_refused(destinations: list[Destination]) -> None:
    with pytest.raises(NetworkPolicyError):
        EgressSandbox("tool:latest", destinations)


@pytest.mark.parametrize("network", ["--privileged", "container:abc", "a b", ""])
def test_unsafe_egress_network_name_is_refused(network: str) -> None:
    with pytest.raises(ValueError, match="network"):
        EgressSandbox("tool:latest", [_NAMED], egress_network=network)


@pytest.mark.parametrize("image", ["--privileged", "-v", "a b", "img\n", ""])
def test_unsafe_image_reference_is_refused(image: str) -> None:
    with pytest.raises(ValueError, match="image"):
        EgressSandbox(image, [_NAMED])


# --- approve_destinations ------------------------------------------------


def _plan(pairs: list[tuple[str, int]], context: NetworkContext | None = None) -> ExecutionPlan:
    return ExecutionPlan(
        capability="x",
        destinations=[h for h, _ in pairs],
        ports=[p for _, p in pairs],
        network=context,
    )


def test_approve_resolves_each_host_once_and_picks_one_ipv4() -> None:
    calls: list[str] = []

    def resolver(host: str) -> list[str]:
        calls.append(host)
        return ["2606:2800:220:1::1", "93.184.216.34", "93.184.216.35"]

    plan = _plan(
        [("a.example.test", 80), ("a.example.test", 443), ("a.example.test", 443)],
        NetworkContext(rules=()),
    )

    assert approve_destinations(plan, resolver) == [
        Destination("a.example.test", "93.184.216.34", 80),
        Destination("a.example.test", "93.184.216.34", 443),
    ]
    assert calls == ["a.example.test"]


def test_approve_requires_a_network_context() -> None:
    with pytest.raises(NetworkPolicyError):
        approve_destinations(_plan([("a.example.test", 80)]), lambda h: ["93.184.216.34"])


@pytest.mark.parametrize("ports", [None, [None]])
def test_approve_requires_declared_ports(ports: list[int | None] | None) -> None:
    plan = ExecutionPlan(
        capability="x",
        destinations=["a.example.test"],
        ports=ports,
        network=NetworkContext(rules=()),
    )
    with pytest.raises(NetworkPolicyError):
        approve_destinations(plan, lambda h: ["93.184.216.34"])


@pytest.mark.parametrize(
    "answer", [["10.0.0.5"], ["93.184.216.34", "10.0.0.5"], ["169.254.169.254"], []]
)
def test_approve_refuses_what_the_address_policy_refuses(answer: list[str]) -> None:
    plan = _plan([("a.example.test", 80)], NetworkContext(rules=()))
    with pytest.raises(NetworkPolicyError):
        approve_destinations(plan, lambda h: answer)


@pytest.mark.parametrize("answer", [["127.0.0.1"], ["2606:2800:220:1::1"]])
def test_approve_reports_what_a_sandbox_cannot_reach(answer: list[str]) -> None:
    plan = _plan([("localhost", 80)], NetworkContext(rules=(), allow_private_targets=True))
    if answer[0] != "127.0.0.1":
        plan = _plan([("a.example.test", 80)], NetworkContext(rules=()))
    with pytest.raises(RuntimeError):
        approve_destinations(plan, lambda h: answer)


def test_approve_does_not_resolve_an_ip_literal() -> None:
    def resolver(host: str) -> list[str]:
        raise AssertionError("an IP literal must not be resolved")

    plan = _plan([("93.184.216.34", 80)], NetworkContext(rules=()))

    assert approve_destinations(plan, resolver) == [
        Destination("93.184.216.34", "93.184.216.34", 80)
    ]


# --- lifecycle against a fake docker ------------------------------------


class FakeDocker:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.fail: dict[str, str] = {}  # command key -> stderr
        self.ready = True
        self.running = "true"
        self.network: dict[str, Any] = {
            "Internal": True,
            "EnableIPv6": False,
            "IPAM": {"Config": [{"Subnet": _SUBNET}]},
        }
        self.conf_text = ""
        self.conf_path: Path | None = None
        self.tool: dict[str, Any] = {}
        self.tool_error: BaseException | None = None
        self.tool_result = SandboxResult(0, b"out", b"", False, False)
        self.log = _LOG

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        args = command[1:]
        self.calls.append(args)
        key = " ".join(args[:2]) if args[0] == "network" else args[0]
        code, out, err = 0, b"", b""
        if key in self.fail:
            code, err = 1, self.fail[key].encode()
        elif key == "network inspect":
            out = json.dumps([self.network]).encode()
        elif key == "create":
            mount = args[args.index("-v") + 1]
            self.conf_path = Path(mount.removesuffix(":/etc/squid/ox.conf:ro"))
            self.conf_text = self.conf_path.read_bytes().decode("ascii")
        elif key == "exec":
            code = 0 if self.ready else 1
        elif key == "inspect":
            out = (self.running + "\n").encode()
        elif key == "logs":
            out = self.log
        return subprocess.CompletedProcess(command, code, out, err)

    def keys(self) -> list[str]:
        return [" ".join(a[:2]) if a[0] == "network" else a[0] for a in self.calls]


@pytest.fixture
def docker(monkeypatch: pytest.MonkeyPatch) -> FakeDocker:
    fake = FakeDocker()

    class FakeTool:
        def __init__(self, image: str, **kwargs: Any) -> None:
            fake.tool = {"image": image, **kwargs}

        def run(self, argv: list[str]) -> SandboxResult:
            fake.tool["argv"] = argv
            fake.calls.append(["TOOL"])
            if fake.tool_error is not None:
                raise fake.tool_error
            return fake.tool_result

    monkeypatch.setattr(egress.subprocess, "run", fake)
    monkeypatch.setattr(egress, "ContainerSandbox", FakeTool)
    return fake


def _sandbox(**kwargs: Any) -> EgressSandbox:
    return EgressSandbox("tool:latest", [_NAMED, _LITERAL], **kwargs)


def _assert_cleaned_up(docker: FakeDocker) -> None:
    network = next(a for a in docker.calls if a[:2] == ["network", "create"])[-1]
    assert ["network", "rm", network] in docker.calls
    removed = [a for a in docker.calls if a[0] == "rm"]
    assert any(a[-1].startswith("offensivex-egress-proxy-") for a in removed)
    if docker.conf_path is not None:
        assert not docker.conf_path.parent.exists()


def test_run_builds_an_isolated_network_and_a_locked_down_proxy(docker: FakeDocker) -> None:
    result = _sandbox(egress_network="lab-net", timeout_seconds=7).run(["scan", "x"])

    create_net = docker.calls[0]
    network = create_net[-1]
    assert create_net[:-1] == [
        "network",
        "create",
        "--internal",
        "-o",
        "com.docker.network.bridge.gateway_mode_ipv4=isolated",
    ]
    assert network.startswith("offensivex-egress-")

    create = next(a for a in docker.calls if a[0] == "create")
    proxy = create[create.index("--name") + 1]
    for flag, value in [
        ("--pull", "never"),
        ("--user", "proxy"),
        ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges"),
        ("--network", network),
        ("--network-alias", "egress-proxy"),
        ("--memory", "256m"),
        ("--pids-limit", "128"),
        ("--entrypoint", "timeout"),
        ("--log-driver", "json-file"),
    ]:
        assert create[create.index(flag) + 1] == value
    assert "--read-only" in create
    assert "net.ipv4.ip_forward=0" in create
    assert "net.ipv4.conf.all.accept_source_route=0" in create
    assert "app.example.test:93.184.216.34" in create
    image = "ubuntu/squid@sha256:8fafd41d6ddceb295d26eea9938321d825ac5351c7e46cf6a8aa5d093b8ed1ce"
    # a hard lifetime: tool timeout (7) + readiness (15) + margin (90)
    assert create[create.index(image) + 1 :] == [
        "--kill-after=10", "112", "squid", "-N", "-f", "/etc/squid/ox.conf",
    ]  # fmt: skip
    log_opts = [create[i + 1] for i, a in enumerate(create) if a == "--log-opt"]
    assert log_opts == ["max-size=10m", "max-file=1"]
    assert docker.conf_text == egress.build_config([_NAMED, _LITERAL], _SUBNET)

    assert ["network", "connect", "lab-net", proxy] in docker.calls
    keys = docker.keys()
    order = ["network create", "create", "network connect", "start", "exec", "TOOL"]
    assert [keys.index(k) for k in order] == sorted(keys.index(k) for k in order)

    assert docker.tool["image"] == "tool:latest"
    assert docker.tool["network"] == network  # the only network the tool is on
    assert docker.tool["timeout_seconds"] == 7
    assert docker.tool["env"] == {
        "HTTP_PROXY": PROXY_URL,
        "HTTPS_PROXY": PROXY_URL,
        "http_proxy": PROXY_URL,
        "https_proxy": PROXY_URL,
        "HOME": "/tmp",
    }
    assert docker.tool["argv"] == ["scan", "x"]
    assert PROXY_URL == "http://egress-proxy:3128"

    assert result.stdout == b"out"
    assert result.exit_status == 0
    assert result.proxy_log == ("OXLOG GET app.example.test 443 TCP_MISS/200",)
    _assert_cleaned_up(docker)


def test_every_run_gets_its_own_network(docker: FakeDocker) -> None:
    sandbox = _sandbox()
    sandbox.run(["a"])
    sandbox.run(["a"])
    names = [a[-1] for a in docker.calls if a[:2] == ["network", "create"]]
    assert len(set(names)) == 2


def test_no_fallback_when_the_isolated_network_cannot_be_created(docker: FakeDocker) -> None:
    docker.fail["network create"] = "unknown option gateway_mode_ipv4"

    with pytest.raises(SandboxError, match="gateway_mode_ipv4"):
        _sandbox().run(["scan"])

    assert docker.keys().count("network create") == 1
    assert not {"create", "start", "network connect", "TOOL"} & set(docker.keys())


@pytest.mark.parametrize(
    "change",
    [
        {"IPAM": {"Config": [{"Subnet": _SUBNET, "Gateway": "172.30.0.1"}]}},
        {"Internal": False},
        {"EnableIPv6": True},
        {"IPAM": {"Config": []}},
        {"IPAM": {"Config": [{"Subnet": "0.0.0.0/0\nhttp_access allow all"}]}},
    ],
)
def test_a_network_that_is_not_really_isolated_is_refused(
    docker: FakeDocker, change: dict[str, Any]
) -> None:
    docker.network.update(change)  # e.g. an engine that ignored the option

    with pytest.raises(SandboxError):
        _sandbox().run(["scan"])

    assert "create" not in docker.keys()
    assert "TOOL" not in docker.keys()
    assert "network rm" in docker.keys()


def test_destination_inside_the_sandbox_subnet_is_refused(docker: FakeDocker) -> None:
    sandbox = EgressSandbox("tool:latest", [Destination("172.30.0.9", "172.30.0.9", 80)])

    with pytest.raises(NetworkPolicyError):
        sandbox.run(["scan"])

    assert "TOOL" not in docker.keys()
    assert "network rm" in docker.keys()


def test_proxy_not_ready_raises_and_the_tool_never_starts(docker: FakeDocker) -> None:
    docker.ready = False

    with pytest.raises(SandboxError, match="ready"):
        _sandbox(ready_timeout_seconds=0.2).run(["scan"])

    probe = next(a for a in docker.calls if a[0] == "exec")
    assert probe[2:] == ["bash", "-c", ": </dev/tcp/127.0.0.1/3128"]
    assert "TOOL" not in docker.keys()
    _assert_cleaned_up(docker)


@pytest.mark.parametrize("step", ["create", "network connect", "start"])
def test_a_failed_setup_step_never_starts_the_tool(docker: FakeDocker, step: str) -> None:
    docker.fail[step] = "boom"

    with pytest.raises(SandboxError, match="boom"):
        _sandbox().run(["scan"])

    assert "TOOL" not in docker.keys()
    assert "network rm" in docker.keys()


def test_a_dead_proxy_is_an_error_not_an_empty_result(docker: FakeDocker) -> None:
    docker.running = "false"

    with pytest.raises(SandboxError, match="proxy"):
        _sandbox().run(["scan"])

    _assert_cleaned_up(docker)


def test_timeout_is_returned_and_cleaned_up(docker: FakeDocker) -> None:
    docker.tool_result = SandboxResult(137, b"", b"", True, True)

    assert _sandbox().run(["scan"]).timed_out is True
    _assert_cleaned_up(docker)


@pytest.mark.parametrize("error", [RuntimeError("boom"), KeyboardInterrupt()])
def test_cleanup_when_the_tool_run_raises(docker: FakeDocker, error: BaseException) -> None:
    docker.tool_error = error

    with pytest.raises(type(error)):
        _sandbox().run(["scan"])

    _assert_cleaned_up(docker)


def test_leftover_containers_on_the_network_are_removed(docker: FakeDocker) -> None:
    _sandbox().run(["scan"])
    network = docker.calls[0][-1]
    assert ["ps", "-aq", "--filter", f"network={network}"] in docker.calls


def test_a_failed_cleanup_is_reported(docker: FakeDocker, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "_REMOVE_DEADLINE_SECONDS", 0.1)
    docker.fail["network rm"] = "network has active endpoints"

    with pytest.raises(SandboxError, match="remove"):
        _sandbox().run(["scan"])


def test_a_failed_cleanup_does_not_hide_the_original_error(
    docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(egress, "_REMOVE_DEADLINE_SECONDS", 0.1)
    docker.fail["network rm"] = "network has active endpoints"
    docker.tool_error = RuntimeError("the original")

    with pytest.raises(RuntimeError, match="the original"):
        _sandbox().run(["scan"])


# --- what the proxy log must show -----------------------------------------


def _log(*entries: str) -> bytes:
    return "".join(f"{line}\n" for line in (_PROBE_LINE, *entries)).encode()


_NOTHING_REACHED = [
    [],
    ["OXLOG GET off.example.test 80 TCP_DENIED/403 - 172.30.0.3"],
    ["OXLOG CONNECT app.example.test 22 TCP_DENIED/403 - 172.30.0.3"],
    # Squid's own 403 and 5xx: no origin status
    ["OXLOG GET app.example.test 443 NONE_NONE/403 - 172.30.0.3"],
    ["OXLOG GET app.example.test 443 TCP_MISS_ABORTED/503 - 172.30.0.3"],
    ["OXLOG GET app.example.test 443 TCP_MISS/502 000 172.30.0.3"],
    ["OXLOG CONNECT app.example.test 443 TCP_TUNNEL/503 - 172.30.0.3"],
    ["OXLOG CONNECT app.example.test 443 TCP_TUNNEL/500 - 172.30.0.3"],
    ["OXLOG unreadable"],
]


@pytest.mark.parametrize("entries", _NOTHING_REACHED)
@pytest.mark.parametrize("exit_status", [0, 1])
def test_a_tool_that_exits_without_reaching_anything_is_an_error(
    docker: FakeDocker, entries: list[str], exit_status: int
) -> None:
    docker.log = _log(*entries)
    docker.tool_result = SandboxResult(exit_status, b"", b"", False, False)

    with pytest.raises(SandboxError, match="reached"):
        _sandbox().run(["scan"])

    _assert_cleaned_up(docker)


@pytest.mark.parametrize(
    "entry",
    [
        "OXLOG GET app.example.test 443 TCP_MISS/404 404 172.30.0.3",
        "OXLOG GET app.example.test 443 TCP_MISS/403 403 172.30.0.3",
        "OXLOG GET app.example.test 443 TCP_MISS/500 500 172.30.0.3",
        "OXLOG CONNECT app.example.test 443 TCP_TUNNEL/200 - 172.30.0.3",
    ],
)
def test_an_origin_answer_counts_as_reached(docker: FakeDocker, entry: str) -> None:
    docker.log = _log(entry, "OXLOG GET off.example.test 80 TCP_DENIED/403 - 172.30.0.3")

    assert len(_sandbox().run(["scan"]).proxy_log) == 2


def test_an_overflowed_tool_run_stays_marked(docker: FakeDocker) -> None:
    docker.tool_result = SandboxResult(137, b"x", b"", False, True, overflowed=True)

    assert _sandbox().run(["scan"]).overflowed is True


@pytest.mark.parametrize(
    "tool_result",
    [
        SandboxResult(137, b"", b"", True, True),  # timed out
        # docker's own codes: the tool never ran
        *(SandboxResult(code, b"", b"", False, False) for code in (125, 126, 127)),
    ],
)
def test_a_run_that_is_already_a_failure_is_returned(
    docker: FakeDocker, tool_result: SandboxResult
) -> None:
    docker.log = _log()
    docker.tool_result = tool_result

    assert _sandbox().run(["scan"]).exit_status == tool_result.exit_status


@pytest.mark.parametrize(
    "log",
    [
        b"",
        f"{_REACHED}\n".encode(),
        # a bare connection from the tool is not the readiness probe
        f"{_REACHED}\nOXLOG - - - NONE_NONE/000 - 172.30.0.3\n".encode(),
    ],
)
def test_a_rotated_or_lost_proxy_log_is_an_error(docker: FakeDocker, log: bytes) -> None:
    docker.log = log

    with pytest.raises(SandboxError, match="truncated or rotated"):
        _sandbox().run(["scan"])

    _assert_cleaned_up(docker)


def test_a_proxy_log_over_the_cap_is_an_error(docker: FakeDocker) -> None:
    with pytest.raises(SandboxError, match="truncated or rotated"):
        _sandbox(output_cap_bytes=len(_LOG) - 1).run(["scan"])


# --- ContainerSandbox additions ------------------------------------------


def test_container_sandbox_env_is_passed_before_the_image() -> None:
    command = ContainerSandbox("img", env={"HOME": "/tmp"})._docker_run_command("n", ["a"])
    assert command[command.index("-e") + 1] == "HOME=/tmp"
    assert command.index("-e") < command.index("img")
    assert "-e" not in ContainerSandbox("img")._docker_run_command("n", ["a"])


@pytest.mark.parametrize("error", [KeyboardInterrupt(), RuntimeError("boom")])
def test_container_is_removed_when_waiting_for_it_raises(
    monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    removed: list[list[str]] = []
    killed: list[bool] = []

    class FakeProc:
        returncode = None
        stdout, stderr = io.BytesIO(), io.BytesIO()

        def kill(self) -> None:
            killed.append(True)

        def wait(self, timeout: float | None = None) -> int:
            raise error

    monkeypatch.setattr(container.subprocess, "Popen", lambda *a, **k: FakeProc())
    monkeypatch.setattr(container.subprocess, "run", lambda c, **k: removed.append(c))

    with pytest.raises(type(error)):
        ContainerSandbox("img").run(["a"])

    assert killed == [True]
    assert removed[0][:3] == ["docker", "rm", "-f"]
    assert removed[0][3].startswith("offensivex-sandbox-")


class _HungProc:
    """`docker run` that outlives the timeout; with `after_kill` it ends once
    `docker kill` has been asked for."""

    def __init__(self, after_kill: bool) -> None:
        self.after_kill = after_kill
        self.asked_to_kill = False
        self.waits: list[float | None] = []
        self.killed = False
        self.returncode = 137
        self.stdout, self.stderr = io.BytesIO(), io.BytesIO()

    def wait(self, timeout: float | None = None) -> int:
        self.waits.append(timeout)
        if self.asked_to_kill and self.after_kill:
            return self.returncode
        time.sleep(timeout or 0)
        raise subprocess.TimeoutExpired("docker", timeout or 0)

    def kill(self) -> None:
        self.killed = True


@pytest.mark.parametrize(
    ("after_kill", "code", "stderr", "raises"),
    [
        (True, 0, b"", False),
        (True, 1, b"Error response from daemon: container x is not running", False),
        (True, 1, b"Error response from daemon: No such container: x", False),
        (True, 1, b"Cannot connect to the Docker daemon", True),
        (False, 0, b"", True),  # killed, yet the client never returns
        (False, 1, b"Cannot connect to the Docker daemon", True),
    ],
)
def test_the_timeout_path_is_bounded_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch, after_kill: bool, code: int, stderr: bytes, raises: bool
) -> None:
    proc = _HungProc(after_kill)
    calls: list[tuple[list[str], float | None]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append((command, kwargs.get("timeout")))
        proc.asked_to_kill = True
        return subprocess.CompletedProcess(command, code, b"", stderr)

    monkeypatch.setattr(container.subprocess, "Popen", lambda *a, **k: proc)
    monkeypatch.setattr(container.subprocess, "run", run)
    sandbox = ContainerSandbox("img", timeout_seconds=1)

    if raises:
        with pytest.raises(SandboxError, match="kill"):
            sandbox.run(["a"])
        assert proc.killed
        assert calls[-1][0][:3] == ["docker", "rm", "-f"]
    else:
        assert sandbox.run(["a"]).timed_out is True

    assert None not in proc.waits
    assert all(timeout is not None for _, timeout in calls)


def test_a_docker_kill_that_hangs_is_a_sandbox_error(monkeypatch: pytest.MonkeyPatch) -> None:
    proc = _HungProc(after_kill=True)

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(container.subprocess, "Popen", lambda *a, **k: proc)
    monkeypatch.setattr(container.subprocess, "run", run)

    with pytest.raises(SandboxError, match="kill"):
        ContainerSandbox("img", timeout_seconds=1).run(["a"])

    assert proc.killed
