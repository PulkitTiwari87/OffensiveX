"""Port scan adapter: what reaches Nmap, and what is refused before it does.
No Docker and no network: a recording sandbox stands in. XML is synthetic."""

from __future__ import annotations

from dataclasses import replace

import pytest

from offensivex.sandbox.container import ContainerSandbox, SandboxResult
from offensivex.tools.adapters.port_scan import PortScanAdapter
from offensivex.tools.network_guard import NetworkContext, NetworkPolicyError
from offensivex.tools.registry import Intrusiveness


class _Rule:
    def __init__(self, rule_type: str, pattern: str, ports: str | None = None) -> None:
        self.rule_type = rule_type
        self.pattern = pattern
        self.is_exclusion = False
        self.ports = ports


SYNTHETIC_XML = b"""<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host>
<status state="up"/><address addr="93.184.216.34" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
<port protocol="tcp" portid="81"><state state="closed"/><service name="hosts2-ns"/></port>
</ports></host></nmaprun>"""


class _RecordingSandbox:
    def __init__(self, result: SandboxResult | None = None) -> None:
        self.calls: list[list[str]] = []
        self._result = result or SandboxResult(0, SYNTHETIC_XML, b"", False, False)

    def run(self, argv: list[str]) -> SandboxResult:
        self.calls.append(argv)
        return self._result


def _run(
    adapter: PortScanAdapter,
    request: dict[str, str],
    *,
    rules: tuple[_Rule, ...] = (_Rule("domain", "lab.example.test", "80-81"),),
    allow_private: bool = False,
) -> bytes:
    plan = adapter.plan(request)
    return adapter.run(
        replace(plan, network=NetworkContext(rules=rules, allow_private_targets=allow_private))
    )


def test_plan_declares_every_port_so_each_is_scope_checked() -> None:
    plan = PortScanAdapter().plan({"host": "lab.example.test", "ports": "443, 80-81"})

    assert plan.ports == [80, 81, 443]
    assert plan.destinations == ["lab.example.test"] * 3
    assert plan.request == {"host": "lab.example.test", "ports": "80-81,443"}


@pytest.mark.parametrize(
    "request_",
    [
        {"host": "lab.example.test", "ports": "1-2000"},  # more than the cap
        {"host": "lab.example.test", "ports": "80;id"},
        {"host": "-oN/tmp/x", "ports": "80"},  # an Nmap option, not a host
        {"host": "a b", "ports": "80"},
        {"host": "http://lab.example.test", "ports": "80"},
    ],
)
def test_plan_refuses_bad_input(request_: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        PortScanAdapter().plan(request_)


def test_it_is_medium_intrusiveness_so_only_deep_scans_may_use_it() -> None:
    assert PortScanAdapter().meta.intrusiveness is Intrusiveness.MEDIUM
    assert PortScanAdapter().meta.requires_validation_mode is False


def test_nmap_is_given_the_validated_address_never_the_name() -> None:
    sandbox = _RecordingSandbox()
    adapter = PortScanAdapter(sandbox=sandbox, resolver=lambda _h: ["93.184.216.34"])

    _run(adapter, {"host": "lab.example.test", "ports": "80-81"})

    (argv,) = sandbox.calls
    assert argv[0] == "nmap"
    assert argv[-1] == "93.184.216.34"
    assert "lab.example.test" not in argv
    assert argv[argv.index("-p") + 1] == "80-81"
    assert "-sT" in argv and "-n" in argv
    assert not any(a.startswith(("--script", "-sC", "-sV", "-O", "-A")) for a in argv)


def test_refuses_without_a_network_policy() -> None:
    sandbox = _RecordingSandbox()
    adapter = PortScanAdapter(sandbox=sandbox, resolver=lambda _h: ["93.184.216.34"])

    with pytest.raises(NetworkPolicyError):
        adapter.run(adapter.plan({"host": "lab.example.test", "ports": "80"}))
    assert sandbox.calls == []


@pytest.mark.parametrize(
    "addresses",
    [
        ["169.254.169.254"],  # cloud metadata
        ["10.0.0.5"],  # private, no opt-in
        ["93.184.216.34", "10.0.0.5"],  # one bad answer rejects the lot
        ["127.0.0.1"],
        [],
    ],
)
def test_refused_addresses_never_reach_the_sandbox(addresses: list[str]) -> None:
    sandbox = _RecordingSandbox()
    adapter = PortScanAdapter(sandbox=sandbox, resolver=lambda _h: addresses)

    with pytest.raises(NetworkPolicyError):
        _run(adapter, {"host": "lab.example.test", "ports": "80"})
    assert sandbox.calls == []


def test_loopback_is_refused_even_when_private_targets_are_allowed() -> None:
    """Inside the container 127.0.0.1 is the container, not the target."""
    sandbox = _RecordingSandbox()
    adapter = PortScanAdapter(sandbox=sandbox, resolver=lambda _h: ["127.0.0.1"])

    with pytest.raises(RuntimeError, match="loopback"):
        _run(
            adapter,
            {"host": "localhost", "ports": "80"},
            rules=(_Rule("domain", "localhost", "80"),),
            allow_private=True,
        )
    assert sandbox.calls == []


def test_ipv6_only_target_is_refused() -> None:
    sandbox = _RecordingSandbox()
    adapter = PortScanAdapter(sandbox=sandbox, resolver=lambda _h: ["2606:4700::1111"])

    with pytest.raises(RuntimeError, match="IPv4"):
        _run(adapter, {"host": "lab.example.test", "ports": "80"})
    assert sandbox.calls == []


@pytest.mark.parametrize(
    "result",
    [
        SandboxResult(1, b"", b"boom", False, False),
        SandboxResult(137, SYNTHETIC_XML, b"", True, True),
        SandboxResult(0, b"not xml", b"", False, False),
        SandboxResult(0, b"<nmaprun/>", b"", False, False),  # no host scanned
        SandboxResult(0, b'<!DOCTYPE n [<!ENTITY a "b">]><nmaprun/>', b"", False, False),
    ],
)
def test_a_failed_scan_is_an_error_never_an_empty_result(result: SandboxResult) -> None:
    adapter = PortScanAdapter(
        sandbox=_RecordingSandbox(result), resolver=lambda _h: ["93.184.216.34"]
    )

    with pytest.raises(RuntimeError):
        _run(adapter, {"host": "lab.example.test", "ports": "80"})


def test_a_run_cut_at_the_output_cap_says_so() -> None:
    cut = SandboxResult(137, SYNTHETIC_XML, b"", False, True, overflowed=True)
    adapter = PortScanAdapter(sandbox=_RecordingSandbox(cut), resolver=lambda _h: ["93.184.216.34"])

    with pytest.raises(RuntimeError, match="size cap"):
        _run(adapter, {"host": "lab.example.test", "ports": "80"})


def test_parse_reports_only_open_ports() -> None:
    parsed = PortScanAdapter().parse(SYNTHETIC_XML)

    assert parsed.data == {
        "address": "93.184.216.34",
        "open_ports": [{"port": 80, "protocol": "tcp", "service_guess": "http"}],
    }


def test_sandbox_never_pulls_images_and_drops_capabilities() -> None:
    command = ContainerSandbox("offensivex-nmap:latest", network="bridge")._docker_run_command(
        "n", ["nmap"]
    )

    assert command[command.index("--pull") + 1] == "never"
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert command.index("--pull") < command.index("offensivex-nmap:latest")
