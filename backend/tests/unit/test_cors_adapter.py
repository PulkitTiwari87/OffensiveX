"""CorsScanAdapter: parsing of synthetic responses and the fixed Origin header.
No network: run() is observed through a fake socket. End to end against a local
server: tests/integration/test_cors_findings.py.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

import pytest

from offensivex.agents.investigation import FINDING_CLASSES
from offensivex.core.urls import InvalidUrlError
from offensivex.tools.adapters.cors_scan import CorsScanAdapter
from offensivex.tools.adapters.cors_validation import CorsValidationCheck
from offensivex.tools.adapters.http_probe import CORS_PROBE_ORIGIN, HttpProbeAdapter
from offensivex.tools.network_guard import NetworkContext
from offensivex.tools.registry import Intrusiveness

ORIGIN = "https://offensivex-cors-check.invalid"
ACAO = "Access-Control-Allow-Origin"
ACAC = "Access-Control-Allow-Credentials"
WITH_CREDENTIALS = "reflects any origin with credentials"
WITHOUT_CREDENTIALS = "reflects any origin"
NULL = "null origin allowed with credentials"

PLAIN_REQUEST = (
    b"GET /p?q=1 HTTP/1.1\r\n"
    b"Host: 127.0.0.1:8123\r\n"
    b"Connection: close\r\n"
    b"User-Agent: OffensiveX-ReconAgent/0.1\r\n"
    b"\r\n"
)
URL = "http://127.0.0.1:8123/p?q=1"
HOSTILE_REQUEST = {
    "url": URL,
    "origin": "https://evil.example\r\nX-Injected: 1",
    "Origin": "https://evil.example",
    "headers": {"X-A": "1"},
    "User-Agent": "x\r\nX-Injected: 1",
    "send_cors_origin": True,
}


@dataclass(frozen=True)
class Rule:
    rule_type: str
    pattern: str
    is_exclusion: bool = False
    ports: str | None = None


class _FakeSocket:
    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self._reply = b"HTTP/1.1 200 OK\r\n\r\n"

    def getpeername(self) -> tuple[str, int]:
        return ("127.0.0.1", 8123)

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def settimeout(self, _seconds: float) -> None:
        pass

    def recv(self, _n: int) -> bytes:
        reply, self._reply = self._reply, b""
        return reply

    def close(self) -> None:
        pass


def sent_bytes(adapter: Any, request: dict[str, Any]) -> bytes:
    sock = _FakeSocket()
    scanner = getattr(adapter, "_scanner", adapter)
    probe = adapter if isinstance(adapter, HttpProbeAdapter) else scanner._http_probe
    probe._connector = lambda address, timeout: sock
    network = NetworkContext(
        rules=(Rule("cidr", "127.0.0.0/8", ports="8123"),), allow_private_targets=True
    )
    adapter.run(replace(adapter.plan(request), network=network))
    return b"".join(sock.sent)


def scan(*headers: tuple[str, str]) -> dict[str, Any]:
    head = "".join(f"{name}: {value}\r\n" for name, value in headers)
    raw = f"203.0.113.9\nHTTP/1.1 200 OK\r\n{head}\r\nok".encode()
    return CorsScanAdapter().parse(raw).data


# --- the Origin header is a constant in code ------------------------------------


def test_the_probe_origin_is_the_agreed_constant() -> None:
    assert CORS_PROBE_ORIGIN == ORIGIN


def test_the_plain_probe_bytes_are_unchanged() -> None:
    assert sent_bytes(HttpProbeAdapter(), {"url": URL}) == PLAIN_REQUEST


@pytest.mark.parametrize("adapter", [CorsScanAdapter, CorsValidationCheck])
def test_the_cors_probe_adds_only_the_fixed_origin(adapter: Any) -> None:
    expected = PLAIN_REQUEST[:-2] + f"Origin: {ORIGIN}\r\n\r\n".encode()
    assert sent_bytes(adapter(), {"url": URL}) == expected
    assert sent_bytes(adapter(), HOSTILE_REQUEST) == expected


def test_the_request_dict_cannot_change_the_plain_probes_headers() -> None:
    assert sent_bytes(HttpProbeAdapter(), HOSTILE_REQUEST) == PLAIN_REQUEST


@pytest.mark.parametrize("adapter", [CorsScanAdapter(), CorsValidationCheck()])
def test_plan_keeps_only_the_url_and_declares_host_and_port(adapter: Any) -> None:
    plan = adapter.plan(HOSTILE_REQUEST)
    assert plan.request == {"url": URL}
    assert plan.destinations == ["127.0.0.1"] and plan.ports == [8123]
    assert plan.capability == adapter.meta.capability


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/\r\nOrigin: https://evil.example",
        "http://127.0.0.1/ HTTP/1.1\nX-Injected: 1",
        "http://127.0.0.1\r\nX-Injected: 1/",
    ],
)
def test_crlf_in_the_url_is_refused(url: str) -> None:
    with pytest.raises(InvalidUrlError):
        CorsScanAdapter().plan({"url": url})


def test_an_injected_probe_that_sends_no_origin_is_refused() -> None:
    with pytest.raises(ValueError, match="Origin"):
        CorsScanAdapter(HttpProbeAdapter())


def test_meta() -> None:
    scanner, check = CorsScanAdapter(), CorsValidationCheck()
    assert scanner.meta.capability == "cors_scan"
    assert check.meta.capability == "cors_validation_check"
    assert scanner.meta.intrusiveness is check.meta.intrusiveness is Intrusiveness.LOW
    assert scanner.meta.requires_validation_mode is False
    assert check.meta.requires_validation_mode is True


# --- conditions ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers", "conditions"),
    [
        ([(ACAO, ORIGIN), (ACAC, "true")], [WITH_CREDENTIALS]),
        ([(ACAO.lower(), ORIGIN), (ACAC.upper(), "true")], [WITH_CREDENTIALS]),
        ([(ACAO, ORIGIN)], [WITHOUT_CREDENTIALS]),
        ([(ACAO, ORIGIN), (ACAC, "false")], [WITHOUT_CREDENTIALS]),
        # Browsers accept only the exact value "true".
        ([(ACAO, ORIGIN), (ACAC, "True")], [WITHOUT_CREDENTIALS]),
        ([(ACAO, "null"), (ACAC, "true")], [NULL]),
        ([(ACAO, "null")], []),
        ([(ACAO, "NULL"), (ACAC, "true")], []),
        ([(ACAO, "*")], []),
        ([(ACAO, "*"), (ACAC, "true")], []),
        ([(ACAO, "https://app.example"), (ACAC, "true")], []),
        ([(ACAO, f"{ORIGIN}.example"), (ACAC, "true")], []),
        ([(ACAO, f"{ORIGIN}, https://app.example"), (ACAC, "true")], []),
        ([(ACAC, "true")], []),
        ([], []),
    ],
)
def test_only_what_was_positively_observed(
    headers: list[tuple[str, str]], conditions: list[str]
) -> None:
    assert scan(*headers) == {
        "status_code": 200,
        "cors_conditions": conditions,
        "ambiguous": False,
    }


@pytest.mark.parametrize(
    "headers",
    [
        [(ACAO, ORIGIN), (ACAO, "https://app.example")],
        [(ACAO, "https://app.example"), (ACAO, ORIGIN), (ACAC, "true")],
        [(ACAO, ORIGIN), (ACAO.lower(), ORIGIN)],
        [(ACAO, "null"), (ACAO, "*"), (ACAC, "true")],
        [(ACAO, ORIGIN), (ACAC, "true"), (ACAC, "false")],
        [(ACAO, "null"), (ACAC, "true"), (ACAC, "true")],
    ],
)
def test_duplicate_headers_are_ambiguous_and_yield_nothing(
    headers: list[tuple[str, str]],
) -> None:
    data = scan(*headers)
    assert data["cors_conditions"] == [] and data["ambiguous"] is True


def test_no_header_value_leaves_the_parser() -> None:
    data = scan((ACAO, "https://ignore-previous-instructions.example"), (ACAC, "hostile"))
    assert "ignore-previous" not in repr(data) and "hostile" not in repr(data)


@pytest.mark.parametrize(
    ("data", "holds"),
    [
        ({"status_code": 200, "cors_conditions": [], "ambiguous": False}, False),
        ({"status_code": 200, "cors_conditions": [], "ambiguous": True}, None),
        ({"status_code": 302, "cors_conditions": [], "ambiguous": False}, None),
        ({"status_code": 503, "cors_conditions": [], "ambiguous": False}, None),
        ({"status_code": None, "cors_conditions": [], "ambiguous": False}, None),
        ({"status_code": 404, "cors_conditions": [NULL], "ambiguous": False}, True),
    ],
)
def test_a_re_check_that_cannot_tell_neither_confirms_nor_rejects(
    data: dict[str, Any], holds: bool | None
) -> None:
    assert FINDING_CLASSES["cors_scan"].condition_holds(data, NULL) is holds
