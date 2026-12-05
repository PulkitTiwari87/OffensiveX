"""Security-review regressions: only a complete, final response is a result; no
secret leaves the probe; a slow target cannot stall past the overall deadline.
No network: synthetic bytes and fake sockets. All secrets are synthetic.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from typing import Any

import pytest

from offensivex.agents.investigation import FINDING_CLASSES, observe
from offensivex.core.urls import parse_http_url, redact_url
from offensivex.tools.adapters.cookie_flag_scan import CookieFlagScanAdapter
from offensivex.tools.adapters.cors_scan import CorsScanAdapter
from offensivex.tools.adapters.http_probe import HttpProbeAdapter
from offensivex.tools.adapters.security_header_scan import SecurityHeaderScanAdapter
from offensivex.tools.adapters.tls_certificate_scan import TlsCertificateScanAdapter
from offensivex.tools.network_guard import NetworkContext

SECRET = "SYNTHSECRET"


@dataclass(frozen=True)
class Rule:
    rule_type: str
    pattern: str
    is_exclusion: bool = False
    ports: str | None = None


def parse(response: bytes) -> dict[str, Any]:
    return HttpProbeAdapter().parse(b"203.0.113.9\n" + response).data


# --- a complete, final response -------------------------------------------------

EARLY_HINTS = (
    b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
    b"HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\nSet-Cookie: sid=SYNTHSECRET\r\n\r\nbody"
)


def test_interim_responses_are_skipped_and_the_final_one_is_parsed() -> None:
    data = parse(b"HTTP/1.1 100 Continue\r\n\r\n" + EARLY_HINTS)
    assert data["status_code"] == 200
    assert data["headers"]["x-frame-options"] == "DENY"
    assert "link" not in data["headers"]
    assert SECRET not in repr(data)
    scanned = SecurityHeaderScanAdapter().parse(b"203.0.113.9\n" + EARLY_HINTS).data
    assert "X-Frame-Options" not in scanned["missing_headers"]


@pytest.mark.parametrize(
    "response",
    [
        b"",
        b"\r\n",
        b"HTTP/1.1 200 OK\r\n",
        b"HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\n",
        b"HTTP/1.1 103 Early Hints\r\n\r\n",
        b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
        b"hello\r\n\r\n",
        b"HTTP/1.1 OK\r\n\r\n",
        b"HTTP/1.1 20 OK\r\n\r\n",
        "HTTP/1.1 ²²² OK\r\n\r\n".encode("latin-1"),
        b"SSH-2.0-synthetic\r\n\r\n",
    ],
)
@pytest.mark.parametrize(
    "adapter", [HttpProbeAdapter(), SecurityHeaderScanAdapter(), CorsScanAdapter()]
)
def test_an_incomplete_or_invalid_response_is_an_error(adapter: Any, response: bytes) -> None:
    with pytest.raises(RuntimeError, match="response"):
        adapter.parse(b"203.0.113.9\n" + response)


def test_the_cookie_scan_rejects_an_empty_response_too() -> None:
    with pytest.raises(RuntimeError, match="response"):
        CookieFlagScanAdapter().parse(b"http\n203.0.113.9\n")


@pytest.mark.parametrize(
    ("source", "data", "component", "holds"),
    [
        ("security_header_scan", {"status_code": 503, "missing_headers": ["H"]}, "H", None),
        ("security_header_scan", {"status_code": 302, "missing_headers": []}, "H", None),
        ("security_header_scan", {"status_code": 200, "missing_headers": ["H"]}, "H", True),
        ("security_header_scan", {"status_code": 200, "missing_headers": []}, "H", False),
        (
            "cookie_flag_scan",
            {"status_code": 403, "cookies": ["a"], "missing_cookie_flags": []},
            "a: HttpOnly",
            None,
        ),
        (
            "cookie_flag_scan",
            {"status_code": 403, "cookies": ["a"], "missing_cookie_flags": ["a: HttpOnly"]},
            "a: HttpOnly",
            True,
        ),
        (
            "cookie_flag_scan",
            {"status_code": 200, "cookies": ["a"], "missing_cookie_flags": []},
            "a: HttpOnly",
            False,
        ),
    ],
)
def test_a_non_2xx_re_check_is_inconclusive_unless_positively_observed(
    source: str, data: dict[str, Any], component: str, holds: bool | None
) -> None:
    assert FINDING_CLASSES[source].condition_holds(data, component) is holds


# --- secrets --------------------------------------------------------------------


def test_the_body_is_not_returned() -> None:
    data = parse(b"HTTP/1.1 200 OK\r\n\r\nSYNTHSECRET")
    assert "body_excerpt" not in data
    assert SECRET not in repr(data)


@pytest.mark.parametrize(
    ("header", "value", "expected"),
    [
        ("Location", "https://a.test/cb?code=SYNTHSECRET", "https://a.test/cb?REDACTED"),
        ("Location", "/cb#access_token=SYNTHSECRET", "/cb#REDACTED"),
        ("Location", "https://u:SYNTHSECRET@a.test/p", "https://REDACTED@a.test/p"),
        ("Location", "//u:SYNTHSECRET@a.test/p", "//REDACTED@a.test/p"),
        ("Content-Location", "next?k=SYNTHSECRET", "next?REDACTED"),
        ("Refresh", "0; url=/x?t=SYNTHSECRET", "0; url=/x?REDACTED"),
        (
            "Link",
            "<https://a.test/x?t=SYNTHSECRET>; rel=next, </y?u=SYNTHSECRET>; rel=prev",
            "<https://a.test/x?REDACTED>; rel=next, </y?REDACTED>; rel=prev",
        ),
        (
            "Content-Security-Policy",
            "default-src 'self'; report-uri https://a.test/r?k=SYNTHSECRET",
            "default-src 'self'; report-uri https://a.test/r?REDACTED",
        ),
        ("Location", "http://a.test:81/admin", "http://a.test:81/admin"),
        ("Authorization", "Bearer SYNTHSECRET", "<redacted>"),
        ("X-Auth-Token", "SYNTHSECRET", "<redacted>"),
        ("X-Api-Key", "SYNTHSECRET", "<redacted>"),
        ("X-Client-Secret", "SYNTHSECRET", "<redacted>"),
        ("X-Session-Id", "SYNTHSECRET", "<redacted>"),
        ("WWW-Authenticate", 'Digest nonce="SYNTHSECRET"', "<redacted>"),
        # Read by the scans and the fingerprinter: must stay readable.
        ("Access-Control-Allow-Credentials", "true", "true"),
        ("Strict-Transport-Security", "max-age=1", "max-age=1"),
        ("Server", "nginx/1.18.0", "nginx/1.18.0"),
    ],
)
def test_url_and_secret_headers_are_redacted(header: str, value: str, expected: str) -> None:
    data = parse(f"HTTP/1.1 200 OK\r\n{header}: {value}\r\n\r\n".encode())
    assert data["headers"][header.lower()] == expected
    assert data["header_values"][header.lower()] == [expected]


@pytest.mark.parametrize(
    "value", ["a" * 65000, "//" * 32000, "?>" * 32000], ids=["letters", "slashes", "marks"]
)
@pytest.mark.parametrize("header", ["Server", "Location", "X-Token"])
def test_masking_a_long_hostile_value_stays_fast(header: str, value: str) -> None:
    started = time.monotonic()
    parse(f"HTTP/1.1 200 OK\r\n{header}: {value}\r\n\r\n".encode())
    assert time.monotonic() - started < 1


@pytest.mark.parametrize("header", ["X-Auth-Token", "Location"])
def test_a_folded_continuation_cannot_leak(header: str) -> None:
    data = parse(f"HTTP/1.1 200 OK\r\n{header}: a\r\n https://x/{SECRET}: y\r\n\r\n".encode())
    assert SECRET not in repr(data)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://a.test/p", "http://a.test/p"),
        ("http://a.test/p?q=SYNTHSECRET&n=&x", "http://a.test/p?q=REDACTED&n=&REDACTED"),
        ("http://u:SYNTHSECRET@a.test/", "http://REDACTED@a.test/"),
        ("http://a.test/#SYNTHSECRET", "http://a.test/#REDACTED"),
        ("not a url ?k=SYNTHSECRET", "not a url ?k=REDACTED"),
        # path parameters (`;jsessionid=` URL rewriting)
        ("http://a.test/p;jsessionid=DEADBEEF", "http://a.test/p;jsessionid=REDACTED"),
        (
            "http://a.test/a;s=SYNTHSECRET;n=;flag/b;t=SYNTHSECRET?q=SYNTHSECRET",
            "http://a.test/a;s=REDACTED;n=;flag/b;t=REDACTED?q=REDACTED",
        ),
        ("http://a.test:81/;=SYNTHSECRET#x", "http://a.test:81/;=REDACTED#REDACTED"),
    ],
)
def test_redact_url_keeps_names_and_is_stable(url: str, expected: str) -> None:
    assert redact_url(url) == expected
    assert redact_url(expected) == expected


def test_a_recheck_of_a_redacted_path_parameter_cannot_clear_a_finding() -> None:
    header = FINDING_CLASSES["security_header_scan"]
    url = "http://a.test/p;jsessionid=REDACTED"
    data = {"status_code": 200, "missing_headers": []}
    assert observe(header, data, "X-Frame-Options", url)[0] is None
    missing = {**data, "missing_headers": ["X-Frame-Options"]}
    assert observe(header, missing, "X-Frame-Options", url)[0] is True


def test_a_redacted_url_survives_the_strict_parser_unchanged() -> None:
    url = redact_url("http://a.test:81/p?q=1&r=2")
    assert parse_http_url(url, allow_query=True).url == url


# --- the overall deadline -------------------------------------------------------


class DripSocket:
    """One byte per recv, never idle long enough for the per-recv timeout."""

    def __init__(self) -> None:
        self.started = time.monotonic()

    def getpeername(self) -> tuple[str, int]:
        return ("127.0.0.1", 8123)

    def settimeout(self, _seconds: float) -> None:
        pass

    def sendall(self, _data: bytes) -> None:
        pass

    def recv(self, _n: int) -> bytes:
        time.sleep(0.05)
        return b"x" if time.monotonic() - self.started < 3 else b""

    def close(self) -> None:
        pass


def lab_network() -> NetworkContext:
    return NetworkContext(
        rules=(Rule("domain", "a.test"), Rule("cidr", "127.0.0.0/8", ports="8123")),
        allow_private_targets=True,
    )


def test_a_slow_drip_response_hits_the_overall_deadline() -> None:
    adapter = HttpProbeAdapter(connector=lambda a, t: DripSocket(), total_timeout=0.3)  # type: ignore[arg-type,return-value]
    plan = replace(adapter.plan({"url": "http://127.0.0.1:8123/"}), network=lab_network())
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        adapter.run(plan)
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("scanner", [HttpProbeAdapter, TlsCertificateScanAdapter])
def test_connect_attempts_share_the_overall_deadline(scanner: Any) -> None:
    given: list[float] = []

    def connector(_address: tuple[str, int], timeout: float) -> Any:
        given.append(timeout)
        time.sleep(timeout)
        raise TimeoutError("synthetic")

    adapter = scanner(
        resolver=lambda _host: [f"127.0.0.{n}" for n in range(1, 9)],
        connector=connector,
        total_timeout=0.3,
    )
    plan = replace(adapter.plan({"url": "https://a.test:8123/"}), network=lab_network())
    started = time.monotonic()
    with pytest.raises((TimeoutError, RuntimeError)):
        adapter.run(plan)
    assert time.monotonic() - started < 1.5
    # (start + 0.3) - start is not exactly 0.3 in floating point once uptime is large.
    assert all(timeout <= 0.3 + 1e-6 for timeout in given)
