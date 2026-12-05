"""Unit tests for HttpProbeAdapter's plan()/parse() — pure logic, no real
socket or network call. run() against a real server is covered by
tests/integration/test_phase6_recon_agent.py.
"""

from __future__ import annotations

import pytest

from offensivex.tools.adapters.http_probe import HttpProbeAdapter
from offensivex.tools.registry import Intrusiveness


def test_meta_is_low_intrusiveness_no_validation_required() -> None:
    adapter = HttpProbeAdapter()
    assert adapter.meta.intrusiveness is Intrusiveness.LOW
    assert adapter.meta.requires_validation_mode is False


def test_plan_declares_hostname_as_destination() -> None:
    adapter = HttpProbeAdapter()
    plan = adapter.plan({"url": "https://example.test:8443/path?x=1"})
    assert plan.destinations == ["example.test"]


@pytest.mark.parametrize("url", ["ftp://example.test/", "file:///etc/passwd", "example.test"])
def test_plan_rejects_non_http_schemes(url: str) -> None:
    adapter = HttpProbeAdapter()
    with pytest.raises(ValueError, match="scheme"):
        adapter.plan({"url": url})


def test_parse_extracts_status_headers_and_body() -> None:
    adapter = HttpProbeAdapter()
    raw = (
        b"203.0.113.9\n"
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        b"Server: example-server\r\n"
        b"\r\n"
        b"<html>hello</html>"
    )
    result = adapter.parse(raw)
    assert result.data["pinned_ip"] == "203.0.113.9"
    assert result.data["status_code"] == 200
    assert result.data["headers"]["content-type"] == "text/html"
    assert result.data["headers"]["server"] == "example-server"
    assert "body_excerpt" not in result.data  # a body can carry secrets
    assert "hello" not in repr(result.data)


def test_parse_refuses_a_response_without_a_status_line() -> None:
    # Was a result with `status_code: None`, which the scans read as "headers missing".
    with pytest.raises(RuntimeError, match="response"):
        HttpProbeAdapter().parse(b"203.0.113.9\n\r\n")


def test_parse_keeps_every_repeated_header_value_in_order() -> None:
    # Synthetic response; cookie values are placeholders.
    raw = (
        b"203.0.113.9\n"
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: b=synthetic2\r\n"
        b"X-Powered-By: example-one\r\n"
        b"set-cookie: a=synthetic1\r\n"
        b"X-POWERED-BY: example-two\r\n"
        b"Server: example-server\r\n"
        b"\r\n"
    )
    data = HttpProbeAdapter().parse(raw).data
    assert data["header_values"] == {
        "set-cookie": ["b=<redacted>", "a=<redacted>"],
        "x-powered-by": ["example-one", "example-two"],
        "server": ["example-server"],
    }
    # `headers` keeps its existing last-value-wins shape.
    assert data["headers"] == {
        "set-cookie": "a=<redacted>",
        "x-powered-by": "example-two",
        "server": "example-server",
    }


def test_parse_with_no_headers_gives_empty_header_maps() -> None:
    data = HttpProbeAdapter().parse(b"203.0.113.9\nHTTP/1.1 200 OK\r\n\r\n").data
    assert data["headers"] == {}
    assert data["header_values"] == {}


@pytest.mark.parametrize(
    ("cookie", "masked"),
    [
        (
            "session=SYNTHSECRET; Path=/; Domain=example.test; Max-Age=60; Secure; "
            "HttpOnly; SameSite=Lax",
            "session=<redacted>; Path=/; Domain=example.test; Max-Age=60; Secure; "
            "HttpOnly; SameSite=Lax",
        ),
        (
            "s=SYNTHSECRET; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
            "s=<redacted>; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
        ),
        ("SYNTHSECRET; Path=/; HttpOnly", "<redacted>; Path=/; HttpOnly"),
        ("SYNTHSECRET", "<redacted>"),
        ("session=; Secure", "session=<redacted>; Secure"),
        ('session="SYNTHSECRET"; Secure', "session=<redacted>; Secure"),
        ("session=abc=SYNTHSECRET==; Secure", "session=<redacted>; Secure"),
        ('session="a;SYNTHSECRET"; Secure', "session=<redacted>; Secure"),
        ('session="a; Path=SYNTHSECRET"; HttpOnly', "session=<redacted>; HttpOnly"),
        ('session="a\\"; Path=SYNTHSECRET"; HttpOnly', "session=<redacted>; HttpOnly"),
        ('session="a; SYNTHSECRET; Secure', "session=<redacted>"),
        ('session=a"; SYNTHSECRET"; Secure', "session=<redacted>; Secure"),
        ('"SYNTHSECRET=x"; Secure', "<redacted>; Secure"),
        # An unquoted `;` splits the value: the tail is not a known attribute.
        ("session=a;SYNTHSECRET; Secure", "session=<redacted>; <redacted>; Secure"),
        ("session=a; k=SYNTHSECRET", "session=<redacted>; <redacted>"),
        # Comma-folded second cookie hiding in an attribute.
        ("a=x; Path=/, b=SYNTHSECRET; Secure", "a=<redacted>; Path=<redacted>; Secure"),
        ("a=x; Secure, b=SYNTHSECRET", "a=<redacted>; <redacted>"),
        ("a=x; Secure=SYNTHSECRET", "a=<redacted>; Secure"),
    ],
)
def test_parse_masks_cookie_values_and_keeps_name_and_attributes(cookie: str, masked: str) -> None:
    # Synthetic response and secret.
    raw = f"203.0.113.9\nHTTP/1.1 200 OK\r\nSet-Cookie: {cookie}\r\n\r\n".encode()
    data = HttpProbeAdapter().parse(raw).data
    assert "SYNTHSECRET" not in repr(data)
    assert data["headers"]["set-cookie"] == masked
    assert data["header_values"]["set-cookie"] == [masked]


@pytest.mark.parametrize(
    "head",
    [
        # Folded continuation line that would otherwise become a header name.
        b"Set-Cookie: a=x\r\n SYNTHSECRET: y\r\n",
        b"Set-Cookie: a=x;\r\n\tSYNTHSECRET: y\r\n",
        # Bare LF / CR line endings must not leave a cookie inside another value.
        b"Server: example\nSet-Cookie: a=SYNTHSECRET\r\n",
        b"Server: example\rSet-Cookie: a=SYNTHSECRET\r\n",
        b"Set-Cookie2: a=SYNTHSECRET\r\n",
    ],
)
def test_parse_never_leaks_a_cookie_through_odd_framing(head: bytes) -> None:
    raw = b"203.0.113.9\nHTTP/1.1 200 OK\r\n" + head + b"\r\n"
    assert "SYNTHSECRET" not in repr(HttpProbeAdapter().parse(raw).data)
