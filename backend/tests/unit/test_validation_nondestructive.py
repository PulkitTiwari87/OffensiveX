"""Pins what the validation checks send (docs/security/validation.md,
"Non-destructiveness review"). A change that makes a check send anything else,
or a new check, must fail here and be reviewed.

The testssl.sh arguments and the ZAP job plan are pinned in
test_tls_configuration_adapter.py and test_zap_passive_adapter.py; those two
checks run the very same code as their scans.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace

import pytest

from offensivex.services.pipeline import build_default_registry
from offensivex.tools.adapters.cookie_flag_validation import CookieFlagValidationCheck
from offensivex.tools.adapters.cors_validation import CorsValidationCheck
from offensivex.tools.adapters.security_header_validation import SecurityHeaderValidationCheck
from offensivex.tools.adapters.tls_certificate_validation import TlsCertificateValidationCheck
from offensivex.tools.network_guard import NetworkContext

REVIEWED = {
    "security_header_validation_check",
    "cookie_flag_validation_check",
    "tls_certificate_validation_check",
    "cors_validation_check",
    "tls_configuration_validation_check",
    "zap_passive_validation_check",
}


@dataclass
class Rule:
    rule_type: str
    pattern: str
    is_exclusion: bool = False
    ports: str | None = None


NETWORK = NetworkContext(
    rules=(Rule("cidr", "127.0.0.0/8", ports="1024-65535"),), allow_private_targets=True
)


@contextmanager
def recording_server() -> Iterator[tuple[int, list[bytes]]]:
    """Records what each connection sends, up to the end of an HTTP header block."""
    listener = socket.create_server(("127.0.0.1", 0))
    received: list[bytes] = []

    def serve() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(2)
                data = b""
                try:
                    chunk = connection.recv(4096)
                    data = chunk
                    if chunk[:1] != b"\x16":  # not TLS: read a whole header block
                        while chunk and b"\r\n\r\n" not in data:
                            chunk = connection.recv(4096)
                            data += chunk
                    received.append(data)
                    connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1], received
    finally:
        listener.close()
        thread.join(timeout=5)


def test_every_registered_validation_check_has_been_reviewed() -> None:
    registry = build_default_registry()
    gated = {
        name
        for name, adapter in registry._adapters.items()
        if adapter.meta.requires_validation_mode
    }
    assert gated == REVIEWED


@pytest.mark.parametrize(
    ("check", "extra_header"),
    [
        (SecurityHeaderValidationCheck(), []),
        (CookieFlagValidationCheck(), []),
        (CorsValidationCheck(), ["Origin: https://offensivex-cors-check.invalid"]),
    ],
    ids=["security-header", "cookie-flag", "cors"],
)
def test_an_http_check_is_one_bodyless_get_with_fixed_headers(
    check: object, extra_header: list[str]
) -> None:
    with recording_server() as (port, received):
        # Extra keys a caller or a model might add change nothing that is sent.
        request = {
            "url": f"http://127.0.0.1:{port}/page",
            "method": "DELETE",
            "body": "x",
            "headers": {"Authorization": "secret"},
        }
        plan = check.plan(request)  # type: ignore[attr-defined]
        check.run(replace(plan, network=NETWORK))  # type: ignore[attr-defined]

    assert len(received) == 1
    assert received[0].decode("ascii").split("\r\n") == [
        "GET /page HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        "Connection: close",
        "User-Agent: OffensiveX-ReconAgent/0.1",
        *extra_header,
        "",
        "",
    ]


def test_the_certificate_check_sends_no_http_request() -> None:
    with recording_server() as (port, received):
        check = TlsCertificateValidationCheck()
        plan = check.plan({"url": f"https://127.0.0.1:{port}/page"})
        with pytest.raises(OSError):  # the server speaks no TLS: only the handshake is attempted
            check.run(replace(plan, network=NETWORK))

    assert len(received) == 1
    assert received[0][:1] == b"\x16"  # a TLS handshake record
    assert b"GET " not in received[0] and b"HTTP/" not in received[0]
