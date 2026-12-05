"""The TLS certificate scan against local, loopback-only TLS servers.

Certificates are synthetic throwaways generated with the `openssl` CLI (`openssl ca
-selfsign`, which can set past and future validity dates); tests that need one skip if
it is not installed. DNS is a deterministic fake; nothing leaves the machine.
"""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import threading
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from offensivex.agents.investigation import FINDING_CLASSES
from offensivex.tools.adapters.tls_certificate_scan import TlsCertificateScanAdapter
from offensivex.tools.adapters.tls_certificate_validation import TlsCertificateValidationCheck
from offensivex.tools.network_guard import NetworkContext, NetworkPolicyError
from tests.unit.test_http_probe_pinning import (
    LAB_NAME,
    PUBLIC,
    FakeDns,
    RecordingConnector,
    client_context_trusting,
    lab_network,
    server_context,
)

_CA_CONFIG = """
[ca]
default_ca = lab
[lab]
database = {index}
serial = {serial}
new_certs_dir = {directory}
default_md = sha256
policy = anything
x509_extensions = ext
unique_subject = no
[anything]
commonName = supplied
[ext]
basicConstraints = critical,CA:TRUE
subjectAltName = DNS:{name}
"""


def make_certificate(
    directory: Path, name: str, *, start_days: int = -2, end_days: int = 365
) -> tuple[Path, Path]:
    """A self-signed certificate for `name`, valid between the two day offsets."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("the openssl CLI is not installed; cannot create a test certificate")
    work = directory / f"{name}_{start_days}_{end_days}"
    work.mkdir()
    cert, key, csr = work / "cert.pem", work / "cert.key", work / "cert.csr"
    index = work / "index.txt"
    index.write_text("")
    serial = work / "serial"
    serial.write_text("01" + chr(10))
    config = work / "ca.cnf"
    config.write_text(
        _CA_CONFIG.format(
            index=index.as_posix(), serial=serial.as_posix(), directory=work.as_posix(), name=name
        )
    )
    now = datetime.now(UTC)
    start, end = (
        (now + timedelta(days=days)).strftime("%Y%m%d%H%M%SZ") for days in (start_days, end_days)
    )
    commands = [
        ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
         "-out", str(csr), "-subj", f"/CN={name}"],
        ["ca", "-batch", "-selfsign", "-notext", "-config", str(config), "-keyfile", str(key),
         "-in", str(csr), "-out", str(cert),
         "-startdate", start, "-enddate", end],
    ]  # fmt: skip
    for arguments in commands:
        subprocess.run(  # noqa: S603 - fixed argv, no untrusted input
            [openssl, *arguments], check=True, capture_output=True
        )
    return cert, key


class TlsLab:
    """Handshakes and closes; counts connections and records the SNI names."""

    def __init__(self, context: ssl.SSLContext | None) -> None:
        self.accepts = 0
        self.sni: list[str | None] = []
        self._context = context
        if context is not None:
            context.sni_callback = lambda _sock, name, _ctx: self.sni.append(name)
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            self.accepts += 1
            conn.settimeout(5)
            try:
                if self._context is None:  # not TLS at all
                    conn.recv(4096)  # take the ClientHello, so the close is not a reset
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    conn.shutdown(socket.SHUT_WR)
                    conn.recv(4096)
                else:
                    with self._context.wrap_socket(conn, server_side=True) as tls:
                        tls.recv(1)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self) -> None:
        self._listener.close()


@pytest.fixture
def tls_lab(tmp_path: Path) -> Iterator[Any]:
    started: list[TlsLab] = []

    def start(name: str = LAB_NAME, **dates: int) -> tuple[TlsLab, Path]:
        cert, key = make_certificate(tmp_path, name, **dates)
        started.append(TlsLab(server_context(cert, key)))
        return started[-1], cert

    yield start
    for item in started:
        item.close()


def scan(adapter: Any, port: int, network: NetworkContext | None = None) -> dict[str, Any]:
    plan = adapter.plan({"url": f"https://{LAB_NAME}:{port}/some/path?x=1"})
    plan = replace(plan, network=network or lab_network(port))
    return dict(adapter.parse(adapter.run(plan)).data)


@pytest.mark.parametrize(
    ("name", "dates", "trusted", "conditions", "verified"),
    [
        (LAB_NAME, {"start_days": -10, "end_days": -1}, True, ["expired"], False),
        (LAB_NAME, {"start_days": 2, "end_days": 100}, True, ["not yet valid"], False),
        ("other.example.test", {}, True, ["hostname mismatch"], False),
        (LAB_NAME, {}, False, ["untrusted chain"], False),
        (LAB_NAME, {"end_days": 10}, True, ["expires within 30 days"], True),
        (LAB_NAME, {"end_days": 365}, True, [], True),
    ],
    ids=["expired", "not-yet-valid", "mismatch", "self-signed", "expiring", "healthy"],
)
def test_each_certificate_state_is_classified(
    tls_lab: Any,
    name: str,
    dates: dict[str, int],
    trusted: bool,
    conditions: list[str],
    verified: bool,
) -> None:
    server, cert = tls_lab(name, **dates)
    connector = RecordingConnector()
    dns = FakeDns(["127.0.0.1"])
    # Untrusted case: the production default context.
    adapter = TlsCertificateScanAdapter(
        dns,
        connector=connector,
        ssl_context=client_context_trusting(cert) if trusted else None,
    )
    data = scan(adapter, server.port)
    assert data["tls_conditions"] == conditions
    assert data["verified"] is verified
    assert dns.lookups == [LAB_NAME]
    assert connector.calls == [("127.0.0.1", server.port)]
    assert data["pinned_ip"] == "127.0.0.1"
    assert server.sni == [LAB_NAME]  # SNI is the original name, not the pinned IP
    if verified:
        assert data["subject"] == f"commonName={name}"
        assert data["not_after"] and data["not_before"]
    else:  # the handshake aborted: there is no certificate to quote
        assert data["subject"] is data["not_before"] is data["not_after"] is None
    assert "serialNumber" not in repr(data) and "BEGIN" not in repr(data)


def test_plan_is_https_only_and_reduced_to_the_origin() -> None:
    adapter = TlsCertificateScanAdapter()
    plan = adapter.plan({"url": "https://App.example.test:8443/a/b?token=1"})
    assert plan.request["url"] == "https://app.example.test:8443/"
    assert (plan.destinations, plan.ports) == (["app.example.test"], [8443])
    assert adapter.plan({"url": "https://app.example.test/x"}).ports == [443]
    with pytest.raises(ValueError, match="https"):
        adapter.plan({"url": "http://app.example.test/"})
    with pytest.raises(ValueError, match="credentials"):
        adapter.plan({"url": "https://a@app.example.test/"})


@pytest.mark.parametrize(
    "answer", [["10.0.0.5"], ["127.0.0.1"], ["169.254.169.254"], [PUBLIC, "10.0.0.5"]]
)
def test_a_forbidden_address_is_a_scope_refusal_with_no_connection(answer: list[str]) -> None:
    connector = RecordingConnector()
    adapter = TlsCertificateScanAdapter(FakeDns(answer), connector=connector)
    with pytest.raises(NetworkPolicyError):
        scan(adapter, 8443, NetworkContext(rules=()))
    assert connector.calls == []


def test_no_network_context_means_no_lookup_and_no_connection() -> None:
    dns, connector = FakeDns([PUBLIC]), RecordingConnector()
    adapter = TlsCertificateScanAdapter(dns, connector=connector)
    with pytest.raises(NetworkPolicyError, match="No network policy context"):
        adapter.run(adapter.plan({"url": "https://app.example.test/"}))
    assert dns.lookups == [] and connector.calls == []


def test_a_wrong_peer_is_a_scope_refusal() -> None:
    class WrongPeer:
        def getpeername(self) -> tuple[str, int]:
            return ("127.0.0.1", 443)

        def close(self) -> None:
            pass

    adapter = TlsCertificateScanAdapter(
        FakeDns([PUBLIC]),
        connector=lambda a, t: WrongPeer(),  # type: ignore[arg-type,return-value]
    )
    with pytest.raises(NetworkPolicyError, match="not the approved address"):
        scan(adapter, 443, NetworkContext(rules=()))


def test_a_non_verifying_context_is_refused() -> None:
    context = ssl.create_default_context()
    context.check_hostname = False
    with pytest.raises(ValueError, match="verify"):
        TlsCertificateScanAdapter(ssl_context=context)
    context.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match="verify"):
        TlsCertificateScanAdapter(ssl_context=context)


def test_a_server_that_does_not_speak_tls_is_an_error_not_a_finding() -> None:
    server = TlsLab(None)
    try:
        with pytest.raises(ssl.SSLError) as caught:
            scan(TlsCertificateScanAdapter(FakeDns(["127.0.0.1"])), server.port)
        assert not isinstance(caught.value, ssl.SSLCertVerificationError)
    finally:
        server.close()


def test_an_unclassified_verification_code_is_an_error_not_a_finding() -> None:
    class Revoked(ssl.SSLContext):
        def wrap_socket(self, *args: Any, **kwargs: Any) -> Any:
            error = ssl.SSLCertVerificationError("certificate revoked")
            error.verify_code = 23
            raise error

    server = TlsLab(None)
    try:
        adapter = TlsCertificateScanAdapter(
            FakeDns(["127.0.0.1"]), ssl_context=Revoked(ssl.PROTOCOL_TLS_CLIENT)
        )
        with pytest.raises(ssl.SSLCertVerificationError):
            scan(adapter, server.port)
    finally:
        server.close()


def test_the_validation_check_is_gated_and_shares_the_scan() -> None:
    check = TlsCertificateValidationCheck()
    assert check.meta.requires_validation_mode is True
    assert TlsCertificateScanAdapter().meta.requires_validation_mode is False
    plan = check.plan({"url": "https://app.example.test/x"})
    assert plan.capability == "tls_certificate_validation_check"
    assert plan.request["url"] == "https://app.example.test/"


@pytest.mark.parametrize(
    ("observed", "verified", "component", "holds"),
    [
        (["expired"], False, "expired", True),
        ([], True, "expired", False),
        (["expires within 30 days"], True, "untrusted chain", False),
        # Verification stops at the first error, so another failure hides this one.
        (["untrusted chain"], False, "expired", None),
        (["expired"], False, "expires within 30 days", None),
        (["expires within 30 days"], True, "expires within 30 days", True),
        ([], True, "expires within 30 days", False),
    ],
)
def test_condition_holds(
    observed: list[str], verified: bool, component: str, holds: bool | None
) -> None:
    data = {"tls_conditions": observed, "verified": verified}
    assert FINDING_CLASSES["tls_certificate_scan"].condition_holds(data, component) is holds
