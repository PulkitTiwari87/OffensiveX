"""The artifact store behind `Evidence.artifact_ref`, and what may reach it."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from offensivex.tools import artifact_store
from offensivex.tools.adapters.cookie_flag_scan import CookieFlagScanAdapter
from offensivex.tools.adapters.cookie_flag_validation import CookieFlagValidationCheck
from offensivex.tools.adapters.dns_resolution import DnsResolutionAdapter
from offensivex.tools.adapters.http_probe import HttpProbeAdapter
from offensivex.tools.artifact_store import ArtifactStore
from offensivex.tools.registry import ToolRegistry

RESPONSE = (
    b"127.0.0.1\n"
    b"HTTP/1.1 200 OK\r\n"
    b"Set-Cookie: session=SECRETCOOKIE; Path=/\r\n"
    b"X-Api-Key: SECRETKEY\r\n"
    b"Location: https://user:SECRETPASS@example.test/a?t=SECRETQUERY\r\n"
    b"Server: lab\r\n"
    b"\r\n"
    b"<html>SECRETBODY</html>"
)


def test_an_artifact_is_stored_under_its_own_hash(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)

    ref = store.put(b"abc")

    assert ref == f"sha256:{hashlib.sha256(b'abc').hexdigest()}"
    assert store.read(ref) == b"abc"
    assert store.put(b"abc") == ref  # same content, same artifact
    assert [p.name for p in tmp_path.rglob("*") if p.is_file()] == [ref.removeprefix("sha256:")]


def test_a_changed_or_forged_reference_is_refused(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path)
    ref = store.put(b"abc")
    assert ref is not None
    next(p for p in tmp_path.rglob("*") if p.is_file()).write_bytes(b"tampered")

    with pytest.raises(ValueError, match="does not match"):
        store.read(ref)
    with pytest.raises(ValueError, match="Not an artifact"):
        store.read("sha256:../../etc/passwd")


def test_too_large_or_unwritable_stores_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(artifact_store, "MAX_ARTIFACT_BYTES", 4)
    assert ArtifactStore(tmp_path).put(b"12345") is None
    blocker = tmp_path / "file"
    blocker.write_bytes(b"")
    assert ArtifactStore(blocker / "sub").put(b"ab") is None  # a file is in the way


@pytest.mark.parametrize("adapter", [HttpProbeAdapter(), CookieFlagScanAdapter()])
def test_a_retained_response_holds_no_secret_and_no_body(adapter: object) -> None:
    raw = RESPONSE if isinstance(adapter, HttpProbeAdapter) else b"https\n" + RESPONSE

    kept = adapter.retained(raw).decode()  # type: ignore[attr-defined]

    assert "SECRET" not in kept
    assert "session=<redacted>; Path=/" in kept and "Server: lab" in kept
    assert "(body not retained)" in kept


def test_only_an_adapter_that_opts_in_has_anything_stored(tmp_path: Path) -> None:
    registry = ToolRegistry(artifacts=ArtifactStore(tmp_path))

    assert registry._retain(DnsResolutionAdapter(), b"addresses") is None
    assert registry._retain(CookieFlagValidationCheck(), b"https\n" + RESPONSE) is not None
    # A response `retained` cannot read stores nothing and raises nothing.
    assert registry._retain(HttpProbeAdapter(), b"127.0.0.1\nnot http") is None
    assert ToolRegistry()._retain(HttpProbeAdapter(), RESPONSE) is None  # off by default
    assert len([p for p in tmp_path.rglob("*") if p.is_file()]) == 1
