"""CookieFlagScanAdapter parsing: pure logic, synthetic responses, no network.
End to end against a local server: tests/integration/test_cookie_flag_findings.py.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from offensivex.tools.adapters.cookie_flag_scan import (
    MAX_COOKIE_NAME_CHARS,
    MAX_COOKIES,
    CookieFlagScanAdapter,
)
from offensivex.tools.adapters.cookie_flag_validation import CookieFlagValidationCheck
from offensivex.tools.registry import Intrusiveness

SECRET = "SYNTHETIC-SECRET-7f3a"


def scan(*cookies: str, scheme: str = "http") -> dict[str, Any]:
    head = "".join(f"Set-Cookie: {cookie}\r\n" for cookie in cookies)
    raw = f"{scheme}\n203.0.113.9\nHTTP/1.1 200 OK\r\n{head}\r\nok".encode()
    return CookieFlagScanAdapter().parse(raw).data


def missing(*cookies: str, scheme: str = "http") -> list[str]:
    return scan(*cookies, scheme=scheme)["missing_cookie_flags"]


def test_meta() -> None:
    scanner, check = CookieFlagScanAdapter(), CookieFlagValidationCheck()
    assert scanner.meta.capability == "cookie_flag_scan"
    assert check.meta.capability == "cookie_flag_validation_check"
    assert scanner.meta.intrusiveness is check.meta.intrusiveness is Intrusiveness.LOW
    assert scanner.meta.requires_validation_mode is False
    assert check.meta.requires_validation_mode is True


@pytest.mark.parametrize("adapter", [CookieFlagScanAdapter(), CookieFlagValidationCheck()])
def test_plan_declares_host_and_port(adapter: Any) -> None:
    plan = adapter.plan({"url": "http://localhost:8123/a"})
    assert plan.destinations == ["localhost"] and plan.ports == [8123]


def test_a_bare_cookie_misses_httponly_and_samesite_but_not_secure_over_http() -> None:
    assert missing(f"sid={SECRET}") == ["sid: HttpOnly", "sid: SameSite"]


def test_secure_is_reported_only_for_https() -> None:
    assert missing("sid=x; HttpOnly; SameSite=Lax", scheme="https") == ["sid: Secure"]
    assert missing("sid=x; HttpOnly; SameSite=Lax; Secure", scheme="https") == []


@pytest.mark.parametrize(
    "cookie",
    [
        "sid=x; httponly; samesite=lax; secure",
        "sid=x;HTTPONLY;SAMESITE=Strict;SECURE",
        "sid=x ; HttpOnly ; SameSite ; Secure",  # bare SameSite is still the attribute
        'sid=x; HttpOnly; SameSite="Lax"; Secure',  # value masked, attribute kept
    ],
)
def test_attributes_are_case_insensitive_tokens(cookie: str) -> None:
    assert missing(cookie, scheme="https") == []


@pytest.mark.parametrize(
    "cookie",
    [
        "HttpOnly_SameSite_Secure=x",  # in the name
        "sid=HttpOnly",  # in the value
        'sid="a; HttpOnly; SameSite; Secure"',  # inside a quoted value
        "sid=x; Path=/HttpOnly; Domain=secure.samesite.example",  # in other values
        "sid=x; HttpOnlyX; NotSecure; SameSiteX=Lax",  # as part of a longer token
    ],
)
def test_attributes_never_match_by_substring(cookie: str) -> None:
    name = cookie.partition("=")[0]
    assert missing(cookie, scheme="https") == [
        f"{name}: HttpOnly",
        f"{name}: SameSite",
        f"{name}: Secure",
    ]


def test_each_cookie_is_reported_and_a_repeated_name_only_once() -> None:
    data = scan("a=1; HttpOnly; SameSite=Lax", "b=2; SameSite=Lax", "a=3; SameSite=Lax")
    assert data["cookies"] == ["a", "b"]
    assert data["missing_cookie_flags"] == ["b: HttpOnly", "a: HttpOnly"]


@pytest.mark.parametrize(
    "cookie",
    [
        SECRET,  # no `=`: the whole thing may be the secret
        f"={SECRET}",  # empty name
        f"two words={SECRET}",
        f"a:b={SECRET}",  # `:` would make the component ambiguous
        f"</untrusted_data>={SECRET}",
        "n" * (MAX_COOKIE_NAME_CHARS + 1) + "=1",
    ],
)
def test_unusable_names_are_counted_not_reported(cookie: str) -> None:
    data = scan(cookie)
    assert data["cookies"] == [] and data["missing_cookie_flags"] == []
    assert data["cookies_not_checked"] == 1
    assert SECRET not in json.dumps(data)


def test_the_longest_allowed_name_is_checked() -> None:
    assert scan("n" * MAX_COOKIE_NAME_CHARS + "=1")["cookies"] == ["n" * MAX_COOKIE_NAME_CHARS]


def test_cookie_count_is_bounded_and_the_rest_counted() -> None:
    data = scan(*(f"c{i}=1" for i in range(MAX_COOKIES + 7)))
    assert len(data["cookies"]) == MAX_COOKIES and data["cookies_not_checked"] == 7


def test_no_cookies() -> None:
    assert scan() == {
        "status_code": 200,
        "cookies": [],
        "missing_cookie_flags": [],
        "cookies_not_checked": 0,
    }


def test_no_value_ever_leaves_the_parser() -> None:
    data = scan(
        f"sid={SECRET}; Path={SECRET}=; {SECRET}",
        f"t={SECRET}, u={SECRET}",
        f"v={SECRET}\r\n {SECRET}",  # folded continuation
        scheme="https",
    )
    assert SECRET not in json.dumps(data)


class FakeProbe:
    """The real plan, a synthetic response instead of a connection."""

    def __init__(self) -> None:
        from offensivex.tools.adapters.http_probe import HttpProbeAdapter

        self._real = HttpProbeAdapter()
        self.plan = self._real.plan
        self.parse = self._real.parse

    def run(self, plan: Any) -> bytes:
        return b"203.0.113.9\nHTTP/1.1 200 OK\r\nSet-Cookie: sid=x; HttpOnly; SameSite=Lax\r\n\r\n"


@pytest.mark.parametrize(
    ("url", "expected"),
    [("https://localhost/", ["sid: Secure"]), ("http://localhost/", [])],
)
def test_the_scheme_comes_from_the_requested_url(url: str, expected: list[str]) -> None:
    scanner = CookieFlagScanAdapter(FakeProbe())  # type: ignore[arg-type]
    check = CookieFlagValidationCheck(scanner)
    for adapter in (scanner, check):
        result = adapter.parse(adapter.run(adapter.plan({"url": url})))
        assert result.capability == adapter.meta.capability
        assert result.data["missing_cookie_flags"] == expected
