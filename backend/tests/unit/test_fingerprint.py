"""Passive fingerprint rules and version comparison
(docs/security/version-cve-matching.md sections 4.1, 4.3, 6). All values synthetic."""

from __future__ import annotations

import time

import pytest

from offensivex.fingerprint.rules import (
    MAX_HEADER_CHARS,
    MAX_VERSIONS_PER_PRODUCT,
    Fingerprint,
    fingerprint,
)
from offensivex.fingerprint.versions import in_range, parse_version


def _server(value: str) -> list[tuple[str, str | None, bool]]:
    return [(f.product, f.version, f.distro_marker) for f in fingerprint({"server": [value]})]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("nginx/1.18.0", [("nginx", "1.18.0", False)]),
        ("nginx/1.18", [("nginx", "1.18", False)]),
        ("nginx/1.2.3.4", [("nginx", "1.2.3.4", False)]),
        ("Apache/2.4.41", [("apache_httpd", "2.4.41", False)]),
        ("PHP/8.1.2", [("php", "8.1.2", False)]),
        ("PHP/8.1.2-1ubuntu2.14", [("php", "8.1.2", True)]),
        ("PHP/5.6.40+deb8u12", [("php", "5.6.40", True)]),
        ("PHP/7.0.33~synthetic", [("php", "7.0.33", True)]),
        ("nginx/1.18.0 (Ubuntu)", [("nginx", "1.18.0", True)]),
        ("nginx/1.18.0(Ubuntu)", [("nginx", "1.18.0", True)]),
        ("Apache/2.4.38 (Debian)", [("apache_httpd", "2.4.38", True)]),
        ("Apache/2.4.6 (Red Hat Enterprise Linux)", [("apache_httpd", "2.4.6", True)]),
        ("Apache/2.4.6 (red hat)", [("apache_httpd", "2.4.6", True)]),
        ("Apache/2.4.10 (Linux/SUSE)", [("apache_httpd", "2.4.10", True)]),
        ("Apache/2.4.41 (Unix)", [("apache_httpd", "2.4.41", False)]),
        ("Apache/2.4.41 (Win64)", [("apache_httpd", "2.4.41", False)]),
        (
            "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16",
            [("apache_httpd", "2.4.6", True), ("php", "5.4.16", True)],
        ),
    ],
)
def test_patterns_and_markers(value, expected):
    assert _server(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "nginx",
        "nginx/",
        "nginx/abc",
        "nginx/1",
        "nginx/1.",
        "nginx/1.2.",
        "nginx/1..2",
        "nginx/1.2.3.4.5",
        "nginx/1.2rc1",
        "nginx/1.2_1",
        "nginx/*",
        "nginx/1.1234567890",
        "nginx/١.٢",
        "nginx/1.²",
    ],
)
def test_named_but_unreadable_version(value):
    assert _server(value) == [("nginx", None, False)]


def test_named_without_version_keeps_the_marker():
    assert _server("Apache (Ubuntu)") == [("apache_httpd", None, True)]


@pytest.mark.parametrize(
    "value",
    [
        "Apache-Coyote/1.1",
        "nginx-extras/1.18.0",
        "mynginx/1.18.0",
        "nginxy/1.18.0",
        "X-Apache/2.4.1",
        "lighttpd+PHP/8.0.0",
        "Microsoft-IIS/10.0",
        "server (nginx/1.18.0)",
        "",
        "   ",
    ],
)
def test_not_matched(value):
    assert _server(value) == []


def test_reads_server_and_x_powered_by_only():
    result = fingerprint(
        {
            "server": ["nginx/1.18.0"],
            "x-powered-by": ["PHP/7.4.3, ASP.NET"],
            "via": ["Apache/2.4.1"],
            "x-generator": ["PHP/5.0.0"],
        }
    )
    assert result == [
        Fingerprint("nginx", "1.18.0", False, "server", "nginx/1.18.0"),
        Fingerprint("php", "7.4.3", False, "x-powered-by", "PHP/7.4.3, ASP.NET"),
    ]


def test_missing_headers():
    assert fingerprint({}) == []


def test_every_value_is_read_and_identical_results_are_deduplicated():
    result = fingerprint({"server": ["nginx/1.18.0", "nginx/1.18.0", "nginx/1.19.0"]})
    assert [f.version for f in result] == ["1.18.0", "1.19.0"]
    assert len(fingerprint({"server": ["nginx/1.18.0 nginx/1.18.0"]})) == 1


def test_marker_does_not_leak_between_header_values():
    result = fingerprint({"server": ["nginx/1.18.0 (Ubuntu)"], "x-powered-by": ["PHP/7.4.3"]})
    assert [f.distro_marker for f in result] == [True, False]


@pytest.mark.parametrize("cut", range(1, len("nginx/1.18.109")))
def test_truncation_never_yields_a_shorter_version(cut):
    # Only the first `cut` characters of the token fall inside the length cap.
    value = " " * (MAX_HEADER_CHARS - cut) + "nginx/1.18.109 tail"
    expected = [] if cut < len("nginx") else [("nginx", None, False)]
    assert _server(value) == expected


def test_token_ending_exactly_at_the_cap_before_a_separator_is_read():
    value = " " * (MAX_HEADER_CHARS - len("nginx/1.18.109")) + "nginx/1.18.109 tail"
    assert [f.version for f in fingerprint({"server": [value]})] == ["1.18.109"]


def test_oversized_header_keeps_complete_leading_tokens_and_caps_raw():
    result = fingerprint({"server": ["nginx/1.18.0 " + "A" * 100_000]})
    assert [(f.product, f.version) for f in result] == [("nginx", "1.18.0")]
    assert len(result[0].raw) == MAX_HEADER_CHARS


def test_header_exactly_at_the_cap_is_read_whole():
    value = " " * (MAX_HEADER_CHARS - len("nginx/1.18.0")) + "nginx/1.18.0"
    assert [f.version for f in fingerprint({"server": [value]})] == ["1.18.0"]


@pytest.mark.parametrize(
    "value",
    [
        "(" * 200_000,
        "(" + "a" * 200_000,
        "nginx/" + "1." * 100_000,
        "nginx/" + "9" * 200_000,
        "nginx " * 50_000,
    ],
    ids=["open-brackets", "unclosed-comment", "many-parts", "long-number", "many-names"],
)
def test_hostile_headers_are_fast(value):
    started = time.perf_counter()
    result = fingerprint({"server": [value] * 20})
    assert time.perf_counter() - started < 1.0
    assert all(f.version is None and len(f.raw) <= MAX_HEADER_CHARS for f in result)


def test_control_characters_never_reach_raw():
    result = fingerprint({"server": ["nginx/1.18.0 \x00\x1b[31m"]})
    assert result[0].version == "1.18.0"
    assert result[0].raw.isprintable()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1", (1,)),
        ("1.18", (1, 18)),
        ("1.18.0", (1, 18, 0)),
        ("2.4.6.1", (2, 4, 6, 1)),
        ("01.002", (1, 2)),
        ("999999999.0", (999999999, 0)),
    ],
)
def test_parse_version(text, expected):
    assert parse_version(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        ".",
        "1.",
        ".1",
        "1..2",
        "1.2a",
        "1.0.2k",
        "v1.2",
        "*",
        "-",
        " 1.2",
        "1.2 ",
        "1.2\n",
        "+1.2",
        "-1.2",
        "1_0.1",
        "١.٢",
        "1.²",
        "1234567890",
        "9" * 10_000,
        "1.2.3.4.5",
    ],
)
def test_parse_version_rejects(text):
    assert parse_version(text) is None


# For each bound: the answer just below, at, and just above the edge.
@pytest.mark.parametrize(
    ("bound", "below", "at", "above"),
    [
        ("exact", False, True, False),
        ("start_including", False, True, True),
        ("start_excluding", False, False, True),
        ("end_including", True, True, False),
        ("end_excluding", True, False, False),
    ],
)
def test_bound_edges(bound, below, at, above):
    assert in_range("1.17.9", **{bound: "1.18.0"}) is below
    assert in_range("1.18.0", **{bound: "1.18.0"}) is at
    assert in_range("1.18", **{bound: "1.18.0"}) is at  # zero padding
    assert in_range("1.18.0.0", **{bound: "1.18"}) is at
    assert in_range("1.18.1", **{bound: "1.18.0"}) is above


def test_comparison_is_numeric_not_textual():
    assert in_range("1.9.0", end_excluding="1.10.0") is True


def test_combined_bounds():
    bounds = {"start_including": "1.0", "end_excluding": "2.0"}
    assert in_range("1.5", **bounds) is True
    assert in_range("0.9", **bounds) is False
    assert in_range("2.0", **bounds) is False


def test_no_constraint_is_not_checked():
    assert in_range("1.0") is None


@pytest.mark.parametrize("version", ["", "1.0.2k", "abc", "1."])
def test_unparseable_version_is_not_checked(version):
    assert in_range(version, end_excluding="2.0") is None


@pytest.mark.parametrize(
    "bound", ["exact", "start_including", "start_excluding", "end_including", "end_excluding"]
)
@pytest.mark.parametrize("bad", ["", "*", "-", "1.0.2k", "9" * 20])
def test_any_unparseable_bound_is_not_checked(bound, bad):
    assert in_range("1.5", **{bound: bad}) is None
    # Even when another, readable bound would already answer True or False.
    other = "end_including" if bound != "end_including" else "start_including"
    assert in_range("1.5", **{bound: bad, other: "1.0"}) is None
    assert in_range("1.5", **{bound: bad, other: "9.0"}) is None


def test_one_response_cannot_announce_unbounded_versions():
    values = [f"nginx/1.{i} PHP/7.{i}" for i in range(2000)]
    result = fingerprint({"server": values})
    for product in ("nginx", "php"):
        kept = [f.version for f in result if f.product == product]
        assert len(kept) == MAX_VERSIONS_PER_PRODUCT


def test_variants_of_one_version_cannot_crowd_out_a_conflicting_one():
    values = ["nginx", *(f"nginx/1.18.0 {i}" for i in range(500)), "nginx/1.19.0"]
    result = fingerprint({"server": values})
    assert [f.version for f in result] == [None, "1.18.0", "1.19.0"]
