"""Property tests for scope parsing and the allow/deny decision.

Safety properties only. Derandomized with no example database, so a run is
repeatable and writes nothing. All hosts and addresses are synthetic; DNS is
blocked. The `@example` rows are regressions for defects these tests found.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterator

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from offensivex.core.ports import InvalidPortSpecError, parse_port_spec
from offensivex.core.urls import InvalidUrlError, parse_host, parse_http_url
from offensivex.services.scope import (
    ScopeRuleInput,
    ScopeValidationError,
    validate_scope_rules,
)
from offensivex.tools.network_guard import (
    NetworkContext,
    NetworkPolicyError,
    check_resolved_addresses,
)
from offensivex.tools.scope_guard import check_destination

SAFE = settings(derandomize=True, deadline=None, database=None, max_examples=200)


@pytest.fixture(scope="module", autouse=True)
def _no_dns() -> Iterator[None]:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("scope decisions must not resolve names")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(socket, "getaddrinfo", refuse)
        yield


def include(pattern: str, ports: str | None = None, rule_type: str = "domain") -> ScopeRuleInput:
    return ScopeRuleInput(rule_type, pattern, ports=ports)


def exclude(pattern: str, ports: str | None = None, rule_type: str = "domain") -> ScopeRuleInput:
    return ScopeRuleInput(rule_type, pattern, is_exclusion=True, ports=ports)


def allowed(destination: str, rules: list[ScopeRuleInput], port: int | None = None) -> bool:
    return check_destination(destination, list(rules), port).allowed


labels = st.from_regex(r"[a-z]([a-z0-9-]{0,6}[a-z0-9])?", fullmatch=True)
# At least two labels, ending in letters only: always a valid DNS name.
hosts = st.builds(
    lambda front, tld: ".".join([*front, tld]),
    st.lists(labels, min_size=1, max_size=3),
    st.sampled_from(["test", "example", "invalid"]),
)
ipv4 = st.ip_addresses(v=4).map(str)
ipv6 = st.ip_addresses(v=6).map(str)
ports = st.integers(1, 65535)
maybe_port = st.none() | ports
# Characters that parsers disagree about, plus everything else.
junk = st.text(
    alphabet=st.sampled_from("abk019x.-_*@:/\\?#[]%, \t\n\x00K ．。İ"),
    max_size=40,
) | st.text(max_size=60)


# --- fail-closed -------------------------------------------------------------


@SAFE
@given(hosts | ipv4 | ipv6 | junk, maybe_port, st.lists(hosts, max_size=3))
def test_without_an_include_everything_is_denied(
    destination: str, port: int | None, excluded: list[str]
) -> None:
    assert not allowed(destination, [exclude(h) for h in excluded], port)


@SAFE
@given(hosts, hosts, maybe_port)
def test_include_for_another_host_denies(target: str, other: str, port: int | None) -> None:
    if target == other or target.endswith("." + other):
        return
    assert not allowed(target, [include(other), include("*." + other)], port)


# --- exclude wins ------------------------------------------------------------


@SAFE
@given(hosts, labels, ports, st.sampled_from(["exact", "wildcard"]), st.booleans(), st.booleans())
def test_matching_domain_exclude_beats_every_include(
    parent: str, label: str, port: int, kind: str, port_limited: bool, reverse: bool
) -> None:
    target = f"{label}.{parent}"
    spec = str(port) if port_limited else None
    rules = [
        include(target, str(port)),
        include("*." + parent, str(port)),
        exclude(target if kind == "exact" else "*." + parent, spec),
    ]
    if reverse:
        rules.reverse()
    assert allowed(target, [r for r in rules if not r.is_exclusion], port)
    assert not allowed(target, rules, port)
    assert not allowed(target.upper(), rules, port)


@SAFE
@given(st.ip_addresses(), st.data(), ports)
def test_matching_cidr_exclude_beats_every_include(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address, data: st.DataObject, port: int
) -> None:
    prefixes = st.integers(1, address.max_prefixlen)
    wide, narrow = (
        str(ipaddress.ip_network(f"{address}/{data.draw(prefixes)}", strict=False))
        for _ in range(2)
    )
    included = include(wide, str(port), "cidr")
    assert allowed(str(address), [included], port)
    assert not allowed(str(address), [included, exclude(narrow, rule_type="cidr")], port)


# --- look-alike hosts --------------------------------------------------------


def _look_alikes(host: str) -> st.SearchStrategy[str]:
    fixed = [
        host,
        host.upper(),
        host + ".",
        host + "..",
        "." + host,
        "a." + host,
        "a.." + host,
        "evil" + host,
        "evil-" + host,
        host + "-evil",
        host + ".evil.test",
        host[1:],
        host[:-1],
        "user@" + host,
        host + "@evil.test",
        "user:pw@evil.test@" + host,
        "evil.test/" + host,
        "evil.test/." + host,
        "evil.test\\." + host,
        "evil.test#." + host,
        "evil.test?." + host,
        "evil.test ." + host,
        "evil.test%2e" + host,
        "evil.test\x00." + host,
        host.replace(".", "%2e"),
        host.replace(".", "．"),
        host.replace("k", "K"),
        " " + host,
        f"[{host}]",
        f"[v1.{host}]",
        f"x[v1.{host}]",
        f"{host}[::1]",
        f"[::1]{host}",
        host + ":80",
        host + ":8080",
        host + ":0080",
        host + ":",
    ]
    return st.one_of(
        st.sampled_from(fixed),
        st.builds(lambda a, b: a + host + b, junk, junk),
        junk,
    )


look_alike_cases = hosts.flatmap(lambda h: st.tuples(st.just(h), _look_alikes(h)))


@SAFE
@given(look_alike_cases)
@example(("kk.test", "Kk.test"))
def test_exact_rule_allows_only_its_own_host(case: tuple[str, str]) -> None:
    host, destination = case
    if allowed(destination, [include(host)]):
        assert destination.isascii()
        assert destination.lower() == host


@SAFE
@given(look_alike_cases)
@example(("example.test", ".example.test"))
@example(("example.test", "a..example.test"))
@example(("example.test", "evil.test/.example.test"))
@example(("example.test", "evil.test .example.test"))
@example(("kk.test", "a.Kk.test"))
def test_wildcard_rule_allows_only_real_subdomains(case: tuple[str, str]) -> None:
    host, destination = case
    if allowed(destination, [include("*." + host)]):
        assert destination.isascii()
        assert parse_host(destination) == destination.lower()
        parts, own = destination.lower().split("."), host.split(".")
        assert len(parts) > len(own) and parts[-len(own) :] == own


@SAFE
@given(st.ip_addresses(v=4), st.integers(1, 3))
@example(ipaddress.IPv4Address("10.0.0.1"), 3)
def test_wildcard_domain_rule_never_allows_an_ip(
    address: ipaddress.IPv4Address, octets: int
) -> None:
    pattern = "*." + ".".join(str(address).split(".")[-octets:])
    assert not allowed(str(address), [include(pattern)])


@SAFE
@given(look_alike_cases)
@example(("example.test", "[v1.example.test]"))
@example(("example.test", "x[v1.example.test]"))
def test_url_reaches_a_rule_only_when_its_authority_is_that_host(case: tuple[str, str]) -> None:
    host, authority = case
    try:
        url = parse_http_url(f"http://{authority}/", allow_query=True)
    except InvalidUrlError:
        return
    if allowed(url.host, [include(host)], url.port):
        written = re.split(r"[/?#]", authority)[0].lower()
        assert re.fullmatch(rf"{re.escape(host)}\.?(:0*(80|443))?", written), written


@SAFE
@given(
    st.ip_addresses(v=6),
    st.sampled_from(["[{}]", "[{}]:443", "evil.test[{}]", "[{}]evil.test", "u@[{}]", "[v1.{}]"])
    | junk.map(lambda text: text + "[{}]")
    | junk.map(lambda text: "[{}]" + text),
)
@example(ipaddress.IPv6Address("2001:db8::1"), "allowed.test[{}]")
@example(ipaddress.IPv6Address("2001:db8::1"), "[{}]allowed.test")
def test_ipv6_url_is_the_whole_bracketed_literal_or_nothing(
    address: ipaddress.IPv6Address, shape: str
) -> None:
    # `replace`, not `format`: the junk around the slot may hold braces.
    authority = shape.replace("{}", str(address), 1)
    try:
        url = parse_http_url(f"http://{authority}/", allow_query=True)
    except InvalidUrlError:
        return
    if allowed(url.host, [include(f"{address}/128", rule_type="cidr")], url.port):
        written = re.split(r"[/?#]", authority)[0]
        literal = re.fullmatch(r"\[([^\[\]]*)\](:\d*)?", written)
        assert literal is not None, written
        assert ipaddress.ip_address(literal[1]) == address


@pytest.mark.parametrize(
    "authority",
    ["[v1.example.test]", "x[v1.a]y:81", "a.test[2001:db8::1]", "[2001:db8::1]a.test"],
)
def test_bracket_forms_that_are_not_one_ipv6_literal_are_refused(authority: str) -> None:
    with pytest.raises(InvalidUrlError):
        parse_http_url(f"http://{authority}/", allow_query=False)


@pytest.mark.parametrize("authority", ["[2001:db8::1]", "[::ffff:203.0.113.5]:8443"])
def test_a_plain_bracketed_ipv6_literal_still_parses(authority: str) -> None:
    assert parse_http_url(f"http://{authority}/", allow_query=False).is_ip


# --- ports -------------------------------------------------------------------

port_ranges = st.lists(
    st.tuples(ports, st.integers(0, 50)).map(lambda r: (r[0], min(65535, r[0] + r[1]))),
    min_size=1,
    max_size=4,
)


@SAFE
@given(hosts, port_ranges, ports)
def test_port_outside_the_include_is_denied(
    host: str, ranges: list[tuple[int, int]], port: int
) -> None:
    spec = ",".join(f"{low}-{high}" for low, high in ranges)
    inside = any(low <= port <= high for low, high in ranges)
    assert allowed(host, [include(host, spec)], port) is inside
    assert allowed(host, [include(host)], port) is (port in (80, 443))


@SAFE
@given(hosts, junk, ports)
def test_unreadable_port_list_never_widens_an_include(host: str, spec: str, port: int) -> None:
    try:
        parse_port_spec(spec)
    except InvalidPortSpecError:
        assert not allowed(host, [include(host, spec)], port)


# --- arbitrary input ---------------------------------------------------------


@SAFE
@given(junk | hosts | ipv4 | ipv6)
@example("Key.test")
@example(" key.test")
@example("key.test　")
def test_parse_host_returns_a_canonical_ascii_host_or_refuses(raw: str) -> None:
    try:
        host = parse_host(raw)
    except InvalidUrlError:
        return
    assert raw.isascii()
    assert host.isascii() and host == host.lower() and parse_host(host) == host


@SAFE
@given(junk | st.builds("http://{}".format, junk) | st.builds("https://a.test:{}".format, junk))
def test_parse_http_url_returns_a_stable_url_or_refuses(raw: str) -> None:
    try:
        url = parse_http_url(raw, allow_query=True)
    except InvalidUrlError:
        return
    assert 1 <= url.port <= 65535
    assert parse_http_url(url.url, allow_query=True) == url


@SAFE
@given(junk)
def test_parse_port_spec_raises_only_its_own_error(spec: str) -> None:
    try:
        parse_port_spec(spec)
    except InvalidPortSpecError:
        pass


rule_types = (
    st.sampled_from(["domain", "cidr", "aws_account", "source_tree", "container_image"]) | junk
)
any_rules = st.builds(
    ScopeRuleInput,
    rule_type=rule_types,
    pattern=junk | hosts | ipv4 | st.sampled_from(["*", "*.test", "0.0.0.0/0", "::/0"]),
    is_exclusion=st.booleans(),
    ports=st.none() | junk,
    regions=st.none() | junk,
)


@SAFE
@given(st.lists(any_rules, max_size=4), st.booleans())
def test_validating_arbitrary_rules_raises_only_scope_validation_error(
    rules: list[ScopeRuleInput], private: bool
) -> None:
    try:
        validate_scope_rules(rules, allow_private_targets=private)
    except ScopeValidationError:
        return
    assert any(not rule.is_exclusion for rule in rules)


@SAFE
@given(st.lists(any_rules, max_size=4), maybe_port)
def test_arbitrary_rules_never_allow_an_unnamed_host(
    rules: list[ScopeRuleInput], port: int | None
) -> None:
    if allowed("a.target.test", rules, port):
        assert any(
            r.rule_type == "domain"
            and r.pattern.lower() in ("a.target.test", "*.target.test", "*.test")
            for r in rules
            if not r.is_exclusion
        )


# --- IPv4 wrapped in IPv6 ----------------------------------------------------


@pytest.mark.parametrize("private", [False, True])
@pytest.mark.parametrize(
    "answer", ["::ffff:93.184.216.34", "64:ff9b::5db8:d822", "2002:5db8:d822::1"]
)
def test_resolved_wrapper_of_an_excluded_ipv4_is_refused(answer: str, private: bool) -> None:
    rules = (include("a.example.test"), exclude("93.184.216.34", rule_type="cidr"))
    with pytest.raises(NetworkPolicyError):
        check_resolved_addresses("a.example.test", 80, [answer], NetworkContext(rules, private))


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Owner decision needed: at plan time, check_destination does not match an IPv4 exclude "
        "against an IP literal that wraps it (it needs an IPv6 include covering the wrapper). "
        "Connecting adapters that call check_resolved_addresses refuse it at connect time."
    ),
)
def test_ipv4_exclude_covers_the_ipv4_mapped_form() -> None:
    rules = [include("::/1", rule_type="cidr"), exclude("203.0.113.5", rule_type="cidr")]
    mapped = parse_host("::ffff:203.0.113.5")
    assert not allowed(mapped, rules, 80)
