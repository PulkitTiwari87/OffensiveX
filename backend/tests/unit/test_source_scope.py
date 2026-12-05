"""`source_tree` and `container_image` rules (ADR-033): default-deny, no crossover
with network or cloud rules, and nothing that rewrites a path or a reference."""

from __future__ import annotations

import pytest

from offensivex.cli import _parse_rule
from offensivex.core.config import Settings
from offensivex.services.scope import ScopeRuleInput, ScopeValidationError, validate_scope_rules
from offensivex.tools.scope_guard import check_destination, is_unenforceable_exclusion

HEX = "a" * 64
IMAGE = f"lab/app@sha256:{HEX}"  # synthetic
IMAGE_ID = f"sha256:{HEX}"


def _src(pattern: str = "app", exclude: bool = False, ports: str | None = None) -> ScopeRuleInput:
    return ScopeRuleInput("source_tree", pattern, exclude, ports=ports)


def _img(pattern: str = IMAGE, exclude: bool = False) -> ScopeRuleInput:
    return ScopeRuleInput("container_image", pattern, exclude)


def _allowed(destination: str, *rules: ScopeRuleInput, port: int | None = None) -> bool:
    return check_destination(destination, list(rules), port).allowed


BAD_PATHS = [
    "",
    ".",
    "..",
    "../app",
    "app/..",
    "app/../secret",
    "app/./x",
    "/app",
    "app/",
    "app//x",
    "C:/app",
    "C:app",
    "c:\\app",
    "\\\\server\\share",
    "//server/share",
    "app\\secret",
    "app/secret.",
    "app/secret ",
    " app",
    "app/...",
    "app/x:stream",
    "PROGRA~1",
    "con",
    "CON",
    "app/Nul",
    "app/aux.txt",
    "com1",
    "app/LPT9.log",
    "app\n",
    "app/*",
    "app/\x00",
    "a" * 501,
]


@pytest.mark.parametrize("path", BAD_PATHS)
def test_bad_source_paths_are_refused_everywhere(path: str) -> None:
    for rules in ([_src(path)], [_src("app"), _src(path, exclude=True)]):
        with pytest.raises(ScopeValidationError):
            validate_scope_rules(rules, allow_private_targets=True)
    # As a rule it matches nothing; as a destination nothing matches it.
    assert not _allowed(f"src:{path}", _src(path))
    assert not _allowed(f"src:{path}", _src("app"))


def test_a_source_include_covers_its_subfolders_by_whole_segments() -> None:
    assert _allowed("src:app", _src())
    assert _allowed("src:app/sub/dir", _src())
    for other in ("src:apple", "src:ap", "src:other/app", "src:App", "app"):
        assert not _allowed(other, _src()), other
    assert not _allowed("src:app", _src("app/sub"))  # never the parent
    assert not _allowed("src:app")  # default-deny


def test_a_source_exclude_wins_covers_its_subfolders_and_ignores_case() -> None:
    rules = (_src(), _src("app/secret", exclude=True))
    assert _allowed("src:app", *rules)
    assert _allowed("src:app/secrets", *rules)
    # Windows paths are not case sensitive, so an exclude is not either.
    for destination in (
        "src:app/secret",
        "src:app/secret/deep",
        "src:app/SECRET",
        "src:app/Secret",
    ):
        assert not _allowed(destination, *rules), destination


def test_an_image_rule_matches_the_exact_reference_only() -> None:
    assert _allowed(f"img:{IMAGE}", _img())
    assert _allowed(f"img:{IMAGE_ID}", _img(IMAGE_ID))
    assert not _allowed(f"img:{IMAGE_ID}", _img())
    assert not _allowed(f"img:{IMAGE}", _img(IMAGE_ID))
    assert not _allowed(f"img:lab/app@sha256:{'b' * 64}", _img())
    assert not _allowed("img:lab/app:latest", _img("lab/app:latest"))  # a stored tag rule


@pytest.mark.parametrize(
    "reference",
    [
        "lab/app",
        "lab/app:latest",
        f"lab/app:1.0@sha256:{HEX}",
        f"lab/app@sha256:{'a' * 63}",
        f"lab/app@sha256:{'A' * 64}",
        f"lab/app@sha512:{HEX}",
        f"sha256:{'a' * 12}",
        HEX,
        f"--output=x@sha256:{HEX}",
        f"-q@sha256:{HEX}",
        "--help",
        f" lab/app@sha256:{HEX}",
        f"lab/app@sha256:{HEX}\n",
        f"lab//app@sha256:{HEX}",
        f"../app@sha256:{HEX}",
        f"lab app@sha256:{HEX}",
        f"Lab/App@sha256:{HEX}",
        f"{'a' * 500}@sha256:{HEX}",
    ],
)
def test_tags_and_option_like_references_are_refused(reference: str) -> None:
    with pytest.raises(ScopeValidationError):
        validate_scope_rules([_img(reference)], allow_private_targets=True)
    assert not _allowed(f"img:{reference}", _img(reference))


@pytest.mark.parametrize(
    "reference", [IMAGE, IMAGE_ID, f"registry.example.test:5000/team/app@sha256:{HEX}"]
)
def test_exact_references_are_accepted(reference: str) -> None:
    validate_scope_rules([_img(reference)], allow_private_targets=False)


@pytest.mark.parametrize(
    "rule",
    [
        ScopeRuleInput("domain", "src:app"),  # the exact destination string
        ScopeRuleInput("domain", f"img:{IMAGE}"),
        ScopeRuleInput("domain", "app"),
        ScopeRuleInput("cidr", "10.0.0.0/8"),
        ScopeRuleInput("aws_account", "123456789012", regions="eu-west-1"),
    ],
)
def test_network_and_cloud_rules_never_match_local_destinations(rule: ScopeRuleInput) -> None:
    assert not _allowed("src:app", rule)
    assert not _allowed(f"img:{IMAGE}", rule)


@pytest.mark.parametrize(
    "destination",
    ["app", "localhost", "10.0.0.1", "aws:123456789012:eu-west-1", IMAGE, IMAGE_ID],
)
def test_local_rules_never_match_anything_else(destination: str) -> None:
    for rule in (_src("app"), _src("localhost"), _img(), _img(IMAGE_ID)):
        assert not _allowed(destination, rule)
        assert not _allowed(destination, rule, port=443)


def test_local_rules_do_not_match_each_other_or_a_port() -> None:
    assert not _allowed("src:app", _img())
    assert not _allowed(f"img:{IMAGE}", _src())
    assert not _allowed("src:app", _src(), port=443)
    assert not _allowed(f"img:{IMAGE}", _img(), port=443)


def test_unenforceable_local_excludes() -> None:
    assert not is_unenforceable_exclusion(_src("app/secret", exclude=True))
    for rule in (
        _src("app/../x", exclude=True),
        _src("app\\x", exclude=True),
        _src("app/secret", exclude=True, ports="443"),
        _img(exclude=True),
    ):
        assert is_unenforceable_exclusion(rule), rule


@pytest.mark.parametrize(
    "rules",
    [
        [_src(ports="443")],
        [ScopeRuleInput("source_tree", "app", regions="eu-west-1")],
        [ScopeRuleInput("container_image", IMAGE, ports="443")],
        [ScopeRuleInput("container_image", IMAGE, regions="eu-west-1")],
        [_img(), _img(IMAGE_ID, exclude=True)],  # nothing smaller than an image
        [_src(exclude=True)],  # no include
    ],
)
def test_malformed_local_rules_are_refused(rules: list[ScopeRuleInput]) -> None:
    with pytest.raises(ScopeValidationError):
        validate_scope_rules(rules, allow_private_targets=True)


def test_the_switches_are_off_by_default() -> None:
    settings = Settings(environment="test", _env_file=None)
    assert settings.source_root is None
    assert settings.allow_image_scans is False


def test_the_cli_keeps_the_digest_in_an_image_reference() -> None:
    assert _parse_rule(f"container_image:{IMAGE}", exclusion=False) == {
        "rule_type": "container_image",
        "pattern": IMAGE,
        "is_exclusion": False,
    }
    assert _parse_rule("source_tree:team/app", exclusion=True) == {
        "rule_type": "source_tree",
        "pattern": "team/app",
        "is_exclusion": True,
    }
