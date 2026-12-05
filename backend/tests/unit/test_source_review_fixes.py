"""Regression tests for the security review of source and image scanning
(ADR-033). All files, packages, tokens and tool output here are synthetic."""

from __future__ import annotations

import itertools
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from offensivex import cli
from offensivex.reporting.builder import render_markdown
from offensivex.sandbox import container
from offensivex.sandbox.container import ContainerSandbox, SandboxResult
from offensivex.services.scope import ScopeRuleInput, ScopeValidationError, validate_scope_rules
from offensivex.tools import source_snapshot as snap
from offensivex.tools.adapters import hadolint_scan, syft_inventory
from offensivex.tools.adapters.code_input import ToolOutputError, usable_output
from offensivex.tools.scope_guard import is_valid_source_path
from offensivex.tools.source_snapshot import SnapshotError, source_root_refusal
from tests.unit.test_code_adapters import Fake, hadolint, result, source_plan
from tests.unit.test_source_snapshot import _dir_link, source_snapshot

TOKEN = "FAKE_ghp_SYNTHETIC0000"


def _write(path: Path, content: str = "x") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


# ------------------------------------------------------------ 1: the bound root


def test_the_root_must_be_the_approved_one(tmp_path: Path) -> None:
    approved, other = tmp_path / "Approved", tmp_path / "other"
    approved.mkdir()
    other.mkdir()
    stored = str(approved.resolve())

    assert source_root_refusal(str(approved), stored) is None
    if sys.platform == "win32":  # the same folder spelled differently
        assert source_root_refusal(str(approved).swapcase(), stored) is None
    for configured, bound in (
        (str(other), stored),
        (str(approved), None),  # a record without a root: fail closed
        (str(approved), ""),
        (None, stored),
    ):
        assert "OFFENSIVEX_SOURCE_ROOT" in (source_root_refusal(configured, bound) or "")


def test_the_cli_shows_the_bound_root(capsys: pytest.CaptureFixture[str]) -> None:
    cli._print_authorizations(
        [
            {
                "version": 1,
                "status": "pending",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2026-01-02T00:00:00Z",
                "source_root": "/srv/synthetic-root",
                "scope_rules": [],
            }
        ]
    )
    assert "/srv/synthetic-root" in capsys.readouterr().out


# ----------------------------------------------- 2: no credential as a package


def _packages(*items: dict[str, str]) -> dict[str, Any]:
    return syft_inventory._packages(json.dumps({"artifacts": list(items)}).encode())


@pytest.mark.parametrize(
    "value",
    [
        f"git+https://x-token:{TOKEN}@github.com/o/r.git#abc",
        f"https://u:{TOKEN}@host.example/pkg-1.0.tar.gz",
        f"git+ssh://git@github.com/o/{TOKEN}.git",
        f"u:{TOKEN}@host.example",
        f"dep@git+https://u:{TOKEN}@host.example/r.git",
        f"{TOKEN}@host.example",
        f"//host.example/{TOKEN}",
        f"file:../{TOKEN}",
        f"npm:{TOKEN}@1.0.0",
        f"pkg?token={TOKEN}",
        f"a {TOKEN}",
        f"{TOKEN}\n",
        f"<{TOKEN}>",
        f"@a/b@{TOKEN}",
    ],
)
@pytest.mark.parametrize("field", ["name", "version", "type"])
def test_an_unexpected_value_is_replaced_whole(field: str, value: str) -> None:
    item = {"name": "dep", "version": "1.0.0", "type": "npm", field: value}

    found = _packages(item)

    assert found["packages"][0][field] == syft_inventory.WITHHELD
    assert found["withheld"] == 1
    assert TOKEN not in json.dumps(found)


def test_a_long_unexpected_value_is_not_cut_down_to_a_clean_looking_part() -> None:
    found = _packages({"name": "dep", "version": "1" * 100 + f"@{TOKEN}", "type": "npm"})
    assert found["packages"][0]["version"] == syft_inventory.WITHHELD


@pytest.mark.parametrize(
    "name",
    [
        "@scope/name",
        "@types/node",
        "left-pad",
        "libstdc++6",
        "python3.12-minimal",
        "github.com/Azure/go-autorest/autorest",
        "gopkg.in/yaml.v3",
        "git.sr.ht/~user/repo",
        "vendor/package",
        "Microsoft.NETCore.App",
        "_underscore",
    ],
)
def test_real_package_names_survive(name: str) -> None:
    found = _packages({"name": name, "version": "1.0.0", "type": "java-archive"})
    assert found["packages"] == [{"name": name, "version": "1.0.0", "type": "java-archive"}]
    assert found["withheld"] == 0


@pytest.mark.parametrize(
    "version",
    [
        "",
        "1.2.3",
        "2:8.2.3995-1+deb12u3~bpo",
        "1!2.0.post1",
        "v0.0.0-20210101000000-abcdef123456",
        "v1.2.3+incompatible",
        "1.0.0^git1",
        "1.2.3-r0",
        "(devel)",
    ],
)
def test_real_versions_survive(version: str) -> None:
    found = _packages({"name": "dep", "version": version, "type": "deb"})
    assert found["packages"][0]["version"] == version and found["withheld"] == 0


# ------------------------------------------------------------- 3: Dockerfiles

LINTED = [
    "Containerfile.test",
    "Dockerfile",
    "Dockerfile-prod",
    "Dockerfile_dev",
    "prod.Containerfile",
    "web.dockerfile",
]
DOCUMENTS = [
    "Containerfile_x.yaml",
    "Dockerfile-notes.txt",
    "Dockerfile.dockerignore",
    "Dockerfile.json",
    "Dockerfile.md",
    "Dockerfile.rst",
    "Dockerfile_x.yml",
]


def test_dockerfile_variants_are_linted_and_documents_are_named(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name in [*LINTED, *DOCUMENTS, "dockerfiles.py", "readme.md"]:
        _write(tmp_path / "app" / name, "FROM scratch\n")

    data, fake = hadolint(monkeypatch, tmp_path, result())

    ((_, _, argv),) = fake.calls
    assert argv[argv.index("--") + 1 :] == [f"/in/src/{n}" for n in sorted(LINTED)]
    assert data["documents"] == sorted(DOCUMENTS)


# --------------------------------------------------------- 5: the output cap


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_output_over_the_cap_kills_and_removes_the_container(
    monkeypatch: pytest.MonkeyPatch, stream: str
) -> None:
    script = (
        f"import sys, time; out = sys.{stream}.buffer; out.write(b'x' * 3_000_000); "
        "out.flush(); time.sleep(60)"
    )
    real_popen = subprocess.Popen
    procs: list[Any] = []
    calls: list[list[str]] = []

    def popen(command: list[str], **kwargs: Any) -> Any:
        procs.append(real_popen([sys.executable, "-c", script], **kwargs))
        return procs[-1]

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        assert kwargs["timeout"]
        calls.append(command)
        if command[1] == "kill":
            procs[0].kill()
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(container.subprocess, "Popen", popen)
    monkeypatch.setattr(container.subprocess, "run", run)
    started = time.monotonic()
    done = ContainerSandbox("img", timeout_seconds=30, output_cap_bytes=1000).run(["a"])

    assert time.monotonic() - started < 20
    assert (done.overflowed, done.killed, done.timed_out) == (True, True, False)
    assert len(getattr(done, stream)) == 1000
    assert [c[1] for c in calls] == ["kill", "rm"]
    assert calls[1][2] == "-f"


@pytest.mark.parametrize("size", [0, 999, 1000])
def test_output_up_to_the_cap_is_returned_unchanged(
    monkeypatch: pytest.MonkeyPatch, size: int
) -> None:
    script = f"import sys; sys.stdout.write('x' * {size}); sys.exit(3)"
    real_popen = subprocess.Popen
    monkeypatch.setattr(
        container.subprocess,
        "Popen",
        lambda command, **kwargs: real_popen([sys.executable, "-c", script], **kwargs),
    )

    done = ContainerSandbox("img", output_cap_bytes=1000).run(["a"])

    assert done == SandboxResult(3, b"x" * size, b"", False, False)


def test_an_overflowed_run_is_never_a_usable_result() -> None:
    cut = SandboxResult(137, b"[]", b"", False, True, overflowed=True)
    with pytest.raises(ToolOutputError, match="cap"):
        usable_output("Syft", cut, 1000, (0,))


# ------------------------------------------------------------------ 7: .git


@pytest.mark.parametrize("path", [".git", ".GIT", "app/.git", "app/.Git/hooks", ".git/app"])
def test_a_git_folder_is_never_in_scope(tmp_path: Path, path: str) -> None:
    _write(tmp_path / path / "config", "synthetic")

    assert not is_valid_source_path(path)
    for rules in (
        [ScopeRuleInput("source_tree", path)],
        [ScopeRuleInput("source_tree", "app"), ScopeRuleInput("source_tree", path, True)],
    ):
        with pytest.raises(ScopeValidationError):
            validate_scope_rules(rules, allow_private_targets=False)
    with pytest.raises(SnapshotError), source_snapshot(str(tmp_path), path):
        pass


@pytest.mark.parametrize("path", [".github", "app/.gitignore", "a.git", "app.git/src"])
def test_names_that_only_contain_git_stay_valid(path: str) -> None:
    assert is_valid_source_path(path)


# ------------------------------------------------------- 8: entries and time


def test_the_entry_cap_is_partial_coverage(tmp_path: Path) -> None:
    for index in range(20):
        _write(tmp_path / "app" / f"{index:02d}.txt")

    with source_snapshot(str(tmp_path), "app", max_entries=5) as copy:
        assert copy.files <= 5
        assert copy.skipped["entry_cap"] == 1


def test_folders_count_towards_the_entry_cap(tmp_path: Path) -> None:
    for index in range(30):
        (tmp_path / "app" / f"d{index:02d}").mkdir(parents=True)

    with (
        pytest.raises(SnapshotError, match="entry_cap"),
        source_snapshot(str(tmp_path), "app", max_entries=10),
    ):
        pass


def test_the_copy_has_a_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for index in range(20):
        _write(tmp_path / "app" / f"{index:02d}.txt")
    clock = itertools.count()
    monkeypatch.setattr(snap.time, "monotonic", lambda: float(next(clock)))

    with source_snapshot(str(tmp_path), "app", max_seconds=5) as copy:
        assert 0 < copy.files < 20
        assert copy.skipped["deadline"] == 1


def test_the_default_bounds_exist() -> None:
    assert (snap.MAX_ENTRIES, snap.MAX_COPY_SECONDS) == (100_000, 120)


# ------------------------------------------------------- 9: Markdown escaping


def test_markdown_cannot_carry_html() -> None:
    attack = "<img src=x onerror=alert(1)> &lt;b&gt;"
    md = render_markdown(
        {
            "assessment_id": "a1",
            "scope": {
                "target_name": attack,
                "scope_rules": [
                    {"rule_type": "<svg/onload=1>", "pattern": "app", "is_exclusion": False}
                    | {"ports": None, "regions": None}
                ],
            },
            "attack_surface": [],
            "package_inventory": [
                {
                    "asset": "src:app",
                    "total": 1,
                    "truncated": False,
                    "packages": [{"name": attack, "version": "1", "type": "npm"}],
                }
            ],
            "findings": [],
            "confirmed_vulnerabilities": [],
            "evidence": [],
            "attack_paths": [],
            "risk_analysis": {"band_counts": {}},
            "remediation": [],
            "technical_appendix": {"risk_model_version": "v1", "agent_run_ids": []},
        }
    )

    assert "<img" not in md and "<svg" not in md
    assert "&lt;img" in md and "&amp;lt;b" in md


# ------------------------------------------ 10: one resolution, compared exactly


def _two_folders(tmp_path: Path) -> tuple[Path, Path, str]:
    """`(link, other folder, approved root)`: a root that is a link to folder one."""
    for name in ("approved", "other"):
        _write(tmp_path / name / "app" / "Dockerfile", f"FROM {name}\n")
    link = tmp_path / "link"
    _dir_link(link, tmp_path / "approved")
    return link, tmp_path / "other", str(link.resolve())


def _retarget(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        os.rmdir(link)  # removes the junction, not what it points at
    else:
        link.unlink()
    _dir_link(link, target)


def test_a_junction_retargeted_between_check_and_copy_is_refused(tmp_path: Path) -> None:
    link, other, approved = _two_folders(tmp_path)
    assert source_root_refusal(str(link), approved) is None  # the check passes
    with snap.source_snapshot(str(link), "app", approved_root=approved) as copy:
        assert (copy.path / "Dockerfile").read_text() == "FROM approved\n"

    _retarget(link, other)

    with (
        pytest.raises(SnapshotError, match="OFFENSIVEX_SOURCE_ROOT"),
        snap.source_snapshot(str(link), "app", approved_root=approved),
    ):
        pass


@pytest.mark.parametrize("module", [hadolint_scan, syft_inventory], ids=["hadolint", "syft"])
@pytest.mark.parametrize("bound", ["retargeted", "missing"])
def test_an_adapter_copies_only_from_the_approved_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, module: Any, bound: str
) -> None:
    link, other, approved = _two_folders(tmp_path)
    fake = Fake(lambda argv: result())
    monkeypatch.setattr(module, "ContainerSandbox", fake)
    adapter_class = getattr(module, "HadolintAdapter", None) or module.SyftAdapter
    if bound == "retargeted":
        _retarget(link, other)
    plan = source_plan(approved if bound == "retargeted" else None, adapter_class.meta.capability)

    with pytest.raises(SnapshotError):
        adapter_class(str(link)).run(plan)

    assert fake.calls == []


def test_folders_that_differ_only_in_case_are_not_one_root(tmp_path: Path) -> None:
    parent = tmp_path / "cs"
    parent.mkdir()
    if sys.platform == "win32":
        done = subprocess.run(  # noqa: S603
            ["fsutil", "file", "setCaseSensitiveInfo", str(parent), "enable"],  # noqa: S607
            capture_output=True,
            check=False,
        )
        if done.returncode != 0:
            pytest.skip("This machine may not make a folder case-sensitive.")
    (parent / "Root").mkdir()
    (parent / "root").mkdir()
    stored = str((parent / "Root").resolve())

    assert source_root_refusal(str(parent / "Root"), stored) is None
    assert "OFFENSIVEX_SOURCE_ROOT" in (source_root_refusal(str(parent / "root"), stored) or "")


# ------------------------------------------------- 11: known token shapes

SHAPES = [  # every one synthetic
    "ghp_SYNTHETIC00000000",
    "gho_SYNTHETIC00000000",
    "ghs_SYNTHETIC00000000",
    "ghu_SYNTHETIC00000000",
    "ghr_SYNTHETIC00000000",
    "github_pat_SYNTHETIC_0000",
    "glpat-SYNTHETIC00000000",
    "xoxb-0000-SYNTHETIC",
    "xoxp-0000-SYNTHETIC",
    "AKIASYNTHETIC0000000",
    "ASIASYNTHETIC0000000",
    "eyJzeW50aGV0aWMiOjF9.eyJzeW50aGV0aWMiOjF9.c3ludGhldGlj",
]


@pytest.mark.parametrize("secret", SHAPES)
@pytest.mark.parametrize("field", ["name", "version", "type"])
@pytest.mark.parametrize("wrap", ["{}", "1.0.0+{}"])
def test_a_known_token_shape_is_withheld(field: str, secret: str, wrap: str) -> None:
    item = {"name": "dep", "version": "1.0.0", "type": "npm", field: wrap.format(secret)}

    found = _packages(item)

    assert found["packages"][0][field] == syft_inventory.WITHHELD
    assert found["withheld"] == 1 and secret not in json.dumps(found)


@pytest.mark.parametrize(("field", "limit"), [("name", 200), ("version", 100), ("type", 50)])
def test_a_value_over_its_cap_is_withheld_not_cut(field: str, limit: int) -> None:
    item = {"name": "dep", "version": "1", "type": "npm", field: "a" * (limit + 1)}

    found = _packages(item)

    assert found["packages"][0][field] == syft_inventory.WITHHELD
    assert found["withheld"] == 1 and found["truncated"] is True
    assert "aaaa" not in json.dumps(found)


@pytest.mark.parametrize("value", ["1234:hunter2", "1000:correcthorse", "0:password"])
def test_a_user_and_password_is_not_a_version(value: str) -> None:
    found = _packages({"name": "dep", "version": value, "type": "npm"})
    assert found["packages"][0]["version"] == syft_inventory.WITHHELD


@pytest.mark.parametrize(
    "version", ["1:2.3.4-1", "1:1", "1:v1.2.3", "1:R16B-03", "5:git20210101+dfsg-1", "2!1.0"]
)
def test_real_epoch_versions_survive(version: str) -> None:
    found = _packages({"name": "dep", "version": version, "type": "deb"})
    assert found["packages"][0]["version"] == version and found["withheld"] == 0
