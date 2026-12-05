"""The Checkov adapter (ADR-033) against a fake sandbox. All files and tool output
here are synthetic."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from offensivex.sandbox.container import SOURCE_MOUNT, SandboxResult
from offensivex.tools.adapters import checkov_scan
from offensivex.tools.source_snapshot import SnapshotError
from tests.unit.test_code_adapters import MARKER, Fake, result, source_plan

POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: synthetic\n"
TF = 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
SUMMARY = {
    "passed": 0,
    "failed": 0,
    "skipped": 0,
    "parsing_errors": 0,
    "resource_count": 0,
    "checkov_version": "3.4.11",
}


def entry(check: str, path: str, line: int = 1) -> dict[str, Any]:
    """One Checkov result, with the marker in every field that carries file text."""
    return {
        "check_id": check,
        "check_name": MARKER,
        "file_abs_path": f"/in/src/{path}",
        "file_path": f"/{MARKER}",
        "file_line_range": [line, line + 2],
        "resource": f"aws_s3_bucket.{MARKER}",
        "code_block": [[line, MARKER]],
        "entity_tags": {"k": MARKER},
        "guideline": MARKER,
        "check_result": {"result": "FAILED", "entity": {"x": MARKER}, "suppress_comment": MARKER},
    }


def report(
    check_type: str = "terraform",
    failed: tuple[Any, ...] = (),
    skipped: tuple[Any, ...] = (),
    passed: tuple[Any, ...] = (),
    unparsed: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "check_type": check_type,
        "results": {
            "passed_checks": list(passed),
            "failed_checks": list(failed),
            "skipped_checks": list(skipped),
            "parsing_errors": [f"/in/src/{p}" for p in unparsed],
        },
        "summary": SUMMARY,
    }


def _write(root: Path, name: str, content: str) -> None:
    path = root / "app" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


@pytest.fixture
def root(tmp_path: Path) -> Path:
    _write(tmp_path, "main.tf", TF)
    _write(tmp_path, "k8s/pod.yaml", POD)
    return tmp_path


def scan(
    monkeypatch: pytest.MonkeyPatch, root: Path, reply: SandboxResult
) -> tuple[dict[str, Any], Fake]:
    fake = Fake(lambda argv: reply)
    monkeypatch.setattr(checkov_scan, "ContainerSandbox", fake)
    adapter = checkov_scan.CheckovAdapter(str(root))
    raw = adapter.run(source_plan(str(root.resolve()), checkov_scan.CAPABILITY))
    assert MARKER.encode() not in raw
    return adapter.parse(raw).data, fake


def reply(*reports: Any, status: int = 1) -> SandboxResult:
    return result(json.dumps(reports[0] if len(reports) == 1 else list(reports)), status)


BOTH = (
    report(failed=(entry("CKV_AWS_20", "main.tf"),)),
    report("kubernetes", failed=(entry("CKV_K8S_16", "k8s/pod.yaml", 3),)),
)


def test_it_runs_the_local_image_confined_with_the_safe_invocation(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    _, fake = scan(monkeypatch, root, reply(*BOTH))

    ((image, kwargs, argv),) = fake.calls
    assert image == "offensivex-checkov:3.4.11"
    assert kwargs.get("network", "none") == "none" and kwargs["user"] == "65534:65534"
    assert [m.target for m in kwargs["mounts"]] == [SOURCE_MOUNT]
    assert kwargs["env"] == {"HOME": "/tmp", "CKV_SKIP_PACKAGE_UPDATE_CHECK": "true"}  # noqa: S108
    assert kwargs["timeout_seconds"] > 0 and kwargs["output_cap_bytes"] > 0
    assert argv == [
        # One token: `-d X` or `--directory X` would load the tree's `.checkov.yaml`,
        # whose `external-checks-dir` runs code from the tree.
        "--directory=/in/src",
        "--framework",
        "terraform",
        "kubernetes",
        "--skip-download",
        "--download-external-modules",
        "false",
        "--output",
        "json",
        "--compact",
    ]


def test_only_our_checks_become_hits_and_only_ids_paths_and_lines_are_kept(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    output = (
        report(
            failed=(
                entry("CKV_AWS_20", "main.tf"),
                entry("CKV_AWS_20", "main.tf"),
                entry("CKV_AWS_144", "main.tf"),
                entry(MARKER, "main.tf"),
                entry("CKV_AWS_20", "../../etc/x.tf"),
                entry("CKV_AWS_20", "absent.tf"),
            ),
            skipped=(entry("CKV_AWS_57", "main.tf"), entry("CKV_AWS_18", "main.tf")),
        ),
        report("kubernetes", failed=(entry("CKV_K8S_16", "k8s/pod.yaml", 3),)),
    )

    data, _ = scan(monkeypatch, root, reply(*output))

    assert data["hits"] == [
        {"rule": "CKV_K8S_16", "path": "k8s/pod.yaml", "line": 3},
        {"rule": "CKV_AWS_20", "path": "main.tf", "line": 1},
    ]
    assert data["skipped_by_file"] == [{"rule": "CKV_AWS_57", "path": "main.tf", "line": 1}]
    assert data["other_checks"] == 3 and data["unknown_paths"] == 2
    assert (data["terraform_files"], data["manifest_files"]) == (1, 1)
    assert data["not_evaluated"] == [] and data["terraform_silent"] is False


def test_the_table_is_fixed_and_ours() -> None:
    assert 8 <= len(checkov_scan.RULES) <= 12
    assert any(r.startswith("CKV_K8S_") for r in checkov_scan.RULES)
    for title, severity, description in checkov_scan.RULES.values():
        assert title and description and severity in {"low", "medium", "high"}


@pytest.mark.parametrize(
    "bad",
    [
        result("", 0),
        result("", 1),
        result(f"Traceback {MARKER}", 1),
        result("[]", 0),
        result("{}", 0),
        result("5", 0),
        reply(SUMMARY, status=1),
        reply({**SUMMARY, "failed": 3}, status=0),
        reply({**SUMMARY, "parsing_errors": 1}, status=0),
        reply(report("secrets"), status=0),
        reply({"check_type": "terraform"}, status=0),
        reply({"check_type": "terraform", "results": {"failed_checks": []}}, status=0),
        reply(report(), status=1),  # exit 1 and nothing failed
        reply(report(failed=("junk",))),
        reply(report(failed=({**entry("CKV_AWS_20", "main.tf"), "file_line_range": None},))),
        reply(report(failed=({**entry("CKV_AWS_20", "main.tf"), "check_id": 5},))),
        result(json.dumps(BOTH[0]), 2),
        result(json.dumps(BOTH[0]), 1, timed_out=True),
        result(json.dumps(BOTH[0]), 1, killed=True),
        result(json.dumps(BOTH[0]).encode() + b" " * checkov_scan.OUTPUT_CAP_BYTES, 1),
    ],
)
def test_a_failure_or_unknown_shape_raises_and_never_looks_clean(
    monkeypatch: pytest.MonkeyPatch, root: Path, bad: SandboxResult
) -> None:
    with pytest.raises(RuntimeError) as raised:
        scan(monkeypatch, root, bad)
    assert MARKER not in str(raised.value)


def test_a_missing_image_says_how_to_build_it(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    with pytest.raises(RuntimeError, match="docker build .*offensivex-checkov:3.4.11"):
        scan(monkeypatch, root, result("", 125))


def test_without_terraform_or_manifests_no_container_starts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _write(tmp_path, "package.json", '{"name": "synthetic"}')
    _write(tmp_path, "compose.yaml", "services: {}\n")

    data, fake = scan(monkeypatch, tmp_path, reply(*BOTH))

    assert fake.calls == [] and data["hits"] == []
    assert (data["terraform_files"], data["manifest_files"]) == (0, 0)


def test_what_checkov_does_not_read_is_listed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    skipped = [
        ".dot.tf",
        ".hidden/pod.yaml",
        ".serverless/pod.yml",
        ".terraform/modules/m/main.tf",
        "node_modules/pod.json",
    ]
    for name in skipped:
        _write(tmp_path, name, POD)
    for name in ("MAIN.TF", "main.tf.json", "main.tofu", "POD.YAML"):
        _write(tmp_path, name, POD)
    _write(tmp_path, ".terraform.lock.hcl", "x\n")
    _write(tmp_path, ".checkov.yaml", "skip-check: [CKV_AWS_20]\n")

    data, fake = scan(monkeypatch, tmp_path, reply(*BOTH))

    assert fake.calls == []
    assert data["skipped_folders"] == sorted(skipped)
    assert data["unread_forms"] == ["MAIN.TF", "POD.YAML", "main.tf.json", "main.tofu"]


def test_a_manifest_or_terraform_checkov_said_nothing_about_is_listed(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    _write(root, "broken.yaml", POD + "  bad: [\n")
    output = report("kubernetes", passed=(entry("CKV_K8S_1", "k8s/pod.yaml"),))

    data, _ = scan(monkeypatch, root, reply(output, status=0))

    assert data["not_evaluated"] == ["broken.yaml", "main.tf"] and data["terraform_silent"] is True


def test_parse_errors_are_listed_and_the_bare_summary_is_accepted(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    data, _ = scan(monkeypatch, root, reply(report(unparsed=("main.tf",)), status=0))
    assert data["unparsed"] == ["main.tf"] and data["terraform_silent"] is False

    data, _ = scan(monkeypatch, root, reply(SUMMARY, status=0))
    assert data["terraform_silent"] is True
    assert data["not_evaluated"] == ["k8s/pod.yaml", "main.tf"]


def test_hcl_is_read_as_terraform_and_the_lock_file_is_not(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _write(tmp_path, "main.hcl", TF)
    _write(tmp_path, ".terraform.lock.hcl", "x\n")

    data, fake = scan(monkeypatch, tmp_path, reply(SUMMARY, status=0))

    assert len(fake.calls) == 1
    assert data["terraform_files"] == 1 and data["skipped_folders"] == []


def test_it_copies_only_from_the_approved_root(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    fake = Fake(lambda argv: reply(*BOTH))
    monkeypatch.setattr(checkov_scan, "ContainerSandbox", fake)
    adapter = checkov_scan.CheckovAdapter(str(root))

    for approved in (None, str(root.parent)):
        with pytest.raises(SnapshotError):
            adapter.run(source_plan(approved, checkov_scan.CAPABILITY))
    assert fake.calls == []


@pytest.mark.parametrize(
    ("source", "checked"),
    [
        ("./modules/a", True),
        ("../app/modules/a", False),  # leaves the copy, even if it would come back
        ("./modules/missing", False),
        ("../../..", False),
        ("/etc", False),
        ("terraform-aws-modules/s3-bucket/aws", False),
        (f"git::https://u:{MARKER}@host.example/m.git", False),
    ],
)
def test_a_module_that_is_not_in_the_copy_is_listed_without_its_source(
    monkeypatch: pytest.MonkeyPatch, root: Path, source: str, checked: bool
) -> None:
    _write(root, "modules/a/main.tf", TF)
    _write(root, "uses.tf", f'module "m" {{\n  source = "{source}"\n}}\n')

    data, _ = scan(monkeypatch, root, reply(*BOTH))

    assert data["modules_not_checked"] == ([] if checked else ["uses.tf"])


def test_a_module_with_no_readable_source_is_listed(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    _write(root, "uses.tf", 'module "m" {\n  source = var.where\n}\n')

    data, _ = scan(monkeypatch, root, reply(*BOTH))

    assert data["modules_not_checked"] == ["uses.tf"]


# ------------------------------------- bounded time: the tree is hostile input


def _fill(unit: bytes, head: bytes = b"") -> bytes:
    size = 5_000_000
    return (head + unit * ((size - len(head)) // len(unit)))[:size]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("x.tf", _fill(b"\n")),
        ("x.tf", _fill(b'module "')),
        ("x.tf", _fill(b"module m {\n")),
        ("x.tf", _fill(b"source =\n", b"module m {\n")),
        ("x.tf", _fill(b"/*", b"/*")),
        ("x.tf", _fill(b'"${')),
        ("x.tf", _fill(b"{")),
        ("x.tf", _fill(b"<<A\nA\n")),
        ("x.tf", _fill(b"x\n", b"<<EOF\n")),
        ("x.tf", _fill(b'resource "a" "b" {}\n')),
        ("x.yaml", _fill(b"\n", b"apiVersion kind\n")),
        ("x.yaml", _fill(b"apiVersion: v1\nkind: Pod\n---\n")),
        ("x.yaml", _fill(b"---\n", b"apiVersion: v1\nkind: Pod\n")),
        ("x.yaml", _fill(b"kind: ", b"apiVersion: v1\n")),
        ("x.yaml", _fill(b" ", b"apiVersion: v1\nkind:")),
        ("x.json", _fill(b"\\x", b'{"apiVersion": "kind", "items": "')),
    ],
    ids=lambda value: value[:12].decode() if isinstance(value, bytes) else value,
)
def test_a_hostile_file_is_read_in_bounded_time(tmp_path: Path, name: str, content: bytes) -> None:
    (tmp_path / name).write_bytes(content)

    started = time.monotonic()
    checkov_scan._classify(tmp_path)

    assert time.monotonic() - started < 20


# ------------------------------------ every object, not only every file


def _documents(*documents: str) -> str:
    return "---\n".join(documents)


UNNAMED = "apiVersion: v1\nkind: Pod\nmetadata:\n  generateName: evil-\n"
NO_METADATA = "apiVersion: v1\nkind: Pod\nspec: {}\n"


def _pods(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str, *lines: int
) -> dict[str, Any]:
    """The tree holds one manifest; Checkov reports objects starting at `lines`."""
    _write(tmp_path, "m.yaml", text)
    results = tuple(entry("CKV_K8S_1", "m.yaml", line) for line in lines)
    data, fake = scan(monkeypatch, tmp_path, reply(report("kubernetes", passed=results), status=0))
    assert len(fake.calls) == 1
    return data


@pytest.mark.parametrize("hidden", [UNNAMED, NO_METADATA, POD], ids=["unnamed", "none", "dup"])
def test_a_document_checkov_did_not_evaluate_is_listed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, hidden: str
) -> None:
    # POD is lines 1-4, `---` line 5, the second document starts at line 6.
    assert _pods(monkeypatch, tmp_path, _documents(POD, hidden), 1)["not_evaluated"] == ["m.yaml"]
    assert _pods(monkeypatch, tmp_path, _documents(hidden, POD), 6)["not_evaluated"] == ["m.yaml"]
    assert _pods(monkeypatch, tmp_path, _documents(POD, hidden), 1, 6)["not_evaluated"] == []


def test_a_flow_document_reported_one_line_late_does_not_cover_the_next(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The real Checkov reports a one-line flow document at line 1 as line 2, the
    # marker line of the document after it.
    text = _documents("{apiVersion: v1, kind: Pod, metadata: {name: f}}\n", UNNAMED)

    assert _pods(monkeypatch, tmp_path, text, 2)["not_evaluated"] == ["m.yaml"]
    assert _pods(monkeypatch, tmp_path, text, 2, 3)["not_evaluated"] == []


def test_a_document_on_its_marker_line_shares_no_result_with_the_one_before(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The real Checkov reports `--- {...}` at the marker line, which is also where
    # the flow document before it is reported.
    flow = "{apiVersion: v1, kind: Pod, metadata: {name: f}}\n"

    assert _pods(monkeypatch, tmp_path, f"--- {flow}--- {flow}", 1, 2)["not_evaluated"] == []
    assert _pods(monkeypatch, tmp_path, f"{flow}--- {flow}", 2)["not_evaluated"] == ["m.yaml"]


@pytest.mark.parametrize("separator", ["\r", "\u2028", "\x85", "\n\ufeff", "\n...\n"])
def test_every_yaml_document_boundary_counts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, separator: str
) -> None:
    second = UNNAMED if "..." in separator else "--- \n" + UNNAMED
    text = POD.rstrip("\n") + separator + second

    assert _pods(monkeypatch, tmp_path, text, 1)["not_evaluated"] == ["m.yaml"]


@pytest.mark.parametrize(
    "text",
    [
        "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: Pod\n",
        '{"apiVersion": "v1", "kind": "List", "items": []}\n',
        '[{"apiVersion": "v1", "kind": "Pod"}]\n',
        "- apiVersion: v1\n  kind: Pod\n",
        "!!seq\n- apiVersion: v1\n  kind: Pod\n",
    ],
    ids=["list", "json-list", "array", "sequence", "tagged"],
)
def test_a_document_holding_several_objects_is_never_confirmed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str
) -> None:
    assert _pods(monkeypatch, tmp_path, text, 1, 2)["not_evaluated"] == ["m.yaml"]


def test_a_nested_items_key_is_not_a_list(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    text = POD + "spec:\n  volumes:\n    - configMap:\n        items:\n          - key: a\n"

    assert _pods(monkeypatch, tmp_path, text, 1)["not_evaluated"] == []


@pytest.mark.parametrize(
    "content",
    [
        b'"api\\x56ersion": v1\n"k\\u0069nd": Pod\n',
        b'? "api\\\n  Version"\n: v1\n? "ki\\\n  nd"\n: Pod\n',
        b"? apiVersion\n: v1\n? kind\n: Pod\n",
        b"x: &a apiVersion\ny: &k kind\n*a : v1\n*k : Pod\n",
        POD.encode("utf-16"),
    ],
    ids=["escaped", "continued", "explicit", "alias", "utf-16"],
)
def test_a_manifest_written_to_look_like_none_is_still_listed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, content: bytes
) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "m.yaml").write_bytes(content)

    data, fake = scan(monkeypatch, tmp_path, reply(SUMMARY, status=0))

    assert len(fake.calls) == 1 and data["not_evaluated"] == ["m.yaml"]


TWICE = (
    'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}\n'  # lines 1-3
    'resource "aws_s3_bucket_acl" "a" {\n  acl = "private"\n}\n'  # lines 4-6
    'resource "synthetic_thing" "t" {}\n'  # line 7: no check exists for it
)


def _terraform(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str, *lines: int
) -> dict[str, Any]:
    _write(tmp_path, "r.tf", text)
    results = tuple(entry("CKV_AWS_1", "r.tf", line) for line in lines)
    data, _ = scan(monkeypatch, tmp_path, reply(report(passed=results), status=0))
    return data


def test_a_terraform_resource_checkov_did_not_evaluate_is_listed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert _terraform(monkeypatch, tmp_path, TWICE, 4)["not_evaluated"] == ["r.tf"]
    assert _terraform(monkeypatch, tmp_path, TWICE, 1, 4)["not_evaluated"] == []
    # A type our checks cover needs a result even when none of that type got one.
    bare = "resource aws_db_instance db {}\n"
    assert _terraform(monkeypatch, tmp_path, bare)["not_evaluated"] == ["r.tf"]
    # Another type that was evaluated once must be evaluated every time.
    twice = 'resource "synthetic_thing" "t" {}\n' * 2
    assert _terraform(monkeypatch, tmp_path, twice, 2)["not_evaluated"] == ["r.tf"]
    shared = 'resource "aws_db_instance" "a" {} resource "aws_db_instance" "a" {}\n'
    assert _terraform(monkeypatch, tmp_path, shared, 1)["not_evaluated"] == ["r.tf"]


@pytest.mark.parametrize("text", ['x = "open\n', "/* open\n", "x = <<EOF\nopen\n", "}\n", "a {\n"])
def test_terraform_that_cannot_be_followed_is_listed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str
) -> None:
    assert _terraform(monkeypatch, tmp_path, text, 1)["not_evaluated"] == ["r.tf"]


REMOTE = '"terraform-aws-modules/s3-bucket/aws"'
LOCAL = '"./modules/a"'


@pytest.mark.parametrize(
    ("text", "checked"),
    [
        (f'module "m" {{\n  # source = {LOCAL}\n  source = {REMOTE}\n}}\n', False),
        (f'module "m" {{\n  // source = {LOCAL}\n  source = {REMOTE}\n}}\n', False),
        (f'module "m" {{\n  /* source = {LOCAL} */\n  source = {REMOTE}\n}}\n', False),
        (f"module m {{\n  source = {REMOTE}\n}}\n", False),
        (f'module /* x */ "m" {{\n  source = {REMOTE}\n}}\n', False),
        (f'/* x */ module "m" /* y */ {{ source = {REMOTE} }}\n', False),
        (f'module "m" {{\n  source = {LOCAL}\n  source = {REMOTE}\n}}\n', False),
        (f'module "m" {{\n  source = {LOCAL} == "" ? {REMOTE} : {LOCAL}\n}}\n', False),
        (f'module "m" {{\n  v = "${{"}}"}}"\n  source = {REMOTE}\n}}\n', False),
        (f'module "m" {{\n  v = <<-E\n   }}\n   E\n  source = {REMOTE}\n}}\n', False),
        (f'module "m" {{\n  count = 1\n}}\nlocals {{\n  source = {LOCAL}\n}}\n', False),
        (f'module "m" {{\n  source = {LOCAL} # {REMOTE}\n}}\n', True),
        (f"module m {{ source = {LOCAL} }}\n", True),
        (f'# module "m" {{ source = {REMOTE} }}\n', True),
        (f'x = "module m {{ source = {REMOTE.strip(chr(34))} }}"\n', True),
        (f"x = <<E\nmodule m {{\n  source = {REMOTE}\n}}\nE\n", True),
        ('output "o" {\n  value = module.m.id\n}\ntags = { module = "x" }\n', True),
    ],
)
def test_modules_are_read_past_comments_strings_and_bare_labels(
    monkeypatch: pytest.MonkeyPatch, root: Path, text: str, checked: bool
) -> None:
    _write(root, "modules/a/main.tf", TF)
    _write(root, "uses.tf", text)

    data, _ = scan(monkeypatch, root, reply(*BOTH))

    assert data["modules_not_checked"] == ([] if checked else ["uses.tf"])


def _list(kind: str, items: str) -> str:
    """A synthetic List: one ordinary Pod and one privileged Pod without metadata."""
    return (
        f"apiVersion: v1\nkind: {kind}\n{items}\n"
        "- apiVersion: v1\n  kind: Pod\n  metadata: {name: a}\n"
        "- apiVersion: v1\n  kind: Pod\n  spec:\n    containers:\n"
        "    - {name: c, image: i, securityContext: {privileged: true}}\n"
    )


@pytest.mark.parametrize("items", ["? items\n:", "!!str items:", "&i items:"])
@pytest.mark.parametrize(
    "kind",
    [
        "!!str List",
        "&k List",
        ">-\n  List",
        '!!str "\\x4cist"',
        '!!str "Li\\\n  \\u0073t"',
        ">- # a comment ending in a backslash \\\n  List",
    ],
    ids=["tag", "anchor", "folded", "escaped", "continued", "comment"],
)
def test_a_list_however_it_is_written_is_never_confirmed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, kind: str, items: str
) -> None:
    assert _pods(monkeypatch, tmp_path, _list(kind, items), 1)["not_evaluated"] == ["m.yaml"]


def test_a_comment_ending_in_a_backslash_does_not_hide_a_manifest(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    text = "apiVersion: v1\n# x\\\nkind: Pod\n"

    assert _pods(monkeypatch, tmp_path, text)["not_evaluated"] == ["m.yaml"]


# ------------------------------------------- an encoding that cannot be confirmed

ACCENTED = "# synthetic é\n" + POD
# The real Checkov reads this as Latin-1; as UTF-16 it holds nothing and no NUL.
FALSE_BOM = b"\xff\xfe" + ("# coding: latin-1\n" + POD + "\n" * (len(POD) % 2)).encode()


@pytest.mark.parametrize(
    "content",
    [
        ACCENTED.encode("utf-16-le"),
        ACCENTED.encode("utf-16-be"),
        ACCENTED.encode("utf-32-le"),
        ACCENTED.encode("utf-32-be"),
        POD.encode("utf-16-le"),
        ACCENTED.encode("latin-1"),
        b"\xef\xbb\xbf" + ACCENTED.encode("latin-1"),
        POD.encode() + b"# \x00\n",
        b"\xff\xfe" + POD.encode("utf-16-le") + b"x",
        ACCENTED.encode("utf-16"),
        ACCENTED.encode("utf-32"),
        FALSE_BOM,
    ],
    ids="16le 16be 32le 32be 16ascii latin1 bom8 nul bom16-cut bom16 bom32 false-bom".split(),
)
@pytest.mark.parametrize("name", ["m.yaml", "m.tf"])
def test_a_file_whose_encoding_cannot_be_confirmed_is_listed_and_still_scanned(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, content: bytes, name: str
) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / name).write_bytes(content)
    results = (entry("CKV_K8S_1", name, 1), entry("CKV_K8S_1", name, 2))
    output = report("kubernetes", passed=results)

    data, fake = scan(monkeypatch, tmp_path, reply(output, status=0))

    assert len(fake.calls) == 1 and data["not_evaluated"] == [name]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])
def test_a_confirmed_encoding_is_not_a_gap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, encoding: str
) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "m.yaml").write_bytes(ACCENTED.encode(encoding))
    output = report("kubernetes", passed=(entry("CKV_K8S_1", "m.yaml", 2),))

    data, _ = scan(monkeypatch, tmp_path, reply(output, status=0))

    assert data["not_evaluated"] == []


# --------------------------------------------- what is kept of a file is capped


@pytest.mark.parametrize(
    ("name", "unit", "key"),
    [
        ("{}.yaml", "---\n" + POD, "documents"),
        ("{}.tf", 'resource "aws_s3_bucket" "b" {}\n', "resources"),
    ],
)
def test_what_is_kept_is_capped_per_file_and_per_run_and_the_rest_is_a_gap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str, unit: str, key: str
) -> None:
    monkeypatch.setattr(checkov_scan, "MAX_FILE_ENTRIES", 3)
    monkeypatch.setattr(checkov_scan, "MAX_RUN_ENTRIES", 5)
    (tmp_path / name.format("big")).write_text(unit * 4, encoding="utf-8")

    files = checkov_scan._classify(tmp_path)

    assert files[key] == {} and files["unclear"] == [name.format("big")]
    # Still handed to Checkov.
    assert files["manifests"] + files["terraform"] == [name.format("big")]

    (tmp_path / name.format("big")).unlink()
    for n in range(3):
        (tmp_path / name.format(n)).write_text(unit * 3, encoding="utf-8")

    files = checkov_scan._classify(tmp_path)

    assert sum(map(len, files[key].values())) == 3 and len(files["unclear"]) == 2
    assert set(files["unclear"]).isdisjoint(files[key])


def test_a_long_resource_type_is_not_kept_whole(tmp_path: Path) -> None:
    (tmp_path / "m.tf").write_text(f'resource "{"a" * 10_000}" "b" {{}}\n', encoding="utf-8")

    ((kind, _),) = checkov_scan._classify(tmp_path)["resources"]["m.tf"]

    assert kind is not None and len(kind) <= 100


# ------------------------------------------------- a skip is not a finding


def test_a_skipped_check_is_listed_as_not_checked_and_never_as_a_hit(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    output = report(skipped=(entry("CKV_AWS_20", "main.tf"), entry("CKV_AWS_18", "main.tf")))

    data, _ = scan(monkeypatch, root, reply(output, status=0))

    assert data["hits"] == []
    assert data["skipped_by_file"] == [{"rule": "CKV_AWS_20", "path": "main.tf", "line": 1}]
    assert data["totals"]["skipped_by_file"] == 1 and data["other_checks"] == 1
