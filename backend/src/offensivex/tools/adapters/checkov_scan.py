"""Checkov over the Terraform and Kubernetes files of a filtered source copy
(ADR-033). The image is built on this machine and never pulled:
`backend/sandbox/checkov`.

`run()` returns our own summary (check id, relative path, line), never Checkov's
output, which holds file contents, resolved values and the tree's own comments.

Repository files must not change behaviour. Checkov loads `.checkov.yaml` from
the scanned folder, and its `external-checks-dir` runs Python from the tree,
when the folder is given as `-d X` or `--directory X`, or is the working
directory. Only the single token `--directory=X`, with the working directory and
HOME on the empty `/tmp`, avoids that (a quirk of 3.4.11, proved by the
real-image test: keep it when the version changes).

A skip comment (`checkov:skip=`) or annotation (`checkov.io/skip`) in the tree
cannot be turned off, and a skipped check is not evaluated at all: it is never a
hit, only listed as not checked. Checkov also leaves much out without saying so
(hidden folders, broken manifests, other file forms, single resources and
documents), so every resource block and manifest document of the copy must have a
result of its own.

The files are hostile and read in this process: everything here is one pass over
them, with no pattern that can backtrack more than linearly.
"""

from __future__ import annotations

import json
import os
import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from offensivex.sandbox.container import SOURCE_MOUNT, ContainerSandbox, ReadOnlyMount
from offensivex.tools.adapters.code_input import (
    TOOL_USER,
    ToolOutputError,
    source_target,
    usable_output,
)
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)
from offensivex.tools.scope_guard import SOURCE_PREFIX
from offensivex.tools.source_snapshot import source_snapshot

CAPABILITY = "checkov_scan"
CHECKOV_IMAGE = "offensivex-checkov:3.4.11"
OUTPUT_CAP_BYTES = 30_000_000
MAX_HITS = 2_000
MAX_LISTED_PATHS = 100
# Documents and resource blocks held in memory. A file over either is a gap.
MAX_FILE_ENTRIES = 2_000
MAX_RUN_ENTRIES = 20_000
_MAX_PATH = 280  # fits the finding, asset and evidence columns
_BUILD_HINT = (
    "Checkov did not start (docker exit 125). If the image is not on this machine, build it "
    "(after offensivex-api:latest): docker build --pull=false -t offensivex-checkov:3.4.11 "
    "backend/sandbox/checkov"
)

# Our own words and severities. Every other check is only counted.
RULES: dict[str, tuple[str, str, str]] = {
    "CKV_AWS_17": (
        "RDS database is publicly accessible",
        "high",
        "A database instance is declared reachable from outside its network.",
    ),
    "CKV_AWS_20": (
        "S3 bucket ACL allows public read",
        "high",
        "A bucket ACL lets anyone read the bucket.",
    ),
    "CKV_AWS_24": (
        "Security group allows SSH from anywhere",
        "high",
        "An ingress rule opens port 22 to every address.",
    ),
    "CKV_AWS_25": (
        "Security group allows RDP from anywhere",
        "high",
        "An ingress rule opens port 3389 to every address.",
    ),
    "CKV_AWS_57": (
        "S3 bucket ACL allows public write",
        "high",
        "A bucket ACL lets anyone write to the bucket.",
    ),
    "CKV_AWS_62": (
        "IAM policy grants full administrative rights",
        "high",
        "A policy allows every action on every resource.",
    ),
    "CKV_K8S_16": (
        "Kubernetes container is privileged",
        "high",
        "A privileged container has nearly the same access as the host.",
    ),
    "CKV_K8S_17": (
        "Kubernetes workload shares the host process namespace",
        "medium",
        "The workload can see the processes of the host.",
    ),
    "CKV_K8S_18": (
        "Kubernetes workload shares the host IPC namespace",
        "medium",
        "The workload can reach the host's inter-process communication.",
    ),
    "CKV_K8S_19": (
        "Kubernetes workload shares the host network",
        "medium",
        "The workload uses the host's network interfaces.",
    ),
    "CKV_K8S_20": (
        "Kubernetes container may escalate privileges",
        "medium",
        "allowPrivilegeEscalation is not set to false.",
    ),
    "CKV_K8S_27": (
        "Kubernetes workload mounts the Docker socket",
        "high",
        "Access to the Docker socket gives control of the host.",
    ),
}
_FRAMEWORKS = ("terraform", "kubernetes")
# Directories Checkov leaves out, besides every hidden file and folder.
_IGNORED_DIRECTORIES = frozenset({"node_modules", ".terraform", ".serverless"})
_TERRAFORM = (".tf", ".hcl", ".tf.json", ".tofu")
_TERRAFORM_READ = (".tf", ".hcl")  # what Checkov 3.4.11 was seen to read
_LOCK_FILE = ".terraform.lock.hcl"  # provider checksums, nothing to check
_MANIFEST = (".yaml", ".yml", ".json")
# The resource types our Terraform checks look at.
_CHECKED_TYPES = frozenset(
    {
        "aws_db_instance",
        "aws_rds_cluster_instance",
        "aws_s3_bucket",
        "aws_s3_bucket_acl",
        "aws_security_group",
        "aws_security_group_rule",
        "aws_vpc_security_group_ingress_rule",
        "aws_iam_policy",
        "aws_iam_group_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_ssoadmin_permission_set_inline_policy",
    }
)

# YAML. The line breaks and document markers are the parser's, not Python's.
_LINE_BREAK = re.compile("\r\n|[\r\n\x85\u2028\u2029]")
_MARKER = re.compile(r"(?:---|\.\.\.)(?=[ \t]|$)")
_ASCII_ESCAPE = re.compile(r"\\(?:x|u00|U000000)([0-7][0-9A-Fa-f])")
_CONTINUATION = re.compile(r"\\\n[ \t]*")
_KIND = re.compile(r"\bkind\b")
_LIST = re.compile(r"\bList\b")
_LIST_KIND = re.compile(r"""\bkind["']?\s*:\s*["']?[A-Za-z]*List\b""")
_ITEMS = re.compile(r"""["']?items["']?\s*:""")

# HCL: what matters outside a string, and inside one.
_HCL_CODE = re.compile(
    r"(?P<comment>\#|//)|(?P<block>/\*)|<<-?(?P<heredoc>[^\W\d][\w-]*)"
    r"|(?P<word>[^\W\d][\w-]*)|(?P<other>\S)"
)
_HCL_STRING = re.compile(r'\\.|\$\$\{|%%\{|\$\{|%\{|"|\n')


def _decoded(data: bytes) -> str:
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", "replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")


def _read_for_certain(data: bytes) -> bool:
    """False when Checkov may read other text than we do: it guesses the encoding
    of whatever is not UTF-8, and a UTF-16 byte order mark does not settle the
    guess (a `coding:` line after one was seen to win)."""
    try:
        return "\0" not in data.decode("utf-8")
    except UnicodeDecodeError:
        return False


def _spelled_out(text: str) -> str:
    """The text, followed (when it differs) by the text with the ways to write a
    letter differently undone. Both are searched: a backslash that ends a comment
    joins nothing."""
    undone = _ASCII_ESCAPE.sub(lambda m: chr(int(m[1], 16)), _CONTINUATION.sub("", text))
    return text if undone == text else f"{text}\n{undone}"


def _mentions_a_manifest(text: str) -> bool:
    return "apiVersion" in text and _KIND.search(text) is not None


def _holds_one_object(body: list[str], text: str) -> bool:
    """False for what may be several objects (a list, a sequence, or a root that
    cannot be told): one result cannot confirm all of them."""
    content = stripped = ""
    for line in body:
        content = line.lstrip("\ufeff")
        marker = _MARKER.match(content)
        content = content[marker.end() :] if marker else content
        stripped = content.lstrip()
        if stripped and not stripped.startswith(("#", "%")):
            break
    if stripped.startswith(("[", "-", "&", "!")) or _LIST_KIND.search(text):
        return False
    if stripped.startswith("{"):
        return _ITEMS.search(text) is None
    indent = len(content) - len(stripped)
    return not any(
        _ITEMS.match(row, indent) and not row[:indent].strip() for row in text.split("\n")
    )


def _manifest_documents(data: bytes) -> list[tuple[int, int, bool]]:
    """`(low, high, one object)` for every document that mentions both
    `apiVersion` and `kind`, however it writes them. Its result starts on a line
    from `low` to `high`: Checkov reports a flow or JSON document up to one line
    late, which can be the next marker. Stops one over `MAX_FILE_ENTRIES`."""
    lines = _LINE_BREAK.split(_decoded(data))
    whole = _spelled_out("\n".join(lines))
    if not _mentions_a_manifest(whole):
        return []
    # Checkov puts the items of a `List` in its place. There are too many ways to
    # write one to tell which document is it, so none of the file is confirmed.
    listed = _LIST.search(whole) is not None
    markers = [n for n, line in enumerate(lines, 1) if _MARKER.match(line.lstrip("\ufeff"))]
    edges = [0, *markers, len(lines) + 1]
    documents = []
    for marker, high in zip(edges, edges[1:], strict=False):
        body = lines[max(marker - 1, 0) : high - 1]
        text = _spelled_out("\n".join(body))
        if not _mentions_a_manifest(text):
            continue
        # `--- {...}`: a document on its marker line starts there.
        rest = lines[marker - 1].lstrip("\ufeff")[3:].lstrip() if marker else ""
        low = marker if rest and not rest.startswith("#") else marker + 1
        documents.append((low, high, not listed and _holds_one_object(body, text)))
        if len(documents) > MAX_FILE_ENTRIES:
            break
    return documents


def _hcl_tokens(text: str) -> Iterator[tuple[str, str | None, int]]:
    """`(kind, value, line)` outside comments and string templates. The kind is
    `word`, `string` (value None unless it is literal) or the character itself.
    ValueError when the text cannot be followed."""
    stack: list[str] = []  # '"' a string, "{" a brace, "${" a template in a string
    strings = position = counted = start = start_line = 0
    line = 1
    literal = True
    while True:
        in_string = bool(stack) and stack[-1] == '"'
        match = (_HCL_STRING if in_string else _HCL_CODE).search(text, position)
        if match is None:
            break
        line += text.count("\n", counted, match.start())
        counted = match.start()
        position = match.end()
        piece = match.group()
        if in_string:
            if piece == "\n":
                raise ValueError("a string does not end")
            if piece == '"':
                stack.pop()
                strings -= 1
                if not strings:
                    value = text[start : match.start()] if literal else None
                    yield "string", value, start_line
                continue
            literal = False
            if piece in ("${", "%{"):
                stack.append("${")
            continue
        kind = match.lastgroup
        if kind == "comment":
            end = text.find("\n", position)
            position = len(text) if end < 0 else end
        elif kind == "block":
            end = text.find("*/", position)
            if end < 0:
                raise ValueError("a comment does not end")
            position = end + 2
        elif kind == "heredoc":
            newline = text.find("\n", position)
            while True:
                if newline < 0:
                    raise ValueError("a heredoc does not end")
                following = text.find("\n", newline + 1)
                row = text[newline + 1 : len(text) if following < 0 else following]
                if row.strip() == match["heredoc"]:
                    position = newline + 1 + len(row)
                    break
                newline = following
            if not strings:
                yield "heredoc", None, line
        elif piece == '"':
            if not strings:
                start, start_line, literal = position, line, True
            stack.append('"')
            strings += 1
        elif piece == "}":
            if not stack:
                raise ValueError("a brace closes nothing")
            if stack.pop() == "{" and not strings:
                yield piece, piece, line
        else:
            if piece == "{":
                stack.append(piece)
            if not strings:
                yield "word" if kind == "word" else piece, piece, line
    if stack:
        raise ValueError("a block or string does not end")


def _read_terraform(
    data: bytes,
) -> tuple[set[str | None], list[tuple[str | None, int]], bool]:
    """`(module sources, (type, line) of resource blocks, followed to the end)`.
    A source of None is a module whose source is absent or not a plain string."""
    sources: set[str | None] = set()
    resources: list[tuple[str | None, int]] = []
    modules: list[list[int]] = []  # [depth, has a source] of every open module
    header: list[str | None] = []  # keyword and labels of a block being opened
    header_line = depth = value_line = 0
    state = ""
    try:
        for kind, value, line in _hcl_tokens(_decoded(data)):
            if state == "value" and kind != "}" and line == value_line:
                sources.add(None)  # the string is only part of an expression
            if state == "equals":
                sources.add(value if kind == "string" else None)
                state, value_line = "value", line
            elif state == "source" and kind == "=":
                state = "equals"
                if depth == modules[-1][0]:
                    modules[-1][1] = 1
            else:
                named = kind in ("word", "string") and value == "source"
                state = "source" if named and modules else ""
            # A keyword on a new line starts over, so `x = module` before a block
            # does not swallow it. On the same line it is a label.
            keyword = kind == "word" and value in ("module", "resource")
            if keyword and (not header or line != header_line):
                header, header_line = [value], line
                continue
            if header and kind in ("word", "string"):
                header.append(value)
                continue
            if kind == "{":
                depth += 1
                if header and header[0] == "module":
                    modules.append([depth, 0])
                elif header and depth == 1 and len(header) > 1:
                    if len(resources) <= MAX_FILE_ENTRIES:  # one over says too many
                        # No type we check is longer than this.
                        resources.append((header[1] and header[1][:100], header_line))
            elif kind == "}":
                if modules and modules[-1][0] == depth and not modules.pop()[1]:
                    sources.add(None)
                depth -= 1
            header = []
    except ValueError:
        return sources, resources, False
    return sources, resources, True


def _has_outside_module(root: Path, file: Path, sources: set[str | None]) -> bool:
    """Whether a module of this file is not a folder of the copy: remote, outside
    the tree, missing or not readable here. Checkov downloads nothing and says
    nothing about it. The source string may hold a credential and is not kept."""
    top = os.path.normpath(root)
    for source in sources:
        if source is None or not source.startswith(("./", "../")):
            return True
        folder = os.path.normpath(os.path.join(file.parent, source))
        if not (folder == top or folder.startswith(top + os.sep)) or not os.path.isdir(folder):
            return True
    return False


def _classify(root: Path) -> dict[str, Any]:
    """What the copy holds that Checkov would be expected to read, and what in it
    must have a result. Of the contents only line numbers and resource types are
    kept."""
    documents: dict[str, list[tuple[int, int, bool]]] = {}
    resources: dict[str, list[tuple[str | None, int]]] = {}
    unclear: list[str] = []
    every: list[str] = []
    terraform: list[str] = []
    manifests: list[str] = []
    skipped_folders: list[str] = []
    unread: list[str] = []
    modules: list[str] = []
    kept = 0  # entries held, over all files
    for folder, _, names in os.walk(root):
        for name in names:
            file = Path(folder) / name
            path = file.relative_to(root).as_posix()
            every.append(path)
            folded = name.casefold()
            if folded.endswith(_TERRAFORM) and folded != _LOCK_FILE:
                found, readable = terraform, name.endswith(_TERRAFORM_READ)
            elif folded.endswith(_MANIFEST):
                data = file.read_bytes()
                objects = _manifest_documents(data)
                # What we cannot read for certain may be a manifest: it is handed
                # to Checkov with them and listed.
                if not objects and _read_for_certain(data):
                    continue
                found, readable = manifests, name.endswith(_MANIFEST)
            else:
                continue
            parts = path.split("/")
            if any(p.startswith(".") for p in parts) or _IGNORED_DIRECTORIES & set(parts[:-1]):
                skipped_folders.append(path)
            elif not readable:
                unread.append(path)
            else:
                found.append(path)
                room = min(MAX_FILE_ENTRIES, MAX_RUN_ENTRIES - kept)
                if found is manifests:
                    complete = len(objects) <= room
                    if complete:
                        documents[path] = objects
                        kept += len(objects)
                else:
                    data = file.read_bytes()
                    sources, blocks, followed = _read_terraform(data)
                    complete = followed and len(blocks) <= room
                    if len(blocks) <= room:
                        resources[path] = blocks
                        kept += len(blocks)
                    if _has_outside_module(root, file, sources):
                        modules.append(path)
                if not (complete and _read_for_certain(data)):
                    unclear.append(path)
    return {
        "documents": documents,
        "resources": resources,
        "unclear": unclear,
        "every": every,
        "terraform": terraform,
        "manifests": manifests,
        "skipped_folders": sorted(skipped_folders),
        "unread_forms": sorted(unread),
        "modules_not_checked": sorted(modules),
    }


def _reports(raw: bytes) -> list[dict[str, Any]]:
    """The framework reports of Checkov's JSON. Anything else is not a result."""
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise ToolOutputError("Checkov did not return JSON.") from None
    # With nothing to report on, Checkov prints a summary alone.
    if isinstance(data, dict) and "check_type" not in data:
        counts = ("passed", "failed", "skipped", "parsing_errors")
        if all(type(data.get(key)) is int and data[key] == 0 for key in counts):
            return []
        raise ToolOutputError("Checkov returned a result of an unknown shape.")
    reports = data if isinstance(data, list) else [data]
    keys = ("passed_checks", "failed_checks", "skipped_checks", "parsing_errors")
    for report in reports:
        results = report.get("results") if isinstance(report, dict) else None
        if (
            not isinstance(results, dict)
            or report.get("check_type") not in _FRAMEWORKS
            or not all(isinstance(results.get(key), list) for key in keys)
        ):
            raise ToolOutputError("Checkov returned a report of an unknown shape.")
    if not reports:
        raise ToolOutputError("Checkov returned no report.")
    return reports


def _entry(item: Any) -> tuple[str, str, int]:
    """`(check id, file, first line)`; no other field is read."""
    fields = item if isinstance(item, dict) else {}
    check, file, lines = (
        fields.get("check_id"),
        fields.get("file_abs_path"),
        fields.get("file_line_range"),
    )
    if (
        not isinstance(check, str)
        or not isinstance(file, str)
        or not isinstance(lines, list)
        or not lines
        or type(lines[0]) is not int
    ):
        raise ToolOutputError("Checkov returned an entry of an unknown shape.")
    return check, file, lines[0]


def _scan(folder: Path) -> list[dict[str, Any]]:
    sandbox = ContainerSandbox(
        CHECKOV_IMAGE,
        timeout_seconds=300,
        memory_limit="1g",
        output_cap_bytes=OUTPUT_CAP_BYTES,
        user=TOOL_USER,
        env={"HOME": "/tmp", "CKV_SKIP_PACKAGE_UPDATE_CHECK": "true"},  # noqa: S108
        mounts=[ReadOnlyMount(folder, SOURCE_MOUNT)],
    )
    # The image's entrypoint is checkov and its working directory the empty /tmp.
    # `--directory=` must stay one token (module docstring). No `--quiet`: it
    # drops the skipped checks.
    result = sandbox.run(
        [f"--directory={SOURCE_MOUNT}", "--framework", *_FRAMEWORKS]
        + ["--skip-download", "--download-external-modules", "false"]
        + ["--output", "json", "--compact"]
    )
    if result.exit_status == 125:
        raise ToolOutputError(_BUILD_HINT)
    reports = _reports(usable_output("Checkov", result, OUTPUT_CAP_BYTES, (0, 1)))
    if result.exit_status == 1 and not any(r["results"]["failed_checks"] for r in reports):
        raise ToolOutputError("Checkov failed without reporting anything.")
    return reports


def _storable(path: str) -> bool:
    return len(path) <= _MAX_PATH and path.isprintable()


def _not_evaluated(files: dict[str, Any], seen: dict[str, set[int]]) -> set[str]:
    """Files holding a document or resource block with no result of its own, or
    one whose evaluation cannot be confirmed. `seen`: result start lines."""
    missing = set(files["unclear"])
    for path, documents in files["documents"].items():
        lines = sorted(seen.get(path, ()))
        used = 0  # one result line confirms one document only
        for low, high, one_object in documents:
            used = bisect_left(lines, low, used)
            if not (one_object and used < len(lines) and lines[used] <= high):
                missing.add(path)
                break
            used += 1
    # A type with no check gets no result at all. One our checks cover, or that
    # got a result anywhere, must get one for every block of it.
    expected = _CHECKED_TYPES | {
        kind
        for path, blocks in files["resources"].items()
        for kind, line in blocks
        if line in seen.get(path, ())
    }
    for path, blocks in files["resources"].items():
        shared = Counter(line for _, line in blocks)
        if any(
            (kind is None or kind in expected)
            and (line not in seen.get(path, ()) or shared[line] > 1)
            for kind, line in blocks
        ):
            missing.add(path)
    return missing


class CheckovAdapter:
    meta = AdapterMeta(
        name="checkov",
        capability=CAPABILITY,
        intrusiveness=Intrusiveness.PASSIVE,
        requires_validation_mode=False,
        status=IntegrationStatus.IMPLEMENTED,
    )

    def __init__(self, source_root: str | None) -> None:
        self._source_root = source_root

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        return ExecutionPlan(CAPABILITY, [SOURCE_PREFIX + str(request["path"])], dict(request))

    def run(self, plan: ExecutionPlan) -> bytes:
        include, excludes, approved = source_target(plan)
        with source_snapshot(
            self._source_root, include, excludes, approved_root=approved
        ) as snapshot:
            files = _classify(snapshot.path)
            readable = files["terraform"] + files["manifests"]
            reports = _scan(snapshot.path) if readable else []

        # Only a path that is one of the files we handed over is ever stored.
        known = {f"{SOURCE_MOUNT}/{p}": p for p in files["every"] if _storable(p)}
        hits: set[tuple[str, int, str]] = set()
        skips: set[tuple[str, int, str]] = set()
        seen: dict[str, set[int]] = {}
        unparsed: set[str] = set()
        evaluated_terraform = False
        other = unknown = 0
        for report in reports:
            results = report["results"]
            terraform = report["check_type"] == "terraform"
            for bucket in ("passed_checks", "failed_checks", "skipped_checks"):
                for item in results[bucket]:
                    check, file, line = _entry(item)
                    path = known.get(file)
                    if path is None:
                        unknown += 1
                        continue
                    seen.setdefault(path, set()).add(line)
                    evaluated_terraform |= terraform
                    if bucket == "passed_checks":
                        continue
                    if check not in RULES:
                        other += 1
                    elif bucket == "failed_checks":
                        hits.add((path, line, check))
                    else:  # not evaluated: whether the weakness is there is unknown
                        skips.add((path, line, check))
            for file in results["parsing_errors"]:
                path = known.get(file) if isinstance(file, str) else None
                if path is None:
                    unknown += 1
                    continue
                unparsed.add(path)
                evaluated_terraform |= terraform

        ordered = sorted(hits)
        listed = {
            "unparsed": sorted(unparsed),
            "not_evaluated": sorted(_not_evaluated(files, seen) - unparsed),
            "skipped_folders": files["skipped_folders"],
            "unread_forms": files["unread_forms"],
            "modules_not_checked": files["modules_not_checked"],
        }
        return json.dumps(
            {
                "terraform_files": len(files["terraform"]),
                "manifest_files": len(files["manifests"]),
                "terraform_silent": bool(files["terraform"]) and not evaluated_terraform,
                "hits": [
                    {"rule": rule, "path": path, "line": line}
                    for path, line, rule in ordered[:MAX_HITS]
                ],
                "hits_not_recorded": max(0, len(ordered) - MAX_HITS),
                "skipped_by_file": [
                    {"rule": rule, "path": path, "line": line}
                    for path, line, rule in sorted(skips)[:MAX_HITS]
                ],
                "other_checks": other,
                "unknown_paths": unknown,
                **{
                    key: [p for p in paths if _storable(p)][:MAX_LISTED_PATHS]
                    for key, paths in listed.items()
                },
                # Real totals: the lists above are capped and omit unusable paths.
                "totals": {
                    **{key: len(paths) for key, paths in listed.items()},
                    "skipped_by_file": len(skips),
                },
                "unreportable_paths": sum(not _storable(p) for p in readable),
                "skipped": snapshot.skipped,
            }
        ).encode()

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return ParsedResult(CAPABILITY, json.loads(raw_artifact))
