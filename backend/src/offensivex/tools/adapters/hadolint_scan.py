"""Hadolint over the Dockerfiles of a filtered source copy (ADR-033).

`run()` returns our own summary (rule id, relative path, line), never Hadolint's
output: its messages can echo file contents. The exit status says little (1 for
findings and 1 for a crash), so only well-formed JSON counts as a result. That is
decided in `run()`, so that a broken run is recorded as a failed execution.

Repository files cannot change behaviour: Hadolint reads configuration from its
working directory, which stays the image's `/`, and `--disable-ignore-pragma`
turns off `# hadolint ignore=` comments.
"""

from __future__ import annotations

import json
import os
import re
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

CAPABILITY = "hadolint_scan"
HADOLINT_IMAGE = (
    "hadolint/hadolint@sha256:fdf19d026b54834f88c62774fdf2a61ff3b586a42632e5070674d41a796bfdf3"
)
OUTPUT_CAP_BYTES = 5_000_000
MAX_DOCKERFILES = 1_000
MAX_HITS = 2_000
_MAX_PATH = 280  # fits the finding, asset and evidence columns
_BATCH_FILES = 200
_BATCH_CHARS = 20_000  # a Windows command line holds about 32,000

# Our own words and severities. Every other rule is only counted.
RULES: dict[str, tuple[str, str, str]] = {
    "DL3002": (
        "Container image runs as root",
        "medium",
        "The last USER instruction selects root, so the container's process runs as root.",
    ),
    "DL3004": (
        "Dockerfile uses sudo",
        "low",
        "A RUN instruction uses sudo, which behaves unpredictably during an image build.",
    ),
    "DL3006": (
        "Base image has no tag",
        "low",
        "A FROM instruction names no tag, so a later build can use a different base image.",
    ),
    "DL3007": (
        "Base image uses the latest tag",
        "low",
        "A FROM instruction uses 'latest', so a later build can use a different base image.",
    ),
    "DL3020": (
        "ADD used instead of COPY",
        "low",
        "ADD can fetch URLs and unpack archives; COPY only copies files.",
    ),
}
_PARSE_FAILURE = "DL1000"
_RULE_CODE = re.compile(r"(DL|SC)\d{4}")
_DOCKERFILE_NAME = re.compile(r"(docker|container)file([._-].*)?", re.DOTALL)
_DOCUMENTS = (".md", ".txt", ".rst", ".json", ".yaml", ".yml", ".dockerignore")


def _is_dockerfile(name: str) -> bool:
    """`Dockerfile`, `Containerfile`, either with a `.`, `-` or `_` suffix, and
    `*.dockerfile` or `*.containerfile`."""
    name = name.casefold()
    return bool(_DOCKERFILE_NAME.fullmatch(name)) or name.endswith(
        (".dockerfile", ".containerfile")
    )


def _dockerfiles(root: Path) -> tuple[list[str], list[str]]:
    """`(to lint, named like one but a document by its extension)`."""
    found: list[str] = []
    documents: list[str] = []
    for folder, _, names in os.walk(root):
        for name in names:
            if _is_dockerfile(name):
                path = (Path(folder) / name).relative_to(root).as_posix()
                (documents if name.casefold().endswith(_DOCUMENTS) else found).append(path)
    return sorted(found), sorted(documents)


def _batches(arguments: list[str]) -> Iterator[list[str]]:
    batch: list[str] = []
    size = 0
    for argument in arguments:
        if batch and (len(batch) >= _BATCH_FILES or size + len(argument) > _BATCH_CHARS):
            yield batch
            batch, size = [], 0
        batch.append(argument)
        size += len(argument) + 3
    if batch:
        yield batch


def _entries(raw: bytes) -> list[tuple[str, str, int]]:
    """`(rule, file, line)` from Hadolint's JSON; anything else is not a result."""
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise ToolOutputError("Hadolint did not return JSON.") from None
    if not isinstance(data, list):
        raise ToolOutputError("Hadolint did not return a list.")
    entries = []
    for item in data:
        fields = item if isinstance(item, dict) else {}
        code, file, line = fields.get("code"), fields.get("file"), fields.get("line")
        if not isinstance(code, str) or not isinstance(file, str) or type(line) is not int:
            raise ToolOutputError("Hadolint returned an entry of an unknown shape.")
        entries.append((code, file, line))
    return entries


def _lint(folder: Path, paths: list[str]) -> list[tuple[str, str, int]]:
    if not paths:
        return []
    sandbox = ContainerSandbox(
        HADOLINT_IMAGE,
        timeout_seconds=120,
        output_cap_bytes=OUTPUT_CAP_BYTES,
        user=TOOL_USER,
        mounts=[ReadOnlyMount(folder, SOURCE_MOUNT)],
    )
    entries: list[tuple[str, str, int]] = []
    for batch in _batches([f"{SOURCE_MOUNT}/{path}" for path in paths]):
        result = sandbox.run(
            ["/bin/hadolint", "--no-color", "--disable-ignore-pragma"]
            + ["--format", "json", "--", *batch]
        )
        new = _entries(usable_output("Hadolint", result, OUTPUT_CAP_BYTES, (0, 1)))
        if result.exit_status == 1 and not new:
            raise ToolOutputError("Hadolint failed without reporting anything.")
        entries += new
    return entries


class HadolintAdapter:
    meta = AdapterMeta(
        name="hadolint",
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
            found, documents = _dockerfiles(snapshot.path)
            usable = [p for p in found if len(p) <= _MAX_PATH and p.isprintable()]
            checked = usable[:MAX_DOCKERFILES]
            entries = _lint(snapshot.path, checked)

        # Only a path that is one of the files we handed over is ever stored.
        known = {f"{SOURCE_MOUNT}/{path}": path for path in checked}
        hits: set[tuple[str, int, str]] = set()
        other: Counter[str] = Counter()
        unparsed: set[str] = set()
        unknown = 0
        for code, file, line in entries:
            path = known.get(file)
            if path is None:
                unknown += 1
            elif code == _PARSE_FAILURE:
                unparsed.add(path)
            elif code in RULES:
                hits.add((path, line, code))
            else:
                other[code if _RULE_CODE.fullmatch(code) else "unrecognised"] += 1
        ordered = sorted(hits)
        return json.dumps(
            {
                "dockerfiles": len(checked),
                "hits": [{"rule": r, "path": p, "line": n} for p, n, r in ordered[:MAX_HITS]],
                "hits_not_recorded": max(0, len(ordered) - MAX_HITS),
                "other_rules": dict(sorted(other.items())),
                "unparsed": sorted(unparsed),
                "documents": [p for p in documents if len(p) <= _MAX_PATH and p.isprintable()],
                "unknown_paths": unknown,
                "unreportable_paths": len(found) - len(usable),
                "over_file_cap": len(usable) - len(checked),
                "skipped": snapshot.skipped,
            }
        ).encode()

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return ParsedResult(CAPABILITY, json.loads(raw_artifact))
