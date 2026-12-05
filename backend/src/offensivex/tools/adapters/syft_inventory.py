"""Syft package inventory of a filtered source copy or an exported local image
(ADR-033). An inventory, not a finding.

Only name, version and type are kept, each checked against a length cap, an
allow-list and a few known token shapes; the rest of Syft's output is dropped in
`run()`. A secret written as a plain name cannot be recognised. A `.syft.yaml` in the
scanned tree has no effect: Syft reads configuration from its working directory,
which stays the image's `/tmp`.
"""

from __future__ import annotations

import json
import re
from typing import Any

from offensivex.sandbox.container import (
    IMAGE_MOUNT,
    SOURCE_MOUNT,
    ContainerSandbox,
    ReadOnlyMount,
)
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
from offensivex.tools.scope_guard import IMAGE_PREFIX, SOURCE_PREFIX
from offensivex.tools.source_snapshot import image_export, source_snapshot

CAPABILITY = "syft_inventory"
SYFT_IMAGE = "anchore/syft@sha256:9c2563b5fb56e9f5e9cb5b6cf10b9ab0dc6a6d1c1b1e24165bcdf9c8c85a9584"
OUTPUT_CAP_BYTES = 20_000_000
MAX_PACKAGES = 5_000
_FIELDS = {"name": 200, "version": 100, "type": 50}
# What a name, version and type may look like. Manifests are untrusted and can
# put a URL with credentials in any of them, so a value that does not match, holds
# a known token or is over its cap is replaced as a whole: no part of it is kept.
WITHHELD = "(withheld)"
_NAME_PART = r"[A-Za-z0-9_~][A-Za-z0-9._~+-]*"
_ALLOWED = {
    # `@scope/name` (npm), `/` in Go and Composer names, `+` in `libstdc++6`.
    "name": re.compile(rf"@?{_NAME_PART}(?:/{_NAME_PART})*"),
    # An epoch (`2:` in deb and rpm, `1!` in Python) is the only `:` or `!`. What
    # follows a `:` must look like a version (a digit within the first five
    # characters, or `N.N`), so that most `1234:password` values are withheld.
    "version": re.compile(
        r"(?:\d+:(?=[A-Za-z]{0,4}\d|[^:]*\d\.\d)|\d+!)?[A-Za-z0-9][A-Za-z0-9._~+^-]*|\(devel\)"
    ),
    "type": re.compile(r"[A-Za-z][A-Za-z0-9-]*"),
}
# Credentials with a recognisable shape: GitHub, GitLab, Slack, AWS key ids, JWTs.
_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])(?:gh[pousr]_|github_pat_|glpat-|xox[a-z]-)"
    r"|(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"
    r"|(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+"
)


def _packages(raw: bytes) -> dict[str, Any]:
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise ToolOutputError("Syft did not return JSON.") from None
    artifacts = data.get("artifacts") if isinstance(data, dict) else None
    if not isinstance(artifacts, list):
        raise ToolOutputError("Syft returned no package list.")
    packages: list[dict[str, str]] = []
    unusable = withheld = 0
    truncated = len(artifacts) > MAX_PACKAGES
    for item in artifacts[:MAX_PACKAGES]:
        entry: dict[str, str] = {}
        replaced = 0
        for field, limit in _FIELDS.items():
            value = item.get(field) if isinstance(item, dict) else None
            text = value if isinstance(value, str) else ""
            too_long = len(text) > limit
            truncated |= too_long  # still reported as a cut inventory: a gap
            if text and (too_long or _TOKEN.search(text) or not _ALLOWED[field].fullmatch(text)):
                text = WITHHELD
                replaced += 1
            entry[field] = text
        if entry["name"]:
            packages.append(entry)
            withheld += replaced
        else:
            unusable += 1
    return {
        "packages": packages,
        "total": len(artifacts),
        "unusable": unusable,
        "withheld": withheld,
        "truncated": truncated,
    }


def _scan(source: str, mount: ReadOnlyMount) -> dict[str, Any]:
    sandbox = ContainerSandbox(
        SYFT_IMAGE,
        timeout_seconds=600,
        # Image layers are unpacked into /tmp, which counts against memory.
        memory_limit="2g",
        output_cap_bytes=OUTPUT_CAP_BYTES,
        user=TOOL_USER,
        env={"SYFT_CHECK_FOR_APP_UPDATE": "false", "SYFT_CACHE_DIR": "/tmp/cache"},  # noqa: S108
        mounts=[mount],
    )
    # The image's entrypoint is `/syft`. The file catalogers only add per-file
    # digests, which we drop and which make the output many times larger.
    result = sandbox.run(
        ["scan", source, "--output", "syft-json", "--quiet", "--select-catalogers=-file"]
    )
    return _packages(usable_output("Syft", result, OUTPUT_CAP_BYTES, (0,)))


class SyftAdapter:
    meta = AdapterMeta(
        name="syft",
        capability=CAPABILITY,
        intrusiveness=Intrusiveness.PASSIVE,
        requires_validation_mode=False,
        status=IntegrationStatus.IMPLEMENTED,
    )

    def __init__(self, source_root: str | None) -> None:
        self._source_root = source_root

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        return ExecutionPlan(CAPABILITY, [str(request["destination"])], dict(request))

    def run(self, plan: ExecutionPlan) -> bytes:
        destination = plan.destinations[0]
        if destination.startswith(SOURCE_PREFIX):
            include, excludes, approved = source_target(plan)
            with source_snapshot(
                self._source_root, include, excludes, approved_root=approved
            ) as snapshot:
                found = _scan(f"dir:{SOURCE_MOUNT}", ReadOnlyMount(snapshot.path, SOURCE_MOUNT))
                found["skipped"] = snapshot.skipped
        elif destination.startswith(IMAGE_PREFIX):
            with image_export(destination.removeprefix(IMAGE_PREFIX)) as archive:
                found = _scan(f"docker-archive:{IMAGE_MOUNT}", ReadOnlyMount(archive, IMAGE_MOUNT))
                found["skipped"] = {}
        else:
            raise ToolOutputError("Syft scans only a source tree or a local image.")
        return json.dumps(found).encode()

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return ParsedResult(CAPABILITY, json.loads(raw_artifact))
