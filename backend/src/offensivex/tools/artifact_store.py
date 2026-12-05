"""Content-addressed files behind `Evidence.artifact_ref`
(docs/data/evidence-model.md).

Only what an adapter's `retained()` returns is ever stored: the Tool Registry
keeps nothing for an adapter that has none (default-deny). The content is
target data, so it is untrusted: nothing in the platform renders or serves it.
Storing is best effort. A tool call never fails because its copy could not be
written; the evidence then simply has no `artifact_ref`.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from pathlib import Path

from offensivex.core.logging import get_logger

MAX_ARTIFACT_BYTES = 2_000_000
_REF = re.compile(r"sha256:([0-9a-f]{64})")

log = get_logger(__name__)


class ArtifactStore:
    def __init__(self, root: str | Path) -> None:
        self._root = Path(root)

    def _path(self, digest: str) -> Path:
        return self._root / digest[:2] / digest

    def put(self, data: bytes) -> str | None:
        """`sha256:<digest of data>`, or None when it was not stored."""
        if len(data) > MAX_ARTIFACT_BYTES:
            log.warning("artifact.not_stored", reason="too_large", size=len(data))
            return None
        digest = hashlib.sha256(data).hexdigest()
        path = self._path(digest)
        try:
            if not path.is_file():
                path.parent.mkdir(parents=True, exist_ok=True)
                # A temporary file first: a reader never sees half an artifact.
                handle, temporary = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
                try:
                    with os.fdopen(handle, "wb") as file:
                        file.write(data)
                    os.replace(temporary, path)
                finally:
                    Path(temporary).unlink(missing_ok=True)
        except OSError as exc:
            log.warning("artifact.not_stored", reason=type(exc).__name__)
            return None
        return f"sha256:{digest}"

    def read(self, ref: str) -> bytes:
        """The artifact, after checking it still matches its address."""
        match = _REF.fullmatch(ref)  # the only way a path is built: no traversal
        if match is None:
            raise ValueError("Not an artifact reference.")
        data = self._path(match[1]).read_bytes()
        if hashlib.sha256(data).hexdigest() != match[1]:
            raise ValueError("The stored artifact does not match its reference.")
        return data
