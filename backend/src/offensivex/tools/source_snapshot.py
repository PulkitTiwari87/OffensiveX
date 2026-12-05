"""What a source-tree or image tool is given (ADR-033,
docs/security/source-security.md): never the live folder and never the Docker
daemon, only a filtered temporary copy, or an image saved to a temporary file.
Both are deleted when the caller is done, however it ends.

Scope and authorization are not decided here: the Tool Registry does that before
an adapter reaches these helpers.
"""

from __future__ import annotations

import itertools
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from offensivex.core.errors import OffensiveXError
from offensivex.tools.scope_guard import (
    is_safe_path_name,
    is_valid_image_reference,
    is_valid_source_path,
    source_path_covers,
)

MAX_FILES = 20_000
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_FILE_BYTES = 5 * 1024 * 1024
# Folders cost time and memory too: everything listed counts, and copying has a
# deadline. Hitting either leaves the rest out and says so.
MAX_ENTRIES = 100_000
MAX_COPY_SECONDS = 120
MAX_IMAGE_BYTES = 2 * 1024**3
_IMAGE_TIMEOUT_SECONDS = 600
_CHUNK = 1024 * 1024
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


class SnapshotError(OffensiveXError):
    status_code = 422
    title = "Nothing safe to scan"


@dataclass(frozen=True)
class Snapshot:
    """`path` holds the files of the target folder, relative to it. `skipped`
    counts what was left out, by reason; an excluded or linked folder counts once."""

    path: Path
    files: int
    total_bytes: int
    skipped: dict[str, int]


def resolve_source_root(configured: str | None) -> Path | None:
    """The folder `OFFENSIVEX_SOURCE_ROOT` names, or None when source scanning is
    off: unset, not absolute, missing, not a folder, or a whole filesystem."""
    if not configured or not configured.strip():
        return None
    path = Path(configured)
    if not path.is_absolute():
        return None
    try:
        resolved = path.resolve(strict=True)
    except (OSError, ValueError):
        return None
    if not resolved.is_dir() or resolved.parent == resolved:
        return None
    return resolved


def bound_source_root(configured: str | None, approved: str | None) -> Path:
    """The configured root resolved once, if that is exactly `approved`, the
    resolved root recorded at submission; else SnapshotError. Resolving gives the
    on-disk spelling (on Windows too), so the strings are compared as they are:
    folding case would merge two folders of a case-sensitive directory. The
    messages hold no server path: they end up in reports."""
    root = resolve_source_root(configured)
    if root is None:
        raise SnapshotError(
            "Source scanning is off: OFFENSIVEX_SOURCE_ROOT is not a usable folder."
        )
    if not approved:
        raise SnapshotError(
            "The authorization records no source root: submit a new one (OFFENSIVEX_SOURCE_ROOT)."
        )
    if str(root) != approved:
        raise SnapshotError(
            "OFFENSIVEX_SOURCE_ROOT is not the folder this authorization was submitted for: "
            "submit a new one."
        )
    return root


def source_root_refusal(configured: str | None, approved: str | None) -> str | None:
    """Why `bound_source_root` would refuse (None: it would not)."""
    try:
        bound_source_root(configured, approved)
    except SnapshotError as exc:
        return exc.detail
    return None


def _is_link(info: os.stat_result) -> bool:
    """A symlink, a junction or any other Windows reparse point."""
    reparse = getattr(info, "st_file_attributes", 0) & getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0
    )
    return stat.S_ISLNK(info.st_mode) or bool(reparse)


def _target_folder(root: Path, include: str, excludes: Sequence[str]) -> Path:
    if not is_valid_source_path(include) or not all(map(is_valid_source_path, excludes)):
        raise SnapshotError("The source path or an excluded path is not a plain relative path.")
    folded = include.casefold()
    if any(source_path_covers(e.casefold(), folded) for e in excludes):
        raise SnapshotError(f"Source path {include!r} is excluded.")
    folder = root
    # Every step, not only the result: a link that stays under the root can still
    # lead somewhere that is out of scope.
    for part in include.split("/"):
        folder = folder / part
        try:
            info = os.lstat(folder)
        except OSError:
            raise SnapshotError(f"Source path {include!r} does not exist.") from None
        if _is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise SnapshotError(f"Source path {include!r} is a link or is not a folder.")
    resolved = folder.resolve()  # once: what was checked is what is copied
    if not resolved.is_relative_to(root):
        raise SnapshotError(f"Source path {include!r} leaves the source root.")
    return resolved


class _HardLinkError(Exception):
    pass


def _read_file(path: Path, listed: os.stat_result, limit: int) -> bytes | None:
    """At most `limit + 1` bytes of the very file that was listed, or None if
    something else is at that path by now."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as handle:
        opened = os.fstat(handle.fileno())
        same = (opened.st_dev, opened.st_ino) == (listed.st_dev, listed.st_ino)
        # A parent folder swapped for a link changes where the path leads.
        moved = os.path.normcase(os.path.realpath(path)) != os.path.normcase(path)
        if not stat.S_ISREG(opened.st_mode) or not same or moved:
            return None
        # A second name may reach this file from outside the scoped folder.
        if opened.st_nlink > 1:
            raise _HardLinkError
        return handle.read(limit + 1)


def _copy_tree(
    source: Path,
    destination: Path,
    prefix: str,
    excludes: Sequence[str],
    *,
    max_files: int,
    max_total_bytes: int,
    max_file_bytes: int,
    max_entries: int,
    max_seconds: float,
) -> Snapshot:
    folded = [e.casefold() for e in excludes]
    skipped: Counter[str] = Counter()
    files = total = entries = 0
    deadline = time.monotonic() + max_seconds
    pending = [""]  # folders still to copy, relative to `source`
    while pending:
        relative = pending.pop()
        try:
            # One more than is left, so that a huge folder is not listed whole.
            with os.scandir(source / relative) as listing:
                room = max_entries - entries
                names = sorted(e.name for e in itertools.islice(listing, room + 1))
        except OSError:
            skipped["unreadable"] += 1
            continue
        for name in names:
            if entries >= max_entries or time.monotonic() >= deadline:
                skipped["entry_cap" if entries >= max_entries else "deadline"] += 1
                pending.clear()
                break
            entries += 1
            child = f"{relative}/{name}" if relative else name
            path = source / child
            if name.casefold() == ".git":
                skipped["git"] += 1
                continue
            if os.name == "nt" and not is_safe_path_name(name):
                skipped["unsafe_name"] += 1
                continue
            from_root = f"{prefix}/{child}".casefold()
            if any(source_path_covers(e, from_root) for e in folded):
                skipped["excluded"] += 1
                continue
            try:
                info = os.lstat(path)
                if _is_link(info):
                    skipped["link"] += 1
                    continue
                if stat.S_ISDIR(info.st_mode):
                    pending.append(child)
                    continue
                if not stat.S_ISREG(info.st_mode):
                    skipped["special"] += 1
                    continue
                if info.st_nlink > 1:
                    skipped["hard_link"] += 1
                    continue
                if info.st_size > max_file_bytes:
                    skipped["too_large"] += 1
                    continue
                if files >= max_files or total + info.st_size > max_total_bytes:
                    skipped["over_cap"] += 1
                    continue
                data = _read_file(path, info, max_file_bytes)
            except _HardLinkError:
                skipped["hard_link"] += 1
                continue
            except OSError:
                skipped["unreadable"] += 1
                continue
            # The file may have changed since it was listed.
            if data is None:
                skipped["changed"] += 1
            elif len(data) > max_file_bytes:
                skipped["too_large"] += 1
            elif total + len(data) > max_total_bytes:
                skipped["over_cap"] += 1
            else:
                _write_file(destination, child, data)
                files += 1
                total += len(data)
    return Snapshot(destination, files, total, dict(skipped))


def _write_file(destination: Path, relative: str, data: bytes) -> None:
    folder = destination
    for part in relative.split("/")[:-1]:
        folder = folder / part
        if not folder.is_dir():
            folder.mkdir()
            folder.chmod(0o755)  # the container's user is not the server's
    target = destination / relative
    with open(target, "xb") as handle:
        handle.write(data)
    target.chmod(0o644)


@contextmanager
def source_snapshot(
    source_root: str | None,
    include: str,
    excludes: Sequence[str] = (),
    *,
    approved_root: str | None,
    max_files: int = MAX_FILES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_entries: int = MAX_ENTRIES,
    max_seconds: float = MAX_COPY_SECONDS,
) -> Iterator[Snapshot]:
    """A temporary copy of `<source_root>/<include>`. `excludes` are paths under
    the root too. The root is resolved once, here, and must be `approved_root`.
    Links are never followed and `.git` is left out. Copying nothing is an error,
    so it cannot pass for a clean result."""
    root = bound_source_root(source_root, approved_root)
    folder = _target_folder(root, include, excludes)
    # The outer folder is private to this user; only the inner one is mounted.
    with tempfile.TemporaryDirectory(prefix="offensivex-src-") as private:
        destination = Path(private).resolve() / "tree"
        destination.mkdir()
        destination.chmod(0o755)
        snapshot = _copy_tree(
            folder,
            destination,
            include,
            excludes,
            max_files=max_files,
            max_total_bytes=max_total_bytes,
            max_file_bytes=max_file_bytes,
            max_entries=max_entries,
            max_seconds=max_seconds,
        )
        if not snapshot.files:
            raise SnapshotError(
                f"Nothing to scan under {include!r} (left out: {snapshot.skipped or 'no files'})."
            )
        yield snapshot


def _local_image_id(reference: str, docker_binary: str) -> str:
    """`docker image inspect` only looks at this machine: it never pulls."""
    try:
        done = subprocess.run(  # noqa: S603 - argv list, reference validated
            [docker_binary, "image", "inspect", "--format", "{{.Id}}", "--", reference],
            capture_output=True,
            check=False,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SnapshotError(f"Docker did not answer: {type(exc).__name__}.") from None
    image_id = done.stdout.decode(errors="replace").strip()
    if done.returncode != 0 or not _IMAGE_ID.fullmatch(image_id):
        raise SnapshotError(f"Image {reference!r} is not on this machine (it is never pulled).")
    if reference.startswith("sha256:") and image_id != reference:
        raise SnapshotError(f"Docker returned a different image for {reference!r}.")
    return image_id


@contextmanager
def image_export(
    reference: str, *, docker_binary: str = "docker", max_bytes: int = MAX_IMAGE_BYTES
) -> Iterator[Path]:
    """`docker image save` of a local image to a temporary file, capped while it
    is written."""
    if not is_valid_image_reference(reference):
        raise SnapshotError(f"{reference!r} is not an exact image reference.")
    image_id = _local_image_id(reference, docker_binary)
    with tempfile.TemporaryDirectory(prefix="offensivex-img-") as private:
        target = Path(private).resolve() / "image.tar"
        process = subprocess.Popen(  # noqa: S603 - argv list; the id was checked
            [docker_binary, "image", "save", "--", image_id],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        watchdog = threading.Timer(_IMAGE_TIMEOUT_SECONDS, process.kill)
        watchdog.start()
        written = 0
        try:
            assert process.stdout is not None  # noqa: S101 - stdout=PIPE above
            with process.stdout as stream, open(target, "xb") as handle:
                while chunk := stream.read(_CHUNK):
                    written += len(chunk)
                    if written > max_bytes:
                        raise SnapshotError(f"The image is larger than {max_bytes} bytes.")
                    handle.write(chunk)
            if process.wait(timeout=60) != 0 or not written:
                raise SnapshotError(f"`docker image save` failed for {reference!r}.")
        finally:
            watchdog.cancel()
            if process.poll() is None:
                process.kill()
                process.wait(timeout=60)
        target.chmod(0o644)
        yield target
