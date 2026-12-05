"""Version comparison that fails closed
(docs/security/version-cve-matching.md section 4.3)."""

from __future__ import annotations

import re

# 1 to 4 parts of at most 9 ASCII digits. `[0-9]`, not `\d`: no other digits.
_VERSION = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,3}")


def parse_version(text: str) -> tuple[int, ...] | None:
    """`"1.18.0"` -> `(1, 18, 0)`; None for anything else."""
    if not _VERSION.fullmatch(text):
        return None
    return tuple(int(part) for part in text.split("."))


def _padded(version: tuple[int, ...]) -> tuple[int, ...]:
    return version + (0,) * (4 - len(version))


def in_range(
    version: str,
    *,
    exact: str | None = None,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool | None:
    """Whether `version` satisfies every given bound. None means "not checked":
    no bound was given, or the version or any given bound is unreadable."""
    given = (exact, start_including, start_excluding, end_including, end_excluding)
    parsed = parse_version(version)
    bounds = [None if text is None else parse_version(text) for text in given]
    if (
        parsed is None
        or all(text is None for text in given)
        or any(
            text is not None and bound is None for text, bound in zip(given, bounds, strict=True)
        )
    ):
        return None
    value = _padded(parsed)
    eq, ge, gt, le, lt = (None if bound is None else _padded(bound) for bound in bounds)
    return (
        (eq is None or value == eq)
        and (ge is None or value >= ge)
        and (gt is None or value > gt)
        and (le is None or value <= le)
        and (lt is None or value < lt)
    )
