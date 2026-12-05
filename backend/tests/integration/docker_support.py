"""One skip rule for the tests that need a real Docker daemon and a local image."""

from __future__ import annotations

import subprocess

import pytest


def require_image(*references: str) -> None:
    """Skip unless every image is already on this machine. Nothing is pulled."""
    for reference in references:
        try:
            found = subprocess.run(  # noqa: S603
                ["docker", "image", "inspect", reference],  # noqa: S607
                capture_output=True,
                check=False,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired):
            pytest.skip("Docker is not available.")
        if found.returncode != 0:
            pytest.skip(f"Image {reference} is not on this machine.")
