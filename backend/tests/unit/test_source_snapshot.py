"""The filtered source copy, the image export helper and the sandbox's read-only
mounts (ADR-033). All files and images here are synthetic."""

from __future__ import annotations

import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from offensivex.sandbox.container import (
    IMAGE_MOUNT,
    SOURCE_MOUNT,
    ContainerSandbox,
    ReadOnlyMount,
    SandboxError,
)
from offensivex.tools import source_snapshot as snap
from offensivex.tools.source_snapshot import SnapshotError, resolve_source_root

WINDOWS = os.name == "nt"
OUTSIDE = "synthetic-outside-content"
HIDDEN = "synthetic-excluded-content"


@contextmanager
def source_snapshot(configured: str | None, include: str, excludes: Any = (), **caps: Any):
    """The copy, approved for whatever the configured root resolves to now."""
    root = resolve_source_root(configured)
    approved = None if root is None else str(root)
    with snap.source_snapshot(
        configured, include, excludes, approved_root=approved, **caps
    ) as copy:
        yield copy


def _write(path: Path, content: str = "x") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _copied(path: Path) -> dict[str, str]:
    return {
        p.relative_to(path).as_posix(): p.read_text(encoding="utf-8")
        for p in path.rglob("*")
        if p.is_file()
    }


def _dir_link(link: Path, target: Path) -> None:
    """A junction on Windows (no privilege needed), a symlink elsewhere."""
    if WINDOWS:
        done = subprocess.run(  # noqa: S603
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],  # noqa: S607
            capture_output=True,
            check=False,
        )
        assert done.returncode == 0, done.stderr
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    _write(root / "app" / "Dockerfile", "FROM scratch\n")
    _write(root / "app" / "src" / "main.py", "pass\n")
    _write(root / "app" / "secret" / "key.txt", HIDDEN)
    _write(root / "app" / ".git" / "config", HIDDEN)
    _write(root / "app" / "src" / ".GIT" / "HEAD", HIDDEN)
    _write(root / "other" / "unrelated.txt", OUTSIDE)
    _write(tmp_path / "outside" / "loot.txt", OUTSIDE)
    return root


@pytest.mark.parametrize("configured", [None, "", "   ", "relative/dir", "."])
def test_an_unset_or_relative_root_is_off(configured: str | None) -> None:
    assert resolve_source_root(configured) is None


def test_a_missing_root_a_file_and_a_filesystem_root_are_off(tmp_path: Path) -> None:
    _write(tmp_path / "file")
    assert resolve_source_root(str(tmp_path / "missing")) is None
    assert resolve_source_root(str(tmp_path / "file")) is None
    assert resolve_source_root(tmp_path.anchor) is None
    assert resolve_source_root(str(tmp_path)) == tmp_path.resolve()


def test_the_copy_holds_only_what_is_in_scope_and_is_removed(root: Path) -> None:
    with source_snapshot(str(root), "app", ["app/SECRET"]) as copy:
        assert sorted(_copied(copy.path)) == ["Dockerfile", "src/main.py"]
        assert copy.files == 2
        assert copy.skipped["excluded"] == 1
        assert copy.skipped["git"] == 2
        kept = copy.path
    assert not kept.exists()
    assert (root / "app" / "secret" / "key.txt").exists()  # the live tree is untouched


def test_the_copy_is_removed_when_the_caller_fails(root: Path) -> None:
    with pytest.raises(RuntimeError), source_snapshot(str(root), "app") as copy:
        kept = copy.path
        raise RuntimeError("synthetic tool failure")
    assert not kept.exists()


@pytest.mark.parametrize(
    "include",
    ["..", "../outside", "app/../../outside", "/etc", "C:/Windows", "app\\src", "app.", "nul", ""],
)
def test_a_traversing_include_is_refused(root: Path, include: str) -> None:
    with pytest.raises(SnapshotError), source_snapshot(str(root), include):
        pass


@pytest.mark.parametrize("exclude", ["app/../x", "app\\secret", "..", ""])
def test_an_unreadable_exclude_refuses_the_whole_copy(root: Path, exclude: str) -> None:
    with pytest.raises(SnapshotError), source_snapshot(str(root), "app", [exclude]):
        pass


def test_off_missing_excluded_and_file_includes_are_refused(root: Path) -> None:
    for configured, include, excludes in (
        (None, "app", []),
        (str(root), "missing", []),
        (str(root), "app/Dockerfile", []),
        (str(root), "app/secret", ["app"]),
        (str(root), "app/secret", ["APP/Secret"]),
    ):
        with pytest.raises(SnapshotError), source_snapshot(configured, include, excludes):
            pass


def test_nothing_to_scan_is_an_error_not_a_clean_result(root: Path) -> None:
    (root / "empty").mkdir()
    _write(root / "only-git" / ".git" / "config")
    for include in ("empty", "only-git"):
        with pytest.raises(SnapshotError, match="[Nn]othing"), source_snapshot(str(root), include):
            pass


def test_directory_links_are_never_followed(root: Path, tmp_path: Path) -> None:
    app = root / "app"
    _dir_link(app / "escape", tmp_path / "outside")
    _dir_link(app / "sideways", root / "other")
    _dir_link(app / "to-secret", app / "secret")  # would walk around the exclude
    with source_snapshot(str(root), "app", ["app/secret"]) as copy:
        files = _copied(copy.path)
        assert sorted(files) == ["Dockerfile", "src/main.py"]
        assert OUTSIDE not in files.values() and HIDDEN not in files.values()
        assert copy.skipped["link"] == 3
        assert not (copy.path / "escape").exists()


def test_a_linked_include_is_refused_even_when_it_stays_inside(root: Path, tmp_path: Path) -> None:
    _dir_link(root / "escape", tmp_path / "outside")
    _dir_link(root / "alias", root / "app")
    _dir_link(root / "app" / "jump", root / "other")
    _write(root / "other" / "deep" / "f.txt")
    for include in ("escape", "alias", "alias/src", "app/jump/deep"):
        with pytest.raises(SnapshotError), source_snapshot(str(root), include):
            pass


def test_file_symlinks_are_skipped(root: Path, tmp_path: Path) -> None:
    try:
        (root / "app" / "loot").symlink_to(tmp_path / "outside" / "loot.txt")
    except OSError:
        pytest.skip("This account may not create symlinks (junctions are covered above).")
    with source_snapshot(str(root), "app") as copy:
        assert "loot" not in _copied(copy.path)
        assert copy.skipped["link"] == 1


@pytest.mark.skipif(not WINDOWS, reason="Windows path normalization")
def test_a_name_windows_would_rewrite_cannot_reach_an_excluded_folder(root: Path) -> None:
    # "secret." is a different folder on disk, but a normal path to it opens
    # "secret": copying it would walk around the exclude.
    trap = "\\\\?\\" + str(root / "app" / "secret.")
    os.mkdir(trap)
    try:
        with source_snapshot(str(root), "app", ["app/secret"]) as copy:
            assert HIDDEN not in _copied(copy.path).values()
            assert copy.skipped["unsafe_name"] == 1
    finally:
        os.rmdir(trap)


def test_a_file_swapped_while_being_copied_is_not_copied(
    root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_open = os.open
    loot = str(tmp_path / "outside" / "loot.txt")

    def swapped(path: Any, *args: Any, **kwargs: Any) -> int:
        if str(path).endswith("main.py") and "root" in Path(path).parts:
            return real_open(loot, *args, **kwargs)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(snap.os, "open", swapped)
    with source_snapshot(str(root), "app", ["app/secret"]) as copy:
        assert sorted(_copied(copy.path)) == ["Dockerfile"]
        assert copy.skipped["changed"] == 1


def test_the_caps(tmp_path: Path) -> None:
    root = tmp_path / "root"
    for name, size in (("a", 3), ("b", 3), ("big", 11), ("c", 3), ("d", 1)):
        _write(root / "app" / name, "x" * size)

    with source_snapshot(str(root), "app", max_file_bytes=10) as copy:
        assert sorted(_copied(copy.path)) == ["a", "b", "c", "d"]
        assert copy.skipped["too_large"] == 1
    with source_snapshot(str(root), "app", max_files=2) as copy:
        assert sorted(_copied(copy.path)) == ["a", "b"]
        assert copy.skipped["over_cap"] == 3
    with source_snapshot(str(root), "app", max_total_bytes=7, max_file_bytes=10) as copy:
        assert copy.total_bytes <= 7
        assert sorted(_copied(copy.path)) == ["a", "b", "d"]
        assert copy.skipped["over_cap"] == 1
    assert (snap.MAX_FILES, snap.MAX_TOTAL_BYTES, snap.MAX_FILE_BYTES) == (
        20_000,
        200 * 1024 * 1024,
        5 * 1024 * 1024,
    )
    assert snap.MAX_IMAGE_BYTES == 2 * 1024**3


# --------------------------------------------------------------------- images

IMAGE_ID = "sha256:" + "a" * 64
REAL_POPEN = subprocess.Popen


def _fake_docker(
    monkeypatch: pytest.MonkeyPatch, *, inspect: tuple[int, str] = (0, IMAGE_ID), size: int = 10
) -> list[list[str]]:
    """Replaces the docker CLI: nothing here looks at a real image."""
    calls: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append(command)
        return subprocess.CompletedProcess(command, inspect[0], inspect[1].encode(), b"no such")

    def fake_popen(command: list[str], **kwargs: Any) -> Any:
        calls.append(command)
        script = f"import sys; sys.stdout.buffer.write(b'x' * {size})"
        return REAL_POPEN([sys.executable, "-c", script], **kwargs)  # noqa: S603

    monkeypatch.setattr(snap.subprocess, "run", fake_run)
    monkeypatch.setattr(snap.subprocess, "Popen", fake_popen)
    return calls


def test_an_image_is_inspected_then_saved_by_id_and_never_pulled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _fake_docker(monkeypatch)
    reference = "lab/app@sha256:" + "b" * 64
    with snap.image_export(reference) as tar:
        assert tar.read_bytes() == b"x" * 10
    assert not tar.exists()
    assert calls[0][1:3] == ["image", "inspect"] and calls[0][-2:] == ["--", reference]
    assert calls[1] == ["docker", "image", "save", "--", IMAGE_ID]
    assert not any("pull" in call for call in calls)


@pytest.mark.parametrize(
    "reference",
    ["--help", "-o/tmp/x", "lab/app", "lab/app:latest", "", f"{IMAGE_ID} --output=x"],
)
def test_a_bad_reference_never_reaches_docker(
    monkeypatch: pytest.MonkeyPatch, reference: str
) -> None:
    calls = _fake_docker(monkeypatch)
    with pytest.raises(SnapshotError), snap.image_export(reference):
        pass
    assert calls == []


@pytest.mark.parametrize(
    "inspect",
    [(1, ""), (0, "not-an-id"), (0, "sha256:" + "c" * 64)],
    ids=["absent", "junk", "other"],
)
def test_an_absent_or_different_image_is_not_saved(
    monkeypatch: pytest.MonkeyPatch, inspect: tuple[int, str]
) -> None:
    calls = _fake_docker(monkeypatch, inspect=inspect)
    with pytest.raises(SnapshotError), snap.image_export(IMAGE_ID):
        pass
    assert len(calls) == 1


def test_an_oversized_or_empty_export_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker(monkeypatch, size=3_000_000)
    with pytest.raises(SnapshotError, match="larger"), snap.image_export(IMAGE_ID, max_bytes=1000):
        pass
    _fake_docker(monkeypatch, size=0)
    with pytest.raises(SnapshotError), snap.image_export(IMAGE_ID):
        pass


# --------------------------------------------------------------------- mounts


def test_without_mounts_the_command_is_unchanged() -> None:
    command = ContainerSandbox("img")._docker_run_command("n", ["a"])
    assert "--mount" not in command and "-v" not in command


def test_mounts_are_read_only_binds_under_in(tmp_path: Path) -> None:
    (tmp_path / "image.tar").write_bytes(b"x")
    sandbox = ContainerSandbox(
        "img",
        mounts=[
            ReadOnlyMount(tmp_path, SOURCE_MOUNT),
            ReadOnlyMount(tmp_path / "image.tar", IMAGE_MOUNT),
        ],
    )
    command = sandbox._docker_run_command("n", ["a"])
    specs = [command[i + 1] for i, arg in enumerate(command) if arg == "--mount"]
    assert specs == [
        f"type=bind,source={tmp_path},target=/in/src,readonly",
        f"type=bind,source={tmp_path / 'image.tar'},target=/in/image.tar,readonly",
    ]
    assert command[command.index("--network") + 1] == "none"
    assert command.index("--mount") < command.index("img")


@pytest.mark.parametrize(
    "target", ["/", "/etc", "/in", "/in/other", "/in/src/../..", "/in/src,readonly=false"]
)
def test_only_the_constant_container_paths_are_accepted(tmp_path: Path, target: str) -> None:
    with pytest.raises(SandboxError):
        ContainerSandbox("img", mounts=[ReadOnlyMount(tmp_path, target)])


@pytest.mark.parametrize(
    "host",
    [
        "relative/dir",
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/var/run",
        "/var",
        "/",
        "\\\\.\\pipe\\docker_engine",
        "//./pipe/docker_engine",
        "\\\\?\\C:\\Windows",
        "\\\\server\\share",
        "C:\\",
    ],
)
def test_dangerous_host_paths_are_refused(host: str) -> None:
    with pytest.raises(SandboxError):
        ContainerSandbox("img", mounts=[ReadOnlyMount(Path(host), SOURCE_MOUNT)])


@pytest.mark.parametrize("suffix", ["a\nb", "a,readonly=false", 'a"b', "a:rw", "docker.sock", "no"])
def test_injection_in_a_host_path_is_refused(tmp_path: Path, suffix: str) -> None:
    # None of these exists; the last proves a missing path is refused too.
    with pytest.raises(SandboxError):
        ContainerSandbox("img", mounts=[ReadOnlyMount(Path(f"{tmp_path}/{suffix}"), SOURCE_MOUNT)])


def test_an_existing_file_with_a_comma_is_still_refused(tmp_path: Path) -> None:
    _write(tmp_path / "a,b" / "f")
    _write(tmp_path / "docker.sock")
    for host in (tmp_path / "a,b", tmp_path / "docker.sock"):
        with pytest.raises(SandboxError):
            ContainerSandbox("img", mounts=[ReadOnlyMount(host, SOURCE_MOUNT)])


def test_hard_linked_files_are_skipped(root: Path, tmp_path: Path) -> None:
    os.link(tmp_path / "outside" / "loot.txt", root / "app" / "linked.txt")
    assert os.lstat(root / "app" / "linked.txt").st_nlink == 2

    with source_snapshot(str(root), "app") as copy:
        assert "linked.txt" not in _copied(copy.path)
        assert copy.skipped["hard_link"] == 1


def test_a_hard_link_made_after_listing_is_caught_on_the_open_handle(
    root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    victim = root / "app" / "Dockerfile"
    real_open = os.open

    def link_then_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if Path(path).name == victim.name:
            os.link(victim, tmp_path / "outside" / "second-name")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(snap.os, "open", link_then_open)

    with source_snapshot(str(root), "app") as copy:
        assert "Dockerfile" not in _copied(copy.path)
        assert copy.skipped["hard_link"] == 1
