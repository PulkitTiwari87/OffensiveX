"""Containerized tool execution — Phase 4.

Implements the controls docs/tools/sandbox.md lists: one container per
invocation (`--rm`, unique `--name`), the image's user or `user=`, read-only filesystem
(`--read-only` + a `/tmp` tmpfs for anything that needs to write), no
network by default (`--network none`), resource limits (memory/CPU/PID
count), argv-list invocation only (never a shell, at either the `docker`
CLI layer or inside the container — there is no `ENTRYPOINT`/`CMD` to
shell-expand), and a wall-clock timeout that kills the *container*, not
just the `docker run` client process, which is what makes it an actual
process-tree kill rather than an orphaned background container. The kill is
itself bounded: if it fails or hangs, `run()` raises `SandboxError`.

stdout and stderr are read as they arrive, with a hard cap on each: a
container that writes more is killed and removed, and the result is marked
`overflowed`. At most the cap (plus one read) is held per stream.

Fixture-replay mode (`FixtureReplaySandbox`) needs no Docker at all and is
what lets this module's own tests, and future tool-adapter tests, run
deterministically without a live Docker daemon.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
import subprocess
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from offensivex.core.errors import OffensiveXError

_KILL_TIMEOUT_SECONDS = 30
_READ_BYTES = 64 * 1024
_POLL_SECONDS = 0.05


class SandboxError(OffensiveXError):
    status_code = 503
    title = "Sandbox error"


class SandboxUnavailableError(SandboxError):
    title = "Sandbox unavailable"


class FixtureNotFoundError(SandboxError):
    status_code = 404
    title = "No fixture recorded"


# The only places something from the host may appear inside a container.
SOURCE_MOUNT = "/in/src"
IMAGE_MOUNT = "/in/image.tar"
# Where a Docker socket lives: nothing under these, and nothing holding them.
_SOCKET_FOLDERS = (PurePosixPath("/var/run"), PurePosixPath("/run"))


@dataclass(frozen=True)
class ReadOnlyMount:
    """A host file or folder bound read-only at one of the paths above."""

    host: Path
    target: str


def _mount_spec(mount: ReadOnlyMount) -> str:
    """The `--mount` value, or SandboxError. There is no writable form."""
    if mount.target not in (SOURCE_MOUNT, IMAGE_MOUNT):
        raise SandboxError(f"{mount.target!r} is not a container mount point.")
    raw = str(mount.host)
    forward = raw.replace("\\", "/")
    drive = PureWindowsPath(raw).drive if os.name == "nt" else ""
    refused = SandboxError(f"{raw!r} may not be mounted into a container.")
    # `--mount` is comma separated and quote aware. `//` covers UNC, pipes and `\\?\`.
    if any(c in raw for c in ',"\r\n\0') or ":" in raw[len(drive) :] or forward.startswith("//"):
        raise refused
    if not mount.host.is_absolute():
        raise refused
    try:
        resolved = mount.host.resolve(strict=True)
        mode = resolved.stat().st_mode
    except OSError:
        raise refused from None
    # Not a socket, a pipe or a device, and not a whole filesystem.
    if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)) or resolved.parent == resolved:
        raise refused
    for path in (PurePosixPath(forward), PurePosixPath(resolved.as_posix())):
        if "docker.sock" in path.name.lower() or any(
            path.is_relative_to(folder) or folder.is_relative_to(path) for folder in _SOCKET_FOLDERS
        ):
            raise refused
    return f"type=bind,source={raw},target={mount.target},readonly"


@dataclass(frozen=True)
class SandboxResult:
    exit_status: int
    stdout: bytes
    stderr: bytes
    timed_out: bool
    killed: bool
    # A stream passed the cap: it is cut there and the container was killed.
    overflowed: bool = False


class _Output:
    """One pipe of `docker run`, read on its own thread. At most `cap` bytes are
    kept; the rest is read and dropped, so that the client never blocks."""

    def __init__(self, stream: Any, cap: int, overflow: threading.Event) -> None:
        self.data = bytearray()
        self.error: Exception | None = None
        self.thread = threading.Thread(target=self._read, args=(stream, cap, overflow), daemon=True)
        self.thread.start()

    def _read(self, stream: Any, cap: int, overflow: threading.Event) -> None:
        try:
            with stream:
                # `read1` returns what is there, so an overflow is seen at once.
                while chunk := stream.read1(_READ_BYTES):
                    room = cap - len(self.data)
                    self.data += chunk[:room]
                    if len(chunk) > room:
                        overflow.set()
        except Exception as exc:  # noqa: BLE001 - raised by the caller's thread
            self.error = exc


class ContainerSandbox:
    """One container per `run()` call. Requires a working Docker daemon
    (`docker info` reachable) — construction does not check this;
    `run()` raises `SandboxUnavailableError` if the `docker` binary is
    missing or the daemon is unreachable, the same "fail loudly rather
    than silently do nothing" convention as
    offensivex.llm.base.get_llm_provider.
    """

    def __init__(
        self,
        image: str,
        *,
        timeout_seconds: int = 30,
        memory_limit: str = "256m",
        cpu_limit: float = 1.0,
        pids_limit: int = 128,
        network: str = "none",
        output_cap_bytes: int = 10_000_000,
        docker_binary: str = "docker",
        env: Mapping[str, str] | None = None,
        mounts: Sequence[ReadOnlyMount] = (),
        user: str | None = None,
    ) -> None:
        """Without `user` the container runs as the image's own user. With one,
        `/tmp` is made world-writable so that this user can use it."""
        self.image = image
        self.timeout_seconds = timeout_seconds
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self.network = network
        self.output_cap_bytes = output_cap_bytes
        self._docker_binary = docker_binary
        self.env = dict(env or {})
        self.user = user
        self._mount_specs = [_mount_spec(m) for m in mounts]  # refused here, before any run

    def _docker_run_command(self, name: str, argv: list[str]) -> list[str]:
        return [
            self._docker_binary,
            "run",
            "--rm",
            # Run only an image built on this machine: never fetch one by name.
            "--pull",
            "never",
            "--cap-drop",
            "ALL",
            "--name",
            name,
            "--network",
            self.network,
            "--memory",
            self.memory_limit,
            "--cpus",
            str(self.cpu_limit),
            "--pids-limit",
            str(self.pids_limit),
            "--read-only",
            "--tmpfs",
            # A mount target *inside* the container, not a host path.
            "/tmp:mode=1777" if self.user else "/tmp",  # noqa: S108
            "--security-opt",
            "no-new-privileges",
            *(("--user", self.user) if self.user else ()),
            *(arg for spec in self._mount_specs for arg in ("--mount", spec)),
            *(arg for key, value in self.env.items() for arg in ("-e", f"{key}={value}")),
            self.image,
            *argv,
        ]

    def run(self, argv: list[str]) -> SandboxResult:
        name = f"offensivex-sandbox-{uuid.uuid4().hex[:12]}"
        command = self._docker_run_command(name, argv)

        try:
            proc = subprocess.Popen(  # noqa: S603 - argv list, never shell=True
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
        except FileNotFoundError as exc:
            raise SandboxUnavailableError(
                f"Docker binary {self._docker_binary!r} not found."
            ) from exc

        try:
            overflow = threading.Event()
            stdout, stderr = outputs = [
                _Output(stream, self.output_cap_bytes, overflow)
                for stream in (proc.stdout, proc.stderr)
            ]
            timed_out = self._wait(proc, outputs, overflow)
            killed = timed_out or overflow.is_set()
            if killed:
                self._kill(proc, outputs, name)
            overflowed = overflow.is_set()
            if overflowed:
                self._remove(name)
            if broken := next((o.error for o in outputs if o.error), None):
                raise SandboxError(f"Could not read the output of {name}: {broken!r}")
        except BaseException:
            # Anything else, KeyboardInterrupt included: leave no container behind.
            proc.kill()
            self._remove(name)
            raise

        exit_status = proc.returncode if proc.returncode is not None else -1
        return SandboxResult(
            exit_status=exit_status,
            stdout=bytes(stdout.data),
            stderr=bytes(stderr.data),
            timed_out=timed_out,
            killed=killed,
            overflowed=overflowed,
        )

    def _wait(
        self, proc: subprocess.Popen[bytes], outputs: list[_Output], overflow: threading.Event
    ) -> bool:
        """Until the client ended and both pipes closed, or a stream overflowed
        (False), or the time ran out (True)."""
        deadline = time.monotonic() + self.timeout_seconds
        while not overflow.is_set():
            left = deadline - time.monotonic()
            step = min(max(left, 0), _POLL_SECONDS)
            reading = next((o.thread for o in outputs if o.thread.is_alive()), None)
            if reading is not None:
                reading.join(step)
            else:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=step)
                    return False
            if left <= 0:
                return True
        return False

    def _remove(self, name: str) -> None:
        # Best effort: it must not replace the error being raised.
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(  # noqa: S603
                [self._docker_binary, "rm", "-f", name],
                capture_output=True,
                check=False,
                timeout=_KILL_TIMEOUT_SECONDS,
            )

    def _kill(self, proc: subprocess.Popen[bytes], outputs: list[_Output], name: str) -> None:
        """End a run that timed out or overflowed. Kills the *container*, not just
        the client (which would leave it running with nothing to clean it up).
        Bounded, and a container that may still be running is an error."""
        try:
            killed = subprocess.run(  # noqa: S603
                [self._docker_binary, "kill", name],
                capture_output=True,
                check=False,
                timeout=_KILL_TIMEOUT_SECONDS,
            )
            # It may have ended on its own just before the kill.
            gone = (b"is not running", b"No such container")
            if killed.returncode != 0 and not any(text in killed.stderr for text in gone):
                reason = killed.stderr[-300:].decode(errors="replace").strip()
                raise SandboxError(f"`docker kill` failed for {name}: {reason}")
            proc.wait(timeout=_KILL_TIMEOUT_SECONDS)
            for output in outputs:
                output.thread.join(_KILL_TIMEOUT_SECONDS)
                if output.thread.is_alive():
                    raise subprocess.TimeoutExpired(name, _KILL_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"The kill of container {name} did not finish.") from exc


class FixtureReplaySandbox:
    """Returns a prerecorded `SandboxResult` for a given argv. No Docker
    required — see module docstring.
    """

    def __init__(self, fixtures: dict[tuple[str, ...], SandboxResult]) -> None:
        self._fixtures = fixtures

    @classmethod
    def from_json_file(cls, path: str | Path) -> FixtureReplaySandbox:
        """Fixture file shape: a JSON list of objects, each
        `{"argv": [...], "exit_status": 0, "stdout": "...", "stderr": "",
        "timed_out": false, "killed": false}` — `stdout`/`stderr` are
        UTF-8 text (sufficient for every fixture recorded so far; binary
        tool output can add a `stdout_base64` variant when a real adapter
        actually needs one, not before).
        """
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        fixtures: dict[tuple[str, ...], SandboxResult] = {}
        for entry in raw:
            key = tuple(entry["argv"])
            fixtures[key] = SandboxResult(
                exit_status=entry["exit_status"],
                stdout=entry.get("stdout", "").encode("utf-8"),
                stderr=entry.get("stderr", "").encode("utf-8"),
                timed_out=entry.get("timed_out", False),
                killed=entry.get("killed", False),
            )
        return cls(fixtures)

    def run(self, argv: list[str]) -> SandboxResult:
        key = tuple(argv)
        result = self._fixtures.get(key)
        if result is None:
            raise FixtureNotFoundError(f"No fixture recorded for argv {argv!r}.")
        return result
