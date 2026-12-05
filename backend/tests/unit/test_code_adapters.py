"""Hadolint and Syft adapters (ADR-033) against a fake sandbox. All files,
packages and tool output here are synthetic."""

from __future__ import annotations

import json
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from offensivex.sandbox.container import (
    IMAGE_MOUNT,
    SOURCE_MOUNT,
    ContainerSandbox,
    SandboxResult,
)
from offensivex.tools.adapters import hadolint_scan, syft_inventory
from offensivex.tools.network_guard import NetworkContext
from offensivex.tools.registry import ExecutionPlan, Intrusiveness

MARKER = "synthetic-secret-marker"


@dataclass
class Rule:
    rule_type: str
    pattern: str
    is_exclusion: bool = False
    ports: str | None = None


class Fake:
    """Stands in for ContainerSandbox in one adapter module."""

    def __init__(self, reply: Callable[[list[str]], SandboxResult]) -> None:
        self.reply = reply
        self.calls: list[tuple[str, dict[str, Any], list[str]]] = []

    def __call__(self, image: str, **kwargs: Any) -> Fake._Box:
        return Fake._Box(self, image, kwargs)

    @dataclass
    class _Box:
        fake: Fake
        image: str
        kwargs: dict[str, Any]
        output_cap_bytes: int = 0

        def run(self, argv: list[str]) -> SandboxResult:
            self.fake.calls.append((self.image, self.kwargs, argv))
            return self.fake.reply(argv)


def result(stdout: bytes | str = b"[]", exit_status: int = 0, **kwargs: Any) -> SandboxResult:
    data = stdout.encode() if isinstance(stdout, str) else stdout
    return SandboxResult(
        exit_status=exit_status,
        stdout=data,
        stderr=MARKER.encode(),
        timed_out=kwargs.get("timed_out", False),
        killed=kwargs.get("killed", False),
    )


def hit(code: str, name: str, line: int = 1) -> dict[str, Any]:
    return {"code": code, "file": f"/in/src/{name}", "line": line, "message": MARKER}


@pytest.fixture
def root(tmp_path: Path) -> Path:
    app = tmp_path / "app"
    for name in ("Dockerfile", "sub/web.Dockerfile", "sub/Dockerfile.prod", "skip/Dockerfile"):
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_text(f"FROM scratch\nENV K={MARKER}\n", encoding="utf-8")
    (app / "Dockerfile.dockerignore").write_text("x\n", encoding="utf-8")
    (app / "readme.txt").write_text("x\n", encoding="utf-8")
    return tmp_path


def source_plan(approved: str | None, capability: str, *excludes: str) -> ExecutionPlan:
    rules = [Rule("source_tree", "app")]
    rules += [Rule("source_tree", e, is_exclusion=True) for e in excludes]
    return ExecutionPlan(
        capability,
        ["src:app"],
        network=NetworkContext(rules=tuple(rules)),
        approved_root=approved,
    )


def hadolint(
    monkeypatch: pytest.MonkeyPatch, root: Path, reply: SandboxResult, *excludes: str
) -> tuple[dict[str, Any], Fake]:
    fake = Fake(lambda argv: reply)
    monkeypatch.setattr(hadolint_scan, "ContainerSandbox", fake)
    adapter = hadolint_scan.HadolintAdapter(str(root))
    raw = adapter.run(source_plan(str(root.resolve()), "hadolint_scan", *excludes))
    assert MARKER.encode() not in raw
    return adapter.parse(raw).data, fake


def test_hadolint_runs_confined_by_digest_and_ignores_pragmas(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    data, fake = hadolint(monkeypatch, root, result(), "app/skip")

    ((image, kwargs, argv),) = fake.calls
    assert image == hadolint_scan.HADOLINT_IMAGE and "@sha256:fdf19d02" in image
    assert kwargs.get("network", "none") == "none"
    assert kwargs["user"] == "65534:65534"
    assert [m.target for m in kwargs["mounts"]] == [SOURCE_MOUNT]
    assert "--disable-ignore-pragma" in argv and "--config" not in argv
    assert argv[argv.index("--") + 1 :] == [
        "/in/src/Dockerfile",
        "/in/src/sub/Dockerfile.prod",
        "/in/src/sub/web.Dockerfile",
    ]
    assert data["dockerfiles"] == 3 and data["skipped"] == {"excluded": 1}
    meta = hadolint_scan.HadolintAdapter(str(root)).meta
    assert meta.intrusiveness is Intrusiveness.PASSIVE


def test_hadolint_exit_one_with_json_is_a_result(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    output = [
        hit("DL3002", "Dockerfile", 2),
        hit("DL3004", "Dockerfile", 3),
        hit("DL3004", "Dockerfile", 4),
        hit("DL3066", "Dockerfile"),
        hit("DL3066", "sub/web.Dockerfile"),
        hit("DL1000", "sub/Dockerfile.prod"),
        hit("DL3002", "../../etc/passwd"),
        hit("DL3002", "readme.txt"),
        {"code": "DL3002", "file": "/elsewhere/Dockerfile", "line": 1},
    ]

    data, _ = hadolint(monkeypatch, root, result(json.dumps(output), 1))

    assert data["hits"] == [
        {"rule": "DL3002", "path": "Dockerfile", "line": 2},
        {"rule": "DL3004", "path": "Dockerfile", "line": 3},
        {"rule": "DL3004", "path": "Dockerfile", "line": 4},
    ]
    assert data["other_rules"] == {"DL3066": 2}
    assert data["unparsed"] == ["sub/Dockerfile.prod"]
    assert data["unknown_paths"] == 3


@pytest.mark.parametrize(
    "reply",
    [
        result("[]", 1),
        result("[]", 2),
        result("", 1),
        result(f"hadolint: crashed {MARKER}", 1),
        result('{"code": "DL3002"}', 1),
        result('[{"code": 3002, "file": "x", "line": 1}]', 1),
        result("[]", 0, timed_out=True),
        result("[]", 0, killed=True),
        result(b"[]" + b" " * hadolint_scan.OUTPUT_CAP_BYTES, 0),
    ],
)
def test_hadolint_failures_raise_and_never_look_clean(
    monkeypatch: pytest.MonkeyPatch, root: Path, reply: SandboxResult
) -> None:
    with pytest.raises(RuntimeError) as raised:
        hadolint(monkeypatch, root, reply)
    assert MARKER not in str(raised.value)


def test_hadolint_without_a_dockerfile_starts_no_container(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("pass\n", encoding="utf-8")

    data, fake = hadolint(monkeypatch, tmp_path, result())

    assert data["dockerfiles"] == 0 and data["hits"] == [] and fake.calls == []


def test_hadolint_batches_long_file_lists(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    for index in range(450):
        (tmp_path / "app" / f"{index:03d}.Dockerfile").write_text("FROM scratch\n")

    data, fake = hadolint(monkeypatch, tmp_path, result())

    assert data["dockerfiles"] == 450 and len(fake.calls) == 3
    sent = [a for _, _, argv in fake.calls for a in argv[argv.index("--") + 1 :]]
    assert len(set(sent)) == 450
    assert all(len(" ".join(argv)) < 25_000 for _, _, argv in fake.calls)


def test_an_adapter_without_the_live_rules_refuses(root: Path) -> None:
    with pytest.raises(RuntimeError):
        hadolint_scan.HadolintAdapter(str(root)).run(ExecutionPlan("hadolint_scan", ["src:app"]))
    with pytest.raises(RuntimeError):
        syft_inventory.SyftAdapter(str(root)).run(ExecutionPlan("syft_inventory", ["src:app"]))


def syft(
    monkeypatch: pytest.MonkeyPatch, root: Path, reply: SandboxResult
) -> tuple[dict[str, Any], Fake]:
    fake = Fake(lambda argv: reply)
    monkeypatch.setattr(syft_inventory, "ContainerSandbox", fake)
    adapter = syft_inventory.SyftAdapter(str(root))
    raw = adapter.run(source_plan(str(root.resolve()), "syft_inventory"))
    assert MARKER.encode() not in raw
    return adapter.parse(raw).data, fake


def packages(*items: Any) -> str:
    return json.dumps({"artifacts": list(items), "files": [{"path": MARKER}]})


def test_syft_keeps_only_capped_names_versions_and_types(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    long_name = "n" * 200 + MARKER
    reply = result(
        packages(
            {"name": "flask", "version": "0.12", "type": "python", "metadata": MARKER},
            {"name": long_name, "version": "1\u0000\ud800\n2", "type": "npm"},
            {"name": "", "version": "1", "type": "npm"},
            "junk",
        )
    )

    data, fake = syft(monkeypatch, root, reply)

    assert data["packages"] == [
        {"name": "flask", "version": "0.12", "type": "python"},
        {"name": syft_inventory.WITHHELD, "version": syft_inventory.WITHHELD, "type": "npm"},
    ]
    assert data["total"] == 4 and data["unusable"] == 2 and data["truncated"] is True
    ((image, kwargs, argv),) = fake.calls
    assert image == syft_inventory.SYFT_IMAGE and "@sha256:9c2563b5" in image
    assert kwargs.get("network", "none") == "none" and kwargs["user"] == "65534:65534"
    assert kwargs["env"]["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
    assert "dir:/in/src" in argv


def test_syft_caps_the_number_of_packages(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    many = [{"name": f"p{i}", "version": "1", "type": "npm"} for i in range(5001)]

    data, _ = syft(monkeypatch, root, result(packages(*many)))

    assert len(data["packages"]) == 5000 and data["total"] == 5001 and data["truncated"]


@pytest.mark.parametrize(
    "reply",
    [
        result(packages(), 1),
        result("", 0),
        result(f"not json {MARKER}", 0),
        result("[]", 0),
        result('{"artifacts": 5}', 0),
        result(packages(), 0, timed_out=True),
        result(packages().encode() + b" " * syft_inventory.OUTPUT_CAP_BYTES, 0),
    ],
)
def test_syft_failures_raise(
    monkeypatch: pytest.MonkeyPatch, root: Path, reply: SandboxResult
) -> None:
    with pytest.raises(RuntimeError) as raised:
        syft(monkeypatch, root, reply)
    assert MARKER not in str(raised.value)


def test_syft_reads_an_image_from_a_mounted_export(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    reference = "sha256:" + "a" * 64
    exported: list[str] = []

    @contextmanager
    def export(asked: str):
        exported.append(asked)
        tar = tmp_path / "image.tar"
        tar.write_bytes(b"synthetic")
        yield tar

    monkeypatch.setattr(syft_inventory, "image_export", export)
    fake = Fake(lambda argv: result(packages()))
    monkeypatch.setattr(syft_inventory, "ContainerSandbox", fake)
    plan = ExecutionPlan("syft_inventory", [f"img:{reference}"], network=NetworkContext(rules=()))

    syft_inventory.SyftAdapter(None).run(plan)

    ((_, kwargs, argv),) = fake.calls
    assert exported == [reference]
    assert [m.target for m in kwargs["mounts"]] == [IMAGE_MOUNT]
    assert f"docker-archive:{IMAGE_MOUNT}" in argv


def test_a_sandbox_user_is_passed_with_a_writable_tmp() -> None:
    command = ContainerSandbox("img", user="65534:65534")._docker_run_command("n", ["a"])
    assert command[command.index("--user") + 1] == "65534:65534"
    assert command[command.index("--tmpfs") + 1] == "/tmp:mode=1777"  # noqa: S108
    default = ContainerSandbox("img")._docker_run_command("n", ["a"])
    assert "--user" not in default and default[default.index("--tmpfs") + 1] == "/tmp"  # noqa: S108
