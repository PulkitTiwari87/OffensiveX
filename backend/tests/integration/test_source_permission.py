"""The permission to scan a source tree or a local image (ADR-033), end to end:
submission, approval, the registry's live gate and the pipeline branch. The last
test uses a real Docker daemon and reads only `offensivex-api:latest`."""

from __future__ import annotations

import io
import subprocess
import tarfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.sandbox.container import (
    IMAGE_MOUNT,
    SOURCE_MOUNT,
    ContainerSandbox,
    ReadOnlyMount,
)
from offensivex.services import reports as reports_service
from offensivex.services import targets as targets_service
from offensivex.services.assessments import ScopeNotAuthorizedError, create_assessment
from offensivex.services.pipeline import run_assessment
from offensivex.services.scope import ScopeRuleInput, ScopeValidationError
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
    ScopeViolationError,
    ToolRegistry,
)
from offensivex.tools.source_snapshot import image_export, source_snapshot
from tests.integration.auth_support import authenticated_client
from tests.integration.docker_support import require_image

pytestmark = pytest.mark.integration

IMAGE = "lab/app@sha256:" + "a" * 64  # synthetic
LOCAL_IMAGE = "offensivex-api:latest"


@pytest.fixture
def session():
    settings = Settings(environment="test")
    url = settings.test_database_url or settings.database_url
    engine = create_engine(url, connect_args={"connect_timeout": 2}, future=True)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL not reachable ({exc.__class__.__name__}).")
    with Session(engine) as s:
        yield s
        s.rollback()
    engine.dispose()


class _Probe:
    """A capability of no real tool: records whether it ran."""

    meta = AdapterMeta(
        name="probe",
        capability="probe",
        intrusiveness=Intrusiveness.PASSIVE,
        requires_validation_mode=False,
        status=IntegrationStatus.MOCKED,
    )

    def __init__(self) -> None:
        self.ran: list[str] = []

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        return ExecutionPlan("probe", [request["destination"]], request)

    def run(self, plan: ExecutionPlan) -> bytes:
        self.ran += plan.destinations
        return b"{}"

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return ParsedResult("probe", {})


def _target(session: Session, type_: str, **kwargs: Any) -> models.Target:
    return targets_service.create_target(
        session, name=f"local-{uuid.uuid4().hex[:10]}", type_=type_, **kwargs
    )


def _submit(
    session: Session, target: models.Target, rules: list[ScopeRuleInput], **switches: Any
) -> models.Authorization:
    now = datetime.now(UTC)
    return targets_service.submit_authorization(
        session,
        target_id=target.id,
        scope_rules=rules,
        attestation="synthetic files owned by this test",
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(days=1),
        allow_private_targets=False,
        **switches,
    )


SRC_RULES = [
    ScopeRuleInput("source_tree", "app"),
    ScopeRuleInput("source_tree", "app/secret", is_exclusion=True),
]


def _assessment(
    session: Session, type_: str, rules: list[ScopeRuleInput], root: Path
) -> tuple[models.Assessment, models.Authorization]:
    target = _target(session, type_)
    authorization = _submit(session, target, rules, source_root=str(root), allow_image_scans=True)
    targets_service.approve_authorization(
        session, target_id=target.id, version=authorization.version, source_root=str(root)
    )
    # Built directly, so that a test can also reach a dead authorization.
    assessment = models.Assessment(
        target_id=target.id,
        authorization_id=authorization.id,
        status=models.AssessmentStatus.RUNNING,
    )
    session.add(assessment)
    session.flush()
    session.add(
        models.AgentRun(
            assessment_id=assessment.id,
            agent_type=models.AgentType.RECON,
            status=models.AgentRunStatus.QUEUED,
        )
    )
    session.flush()
    return assessment, authorization


def _call(
    session: Session, assessment: models.Assessment, registry: ToolRegistry, destination: str
) -> None:
    registry.execute(
        session,
        capability="probe",
        request={"destination": destination},
        assessment=assessment,
    )


def _registry(**switches: Any) -> tuple[ToolRegistry, _Probe]:
    registry, probe = ToolRegistry(**switches), _Probe()
    registry.register(probe)
    return registry, probe


def _refused(
    session: Session, assessment: models.Assessment, registry: ToolRegistry, destination: str
) -> str:
    before = session.query(models.ToolExecution).filter_by(capability="probe").count()
    with pytest.raises(ScopeViolationError) as raised:
        _call(session, assessment, registry, destination)
    rows = session.query(models.ToolExecution).filter_by(capability="probe")
    assert rows.count() == before + 1  # the refusal is on record
    return raised.value.detail


def test_targets_take_only_their_own_rules(session: Session, tmp_path: Path) -> None:
    source = _target(session, "source_tree")
    image = _target(session, "container_image")
    web = _target(session, "web_application")
    cloud = _target(session, "aws_account")
    src = ScopeRuleInput("source_tree", "app")
    img = ScopeRuleInput("container_image", IMAGE)
    domain = ScopeRuleInput("domain", "example.test")
    aws = ScopeRuleInput("aws_account", "123456789012", regions="eu-west-1")
    for target, rules in (
        (source, [img]),
        (source, [domain]),
        (source, [aws]),
        (source, [src, domain]),
        (source, [src, ScopeRuleInput("source_tree", "other")]),
        (source, [src, src]),
        (source, [src, ScopeRuleInput("source_tree", "other", is_exclusion=True)]),
        (source, [src, ScopeRuleInput("source_tree", "app", is_exclusion=True)]),
        (source, [src, ScopeRuleInput("domain", "example.test", is_exclusion=True)]),
        (image, [src]),
        (image, [domain]),
        (image, [img, ScopeRuleInput("container_image", "sha256:" + "b" * 64)]),
        (web, [src]),
        (web, [img]),
        (web, [domain, ScopeRuleInput("source_tree", "app", is_exclusion=True)]),
        (cloud, [src]),
        (cloud, [img]),
    ):
        with pytest.raises(ScopeValidationError):
            _submit(session, target, rules, source_root=str(tmp_path), allow_image_scans=True)
    assert targets_service.list_authorizations(session, source.id) == []


@pytest.mark.parametrize("type_", ["source_tree", "container_image"])
def test_local_targets_have_no_entry_point(session: Session, type_: str) -> None:
    with pytest.raises(targets_service.InvalidEntryPointError):
        _target(session, type_, entry_point="https://example.test/")


def test_a_switch_that_is_off_refuses_submission(session: Session, tmp_path: Path) -> None:
    source = _target(session, "source_tree")
    image = _target(session, "container_image")
    img = [ScopeRuleInput("container_image", IMAGE)]
    for root in (None, "", str(tmp_path / "missing"), tmp_path.anchor):
        with pytest.raises(ScopeValidationError, match="OFFENSIVEX_SOURCE_ROOT"):
            _submit(session, source, SRC_RULES, source_root=root, allow_image_scans=True)
    with pytest.raises(ScopeValidationError, match="OFFENSIVEX_ALLOW_IMAGE_SCANS"):
        _submit(session, image, img, source_root=str(tmp_path))
    # The defaults are off.
    for target, rules in ((source, SRC_RULES), (image, img)):
        with pytest.raises(ScopeValidationError):
            _submit(session, target, rules)


def test_the_api_applies_the_switches(session: Session, tmp_path: Path) -> None:
    source = _target(session, "source_tree")
    session.commit()
    url = session.get_bind().engine.url.render_as_string(hide_password=False)

    def client(**overrides: Any):
        return authenticated_client(
            Settings(
                environment="test",
                secret_key="test-secret-key-not-used-for-anything-real",
                database_url=url,
                **overrides,
            )
        )

    now = datetime.now(UTC)
    body = {
        "scope_rules": [{"rule_type": "source_tree", "pattern": "app"}],
        "attestation": "synthetic",
        "valid_from": now.isoformat(),
        "valid_until": (now + timedelta(days=1)).isoformat(),
    }
    path = f"/api/v1/targets/{source.id}/authorizations"
    refused = client().post(path, json=body)
    assert refused.status_code == 422
    assert "OFFENSIVEX_SOURCE_ROOT" in refused.json()["detail"]
    created = client(source_root=str(tmp_path)).post(path, json=body)
    assert created.status_code == 201
    # Whoever approves sees which folder they approve.
    assert created.json()["source_root"] == str(tmp_path.resolve())
    approve = f"{path}/{created.json()['version']}/approve"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    refused = client(source_root=str(elsewhere), allow_self_approval=True).post(approve)
    assert refused.status_code == 422 and "OFFENSIVEX_SOURCE_ROOT" in refused.json()["detail"]
    approved = client(source_root=str(tmp_path), allow_self_approval=True).post(approve)
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"


def test_the_registry_refuses_at_every_call_when_a_switch_is_off(
    session: Session, tmp_path: Path
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    source, _ = _assessment(session, "source_tree", SRC_RULES, root)
    image, _ = _assessment(
        session, "container_image", [ScopeRuleInput("container_image", IMAGE)], root
    )

    off, probe = _registry()
    assert "OFFENSIVEX_SOURCE_ROOT" in _refused(session, source, off, "src:app")
    assert "OFFENSIVEX_ALLOW_IMAGE_SCANS" in _refused(session, image, off, f"img:{IMAGE}")
    assert probe.ran == []

    on, probe = _registry(source_root=str(root), allow_image_scans=True)
    _call(session, source, on, "src:app")
    _call(session, source, on, "src:app/sub")
    _call(session, image, on, f"img:{IMAGE}")
    assert probe.ran == ["src:app", "src:app/sub", f"img:{IMAGE}"]

    root.rmdir()  # the folder disappears mid-run: off again
    _refused(session, source, on, "src:app")


def test_the_authorization_is_bound_to_the_approved_source_root(
    session: Session, tmp_path: Path
) -> None:
    approved, other = tmp_path / "approved", tmp_path / "other"
    (approved / "app").mkdir(parents=True)
    (other / "app").mkdir(parents=True)
    target = _target(session, "source_tree")
    authorization = _submit(session, target, SRC_RULES, source_root=str(approved))
    assert authorization.source_root == str(approved.resolve())

    approve = {"target_id": target.id, "version": authorization.version}
    for root in (None, str(other)):
        with pytest.raises(ScopeValidationError, match="OFFENSIVEX_SOURCE_ROOT"):
            targets_service.approve_authorization(session, **approve, source_root=root)
    assert authorization.status is models.AuthorizationStatus.PENDING
    targets_service.approve_authorization(session, **approve, source_root=str(approved))

    for root in (None, str(other)):
        with pytest.raises(ScopeNotAuthorizedError, match="OFFENSIVEX_SOURCE_ROOT"):
            create_assessment(session, target_id=target.id, source_root=root)
    assert session.query(models.Assessment).filter_by(target_id=target.id).count() == 0
    assessment = create_assessment(session, target_id=target.id, source_root=str(approved))

    moved, probe = _registry(source_root=str(other))
    assert "OFFENSIVEX_SOURCE_ROOT" in _refused(session, assessment, moved, "src:app")
    assert probe.ran == []
    same, probe = _registry(source_root=str(approved))
    _call(session, assessment, same, "src:app")
    assert probe.ran == ["src:app"]
    # A record with no root (made before migration 0011): fail closed.
    authorization.source_root = None
    session.flush()
    assert "records no source root" in _refused(session, assessment, same, "src:app")
    assert probe.ran == ["src:app"]


def test_an_image_assessment_is_not_created_while_the_switch_is_off(
    session: Session, tmp_path: Path
) -> None:
    target = _target(session, "container_image")
    rules = [ScopeRuleInput("container_image", IMAGE)]
    authorization = _submit(session, target, rules, allow_image_scans=True)
    assert authorization.source_root is None
    targets_service.approve_authorization(
        session, target_id=target.id, version=authorization.version
    )

    with pytest.raises(ScopeNotAuthorizedError, match="OFFENSIVEX_ALLOW_IMAGE_SCANS"):
        create_assessment(session, target_id=target.id)

    assert session.query(models.Assessment).filter_by(target_id=target.id).count() == 0
    create_assessment(session, target_id=target.id, allow_image_scans=True)


def test_the_registry_refuses_out_of_scope_and_foreign_destinations(
    session: Session, tmp_path: Path
) -> None:
    source, _ = _assessment(session, "source_tree", SRC_RULES, tmp_path)
    registry, probe = _registry(source_root=str(tmp_path), allow_image_scans=True)
    for destination in (
        "src:app/secret",
        "src:app/Secret/x",
        "src:app/../other",
        "src:other",
        f"img:{IMAGE}",
        "example.test",
        "127.0.0.1",
        "aws:123456789012:global",
    ):
        _refused(session, source, registry, destination)
    assert probe.ran == []


@pytest.mark.parametrize("how", ["expired", "revoked", "pending", "rejected"])
def test_a_dead_authorization_refuses_the_call(session: Session, tmp_path: Path, how: str) -> None:
    assessment, authorization = _assessment(session, "source_tree", SRC_RULES, tmp_path)
    if how == "expired":
        authorization.valid_until = datetime.now(UTC) - timedelta(seconds=1)
    else:
        authorization.status = models.AuthorizationStatus(how)
    session.flush()
    registry, probe = _registry(source_root=str(tmp_path))
    _refused(session, assessment, registry, "src:app")
    assert probe.ran == []


@pytest.mark.parametrize(
    ("type_", "rules"),
    [
        ("source_tree", SRC_RULES),
        ("container_image", [ScopeRuleInput("container_image", IMAGE)]),
    ],
)
def test_a_local_run_never_touches_a_model_or_a_foreign_capability(
    session: Session, tmp_path: Path, type_: str, rules: list[ScopeRuleInput]
) -> None:
    (tmp_path / "app").mkdir()
    assessment, _ = _assessment(session, type_, rules, tmp_path)
    registry, probe = _registry(source_root=str(tmp_path), allow_image_scans=True)

    outcome = run_assessment(
        session,
        assessment=assessment,
        llm_provider=_NoModel(),  # type: ignore[arg-type] - must never be touched
        tool_registry=registry,
        cloud_enabled=True,
        source_root=str(tmp_path),
        allow_image_scans=True,
    )

    # The injected registry has none of the code checks, so nothing at all ran.
    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert [stage.agent for stage in outcome.stages] == ["code_checks"]
    assert probe.ran == []


class _NoModel:
    name = "must-not-be-called"

    def __getattr__(self, item: str) -> Any:
        raise AssertionError(f"a model was used for a local target: {item}")


def test_a_report_for_a_local_target_uses_no_model(session: Session, tmp_path: Path) -> None:
    assessment, _ = _assessment(session, "source_tree", SRC_RULES, tmp_path)
    report = reports_service.generate_report(
        session,
        assessment_id=assessment.id,
        llm_provider=_NoModel(),  # type: ignore[arg-type]
    )
    assert report.content_json["ai_summary"]["status"] == "skipped"
    assert "ports:" not in report.content_markdown


# --------------------------------------------------------------- real Docker

PROBE = """
import os
print(open('/in/src/hello.txt').read())
for target in ('/in/src/hello.txt', '/in/src/new.txt', '/in/image.tar'):
    try:
        open(target, 'a').close()
        print('WROTE', target)
    except OSError as exc:
        print('refused', exc.errno)
print(sorted(os.listdir('/sys/class/net')))
print(os.path.exists('/var/run/docker.sock'), os.getuid() != 0)
print(os.path.getsize('/in/image.tar'))
"""


def test_a_real_container_reads_the_mounts_cannot_write_and_has_no_network(
    tmp_path: Path,
) -> None:
    """The proof the mounts are safe. Skips only when the image is not here."""
    require_image(LOCAL_IMAGE)
    image_id = subprocess.run(  # noqa: S603
        ["docker", "image", "inspect", "--format", "{{.Id}}", LOCAL_IMAGE],  # noqa: S607
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "hello.txt").write_bytes(b"synthetic-hello")

    approved = str(tmp_path.resolve())
    snapshot = source_snapshot(str(tmp_path), "app", approved_root=approved)

    with snapshot as copy, image_export(image_id) as tar:
        with tarfile.open(tar) as archive:
            assert "manifest.json" in archive.getnames()
        size = tar.stat().st_size
        sandbox = ContainerSandbox(
            LOCAL_IMAGE,
            timeout_seconds=120,
            mounts=[ReadOnlyMount(copy.path, SOURCE_MOUNT), ReadOnlyMount(tar, IMAGE_MOUNT)],
        )
        result = sandbox.run(["python", "-c", PROBE])
        assert (copy.path / "hello.txt").read_bytes() == b"synthetic-hello"
        assert not (copy.path / "new.txt").exists()

    output = io.StringIO(result.stdout.decode()).read().splitlines()
    assert result.exit_status == 0, result.stderr.decode()
    assert output[0] == "synthetic-hello"
    assert [line.split()[0] for line in output[1:4]] == ["refused"] * 3
    assert output[4] == "['lo']"
    assert output[5] == "False True"
    assert int(output[6]) == size
    assert not copy.path.exists() and not tar.exists()
