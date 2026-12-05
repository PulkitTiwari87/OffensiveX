"""Source-tree and image assessments end to end (ADR-033). The first part uses a
fake sandbox; the last part runs the approved Hadolint and Syft images and skips
when they are not on this machine. All files here are synthetic."""

from __future__ import annotations

import argparse
import json
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from offensivex import admin
from offensivex.agents.investigation import FindingClassNotSupportedError, run_investigation_agent
from offensivex.agents.validation import run_validation_agent
from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.sandbox.container import SandboxResult
from offensivex.services import pipeline
from offensivex.services import reports as reports_service
from offensivex.services import targets as targets_service
from offensivex.services.scope import ScopeRuleInput
from offensivex.tools.adapters import checkov_scan, hadolint_scan, syft_inventory
from tests.integration.auth_support import authenticated_client
from tests.integration.docker_support import require_image

pytestmark = pytest.mark.integration

MARKER = "synthetic-secret-marker-4711"
IMAGE_ID = "sha256:" + "c" * 64  # synthetic
BAD_DOCKERFILE = (
    "FROM ubuntu\n"
    "RUN sudo apt-get update\n"
    "RUN sudo ls\n"
    "ADD app.py /app/\n"
    f"ENV API_TOKEN={MARKER}\n"
    "USER root\n"
)
SMALL_CAPABILITIES = {"hadolint_scan", "checkov_scan", "syft_inventory"}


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


@pytest.fixture(autouse=True)
def no_agent_model_or_network_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """A local assessment must never get near any of these."""

    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("an agent, model or network path ran for a local target")

    for name in (
        "run_recon_agent",
        "run_vulnerability_agent",
        "run_investigation_agent",
        "run_validation_agent",
        "build_default_registry",
        "cloud_registry",
        "run_cloud_checks",
        "_run_cve_match",
    ):
        monkeypatch.setattr(pipeline, name, forbidden)


class _NoModel:
    name = "must-not-be-called"

    def __getattr__(self, item: str) -> Any:
        raise AssertionError(f"a model was used for a local target: {item}")


def _result(stdout: str, exit_status: int = 0) -> SandboxResult:
    return SandboxResult(exit_status, stdout.encode(), MARKER.encode(), False, False)


LINT = json.dumps(
    [
        {"code": code, "file": "/in/src/Dockerfile", "line": line, "message": MARKER}
        for code, line in (
            ("DL3006", 1),
            ("DL3004", 2),
            ("DL3004", 3),
            ("DL3020", 4),
            ("DL3064", 5),
            ("DL3002", 6),
        )
    ]
    + [{"code": "DL1000", "file": "/in/src/broken/Dockerfile", "line": 1, "message": MARKER}]
)
INVENTORY = json.dumps(
    {
        "artifacts": [
            {"name": "flask", "version": "0.12", "type": "python", "metadata": {"x": MARKER}},
            {"name": "n" * 200 + MARKER, "version": "1", "type": "npm"},
        ]
    }
)


def _checked(check: str, path: str, line: int) -> dict[str, Any]:
    return {
        "check_id": check,
        "check_name": MARKER,
        "file_abs_path": f"/in/src/{path}",
        "file_line_range": [line, line + 1],
        "resource": f"aws_s3_bucket.{MARKER}",
        "code_block": [[line, MARKER]],
        "entity_tags": {"k": MARKER},
        "check_result": {"entity": {"x": MARKER}, "suppress_comment": MARKER},
    }


CHECKOV = json.dumps(
    {
        "check_type": "terraform",
        "results": {
            "passed_checks": [],
            "failed_checks": [
                _checked("CKV_AWS_20", "main.tf", 1),
                _checked("CKV_AWS_144", "main.tf", 1),
            ],
            "skipped_checks": [
                _checked("CKV_AWS_20", "main.tf", 9),
                _checked("CKV_AWS_24", "main.tf", 5),
            ],
            "parsing_errors": [],
        },
    }
)


def _inventory(*artifacts: Any) -> SandboxResult:
    return _result(json.dumps({"artifacts": list(artifacts)}))


class Tools:
    """Both sandboxes. `after` runs after each container, `replies` per tool."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[str] = []
        # The shared tree holds no Terraform or manifest, so no Checkov container
        # starts unless a test adds one.
        self.replies = {
            "hadolint": _result(LINT, 1),
            "checkov": _result(CHECKOV, 1),
            "syft": _result(INVENTORY),
        }
        self.after: Callable[[str], None] = lambda tool: None
        for tool, module in (
            ("hadolint", hadolint_scan),
            ("checkov", checkov_scan),
            ("syft", syft_inventory),
        ):
            monkeypatch.setattr(module, "ContainerSandbox", self._factory(tool))

    def _factory(self, tool: str) -> Callable[..., Any]:
        outer = self

        class Box:
            def __init__(self, image: str, **kwargs: Any) -> None:
                pass

            def run(self, argv: list[str]) -> SandboxResult:
                outer.calls.append(tool)
                reply = outer.replies[tool]
                outer.after(tool)
                return reply

        return Box


@pytest.fixture
def tools(monkeypatch: pytest.MonkeyPatch) -> Tools:
    return Tools(monkeypatch)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    app = root / "app"
    (app / "broken").mkdir(parents=True)
    (app / "Dockerfile").write_bytes(BAD_DOCKERFILE.encode())
    (app / "broken" / "Dockerfile").write_bytes(f"FRM {MARKER}\n".encode())
    (app / "requirements.txt").write_bytes(b"flask==0.12\n")
    return root


def _authorize(session: Session, type_: str, pattern: str, root: Path) -> models.Target:
    target = targets_service.create_target(
        session, name=f"code-{uuid.uuid4().hex[:10]}", type_=type_
    )
    now = datetime.now(UTC)
    authorization = targets_service.submit_authorization(
        session,
        target_id=target.id,
        scope_rules=[ScopeRuleInput(type_, pattern)],
        attestation="synthetic files owned by this test",
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(days=1),
        allow_private_targets=False,
        source_root=str(root),
        allow_image_scans=True,
    )
    targets_service.approve_authorization(
        session, target_id=target.id, version=authorization.version, source_root=str(root)
    )
    return target


def _assessment(session: Session, type_: str, pattern: str, root: Path) -> models.Assessment:
    target = _authorize(session, type_, pattern, root)
    assessment = models.Assessment(
        target_id=target.id,
        authorization_id=targets_service.list_authorizations(session, target.id)[0].id,
        status=models.AssessmentStatus.RUNNING,
    )
    session.add(assessment)
    session.flush()
    return assessment


def _queue_run(session: Session, assessment: models.Assessment) -> models.AgentRun:
    """What `create_assessment` leaves behind."""
    run = models.AgentRun(
        assessment_id=assessment.id,
        agent_type=models.AgentType.RECON,
        status=models.AgentRunStatus.QUEUED,
    )
    session.add(run)
    session.flush()
    return run


def _run(session: Session, assessment: models.Assessment, root: Path, **switches: Any):
    switches = {"source_root": str(root), "allow_image_scans": True, **switches}
    return pipeline.run_assessment(
        session,
        assessment=assessment,
        llm_provider=_NoModel(),  # type: ignore[arg-type]
        cloud_enabled=True,
        **switches,
    )


def _rows(session: Session, model: Any, assessment: models.Assessment) -> list[Any]:
    return session.query(model).filter_by(assessment_id=assessment.id).all()


def _executions(session: Session, assessment: models.Assessment) -> list[models.ToolExecution]:
    return (
        session.query(models.ToolExecution)
        .join(models.AgentRun)
        .filter(models.AgentRun.assessment_id == assessment.id)
        .order_by(models.ToolExecution.created_at, models.ToolExecution.started_at)
        .all()
    )


def _report(session: Session, assessment: models.Assessment) -> models.Report:
    return reports_service.generate_report(
        session,
        assessment_id=assessment.id,
        llm_provider=_NoModel(),  # type: ignore[arg-type]
    )


def _everything_stored(session: Session, assessment: models.Assessment) -> str:
    findings = _rows(session, models.Finding, assessment)
    assets = _rows(session, models.Asset, assessment)
    report = _report(session, assessment)
    parts: list[Any] = [report.content_json, report.content_markdown]
    parts += [(e.argv, e.artifact_hash) for e in _executions(session, assessment)]
    parts += [(r.input_ref, r.output_ref) for r in _rows(session, models.AgentRun, assessment)]
    parts += [a.attributes for a in assets] + [a.canonical_key for a in assets]
    parts += [o.data for a in assets for o in a.observations]
    parts += [(f.title, f.description, f.affected_component) for f in findings]
    parts += [(e.excerpt, e.artifact_ref) for f in findings for e in f.evidence]
    return repr(parts)


def test_a_source_run_records_findings_inventory_and_gaps_and_no_contents(
    session: Session, root: Path, tools: Tools
) -> None:
    assessment = _assessment(session, "source_tree", "app", root)

    outcome = _run(session, assessment, root)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert "broken/Dockerfile" in (outcome.stages[0].error or "")
    findings = {f.affected_component: f for f in _rows(session, models.Finding, assessment)}
    assert {k: f.severity.value for k, f in findings.items()} == {
        "DL3002": "medium",
        "DL3004": "low",
        "DL3006": "low",
        "DL3020": "low",
    }
    for finding in findings.values():
        assert finding.status is models.FindingStatus.SUSPECTED
        assert finding.source == "hadolint_scan"
        assert finding.asset.asset_type is models.AssetType.CODE_ARTIFACT
        assert finding.asset.canonical_key == "Dockerfile"
        assert finding.risk_score is not None
    # Two hits of one rule in one file: one finding, both pieces of evidence.
    evidence = findings["DL3004"].evidence
    assert sorted(e.excerpt.split(" rule ")[0] for e in evidence) == [
        "Dockerfile line 2",
        "Dockerfile line 3",
    ]
    assert {e.kind for e in evidence} == {models.EvidenceKind.SOURCE_LOCATION}
    executions = _executions(session, assessment)
    assert {e.capability for e in executions} == SMALL_CAPABILITIES
    assert {e.tool_execution_id for e in evidence} <= {e.id for e in executions}
    assert (
        session.query(models.AttackEdge)
        .join(models.AttackNode, models.AttackEdge.src_node_id == models.AttackNode.id)
        .filter(models.AttackNode.assessment_id == assessment.id)
        .count()
        == 0
    )
    report = _report(session, assessment).content_json
    assert any("no Terraform or Kubernetes" in n for n in report["coverage"]["code_scan"])
    assert report["package_inventory"][0]["packages"][0] == {
        "name": "flask",
        "version": "0.12",
        "type": "python",
    }
    assert report["package_inventory"][0]["truncated"] is True
    assert any("DL3064 x1" in note for note in report["coverage"]["code_scan"])
    assert MARKER not in _everything_stored(session, assessment)


def test_investigation_and_validation_cannot_act_on_these_findings(
    session: Session, root: Path, tools: Tools
) -> None:
    assessment = _assessment(session, "source_tree", "app", root)
    assessment.validation_enabled = True
    _run(session, assessment, root)
    finding = _rows(session, models.Finding, assessment)[0]
    run = _rows(session, models.AgentRun, assessment)[0]
    kwargs: dict[str, Any] = {
        "llm_provider": _NoModel(),
        "tool_registry": None,
        "assessment": assessment,
        "agent_run": run,
        "finding": finding,
    }
    for agent in (run_investigation_agent, run_validation_agent):
        with pytest.raises(FindingClassNotSupportedError):
            agent(session, **kwargs)
    assert finding.status is models.FindingStatus.SUSPECTED


def test_skipped_files_are_counted_in_the_report(
    session: Session, root: Path, tools: Tools
) -> None:
    (root / "app" / ".git").mkdir()
    (root / "app" / "big.bin").write_bytes(b"x" * (5 * 1024 * 1024 + 1))
    (root / "app" / "broken" / "Dockerfile").unlink()
    tools.replies["hadolint"] = _result("[]")
    assessment = _assessment(session, "source_tree", "app", root)

    outcome = _run(session, assessment, root)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    report = _report(session, assessment)
    notes = " | ".join(report.content_json["coverage"]["code_scan"])
    assert "partial" in notes.lower() and "too_large 1" in notes and "git 1" in notes
    assert "too\\_large 1" in report.content_markdown


@pytest.mark.parametrize("tool", ["hadolint", "syft"])
def test_a_failed_tool_is_a_gap_and_the_other_still_runs(
    session: Session, root: Path, tools: Tools, tool: str
) -> None:
    tools.replies[tool] = _result(f"boom {MARKER}", 2)
    assessment = _assessment(session, "source_tree", "app", root)

    outcome = _run(session, assessment, root)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert tools.calls == ["hadolint", "syft"]
    statuses = {e.capability: e.status for e in _executions(session, assessment)}
    assert statuses[f"{tool}_{'scan' if tool == 'hadolint' else 'inventory'}"] is (
        models.ToolExecutionStatus.KILLED
    )
    assert MARKER not in _everything_stored(session, assessment)


def test_no_dockerfile_is_never_clean(session: Session, tmp_path: Path, tools: Tools) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_bytes(b"pass\n")
    assessment = _assessment(session, "source_tree", "app", tmp_path)

    outcome = _run(session, assessment, tmp_path)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert "no Dockerfile" in (outcome.stages[0].error or "")
    assert "no Dockerfile" in _report(session, assessment).content_markdown
    assert tools.calls == ["syft"]


def test_a_switch_that_goes_off_between_two_calls_refuses_the_second(
    session: Session, root: Path, tools: Tools
) -> None:
    moved = root.with_name("moved")
    tools.after = lambda tool: root.rename(moved)
    (root / "app" / "broken" / "Dockerfile").unlink()
    assessment = _assessment(session, "source_tree", "app", root)
    # The temporary copy is independent of the root, so the first call completes.

    outcome = _run(session, assessment, root)

    assert outcome.final_status is models.AssessmentStatus.FAILED
    assert tools.calls == ["hadolint"]
    assert [e.status for e in _executions(session, assessment)] == [
        models.ToolExecutionStatus.COMPLETED,
        models.ToolExecutionStatus.DENIED,
    ]


def test_a_revoked_authorization_refuses_the_second_call(
    session: Session, root: Path, tools: Tools
) -> None:
    assessment = _assessment(session, "source_tree", "app", root)

    def revoke(tool: str) -> None:
        assessment.authorization.status = models.AuthorizationStatus.REVOKED
        session.flush()

    tools.after = revoke

    assert _run(session, assessment, root).final_status is models.AssessmentStatus.FAILED
    assert tools.calls == ["hadolint"]


def test_an_image_run_is_an_inventory_and_never_clean(
    session: Session, tmp_path: Path, tools: Tools, monkeypatch: pytest.MonkeyPatch
) -> None:
    @contextmanager
    def export(reference: str):
        assert reference == IMAGE_ID
        tar = tmp_path / "image.tar"
        tar.write_bytes(b"synthetic")
        yield tar

    monkeypatch.setattr(syft_inventory, "image_export", export)
    tools.replies["syft"] = _inventory({"name": "flask", "version": "0.12", "type": "python"})
    assessment = _assessment(session, "container_image", IMAGE_ID, tmp_path)

    outcome = _run(session, assessment, tmp_path, source_root=None)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED
    assert tools.calls == ["syft"]
    assert _rows(session, models.Finding, assessment) == []
    report = _report(session, assessment).content_markdown
    assert "not checked for vulnerabilities" in report and "flask" in report


@pytest.mark.parametrize(
    ("type_", "switch"),
    [("source_tree", {"source_root": None}), ("container_image", {"allow_image_scans": False})],
)
def test_a_switch_turned_off_after_approval_gets_no_scan(
    session: Session, root: Path, tools: Tools, type_: str, switch: dict[str, Any]
) -> None:
    assessment = _assessment(session, type_, "app" if type_ == "source_tree" else IMAGE_ID, root)
    _queue_run(session, assessment)

    with pytest.raises(pipeline.PipelineNotRunnableError, match="OFFENSIVEX_"):
        _run(session, assessment, root, **switch)

    assert tools.calls == [] and _executions(session, assessment) == []
    _assert_failed_for_good(session, assessment, "OFFENSIVEX_")


def _assert_failed_for_good(session: Session, assessment: models.Assessment, why: str) -> None:
    """Read back after a rollback: the failure was committed, not just flushed."""
    session.rollback()
    assert assessment.status is models.AssessmentStatus.FAILED
    assert assessment.finished_at is not None
    runs = _rows(session, models.AgentRun, assessment)
    assert all(r.status is not models.AgentRunStatus.QUEUED for r in runs)
    assert why in _report(session, assessment).content_markdown.replace("\\_", "_")


def test_a_root_changed_after_approval_fails_the_run(
    session: Session, root: Path, tmp_path: Path, tools: Tools
) -> None:
    other = tmp_path / "other"
    (other / "app").mkdir(parents=True)
    (other / "app" / "Dockerfile").write_bytes(b"FROM scratch\n")
    assessment = _assessment(session, "source_tree", "app", root)
    _queue_run(session, assessment)
    session.commit()

    with pytest.raises(pipeline.PipelineNotRunnableError, match="OFFENSIVEX_SOURCE_ROOT"):
        _run(session, assessment, other)

    assert tools.calls == []
    _assert_failed_for_good(session, assessment, "OFFENSIVEX_SOURCE_ROOT")


def test_the_admin_command_ends_an_unrunnable_assessment_as_failed(
    session: Session, root: Path, tools: Tools
) -> None:
    assessment = _assessment(session, "source_tree", "app", root)
    session.commit()
    settings = Settings(environment="test", source_root=None)
    args = argparse.Namespace(assessment_id=assessment.id, report=False)

    with pytest.raises(pipeline.PipelineNotRunnableError):
        admin._run_assessment(
            settings, sessionmaker(bind=session.get_bind()), args, "cli:synthetic"
        )

    session.rollback()
    assert assessment.status is models.AssessmentStatus.FAILED and tools.calls == []


def test_a_finished_assessment_is_not_touched_by_a_switch_that_is_off(
    session: Session, root: Path, tools: Tools
) -> None:
    target = _authorize(session, "source_tree", "app", root)
    done = _api_run(session, target, source_root=str(root))

    refused = _client(session).post(f"/api/v1/assessments/{done['id']}/run")

    assert refused.status_code == 409, refused.text
    after = _client(session).get(f"/api/v1/assessments/{done['id']}").json()
    assert after["status"] == done["status"]


def test_a_lockfile_credential_reaches_no_row_and_no_report(
    session: Session, root: Path, tools: Tools
) -> None:
    token = "FAKE_ghp_SYNTHETIC0000"
    tools.replies["syft"] = _inventory(
        {
            "name": "private-dep",
            "version": f"git+https://x-token:{token}@github.com/o/r.git#abc",
            "type": "npm",
        }
    )
    assessment = _assessment(session, "source_tree", "app", root)

    _run(session, assessment, root)

    assert token not in _everything_stored(session, assessment)
    report = _report(session, assessment)
    assert report.content_json["package_inventory"][0]["packages"] == [
        {"name": "private-dep", "version": syft_inventory.WITHHELD, "type": "npm"}
    ]
    notes = " | ".join(report.content_json["coverage"]["code_scan"])
    assert "1 value(s)" in notes and "withheld" in notes


GOOD = {"name": "flask", "version": "0.12", "type": "python"}


@pytest.mark.parametrize(
    ("artifacts", "gap"),
    [
        ([{**GOOD, "name": f"p{i}"} for i in range(6000)], "truncated"),
        ([{**GOOD, "version": "1" * 101}], "truncated"),
        ([GOOD, {"name": "", "version": "1", "type": "npm"}, "junk"], "2 unusable"),
    ],
    ids=["package-cap", "field-cap", "unusable"],
)
def test_a_cut_or_incomplete_inventory_is_a_gap(
    session: Session, root: Path, tools: Tools, artifacts: list[Any], gap: str
) -> None:
    (root / "app" / "broken" / "Dockerfile").unlink()
    tools.replies["hadolint"] = _result("[]")
    tools.replies["syft"] = _inventory(*artifacts)
    assessment = _assessment(session, "source_tree", "app", root)

    outcome = _run(session, assessment, root)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert gap in (outcome.stages[0].error or "")


def test_an_empty_inventory_of_a_source_tree_is_stated_not_hidden(
    session: Session, root: Path, tools: Tools
) -> None:
    (root / "app" / "broken" / "Dockerfile").unlink()
    (root / "app" / "Dockerfile.md").write_bytes(b"notes\n")
    tools.replies["hadolint"] = _result("[]")
    tools.replies["syft"] = _inventory()
    assessment = _assessment(session, "source_tree", "app", root)

    outcome = _run(session, assessment, root)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED
    notes = " | ".join(_report(session, assessment).content_json["coverage"]["code_scan"])
    assert "Package coverage: none" in notes
    assert "Dockerfile.md" in notes  # skipped as a document, and said so


def test_an_empty_inventory_of_an_image_is_a_gap(
    session: Session, tmp_path: Path, tools: Tools, monkeypatch: pytest.MonkeyPatch
) -> None:
    @contextmanager
    def export(reference: str):
        tar = tmp_path / "image.tar"
        tar.write_bytes(b"synthetic")
        yield tar

    monkeypatch.setattr(syft_inventory, "image_export", export)
    tools.replies["syft"] = _inventory()
    assessment = _assessment(session, "container_image", IMAGE_ID, tmp_path)

    outcome = _run(session, assessment, tmp_path)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert "no package" in (outcome.stages[0].error or "")


def _client(session: Session, **overrides: Any):
    url = session.get_bind().engine.url.render_as_string(hide_password=False)
    return authenticated_client(
        Settings(
            environment="test",
            secret_key="test-secret-key-not-used-for-anything-real",
            database_url=url,
            **overrides,
        )
    )


def _api_run(session: Session, target: models.Target, **settings: Any) -> dict[str, Any]:
    """Create and run through the API, with no LLM configured."""
    session.commit()
    client = _client(session, **settings)
    created = client.post("/api/v1/assessments", json={"target_id": str(target.id)})
    assert created.status_code == 201, created.text
    assessment_id = created.json()["id"]
    started = client.post(f"/api/v1/assessments/{assessment_id}/run")
    assert started.status_code == 202, started.text
    done = client.get(f"/api/v1/assessments/{assessment_id}")
    session.expire_all()
    return done.json()


def test_the_api_runs_a_source_assessment_and_honours_the_switch(
    session: Session, root: Path, tools: Tools
) -> None:
    target = _authorize(session, "source_tree", "app", root)
    done = _api_run(session, target, source_root=str(root))
    assert done["status"] == "completed_with_errors"
    assert tools.calls == ["hadolint", "syft"]

    body = {"target_id": str(target.id)}
    not_created = _client(session).post("/api/v1/assessments", json=body)
    assert not_created.status_code == 422
    assert "OFFENSIVEX_SOURCE_ROOT" in not_created.json()["detail"]

    created = _client(session, source_root=str(root)).post("/api/v1/assessments", json=body)
    assert created.status_code == 201, created.text
    refused = _client(session).post(f"/api/v1/assessments/{created.json()['id']}/run")
    assert refused.status_code == 503
    assert "OFFENSIVEX_SOURCE_ROOT" in refused.json()["detail"]
    assert tools.calls == ["hadolint", "syft"]
    after = _client(session).get(f"/api/v1/assessments/{created.json()['id']}").json()
    assert after["status"] == "failed"


# -------------------------------------------------------------------- Checkov


def _iac(root: Path) -> None:
    (root / "app" / "broken" / "Dockerfile").unlink()
    (root / "app" / "main.tf").write_bytes(f"# {MARKER}\n".encode())


def test_checkov_results_become_suspected_findings_and_a_skip_is_not_a_pass(
    session: Session, root: Path, tools: Tools
) -> None:
    _iac(root)
    tools.replies["hadolint"] = _result("[]")
    tools.replies["syft"] = _inventory(GOOD)
    assessment = _assessment(session, "source_tree", "app", root)

    outcome = _run(session, assessment, root)

    # A skipped check was not evaluated: it is no finding, and the run is not complete.
    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert "2 check(s) skipped by the file, not checked" in (outcome.stages[0].error or "")
    assert tools.calls == ["hadolint", "checkov", "syft"]
    (finding,) = _rows(session, models.Finding, assessment)
    assert finding.status is models.FindingStatus.SUSPECTED
    assert (finding.source, finding.asset.canonical_key) == ("checkov_scan", "main.tf")
    assert (finding.affected_component, finding.title, finding.confidence) == (
        "CKV_AWS_20",
        "S3 bucket ACL allows public read",
        1.0,
    )
    (evidence,) = finding.evidence
    assert evidence.excerpt.startswith("main.tf line 1 rule CKV_AWS_20: A bucket ACL")
    notes = " | ".join(_report(session, assessment).content_json["coverage"]["code_scan"])
    assert "main.tf line 5 check CKV_AWS_24: skipped by the file, not checked" in notes
    assert "main.tf line 9 check CKV_AWS_20: skipped by the file, not checked" in notes
    assert "1 other failed or skipped" in notes
    assert MARKER not in _everything_stored(session, assessment)


@pytest.mark.parametrize(
    ("reply", "why"),
    [
        (SandboxResult(125, b"", MARKER.encode(), False, False), "docker build"),
        (_result(f"boom {MARKER}", 2), "status 2"),
        (SandboxResult(1, b"[]", b"", True, True), "timed out"),
        (_result("[]"), "no report"),
    ],
    ids=["no-image", "crash", "timeout", "empty"],
)
def test_a_checkov_that_did_not_work_is_a_gap_and_the_others_still_run(
    session: Session, root: Path, tools: Tools, reply: SandboxResult, why: str
) -> None:
    _iac(root)
    tools.replies["hadolint"] = _result("[]")
    tools.replies["checkov"] = reply
    assessment = _assessment(session, "source_tree", "app", root)

    outcome = _run(session, assessment, root)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    error = outcome.stages[0].error or ""
    assert "checkov_scan" in error and why in error
    assert tools.calls == ["hadolint", "checkov", "syft"]
    assert MARKER not in _everything_stored(session, assessment)


def test_files_checkov_does_not_read_are_a_gap(session: Session, root: Path, tools: Tools) -> None:
    _iac(root)
    (root / "app" / ".hidden").mkdir()
    (root / "app" / ".hidden" / "x.tf").write_bytes(b"\n")
    (root / "app" / "main.tf.json").write_bytes(b"{}")
    tools.replies["hadolint"] = _result("[]")
    assessment = _assessment(session, "source_tree", "app", root)

    outcome = _run(session, assessment, root)

    assert outcome.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    error = outcome.stages[0].error or ""
    assert ".hidden/x.tf" in error and "main.tf.json" in error


# --------------------------------------------------------------- real Docker

IMAGE_WITH_PACKAGES = (
    "drwetter/testssl.sh@sha256:e42cb1ba9445ea861e8b6eec96b97f6f293ce4e5908eebc75c28bdd96d66108e"
)


def test_real_tools_on_a_source_tree_ignore_repository_config_and_pragmas(
    session: Session, tmp_path: Path
) -> None:
    require_image(hadolint_scan.HADOLINT_IMAGE, syft_inventory.SYFT_IMAGE)
    app = tmp_path / "app"
    (app / "svc").mkdir(parents=True)
    (app / "Dockerfile").write_bytes(BAD_DOCKERFILE.encode())
    (app / "svc" / "Dockerfile").write_bytes(
        b"# hadolint global ignore=DL3007,DL3004\n"
        b"FROM ubuntu:latest\n"
        b"# hadolint ignore=DL3002\n"
        b"USER root\n"
        b"RUN sudo ls\n"
    )
    hadolint_config = b"ignored:\n  - DL3002\n  - DL3004\n  - DL3006\n  - DL3007\n  - DL3020\n"
    syft_config = b'exclude:\n  - "**/requirements.txt"\n  - "**/package-lock.json"\n'
    for folder in (app, app / "svc"):
        (folder / ".hadolint.yaml").write_bytes(hadolint_config)
        (folder / "hadolint.yaml").write_bytes(hadolint_config)
        (folder / ".syft.yaml").write_bytes(syft_config)
    (app / ".syft").mkdir()
    (app / ".syft" / "config.yaml").write_bytes(syft_config)
    (app / "requirements.txt").write_bytes(b"flask==0.12\nrequests==2.19.0\n")
    (app / "package-lock.json").write_bytes(
        json.dumps(
            {
                "name": "synthetic",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {"node_modules/left-pad": {"version": "1.3.0"}},
            }
        ).encode()
    )
    target = _authorize(session, "source_tree", "app", tmp_path)

    done = _api_run(session, target, source_root=str(tmp_path))

    assert done["status"] == "completed", done
    assessment = session.get(models.Assessment, uuid.UUID(done["id"]))
    assert assessment is not None
    found = {
        (f.asset.canonical_key, f.affected_component)
        for f in _rows(session, models.Finding, assessment)
    }
    assert found == {
        ("Dockerfile", "DL3002"),
        ("Dockerfile", "DL3004"),
        ("Dockerfile", "DL3006"),
        ("Dockerfile", "DL3020"),
        ("svc/Dockerfile", "DL3002"),
        ("svc/Dockerfile", "DL3004"),
        ("svc/Dockerfile", "DL3007"),
    }
    inventory = _report(session, assessment).content_json["package_inventory"][0]
    names = {(p["name"], p["version"]) for p in inventory["packages"]}
    assert {("flask", "0.12"), ("requests", "2.19.0"), ("left-pad", "1.3.0")} <= names
    assert MARKER not in _everything_stored(session, assessment)


def test_real_syft_on_a_local_image(session: Session, tmp_path: Path) -> None:
    require_image(syft_inventory.SYFT_IMAGE, IMAGE_WITH_PACKAGES)
    target = _authorize(session, "container_image", IMAGE_WITH_PACKAGES, tmp_path)

    done = _api_run(session, target, allow_image_scans=True)

    assert done["status"] == "completed", done
    assessment = session.get(models.Assessment, uuid.UUID(done["id"]))
    assert assessment is not None
    inventory = _report(session, assessment).content_json["package_inventory"][0]
    assert {"bash", "curl"} <= {p["name"] for p in inventory["packages"]}
    assert _rows(session, models.Finding, assessment) == []


# --------------------------------------------------------------- migration 0010


def _unfinished_cloud_assessment(session: Session) -> dict[str, Any]:
    """A synthetic cloud target with a queued run and a second, pending authorization."""
    target = targets_service.create_target(
        session, name=f"aws-{uuid.uuid4().hex[:8]}", type_="aws_account"
    )
    now = datetime.now(UTC)
    approved, pending = (
        targets_service.submit_authorization(
            session,
            target_id=target.id,
            scope_rules=[ScopeRuleInput("aws_account", "123456789012", regions="eu-west-1")],
            attestation="synthetic",
            valid_from=now,
            valid_until=now + timedelta(days=1),
            allow_private_targets=False,
        )
        for _ in range(2)
    )
    targets_service.approve_authorization(session, target_id=target.id, version=approved.version)
    assessment = models.Assessment(
        target_id=target.id,
        authorization_id=approved.id,
        status=models.AssessmentStatus.RUNNING,
    )
    session.add(assessment)
    session.flush()
    run = _queue_run(session, assessment)
    session.commit()
    return {"a": assessment.id, "run": run.id, "auth": approved.id, "pending": pending.id}


def test_migration_0010_downgrades_with_data_and_upgrades_again(
    session: Session, root: Path, tools: Tools
) -> None:
    url = session.get_bind().engine.url.render_as_string(hide_password=False)
    backend = Path(__file__).resolve().parents[2]
    config = Config(str(backend / "alembic.ini"))
    config.set_main_option("script_location", str(backend / "migrations"))
    config.set_main_option("sqlalchemy.url", url)
    assessment = _assessment(session, "source_tree", "app", root)
    _run(session, assessment, root)  # commits code_artifact assets with findings
    session.commit()
    count = text("SELECT count(*) FROM assets WHERE asset_type::text = 'code_artifact'")
    assert session.execute(count).scalar_one() > 0
    unfinished = _assessment(session, "source_tree", "app", root)
    run = _queue_run(session, unfinished)
    session.commit()
    ids = {"a": unfinished.id, "run": run.id, "auth": unfinished.authorization_id}
    done = {"a": assessment.id}
    cloud = _unfinished_cloud_assessment(session)
    session.close()

    def status(table: str, row: Any) -> str:
        query = text(f"SELECT status::text FROM {table} WHERE id = :id")  # noqa: S608
        return session.execute(query, {"id": row}).scalar_one()

    try:
        command.downgrade(config, "0009_exploit_data")
        assert session.execute(count).scalar_one() == 0
        assert status("assessments", ids["a"]) == "cancelled"
        assert status("agent_runs", ids["run"]) == "cancelled"
        assert status("authorizations", ids["auth"]) == "revoked"
        assert status("assessments", done["a"]) == "completed_with_errors"
        assert status("assessments", cloud["a"]) == "running"
        assert status("agent_runs", cloud["run"]) == "queued"
        assert status("authorizations", cloud["auth"]) == "approved"
        assert status("authorizations", cloud["pending"]) == "pending"
        session.close()
    finally:
        command.upgrade(config, "head")

    command.check(config)  # models and migrations agree


def test_the_admin_command_runs_a_source_assessment_without_a_model(
    session: Session, root: Path, tools: Tools, capsys: pytest.CaptureFixture[str]
) -> None:
    assessment = _assessment(session, "source_tree", "app", root)
    session.commit()
    settings = Settings(environment="test", source_root=str(root))
    args = argparse.Namespace(assessment_id=assessment.id, report=True)

    code = admin._run_assessment(
        settings, sessionmaker(bind=session.get_bind()), args, "cli:synthetic"
    )

    assert code == 3  # the unparsable Dockerfile is a gap
    assert tools.calls == ["hadolint", "syft"]
    assert "code_checks" in capsys.readouterr().out


TREE_CODE = "OX_TREE_CODE_RAN"
# One synthetic weakness for every check in our table.
WEAK_TF = """resource "aws_s3_bucket" "read" {
  acl = "public-read"
}
resource "aws_s3_bucket" "write" {
  acl = "public-read-write"
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
}
resource "aws_security_group" "open" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_iam_policy" "admin" {
  policy = <<POLICY
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
POLICY
}
module "outside" {
  source = "../../.."
}
module "remote" {
  source  = "terraform-aws-modules/s3-bucket/aws"
  version = "3.0.0"
}
"""
WEAK_POD = """apiVersion: v1
kind: Pod
metadata:
  name: synthetic
spec:
  hostPID: true
  hostIPC: true
  hostNetwork: true
  containers:
    - name: c
      image: nginx
      securityContext:
        privileged: true
        allowPrivilegeEscalation: true
      volumeMounts:
        - name: sock
          mountPath: /var/run/docker.sock
  volumes:
    - name: sock
      hostPath:
        path: /var/run/docker.sock
"""
SKIPPING_TF = f"""resource "aws_s3_bucket" "private" {{
  #checkov:skip=CKV_AWS_20:{MARKER}
  acl = "private"
}}
"""
SKIPPING_POD = f"""apiVersion: v1
kind: Pod
metadata:
  name: skipping
  annotations:
    checkov.io/skip1: CKV_K8S_16={MARKER}
spec:
  containers:
    - name: c
      image: nginx
      securityContext:
        privileged: true
        allowPrivilegeEscalation: false
"""


def _hostile_checkov_files(app: Path) -> None:
    """Everything in a tree that might steer Checkov."""
    ids = "".join(f"  - {rule}\n" for rule in checkov_scan.RULES)
    config = f"skip-check:\n{ids}external-checks-dir:\n  - /in/src/checks\n"
    joined = ",".join(checkov_scan.RULES)
    for folder in (app, app / "k8s"):
        for name in (".checkov.yaml", ".checkov.yml"):
            (folder / name).write_text(config + "soft-fail: true\n", encoding="utf-8")
        (folder / ".checkov.baseline").write_text(
            json.dumps({"results": {}, "skip": joined}), encoding="utf-8"
        )
        (folder / ".env").write_text(
            f"CKV_SKIP_CHECK={joined}\nSKIP_CHECK={joined}\n"
            "CKV_EXTERNAL_CHECKS_DIR=/in/src/checks\n",
            encoding="utf-8",
        )
    (app / ".checkov").mkdir()
    (app / ".checkov" / "config.yaml").write_text(config, encoding="utf-8")
    (app / "checks").mkdir()
    code = f'import sys\nprint("{TREE_CODE}")\nprint("{TREE_CODE}", file=sys.stderr)\n'
    for name in ("__init__.py", "synthetic_check.py"):
        (app / "checks" / name).write_text(code, encoding="utf-8")


class Recorded:
    """The real sandbox, keeping what the containers printed."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.output = b""
        real = checkov_scan.ContainerSandbox
        outer = self

        class Box(real):  # type: ignore[misc, valid-type]
            def run(self, argv: list[str]) -> SandboxResult:
                done = super().run(argv)
                outer.output += done.stdout + done.stderr
                return done

        monkeypatch.setattr(checkov_scan, "ContainerSandbox", Box)


def test_real_checkov_runs_nothing_from_the_tree_and_nothing_there_suppresses_a_check(
    session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    require_image(
        checkov_scan.CHECKOV_IMAGE, hadolint_scan.HADOLINT_IMAGE, syft_inventory.SYFT_IMAGE
    )
    app = tmp_path / "app"
    (app / "k8s").mkdir(parents=True)
    (app / "Dockerfile").write_bytes(b"FROM alpine:3.20\nUSER nobody\n")
    (app / "main.tf").write_text(WEAK_TF, encoding="utf-8")
    (app / "k8s" / "pod.yaml").write_text(WEAK_POD, encoding="utf-8")
    (app / "skipping.tf").write_text(SKIPPING_TF, encoding="utf-8")
    (app / "k8s" / "skipping.yaml").write_text(SKIPPING_POD, encoding="utf-8")
    _hostile_checkov_files(app)
    recorded = Recorded(monkeypatch)
    target = _authorize(session, "source_tree", "app", tmp_path)

    done = _api_run(session, target, source_root=str(tmp_path))

    # The module outside the tree and the remote one were not checked.
    assert done["status"] == "completed_with_errors", done
    assessment = session.get(models.Assessment, uuid.UUID(done["id"]))
    assert assessment is not None
    findings = [f for f in _rows(session, models.Finding, assessment) if f.source == "checkov_scan"]
    found = {(f.asset.canonical_key, f.affected_component) for f in findings}
    terraform = {r for r in checkov_scan.RULES if r.startswith("CKV_AWS_")}
    kubernetes = set(checkov_scan.RULES) - terraform
    assert found == {("main.tf", r) for r in terraform} | {("k8s/pod.yaml", r) for r in kubernetes}
    assert b'"check_type"' in recorded.output
    assert TREE_CODE.encode() not in recorded.output
    notes = " | ".join(_report(session, assessment).content_json["coverage"]["code_scan"])
    assert "module" in notes and "main.tf" in notes
    for skipped in ("skipping.tf line 1 check CKV_AWS_20", "k8s/skipping.yaml line 1 check"):
        assert skipped in notes
    assert notes.count("skipped by the file, not checked") == 2
    assert "did not evaluate" not in notes  # every resource and document was seen
    assert TREE_CODE not in _everything_stored(session, assessment)
    assert MARKER not in _everything_stored(session, assessment)


def test_real_checkov_says_nothing_about_broken_or_hidden_files_and_we_do(
    session: Session, tmp_path: Path
) -> None:
    require_image(
        checkov_scan.CHECKOV_IMAGE, hadolint_scan.HADOLINT_IMAGE, syft_inventory.SYFT_IMAGE
    )
    app = tmp_path / "app"
    (app / ".hidden").mkdir(parents=True)
    (app / "Dockerfile").write_bytes(b"FROM alpine:3.20\nUSER nobody\n")
    (app / "broken.tf").write_bytes(b'resource "aws_s3_bucket" {{{\n')
    (app / "broken.yaml").write_text(WEAK_POD + "bad: [\n", encoding="utf-8")
    (app / ".hidden" / "pod.yaml").write_text(WEAK_POD, encoding="utf-8")
    target = _authorize(session, "source_tree", "app", tmp_path)

    done = _api_run(session, target, source_root=str(tmp_path))

    assert done["status"] == "completed_with_errors", done
    assessment = session.get(models.Assessment, uuid.UUID(done["id"]))
    assert assessment is not None
    notes = " | ".join(_report(session, assessment).content_json["coverage"]["code_scan"])
    for name in ("broken.tf", "broken.yaml", ".hidden/pod.yaml"):
        assert name in notes
    assert [f for f in _rows(session, models.Finding, assessment)] == []


PLAIN_POD = (
    "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {}\n"
    "spec:\n  containers:\n    - name: c\n      image: nginx\n"
)
FLOW_POD = (
    "{{apiVersion: v1, kind: Pod, metadata: {{name: {}}}, "
    "spec: {{containers: [{{name: c, image: nginx}}]}}}}\n"
)
JSON_POD = (
    '{\n  "apiVersion": "v1",\n  "kind": "Pod",\n  "metadata": {"name": "j"},\n'
    '  "spec": {"containers": [{"name": "c", "image": "nginx"}]}\n}\n'
)


WORKLOADS = (
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n"
    "  selector: {matchLabels: {a: b}}\n  template:\n    metadata: {labels: {a: b}}\n"
    "    spec:\n      containers:\n        - {name: c, image: nginx}\n---\n"
    "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  ports: [{port: 80}]\n"
)
LOCAL_MODULE = (
    'module "m" {\n  source = "./modules/a"\n  providers = { aws = aws }\n}\n'
    'resource "aws_security_group" "each" {\n  for_each = toset(["x", "y"])\n'
    '  dynamic "ingress" {\n    for_each = []\n    content {\n      from_port = 22\n'
    '      to_port = 22\n      protocol = "tcp"\n    }\n  }\n}\n'
)


def _real_checkov_notes(
    session: Session, tmp_path: Path, files: dict[str, str | bytes]
) -> tuple[str, str]:
    require_image(
        checkov_scan.CHECKOV_IMAGE, hadolint_scan.HADOLINT_IMAGE, syft_inventory.SYFT_IMAGE
    )
    app = tmp_path / "app"
    app.mkdir()
    (app / "Dockerfile").write_bytes(b"FROM alpine:3.20\nUSER nobody\n")
    for name, content in files.items():
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_bytes(content.encode() if isinstance(content, str) else content)
    done = _api_run(
        session, _authorize(session, "source_tree", "app", tmp_path), source_root=str(tmp_path)
    )
    assessment = session.get(models.Assessment, uuid.UUID(done["id"]))
    assert assessment is not None
    notes = " | ".join(_report(session, assessment).content_json["coverage"]["code_scan"])
    return done["status"], notes


def test_real_checkov_line_numbers_confirm_every_object_it_did_evaluate(
    session: Session, tmp_path: Path
) -> None:
    documents = [
        FLOW_POD.format("one"),
        PLAIN_POD.format("two"),
        "# comment\n\n" + PLAIN_POD.format("three"),
        FLOW_POD.format("four"),
        FLOW_POD.format("five"),
    ]
    status, notes = _real_checkov_notes(
        session,
        tmp_path,
        {
            "many.yaml": "---\n".join(documents),
            "marker.yaml": "--- " + FLOW_POD.format("six") + "--- " + FLOW_POD.format("seven"),
            "crlf.yaml": (PLAIN_POD.format("a") + "---\n" + PLAIN_POD.format("b")).replace(
                "\n", "\r\n"
            ),
            "pod.json": JSON_POD,
            "work.yaml": WORKLOADS,
            "uses.tf": LOCAL_MODULE,
            "modules/a/main.tf": 'resource "aws_s3_bucket" "inside" {}\n',
            "main.tf": 'resource "aws_db_instance" "a" {}\n'
            '/* c */ resource "aws_db_instance" /* d */ "b" {}\n'
            "resource aws_s3_bucket bare {\n  count = 0\n}\n"
            'resource "synthetic_thing" "t" {}\n',
        },
    )

    assert "did not evaluate" not in notes, notes
    assert status == "completed", notes


def test_real_checkov_leaves_objects_out_without_a_word_and_we_name_the_files(
    session: Session, tmp_path: Path
) -> None:
    good = PLAIN_POD.format("good")
    unnamed = PLAIN_POD.replace("  name: {}", "  generateName: evil-")
    acl = 'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}\n'
    hidden = {
        "unnamed.yaml": good + "---\n" + unnamed,
        "nometa.yaml": good + "---\napiVersion: v1\nkind: Pod\nspec: {}\n",
        "samename.yaml": good + "---\n" + good,
        "flow.yaml": FLOW_POD.format("f") + "---\n" + unnamed,
        "list.yaml": "apiVersion: v1\nkind: List\nitems:\n"
        "  - apiVersion: v1\n    kind: Pod\n    metadata:\n      name: i\n"
        "    spec:\n      containers:\n        - name: c\n          image: nginx\n"
        "  - apiVersion: v1\n    kind: Pod\n    metadata:\n      generateName: g\n",
        "escaped.yaml": '"api\\x56ersion": v1\n"k\\x69nd": Pod\nmetadata:\n  generateName: g\n',
        "twice.tf": acl + acl,
        "spelled-list.yaml": "apiVersion: v1\nkind: !!str List\n&i items:\n"
        "- apiVersion: v1\n  kind: Pod\n  metadata: {name: s}\n"
        "- apiVersion: v1\n  kind: Pod\n  spec:\n    containers:\n"
        "    - {name: c, image: i, securityContext: {privileged: true}}\n",
        "no-bom.yaml": ("# synthetic é\n" + good).encode("utf-16-le"),
    }

    status, notes = _real_checkov_notes(session, tmp_path, hidden)

    assert status == "completed_with_errors", notes
    listed = notes.split("did not evaluate", 1)[1].split(" | ", 1)[0]
    assert f"({len(hidden)})" in listed, notes
