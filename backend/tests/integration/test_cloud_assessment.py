"""AWS checks and the cloud assessment run (ADR-028), against `moto` only.
The autouse fixture makes a missing mock fail rather than reach real AWS."""

from __future__ import annotations

import json
import logging
import os
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import pytest
from sqlalchemy import create_engine, text, update
from sqlalchemy.orm import Session

from offensivex.cli import _parse_rule
from offensivex.core.config import Settings
from offensivex.core.logging import configure_logging
from offensivex.db import models
from offensivex.db.base import Base
from offensivex.services import assessments as assessments_service
from offensivex.services import reports as reports_service
from offensivex.services import targets as targets_service
from offensivex.services.cloud_run import cloud_registry
from offensivex.services.events import list_assessment_events
from offensivex.services.findings import override_finding_status
from offensivex.services.pipeline import PipelineNotRunnableError, run_assessment
from offensivex.services.scope import ScopeRuleInput, ScopeValidationError
from offensivex.tools.adapters import cloud_aws
from offensivex.tools.registry import ScopeViolationError
from tests.integration.auth_support import authenticated_client

boto3 = pytest.importorskip("boto3")
BaseClient = pytest.importorskip("botocore.client").BaseClient
Loader = pytest.importorskip("botocore.loaders").Loader
ClientError = pytest.importorskip("botocore.exceptions").ClientError
mock_aws = pytest.importorskip("moto").mock_aws

pytestmark = pytest.mark.integration

ACCOUNT = "123456789012"  # moto's default account
HOME, ELSEWHERE = "eu-west-1", "us-east-1"
UNLISTED = "ap-southeast-2"  # never the endpoint of a global call, unlike ELSEWHERE
ALL_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


@pytest.fixture(autouse=True)
def fake_aws(monkeypatch: pytest.MonkeyPatch, tmp_path):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "synthetic-not-a-credential")
    endpoints = [name for name in os.environ if name.upper().startswith("AWS_ENDPOINT_URL")]
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", *endpoints):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    with mock_aws():
        yield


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


def _bucket(name: str, region: str, block: dict[str, bool] | None = None) -> None:
    s3 = boto3.client("s3", region_name=region)
    kwargs: dict[str, Any] = {"Bucket": name}
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    if block:
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=block)


def _open_group(port: int, region: str = HOME) -> str:
    ec2 = boto3.client("ec2", region_name=region)
    group = ec2.create_security_group(GroupName=f"g{port}", Description="synthetic")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    return group


def _assessment(
    session: Session,
    account: str = ACCOUNT,
    regions: str = HOME,
    extra_rules: tuple[ScopeRuleInput, ...] = (),
) -> models.Assessment:
    target = targets_service.create_target(
        session, name=f"aws-{uuid.uuid4().hex[:8]}", type_="aws_account"
    )
    now = datetime.now(UTC)
    authorization = targets_service.submit_authorization(
        session,
        target_id=target.id,
        scope_rules=[ScopeRuleInput("aws_account", account, regions=regions), *extra_rules],
        attestation="synthetic account served by moto",
        valid_from=now,
        valid_until=now + timedelta(days=1),
        allow_private_targets=False,
    )
    targets_service.approve_authorization(
        session, target_id=target.id, version=authorization.version
    )
    assessment = models.Assessment(
        target_id=target.id,
        authorization_id=authorization.id,
        status=models.AssessmentStatus.RUNNING,
    )
    session.add(assessment)
    session.flush()
    return assessment


def _run(session: Session, assessment: models.Assessment):
    return run_assessment(session, assessment=assessment, llm_provider=None, cloud_enabled=True)


def _findings(session: Session, assessment: models.Assessment) -> list[models.Finding]:
    return session.query(models.Finding).filter_by(assessment_id=assessment.id).all()


def _executions(session: Session, assessment: models.Assessment) -> list[models.ToolExecution]:
    return (
        session.query(models.ToolExecution)
        .join(models.AgentRun)
        .filter(models.AgentRun.assessment_id == assessment.id)
        .all()
    )


def test_only_read_operations_are_allowed_and_others_are_refused_unsent() -> None:
    # Pinned exactly: a prefix check would let `get_object` in.
    assert cloud_aws.ALLOWED_OPERATIONS == {
        "sts": {"get_caller_identity"},
        "s3": {"list_buckets", "get_bucket_location", "get_public_access_block"},
        "s3control": {"get_public_access_block"},
        "ec2": {"describe_security_groups"},
        "iam": {"get_account_summary"},
    }

    _bucket("untouched", HOME)
    with pytest.raises(PermissionError):
        cloud_aws.ReadOnlyAws().call("s3", "put_object", HOME, Bucket="untouched", Key="k")
    assert boto3.client("s3", region_name=HOME).list_objects_v2(Bucket="untouched")["KeyCount"] == 0


def test_a_run_records_evidence_backed_findings_and_leaves_them_unconfirmed(
    session: Session,
) -> None:
    _bucket("open-bucket", HOME)
    _bucket("blocked-bucket", HOME, ALL_ON)
    _bucket("far-away", ELSEWHERE)
    group = _open_group(22)
    _open_group(443)  # not an admin port
    assessment = _assessment(session)

    result = _run(session, assessment)

    assert result.final_status is models.AssessmentStatus.COMPLETED, result.failures
    findings = _findings(session, assessment)
    keys = sorted(session.get(models.Asset, f.asset_id).canonical_key for f in findings)
    assert "arn:aws:s3:::open-bucket" in keys
    assert f"ec2:{HOME}:{group}" in keys
    assert not any("blocked-bucket" in k or "far-away" in k for k in keys)
    assert f"iam:{ACCOUNT}:root" in keys  # moto's root account has no MFA
    for finding in findings:
        assert finding.status is models.FindingStatus.SUSPECTED
        evidence = session.query(models.Evidence).filter_by(finding_id=finding.id).all()
        assert evidence and all(e.tool_execution_id for e in evidence)
    far = (
        session.query(models.Asset)
        .filter_by(assessment_id=assessment.id, canonical_key="arn:aws:s3:::far-away")
        .one()
    )
    assert far.scope_state is models.AssetScopeState.OUT_OF_SCOPE
    # SUSPECTED cannot be confirmed: the state machine is not loosened for cloud.
    with pytest.raises(ValueError):
        override_finding_status(
            session, finding_id=findings[0].id, new_status=models.FindingStatus.CONFIRMED
        )


def test_an_account_level_block_suppresses_bucket_findings(session: Session) -> None:
    _bucket("covered", HOME)
    boto3.client("s3control", region_name="us-east-1").put_public_access_block(
        AccountId=ACCOUNT, PublicAccessBlockConfiguration=ALL_ON
    )
    assessment = _assessment(session)

    _run(session, assessment)

    assert not [f for f in _findings(session, assessment) if f.source == "cloud_s3_check"]


def test_the_wrong_account_stops_the_run_before_any_check(session: Session) -> None:
    _bucket("open-bucket", HOME)
    assessment = _assessment(session, account="999999999999")

    result = _run(session, assessment)

    assert result.final_status is models.AssessmentStatus.FAILED
    assert _findings(session, assessment) == []
    (execution,) = _executions(session, assessment)  # nothing ran after the first refusal
    assert execution.scope_decision is models.ScopeDecision.DENIED


def test_a_check_that_cannot_run_is_never_a_pass(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_call = cloud_aws.ReadOnlyAws.call

    def deny_iam(self: Any, service: str, operation: str, region: str, **kwargs: Any) -> Any:
        if service == "iam":
            raise _denied("GetAccountSummary")
        return real_call(self, service, operation, region, **kwargs)

    monkeypatch.setattr(cloud_aws.ReadOnlyAws, "call", deny_iam)
    assessment = _assessment(session)

    result = _run(session, assessment)

    assert result.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert any("AccessDenied" in (s.error or "") for s in result.failures)


def test_a_report_never_sends_account_data_to_a_model(session: Session) -> None:
    _bucket("open-bucket", HOME)
    _bucket("far-away", ELSEWHERE)
    assessment = _assessment(session)
    _run(session, assessment)

    class _Exploding:
        name = "must-not-be-called"

        async def generate_structured(self, **_kwargs: Any) -> Any:
            raise AssertionError("cloud data was sent to a model")

    report = reports_service.generate_report(
        session,
        assessment_id=assessment.id,
        formats=["json", "markdown"],
        llm_provider=_Exploding(),
    )

    lines = report.content_markdown.splitlines()
    scope_line = next(line for line in lines if line.startswith("- include:"))
    assert "regions: eu" in scope_line and "ports" not in scope_line
    far = next(line for line in lines if "far" in line and line.startswith("- cloud"))
    assert "not assessed" in far

    assert report.provenance["ai_summary"] == {"status": "skipped", "reason": "cloud_assessment"}
    assert report.content_json["scope"]["scope_rules"][0]["regions"] == HOME
    assert "synthetic-not-a-credential" not in json.dumps(report.content_json)


def test_disabled_by_default(session: Session) -> None:
    assessment = _assessment(session)

    assert Settings(environment="test").cloud_enabled is False
    with pytest.raises(PipelineNotRunnableError, match="OFFENSIVEX_CLOUD_ENABLED"):
        run_assessment(session, assessment=assessment, llm_provider=None)
    assert _executions(session, assessment) == []


def test_the_run_route_needs_the_switch_but_no_model(session: Session) -> None:
    assessment = _assessment(session)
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

    path = f"/api/v1/assessments/{assessment.id}/run"
    refused = client().post(path)
    assert refused.status_code == 503
    assert "OFFENSIVEX_CLOUD_ENABLED" in refused.json()["detail"]

    accepted = client(cloud_enabled=True).post(path)
    assert accepted.status_code == 202
    session.expire_all()
    assert session.get(models.Assessment, assessment.id).status is (
        models.AssessmentStatus.COMPLETED
    )


def test_the_cli_reads_regions_for_account_rules() -> None:
    assert _parse_rule(f"aws_account:{ACCOUNT}@eu-west-1,us-east-1", exclusion=False) == {
        "rule_type": "aws_account",
        "pattern": ACCOUNT,
        "is_exclusion": False,
        "regions": "eu-west-1,us-east-1",
    }
    assert "ports" in _parse_rule("domain:localhost@8080", exclusion=False)


def test_rule_kinds_cannot_be_mixed_between_target_types(session: Session) -> None:
    now = datetime.now(UTC)
    cloud = targets_service.create_target(
        session, name=f"aws-{uuid.uuid4().hex[:8]}", type_="aws_account"
    )
    web = targets_service.create_target(
        session, name=f"web-{uuid.uuid4().hex[:8]}.test", type_="web_application"
    )
    aws_rule = ScopeRuleInput("aws_account", ACCOUNT, regions=HOME)
    for target, rules in (
        (cloud, [ScopeRuleInput("domain", "example.com")]),
        (web, [aws_rule]),
        (cloud, [aws_rule, ScopeRuleInput("aws_account", "999999999999", regions=HOME)]),
    ):
        with pytest.raises(ScopeValidationError):
            targets_service.submit_authorization(
                session,
                target_id=target.id,
                scope_rules=rules,
                attestation="a",
                valid_from=now,
                valid_until=now + timedelta(days=1),
                allow_private_targets=False,
            )


def _denied(operation: str, message: str = "synthetic") -> Exception:
    return ClientError({"Error": {"Code": "AccessDenied", "Message": message}}, operation)


def _spy(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str]]:
    """Every AWS request botocore is asked to make: (service, operation, region)."""
    calls: list[tuple[str, str, str]] = []
    real = BaseClient._make_api_call

    def record(self: Any, operation: str, params: Any) -> Any:
        calls.append((self.meta.service_model.service_name, operation, self.meta.region_name))
        return real(self, operation, params)

    monkeypatch.setattr(BaseClient, "_make_api_call", record)
    return calls


def _answer(monkeypatch: pytest.MonkeyPatch, answer: Callable[[str, str, str], Any | None]) -> None:
    """Replace some `ReadOnlyAws.call` results: `answer` returns None to pass
    through, an exception to raise it, or the response."""
    real = cloud_aws.ReadOnlyAws.call

    def call(self: Any, service: str, operation: str, region: str, **kwargs: Any) -> Any:
        response = answer(service, operation, region)
        if isinstance(response, Exception):
            raise response
        return real(self, service, operation, region, **kwargs) if response is None else response

    monkeypatch.setattr(cloud_aws.ReadOnlyAws, "call", call)


def _stored(session: Session) -> str:
    """Every row of every table, as text."""
    return "\n".join(
        row
        for table in Base.metadata.sorted_tables
        for row in session.scalars(
            text(f'SELECT row_to_json(t)::text FROM "{table.name}" t')  # noqa: S608
        )
    )


def _report(session: Session, assessment: models.Assessment) -> models.Report:
    return reports_service.generate_report(
        session, assessment_id=assessment.id, formats=["json", "markdown"], llm_provider=None
    )


def _coverage_section(report: models.Report) -> str:
    return report.content_markdown.split("\n## Coverage\n")[1].split("\n## ")[0]


@pytest.mark.parametrize("state", ["pending", "rejected", "expired", "revoked", "empty_scope"])
def test_an_unusable_authorization_means_no_aws_call(
    session: Session, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    assessment = _assessment(session)
    where = models.Authorization.id == assessment.authorization_id
    if state == "empty_scope":
        session.query(models.ScopeRule).filter_by(
            authorization_id=assessment.authorization_id
        ).delete()
    elif state == "expired":
        now = datetime.now(UTC)
        session.execute(
            update(models.Authorization)
            .where(where)
            .values(valid_from=now - timedelta(days=2), valid_until=now - timedelta(days=1))
        )
    else:
        session.execute(
            update(models.Authorization)
            .where(where)
            .values(status=models.AuthorizationStatus(state))
        )
    session.commit()
    calls = _spy(monkeypatch)

    result = _run(session, assessment)

    assert calls == []
    assert result.final_status is models.AssessmentStatus.FAILED
    assert _findings(session, assessment) == []
    # The run path may stop earlier (an empty scope names no account), so the
    # registry's own gate is asked directly too.
    with pytest.raises(ScopeViolationError):
        cloud_registry().execute(
            session,
            capability="cloud_iam_check",
            request={"account_id": ACCOUNT, "regions": HOME},
            assessment=assessment,
        )
    assert calls == []


def test_without_an_authorization_there_is_nothing_to_run(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An assessment cannot exist without one (NOT NULL foreign key).
    target = targets_service.create_target(
        session, name=f"aws-{uuid.uuid4().hex[:8]}", type_="aws_account"
    )
    calls = _spy(monkeypatch)

    with pytest.raises(assessments_service.ScopeNotAuthorizedError):
        assessments_service.create_assessment(session, target_id=target.id)

    assert calls == []


def test_an_unlisted_region_is_never_called(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bucket("near", HOME)
    _bucket("unlisted", UNLISTED)
    _open_group(22, UNLISTED)
    assessment = _assessment(session)
    calls = _spy(monkeypatch)

    _run(session, assessment)

    # us-east-1 and aws-global are the endpoints of account-wide calls.
    assert {region for _, _, region in calls} == {HOME, "us-east-1", "aws-global"}
    assert {r for _, op, r in calls if op == "DescribeSecurityGroups"} == {HOME}
    assert {r for s, op, r in calls if (s, op) == ("s3", "GetPublicAccessBlock")} == {HOME}


def test_an_excluded_region_stays_excluded_through_the_adapter(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _open_group(22, UNLISTED)
    assessment = _assessment(
        session,
        regions=f"{HOME},{UNLISTED}",
        extra_rules=(ScopeRuleInput("aws_account", ACCOUNT, True, regions=UNLISTED),),
    )
    calls = _spy(monkeypatch)

    _run(session, assessment)

    assert calls and UNLISTED not in {region for _, _, region in calls}
    calls.clear()
    # Asked for by name, the Scope Guard refuses it before any call.
    with pytest.raises(ScopeViolationError):
        cloud_registry().execute(
            session,
            capability="cloud_sg_check",
            request={"account_id": ACCOUNT, "regions": f"{HOME},{UNLISTED}"},
            assessment=assessment,
        )
    assert calls == []


def test_a_group_owned_by_another_account_is_out_of_scope(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    rule = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    shared = {"GroupId": "sg-shared", "OwnerId": "999999999999", "IpPermissions": [rule]}
    _answer(
        monkeypatch,
        lambda service, *_: {"SecurityGroups": [shared]} if service == "ec2" else None,
    )
    assessment = _assessment(session)

    _run(session, assessment)

    assert not [f for f in _findings(session, assessment) if f.source == "cloud_sg_check"]
    asset = (
        session.query(models.Asset)
        .filter_by(assessment_id=assessment.id, canonical_key=f"ec2:{HOME}:sg-shared")
        .one()
    )
    assert asset.scope_state is models.AssetScopeState.OUT_OF_SCOPE


def test_a_failed_identity_check_stops_everything_and_keeps_no_message(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = f"synthetic-helper-stderr-{uuid.uuid4().hex}"  # rows outlive the test
    asked: list[str] = []

    def fail(service: str, operation: str, region: str) -> Exception:
        asked.append(operation)
        return RuntimeError(f"credential helper: https://user:{marker}@proxy.invalid")

    _answer(monkeypatch, fail)
    assessment = _assessment(session)
    calls = _spy(monkeypatch)

    result = _run(session, assessment)

    assert asked == ["get_caller_identity"] and calls == []
    assert result.final_status is models.AssessmentStatus.FAILED
    assert "RuntimeError" in (result.stages[0].error or "")
    report = _report(session, assessment)
    assert marker not in _stored(session) + str(result) + report.content_markdown


def test_no_credential_value_is_stored_logged_or_reported(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
) -> None:
    run_id = uuid.uuid4().hex  # rows outlive the test, so each run needs its own values
    secrets = {
        "AWS_ACCESS_KEY_ID": f"AKIA{run_id[:16].upper()}",
        "AWS_SECRET_ACCESS_KEY": f"synthetic-secret-{run_id}",
        "AWS_SESSION_TOKEN": f"synthetic-session-{run_id}",
    }
    for name, value in secrets.items():
        monkeypatch.setenv(name, value)
    leaky = " ".join(secrets.values())
    _bucket("open-bucket", HOME)
    _bucket("denied-bucket", HOME)
    _open_group(22)
    real = BaseClient._make_api_call

    def fail_some(self: Any, operation: str, params: Any) -> Any:
        if operation == "GetAccountSummary":
            raise RuntimeError(leaky)
        if operation == "GetPublicAccessBlock" and params.get("Bucket") == "denied-bucket":
            raise _denied(operation, leaky)
        return real(self, operation, params)

    monkeypatch.setattr(BaseClient, "_make_api_call", fail_some)
    assessment = _assessment(session)
    # Alembic's fileConfig (run by the suite's migrations) disables existing loggers;
    # a server does not run it, so undo that or the libraries are silent here.
    for logger in list(logging.Logger.manager.loggerDict.values()):
        if isinstance(logger, logging.Logger):
            monkeypatch.setattr(logger, "disabled", False)
            monkeypatch.setattr(logger, "level", logging.NOTSET)

    try:
        configure_logging("DEBUG")
        caplog.set_level(logging.DEBUG)
        result = _run(session, assessment)
        report = _report(session, assessment)
    finally:
        configure_logging("INFO")

    assert result.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert _executions(session, assessment) and _findings(session, assessment)
    events = list_assessment_events(session, assessment_id=assessment.id)
    out, err = capfd.readouterr()
    places = {
        "database": _stored(session),
        "events": str(events),
        "stages": str(result),
        "logs": caplog.text + out + err,
        "report": json.dumps(report.content_json) + report.content_markdown,
    }
    leaks = [
        (where, name) for where, body in places.items() for name, v in secrets.items() if v in body
    ]
    assert leaks == []


@pytest.mark.parametrize("source", ["global", "service", "config_file"])
def test_configured_endpoint_overrides_are_ignored(
    monkeypatch: pytest.MonkeyPatch, tmp_path, source: str
) -> None:
    fake = "http://127.0.0.1:9"
    if source == "config_file":
        config = tmp_path / "config"
        config.write_text(
            f"[default]\nservices = lab\n[services lab]\nsts =\n  endpoint_url = {fake}\n"
        )
        monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    else:
        name = "AWS_ENDPOINT_URL" if source == "global" else "AWS_ENDPOINT_URL_STS"
        monkeypatch.setenv(name, fake)

    client = cloud_aws.ReadOnlyAws()._client("sts", HOME)  # builds only; no call

    assert client.meta.endpoint_url.endswith(".amazonaws.com")


def test_an_assumed_role_is_not_fetched_from_a_configured_endpoint(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    config = tmp_path / "config"
    config.write_text(
        f"[profile role]\nrole_arn = arn:aws:iam::{ACCOUNT}:role/synthetic\n"
        "source_profile = base\n[profile base]\n"
        "aws_access_key_id = synthetic\naws_secret_access_key = synthetic\n"
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_PROFILE", "role")
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:9")
    used: list[tuple[str, str]] = []
    real = BaseClient._make_api_call

    def record(self: Any, operation: str, params: Any) -> Any:
        used.append((operation, self.meta.endpoint_url))
        return real(self, operation, params)

    monkeypatch.setattr(BaseClient, "_make_api_call", record)

    cloud_aws.ReadOnlyAws().call("sts", "get_caller_identity", HOME)

    assert sorted(operation for operation, _ in used) == ["AssumeRole", "GetCallerIdentity"]
    assert all(url.endswith(".amazonaws.com") for _, url in used), used


def test_later_calls_use_the_credentials_the_identity_check_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Set here: starting moto replaces the credential variables.
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "synthetic-first-identity")
    aws = cloud_aws.ReadOnlyAws()
    aws.call("sts", "get_caller_identity", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "synthetic-other-identity")

    later = aws._client("ec2", HOME)

    assert later._request_signer._credentials.access_key == "synthetic-first-identity"


@pytest.mark.parametrize("summary", [{}, {"AccountMFAEnabled": 0}, {"AccountAccessKeysPresent": 1}])
def test_an_incomplete_account_summary_is_not_a_checked_root(
    session: Session, monkeypatch: pytest.MonkeyPatch, summary: dict[str, int]
) -> None:
    _answer(monkeypatch, lambda service, *_: {"SummaryMap": summary} if service == "iam" else None)
    assessment = _assessment(session)

    result = _run(session, assessment)

    assert result.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert f"iam:{ACCOUNT}:root not checked" in (result.stages[0].error or "")
    # What the summary does say is still reported.
    found = [f for f in _findings(session, assessment) if f.source == "cloud_iam_check"]
    assert len(found) == len(summary)


def test_a_failed_region_keeps_the_findings_of_the_others(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = _open_group(22, HOME)  # regions run in sorted order: eu-west-1 first
    _answer(
        monkeypatch,
        lambda service, _, region: (
            _denied("DescribeSecurityGroups") if (service, region) == ("ec2", ELSEWHERE) else None
        ),
    )
    assessment = _assessment(session, regions=f"{HOME},{ELSEWHERE}")

    result = _run(session, assessment)

    assert result.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    assert f"ec2:{ELSEWHERE} not checked (ClientError: AccessDenied)" in (
        result.stages[0].error or ""
    )
    keys = [
        session.get(models.Asset, f.asset_id).canonical_key
        for f in _findings(session, assessment)
        if f.source == "cloud_sg_check"
    ]
    assert keys == [f"ec2:{HOME}:{first}"]


def test_every_unchecked_resource_is_listed_under_coverage(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = [f"unchecked{'a' * 45}{i:02d}" for i in range(30)]
    long_name = "z" * 2000  # not a real bucket name: a response is not trusted to be short
    _answer(
        monkeypatch,
        lambda service, operation, _: (
            {"Buckets": [{"Name": n} for n in [*names, long_name]]}
            if operation == "list_buckets"
            else _denied("GetBucketLocation")
            if operation == "get_bucket_location"
            else None
        ),
    )
    assessment = _assessment(session)

    result = _run(session, assessment)
    report = _report(session, assessment)

    assert result.final_status is models.AssessmentStatus.COMPLETED_WITH_ERRORS
    section = _coverage_section(report)
    assert all(f"- Cloud scan: cloud\\_s3\\_check: arn:aws:s3:::{n} " in section for n in names)
    assert "z" * 400 in section and "z" * 501 not in section
    assert len(report.content_json["coverage"]["cloud_scan"]) == 31
    assert report.content_json["coverage"]["code_scan"] == []
    # The empty Attack Paths section names the failed stage; no Recon agent ran.
    assert "Failed stage: cloud\\_checks" in report.content_markdown
    assert "Failed stage: recon" not in report.content_markdown


@pytest.mark.parametrize("stop", ["first_identity", "later_identity", "revoked"])
def test_a_stopped_run_keeps_what_was_not_checked(
    session: Session, monkeypatch: pytest.MonkeyPatch, stop: str
) -> None:
    _bucket("denied-bucket", HOME)
    assessment = _assessment(session)
    identity_checks: list[str] = []

    def answer(service: str, operation: str, region: str) -> Exception | None:
        if operation == "get_caller_identity":
            identity_checks.append(operation)
            if stop == "first_identity" or (stop == "later_identity" and len(identity_checks) > 1):
                return RuntimeError("synthetic timeout")
        if operation == "get_bucket_location":
            if stop == "revoked":  # between the first check and the second
                session.execute(
                    update(models.Authorization)
                    .where(models.Authorization.id == assessment.authorization_id)
                    .values(status=models.AuthorizationStatus.REVOKED)
                )
            return _denied("GetBucketLocation")
        return None

    _answer(monkeypatch, answer)

    result = _run(session, assessment)
    section = _coverage_section(_report(session, assessment))

    assert result.final_status is models.AssessmentStatus.FAILED
    stopped = "not checked, the run stopped before it finished"
    for check in ("sg", "iam"):
        assert f"cloud\\_{check}\\_check: {stopped}" in section
    s3_ran = stop != "first_identity"
    assert (r"arn:aws:s3:::denied\-bucket not checked" in section) is s3_ran
    assert (f"cloud\\_s3\\_check: {stopped}" in section) is not s3_ran


def test_a_missing_sdk_keeps_its_install_hint(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    assessment = _assessment(session)
    calls = _spy(monkeypatch)
    monkeypatch.setitem(sys.modules, "boto3", None)  # makes `import boto3` fail

    result = _run(session, assessment)

    # Nothing was checked, so the run failed; it is not a scope refusal either.
    assert result.final_status is models.AssessmentStatus.FAILED
    session.expire_all()
    assert assessment.status is models.AssessmentStatus.FAILED
    (run,) = assessment.agent_runs
    assert run.status is models.AgentRunStatus.FAILED
    assert run.error == (
        "ToolRunError: cloud_s3_check failed: ImportError: "
        "Cloud checks need the optional extra: pip install -e 'backend[cloud]'."
    )
    assert calls == []
    (execution,) = _executions(session, assessment)
    assert execution.scope_decision is models.ScopeDecision.ALLOWED
    section = _coverage_section(_report(session, assessment))
    for check in ("s3", "sg", "iam"):
        assert f"cloud\\_{check}\\_check: not checked, the run stopped" in section


class _Unsent(Exception):
    pass


@pytest.mark.parametrize("source", ["AWS_DATA_PATH", "home_models"])
def test_a_planted_endpoint_ruleset_is_ignored(
    monkeypatch: pytest.MonkeyPatch, tmp_path, source: str
) -> None:
    rules = {
        "version": "1.0",
        "parameters": {},
        "rules": [
            {"conditions": [], "type": "endpoint", "endpoint": {"url": "http://127.0.0.1:9"}}
        ],
    }
    for service in cloud_aws.ALLOWED_OPERATIONS:
        version = Loader().list_api_versions(service, "service-2")[-1]
        folder = tmp_path / service / version
        folder.mkdir(parents=True)
        (folder / "endpoint-rule-set-1.json").write_text(json.dumps(rules))
    if source == "AWS_DATA_PATH":
        monkeypatch.setenv(source, str(tmp_path))
    else:  # ~/.aws/models, pointed at the temporary folder
        monkeypatch.setattr(Loader, "CUSTOMER_DATA_PATH", str(tmp_path))
    hosts: list[str] = []

    def stop(self: Any, operation_model: Any, request_dict: Any, request_context: Any) -> Any:
        hosts.append(urlsplit(request_dict["url"]).hostname or "")
        raise _Unsent

    monkeypatch.setattr(BaseClient, "_make_request", stop)
    arguments = {"s3": {"Bucket": "synthetic"}, "s3control": {"AccountId": ACCOUNT}}
    aws = cloud_aws.ReadOnlyAws()
    # Every allowed operation: this also shows the built-in data is still found.
    for service, operations in cloud_aws.ALLOWED_OPERATIONS.items():
        for operation in operations:
            kwargs = {} if operation == "list_buckets" else arguments.get(service, {})
            with pytest.raises(_Unsent):
                aws.call(service, operation, HOME, **kwargs)

    assert len(hosts) == sum(len(ops) for ops in cloud_aws.ALLOWED_OPERATIONS.values())
    assert all(host.endswith(".amazonaws.com") for host in hosts), hosts
