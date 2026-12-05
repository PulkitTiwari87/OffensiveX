"""CVE findings on the surfaces: API, report and CLI
(docs/security/version-cve-matching.md sections 4.4, 4.9), against real
Postgres, with findings produced by the real matcher.

Every CVE record, score and description here is synthetic.
"""

from __future__ import annotations

import argparse
import uuid
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, text
from sqlalchemy.orm import Session

from offensivex import cli
from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.observations.normalizer import (
    get_or_create_asset,
    get_or_create_finding,
    write_observation,
)
from offensivex.reporting.builder import CVE_CAVEAT, build_report
from offensivex.vuln_match import importer, matcher
from tests.integration.auth_support import authenticated_client
from tests.integration.test_cve_matching import VECTOR, make_assessment, new_run, synthetic_feed

pytestmark = pytest.mark.integration

URL = "http://localhost:8080/status"
ADVICE = "Check the installed package version with the vendor, then upgrade."


@pytest.fixture
def db_engine() -> Generator[Any, None, None]:
    settings = Settings(environment="test")
    url = settings.test_database_url or settings.database_url
    engine = create_engine(url, connect_args={"connect_timeout": 2})
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL is not reachable ({exc.__class__.__name__}).")
    yield engine
    engine.dispose()


def _clear_snapshot(engine: Any) -> None:
    with Session(engine) as db:
        db.execute(delete(models.CveSnapshot))
        db.commit()


@pytest.fixture
def session(db_engine: Any) -> Generator[Session, None, None]:
    _clear_snapshot(db_engine)  # the snapshot is global
    with Session(db_engine) as s:
        yield s
        s.rollback()
    _clear_snapshot(db_engine)


@pytest.fixture
def client(db_engine: Any) -> TestClient:
    return authenticated_client(
        Settings(
            environment="test",
            secret_key="test-secret-key-not-used-for-anything-real",
            database_url=db_engine.url.render_as_string(hide_password=False),
        )
    )


def _import(session: Session, tmp_path: Path) -> models.CveSnapshot:
    parsed = importer.parse_feeds([synthetic_feed(tmp_path / "synthetic.json.gz")])
    return importer.replace_snapshot(session, parsed, actor_username="cli:synthetic")


def _fingerprint(
    session: Session,
    assessment: models.Assessment,
    execution: models.ToolExecution,
    product: str,
    version: str | None,
) -> None:
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.SERVICE,
        canonical_key="http://localhost:8080",
        attributes={},
    )
    write_observation(
        session,
        observation_type=models.ObservationType.TECHNOLOGY_DISCOVERED,
        source="http_probe",
        asset=asset,
        tool_execution_id=execution.id,
        confidence=1.0,
        data={
            "url": URL,
            "product": product,
            "version": version,
            "distro_marker": False,
            "header": "server",
            "raw": f"{product}/{version}",
        },
    )


def _assessment(
    session: Session, *technologies: tuple[str, str | None]
) -> tuple[models.Assessment, models.ToolExecution]:
    assessment = make_assessment(session)
    run = new_run(session, assessment, models.AgentType.RECON)
    execution = models.ToolExecution(
        agent_run_id=run.id,
        tool_name="http_probe",
        capability="http_probe",
        scope_decision=models.ScopeDecision.ALLOWED,
    )
    session.add(execution)
    session.flush()
    for product, version in technologies:
        _fingerprint(session, assessment, execution, product, version)
    return assessment, execution


def _by_product(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {t["product"]: t for t in report["technologies"]}


def _section(markdown: str, title: str) -> str:
    return markdown.split(f"## {title}\n", 1)[1].split("\n## ", 1)[0]


def _header_finding(session: Session, assessment: models.Assessment) -> models.Finding:
    asset = get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.ENDPOINT,
        canonical_key=URL,
        attributes={},
    )
    finding, _ = get_or_create_finding(
        session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        title="Missing security header: X-Frame-Options",
        severity=models.FindingSeverity.MEDIUM,
        confidence=1.0,
        source="security_header_scan",
        affected_component="X-Frame-Options",
    )
    session.flush()
    return finding


def _cve_finding(
    session: Session, assessment: models.Assessment, cve: str = "CVE-2099-0001"
) -> models.Finding:
    return next(
        f
        for f in session.query(models.Finding).filter_by(assessment_id=assessment.id)
        if f.cve == cve
    )


def test_api_finding_responses_carry_the_cve_fields_and_the_caveat(
    session: Session, client: TestClient, tmp_path: Path
) -> None:
    _import(session, tmp_path)
    assessment, _ = _assessment(session, ("nginx", "1.18.0"))
    matcher.match_assessment(session, assessment)
    header = _header_finding(session, assessment)
    finding = _cve_finding(session, assessment)
    session.commit()

    expected = {
        "cve": "CVE-2099-0001",
        "cwe": "CWE-94",
        "cvss_score": 9.8,
        "cvss_vector": VECTOR,
        "caveat": CVE_CAVEAT,
    }
    nothing = dict.fromkeys(expected)
    for path in (
        f"/api/v1/assessments/{assessment.id}/findings",
        f"/api/v1/findings?assessment_id={assessment.id}",
    ):
        listed = {f["id"]: f for f in client.get(path).json()}
        assert {k: listed[str(finding.id)][k] for k in expected} == expected
        assert {k: listed[str(header.id)][k] for k in expected} == nothing

    detail = client.get(f"/api/v1/findings/{finding.id}").json()
    assert {k: detail[k] for k in expected} == expected
    assert detail["description"] == "synthetic record 1"  # the caveat is never stored in it
    plain = client.get(f"/api/v1/findings/{header.id}").json()
    assert {k: plain[k] for k in expected} == nothing


def test_report_lists_findings_technologies_data_and_remediation(
    session: Session, tmp_path: Path
) -> None:
    snapshot = _import(session, tmp_path)
    assessment, execution = _assessment(
        session, ("nginx", "1.18.0"), ("apache_httpd", "2.4.0"), ("php", None)
    )
    matcher.match_assessment(session, assessment)
    # Seen after (or without) the match step: it must still be listed.
    _fingerprint(session, assessment, execution, "nginx", "9.9.9")
    finding = _cve_finding(session, assessment)
    rejected = _cve_finding(session, assessment, "CVE-2099-0002")
    rejected.status = models.FindingStatus.REJECTED
    session.flush()

    report = build_report(session, assessment)
    data = report.content_json
    assert data is not None and report.content_markdown is not None

    entry = next(f for f in data["findings"] if f["id"] == str(finding.id))
    assert (entry["source"], entry["cve"], entry["cwe"]) == (
        "cve_version_match",
        "CVE-2099-0001",
        "CWE-94",
    )
    assert (entry["cvss_score"], entry["cvss_vector"]) == (9.8, VECTOR)
    assert entry["caveat"] == CVE_CAVEAT
    assert "description" not in entry

    technologies = {(t["product"], t["version"]): t for t in data["technologies"]}
    nginx = technologies["nginx", "1.18.0"]
    assert (nginx["result"], nginx["reason"]) == ("matched", None)
    assert (nginx["matched"], nginx["unscored"], nginx["unchecked"]) == (3, 1, 1)
    assert nginx["asset"] == "http://localhost:8080"
    assert technologies["apache_httpd", "2.4.0"]["result"] == "no_match"
    assert technologies["php", None]["result"] == "not_checked"
    assert technologies["php", None]["reason"] == "version unknown"
    late = technologies["nginx", "9.9.9"]
    assert (late["result"], late["reason"]) == ("not_checked", "matching did not run")
    assert len(data["technologies"]) == 4  # fingerprint and result are one entry

    assert data["cve_data"] == {
        "snapshot_sha256": snapshot.sha256,
        "imported_at": snapshot.imported_at.isoformat(),
    }
    advice = [r for r in data["remediation"] if r["advice"] == ADVICE]
    assert [r["affected_component"] for r in advice] == [finding.affected_component]

    markdown = report.content_markdown
    technologies_md = _section(markdown, "Technologies")
    for words in ("matched", "no\\_match", "not\\_checked", "version unknown", "did not run"):
        assert words in technologies_md
    assert "not a clean result" in technologies_md
    assert "safe" not in technologies_md.lower()
    assert "not vulnerable" not in technologies_md.lower()
    assert snapshot.sha256 in technologies_md
    findings_md = _section(markdown, "Findings")
    assert "CVE\\-2099\\-0001" in findings_md and "CWE\\-94" in findings_md
    assert "9.8" in findings_md and "version is the server's own claim" in findings_md
    assert ADVICE.rstrip(".") in _section(markdown, "Remediation")
    assert "synthetic record" not in markdown


def test_report_without_cve_data_says_not_checked(session: Session) -> None:
    assessment, _ = _assessment(session, ("nginx", "1.18.0"))
    matcher.match_assessment(session, assessment)

    report = build_report(session, assessment)
    assert report.content_json is not None and report.content_markdown is not None

    nginx = _by_product(report.content_json)["nginx"]
    assert (nginx["result"], nginx["reason"]) == ("not_checked", "no CVE data")
    assert report.content_json["cve_data"] is None
    assert "no CVE data" in _section(report.content_markdown, "Technologies")


def test_a_replaced_snapshot_is_not_given_the_new_import_time(
    session: Session, tmp_path: Path
) -> None:
    old = _import(session, tmp_path).sha256
    assessment, _ = _assessment(session, ("nginx", "1.18.0"))
    matcher.match_assessment(session, assessment)
    current = session.query(models.CveSnapshot).one()
    current.sha256 = uuid.uuid4().hex * 2  # synthetic: a different import since
    session.flush()

    data = build_report(session, assessment).content_json

    assert data is not None
    assert data["cve_data"] == {"snapshot_sha256": old, "imported_at": None}


class _Model:
    name = "scripted"
    model = "scripted-model"

    def __init__(self, cited: str) -> None:
        self.cited = cited
        self.prompts: list[str] = []

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        self.prompts.append(prompt)
        return schema(summary="synthetic summary", cited_evidence_ids=[self.cited])


def test_summary_prompt_never_carries_cve_descriptions_and_stays_bounded(
    session: Session, tmp_path: Path
) -> None:
    _import(session, tmp_path)
    assessment, execution = _assessment(session, ("nginx", "1.18.0"))
    matcher.match_assessment(session, assessment)
    asset = _cve_finding(session, assessment).asset_id
    for index in range(300):  # synthetic bulk matches
        finding, _ = get_or_create_finding(
            session,
            assessment_id=assessment.id,
            asset_id=asset,
            title=f"CVE-2098-{index:04d} (nginx 1.18.0)",
            severity=models.FindingSeverity.HIGH,
            confidence=0.5,
            source="cve_version_match",
            affected_component=f"CVE-2098-{index:04d} (nginx 1.18.0)",
        )
        finding.status = models.FindingStatus.SUSPECTED
        finding.description = "synthetic record " + "z" * 500
        session.add(
            models.Evidence(
                finding_id=finding.id,
                kind=models.EvidenceKind.HEADER,
                tool_execution_id=execution.id,
                excerpt="synthetic banner " + "b" * 400,
            )
        )
    session.flush()
    cited = _cve_finding(session, assessment).evidence[0]
    model = _Model(str(cited.id))

    report = build_report(
        session,
        assessment,
        llm_provider=model,  # type: ignore[arg-type]
        max_prompt_chars=10_000,
    )

    (prompt,) = model.prompts
    assert len(prompt) <= 10_000
    assert "synthetic record" not in prompt
    assert report.provenance["ai_summary"]["status"] == "generated"
    assert report.content_json is not None and report.content_markdown is not None
    assert report.content_json["executive_summary"]["omitted"]["findings"] > 0
    assert "were left out of the data given to the model" in report.content_markdown
    assert len(report.content_json["findings"]) == 302  # none dropped from the report


def test_cli_finding_show_prints_the_cve_fields_and_the_caveat(
    session: Session, client: TestClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _import(session, tmp_path)
    assessment, _ = _assessment(session, ("nginx", "1.18.0"))
    matcher.match_assessment(session, assessment)
    header = _header_finding(session, assessment)
    finding = _cve_finding(session, assessment)
    session.commit()

    class Api:
        def request(self, method: str, path: str, **_: Any) -> Any:
            return client.request(method, path).json()

    def show(finding_id: uuid.UUID) -> str:
        capsys.readouterr()
        args = argparse.Namespace(finding=str(finding_id), json=False)
        assert cli.cmd_finding_show(Api(), args) == cli.EXIT_OK  # type: ignore[arg-type]
        return capsys.readouterr().out

    out = show(finding.id)
    assert "CVE:        CVE-2099-0001   CWE: CWE-94" in out
    assert f"CVSS:       9.8   {VECTOR}" in out
    assert f"Caveat:     {CVE_CAVEAT}" in out

    plain = show(header.id)
    assert "CVE:" not in plain and "Caveat:" not in plain


def test_a_report_after_a_failed_stage_with_no_findings_lists_the_gaps(session: Session) -> None:
    assessment, _ = _assessment(session, ("php", None))
    matcher.match_assessment(session, assessment)
    failed = new_run(session, assessment, models.AgentType.VULNERABILITY)
    failed.status = models.AgentRunStatus.FAILED
    failed.output_ref = {"error": "SyntheticStageError"}
    session.flush()

    report = build_report(session, assessment)

    data, markdown = report.content_json, report.content_markdown
    assert data is not None and markdown is not None
    assert data["coverage"]["failed_stages"] == [
        {"agent": "vulnerability", "error": "SyntheticStageError"}
    ]
    for title in ("Findings", "Attack Paths"):
        section = _section(markdown, title)
        assert "not a clean result" in section
        assert "SyntheticStageError" in section
        assert "Not checked: " in section
