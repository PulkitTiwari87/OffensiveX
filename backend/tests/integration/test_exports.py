"""Result exports (SARIF, CycloneDX, DefectDojo, BloodHound OpenGraph) against
real PostgreSQL. All data here is synthetic. These check the safety rules, not
schema validity: no schema validator is available.
"""

from __future__ import annotations

import io
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from offensivex import cli
from offensivex.attack_graph.engine import build_attack_graph, find_attack_paths
from offensivex.core.config import Settings
from offensivex.db import models
from offensivex.main import create_app
from offensivex.observations.normalizer import (
    get_or_create_asset,
    get_or_create_finding,
    write_observation,
)
from offensivex.reporting.builder import CVE_CAVEAT, build_report
from offensivex.services import assessments as assessments_service
from offensivex.services import targets as targets_service
from offensivex.services.findings import mark_finding_reported
from offensivex.services.scope import ScopeRuleInput
from offensivex.tools.adapters.syft_inventory import WITHHELD
from tests.integration.auth_support import TEST_PASSWORD, authenticated_client, create_user

pytestmark = pytest.mark.integration

FORMATS = ("sarif", "cyclonedx", "defectdojo", "bloodhound")
Status = models.FindingStatus
Done = models.AssessmentStatus

_DOJO_KEYS = {
    "title",
    "severity",
    "description",
    "mitigation",
    "date",
    "cwe",
    "cve",
    "cvssv3",
    "cvssv3_score",
    "active",
    "verified",
    "false_p",
    "unique_id_from_tool",
    "endpoints",
    "component_name",
}


@pytest.fixture
def db_engine():
    settings = Settings(environment="test")
    url = settings.test_database_url or settings.database_url
    engine = create_engine(url, future=True, connect_args={"connect_timeout": 2})
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL not reachable ({exc.__class__.__name__}).")
    yield engine
    engine.dispose()


@pytest.fixture
def session(db_engine):
    with Session(db_engine) as s:
        yield s
        s.rollback()


@pytest.fixture
def api_settings(db_engine) -> Settings:
    return Settings(
        environment="test",
        secret_key="test-secret-key-not-used-for-anything-real",
        database_url=db_engine.url.render_as_string(hide_password=False),
    )


@pytest.fixture
def client(api_settings) -> TestClient:
    return authenticated_client(api_settings, models.UserRole.VIEWER)


class _Case:
    """One synthetic assessment and what hangs off it."""

    def __init__(self, session: Session, status: models.AssessmentStatus = Done.COMPLETED):
        self.session = session
        target = targets_service.create_target(
            session, name=f"export-{uuid.uuid4().hex[:8]}.test", type_="web_application"
        )
        now = datetime.now(UTC)
        authorization = targets_service.submit_authorization(
            session,
            target_id=target.id,
            scope_rules=[ScopeRuleInput(rule_type="domain", pattern="localhost")],
            attestation="synthetic",
            valid_from=now,
            valid_until=now + timedelta(days=1),
            allow_private_targets=True,
        )
        targets_service.approve_authorization(
            session, target_id=target.id, version=authorization.version
        )
        self.assessment = models.Assessment(
            target_id=target.id, authorization_id=authorization.id, status=status
        )
        session.add(self.assessment)
        session.flush()
        self.run = self.agent_run()
        self.execution = models.ToolExecution(
            agent_run_id=self.run.id,
            tool_name="synthetic",
            capability="synthetic",
            scope_decision=models.ScopeDecision.ALLOWED,
        )
        session.add(self.execution)
        session.flush()

    def agent_run(self, status=models.AgentRunStatus.SUCCEEDED, error: str | None = None):
        run = models.AgentRun(
            assessment_id=self.assessment.id,
            agent_type=models.AgentType.VULNERABILITY,
            status=status,
            output_ref={"error": error} if error else None,
        )
        self.session.add(run)
        self.session.flush()
        return run

    def tool_run(self, status: models.ToolExecutionStatus) -> None:
        self.session.add(
            models.ToolExecution(
                agent_run_id=self.run.id,
                tool_name="synthetic",
                capability="synthetic",
                scope_decision=models.ScopeDecision.ALLOWED,
                status=status,
            )
        )
        self.session.flush()

    def asset(self, key="http://localhost:1/", kind=models.AssetType.ENDPOINT) -> models.Asset:
        return get_or_create_asset(
            self.session,
            assessment_id=self.assessment.id,
            asset_type=kind,
            canonical_key=key,
            attributes={},
        )

    def finding(
        self,
        status: models.FindingStatus = Status.CONFIRMED,
        *,
        component: str | None = None,
        title: str = "Synthetic finding",
        source: str = "security_header_scan",
        asset: models.Asset | None = None,
        evidence: str | None = "synthetic evidence",
        **fields: Any,
    ) -> models.Finding:
        finding, _ = get_or_create_finding(
            self.session,
            assessment_id=self.assessment.id,
            asset_id=(asset or self.asset()).id,
            title=title,
            severity=models.FindingSeverity.HIGH,
            confidence=0.9,
            source=source,
            affected_component=component or uuid.uuid4().hex,
        )
        finding.status = status
        for name, value in fields.items():
            setattr(finding, name, value)
        if evidence is not None:
            self.session.add(
                models.Evidence(
                    finding_id=finding.id,
                    kind=models.EvidenceKind.HEADER,
                    tool_execution_id=self.execution.id,
                    excerpt=evidence,
                )
            )
        self.session.flush()
        return finding

    def cve_finding(self, status: models.FindingStatus, cwe: str, **fields: Any):
        return self.finding(
            status,
            source="cve_version_match",
            cwe=cwe,
            cve="CVE-2000-0001",  # synthetic
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            **fields,
        )

    def graph(self) -> None:
        build_attack_graph(self.session, self.assessment)
        find_attack_paths(self.session, self.assessment)

    def observe(self, source: str, asset: models.Asset, data: dict[str, Any]) -> None:
        write_observation(
            self.session,
            observation_type=models.ObservationType.TECHNOLOGY_DISCOVERED,
            source=source,
            asset=asset,
            tool_execution_id=self.execution.id,
            confidence=1.0,
            data=data,
        )


def _get(client: TestClient, case: _Case, fmt: str):
    case.session.commit()
    return client.get(f"/api/v1/assessments/{case.assessment.id}/exports/{fmt}")


def _export(client: TestClient, case: _Case, fmt: str) -> dict[str, Any]:
    response = _get(client, case, fmt)
    assert response.status_code == 200, response.text
    return response.json()


def _by_id(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f["unique_id_from_tool"]: f for f in document["findings"]}


_ALL_STATUSES = list(Status)


def test_sarif_status_mapping(session: Session, client: TestClient) -> None:
    case = _Case(session)
    for status in _ALL_STATUSES:
        case.finding(status, title=f"t-{status.value}")
    document = _export(client, case, "sarif")

    assert document["version"] == "2.1.0"
    (run,) = document["runs"]
    results = {r["properties"]["status"]: r for r in run["results"]}
    assert set(results) == {s.value for s in Status}
    for status, result in results.items():
        confirmed = status == "confirmed"
        assert result["kind"] == ("fail" if confirmed else "review")
        assert result["level"] == ("error" if confirmed else "none")
        assert "physicalLocation" not in result["locations"][0]
        assert (result["suppressions"] != []) == (status == "rejected")
        text_ = result["message"]["text"]
        if status == "rejected":
            assert text_.startswith("REJECTED")
        elif not confirmed:
            assert text_.startswith(f"UNCONFIRMED ({status})")
    assert results["rejected"]["suppressions"][0]["status"] == "accepted"
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} <= rule_ids
    assert run["invocations"][0]["executionSuccessful"] is True
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert any("does not mean the target is safe" in n["message"]["text"] for n in notes)


def test_defectdojo_status_mapping_and_allowed_keys(session: Session, client: TestClient) -> None:
    case = _Case(session)
    findings = {s: case.finding(s) for s in _ALL_STATUSES if s is not Status.REPORTED}
    cve = case.cve_finding(Status.SUSPECTED, "CWE-89")
    document = _export(client, case, "defectdojo")

    assert set(document) == {"type", "description", "findings"}
    assert "not mean the target is safe" in document["description"]
    exported = _by_id(document)
    for status, finding in findings.items():
        item = exported[str(finding.id)]
        assert set(item) <= _DOJO_KEYS
        assert item["verified"] is (status is Status.CONFIRMED)
        assert item["false_p"] is (status is Status.REJECTED)
        assert item["active"] is (status is not Status.REJECTED)
        assert item["severity"] == "High"
        assert item["endpoints"] == ["http://localhost:1/"]
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", item["date"])
    item = exported[str(cve.id)]
    assert item["cwe"] == 89
    assert item["cve"] == "CVE-2000-0001"
    assert item["cvssv3_score"] == 9.8
    assert item["cvssv3"].startswith("CVSS:3.1/")
    assert CVE_CAVEAT in item["description"]


def test_nothing_is_invented(session: Session, client: TestClient) -> None:
    case = _Case(session)
    bare = case.finding(evidence=None, asset=case.asset("code:app", models.AssetType.CODE_ARTIFACT))
    old = case.finding(
        cwe="NVD-CWE-noinfo", cvss_score=7.5, cvss_vector="AV:N/AC:L/Au:N/C:P/I:P/A:P"
    )
    scored = case.finding(risk_score=55.5, risk_model_version="synthetic-model-v0")

    dojo = _by_id(_export(client, case, "defectdojo"))
    for key in ("cwe", "cve", "cvssv3", "cvssv3_score", "endpoints"):
        assert key not in dojo[str(bare.id)]
    for key in ("cwe", "cvssv3", "cvssv3_score"):
        assert key not in dojo[str(old.id)]
    assert "synthetic\\-model\\-v0" in dojo[str(scored.id)]["description"]

    results = {
        r["properties"]["finding_id"]: r["properties"]
        for r in _export(client, case, "sarif")["runs"][0]["results"]
    }
    for key in ("cvss_score", "cvss_vector", "cwe", "cve", "risk_score", "risk_model_version"):
        assert key not in results[str(bare.id)]
    assert results[str(scored.id)]["risk_score"] == 55.5
    assert results[str(scored.id)]["risk_model_version"] == "synthetic-model-v0"


def test_messages_cannot_form_placeholders_or_links(session: Session, client: TestClient) -> None:
    case = _Case(session)
    case.finding(title="{0} [click](http://evil.invalid) <img>", evidence="```\n<script>")
    failed = case.agent_run(models.AgentRunStatus.FAILED, error="boom {1} [x](http://evil.invalid)")
    sarif = _export(client, case, "sarif")["runs"][0]

    messages = [sarif["results"][0]["message"]["text"]]
    messages += [
        n["message"]["text"] for n in sarif["invocations"][0]["toolExecutionNotifications"]
    ]
    messages += [r["shortDescription"]["text"] for r in sarif["tool"]["driver"]["rules"]]
    joined = " ".join(messages)
    assert "{{0}}" in joined and "{{1}}" in joined
    assert "](" not in joined
    assert not re.search(r"(?<!\{)\{\d\}", joined)

    case.session.delete(failed)  # DefectDojo needs a clean run
    description = _export(client, case, "defectdojo")["findings"][0]["description"]
    assert "](" not in description.replace("\\](", "")
    # Evidence is only ever inside an indented block that follows a blank line.
    assert "\n\n    ```\n    <script>" in description


def test_failed_stage_with_no_findings_is_not_clean(session: Session, client: TestClient) -> None:
    case = _Case(session, Done.COMPLETED_WITH_ERRORS)
    case.agent_run(models.AgentRunStatus.FAILED, error="synthetic stage error")

    run = _export(client, case, "sarif")["runs"][0]
    assert run["results"] == []
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert any(
        n["level"] == "error" and "synthetic stage error" in n["message"]["text"]
        for n in invocation["toolExecutionNotifications"]
    )

    bom = _export(client, case, "cyclonedx")
    assert "vulnerabilities" not in bom
    assert bom["compositions"] == [{"aggregate": "incomplete"}]
    assert any("synthetic stage error" in p["value"] for p in bom["metadata"]["properties"])


def test_cyclonedx_is_inventory_only(session: Session, client: TestClient) -> None:
    case = _Case(session)
    case.finding()  # must not appear in any form
    tree = case.asset("source:app", models.AssetType.CODE_ARTIFACT)
    inventory = {
        "packages": [
            {"name": "synthetic-lib", "version": "1.0", "type": "npm"},
            {"name": "synthetic-lib", "version": WITHHELD, "type": ""},
        ],
        "total": 2,
        "truncated": False,
        "unusable": 0,
        "withheld": 0,
        "skipped": {},
    }
    case.observe("syft_inventory", tree, inventory)
    case.observe(
        "http_probe",
        case.asset("http://localhost:1", models.AssetType.SERVICE),
        {
            "product": "synthetic-server",
            "version": "2.0",
            "url": "http://localhost:1/",
            "distro_marker": False,
        },
    )
    bom = _export(client, case, "cyclonedx")

    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", bom["serialNumber"])
    assert "vulnerabilities" not in bom
    assert set(bom["metadata"]) == {"timestamp", "tools", "properties"}
    assert bom["compositions"] == [{"aggregate": "unknown"}]
    components = bom["components"]
    assert len({c["bom-ref"] for c in components}) == len(components) == 3
    assert not any("purl" in c for c in components)
    first, withheld, server = components
    assert (first["type"], first["version"]) == ("library", "1.0")
    assert "version" not in withheld
    assert WITHHELD in {p["value"] for p in withheld["properties"]}
    assert server["type"] == "application"
    assert any("unconfirmed" in p["value"] for p in server["properties"])

    case.observe("syft_inventory", tree, inventory | {"withheld": 1})
    assert _export(client, case, "cyclonedx")["compositions"] == [{"aggregate": "incomplete"}]


def test_bloodhound_kinds_carry_the_evidence_level(session: Session, client: TestClient) -> None:
    case = _Case(session)
    confirmed = case.cve_finding(Status.CONFIRMED, "CWE-89")
    potential = case.cve_finding(Status.SUSPECTED, "CWE-78")
    stale = case.cve_finding(Status.CONFIRMED, "CWE-22")
    rejected = case.cve_finding(Status.SUSPECTED, "CWE-918")
    clickjack = case.finding(Status.SUSPECTED, component="X-Frame-Options")
    case.graph()
    # Changed after the graph was built: the stored edges are now stale.
    stale.status = Status.SUSPECTED
    rejected.status = Status.REJECTED
    document = _export(client, case, "bloodhound")

    assert document["metadata"] == {"source_kind": "OffensiveX"}
    assert set(document) == {"metadata", "graph"}
    nodes = {n["id"]: n for n in document["graph"]["nodes"]}
    edges = {e["properties"]["finding_id"]: e for e in document["graph"]["edges"]}
    assert str(rejected.id) not in edges
    kinds = {key: edge["kind"] for key, edge in edges.items()}
    assert kinds == {
        str(confirmed.id): "OFX_VerifiedExploits",
        str(potential.id): "OFX_PotentialExploits",
        str(stale.id): "OFX_PotentialExploits",
        str(clickjack.id): "OFX_PotentialExploits",
    }
    for edge in edges.values():
        assert edge["start"]["value"] in nodes and edge["end"]["value"] in nodes
        assert None not in edge["properties"].values()
    assert edges[str(confirmed.id)]["properties"]["mitre_attack"] == ["T1190"]
    assert edges[str(confirmed.id)]["properties"]["caveat"] == CVE_CAVEAT
    assert "mitre_attack" not in edges[str(clickjack.id)]["properties"]
    for node in nodes.values():
        assert node["kinds"] == ["OFX_AccessState"]
        assert set(node["properties"]) == {"name", "access_level", "asset"}
        assert ":" not in node["id"]

    paths = client.get(f"/api/v1/assessments/{case.assessment.id}/attack-paths").json()
    hops = {h["finding_id"]: h for p in paths for h in p["hops"]}
    assert hops[str(confirmed.id)]["mitre_attack"] == ["T1190"]
    assert hops[str(clickjack.id)]["mitre_attack"] == []
    assert hops[str(rejected.id)]["mitre_attack"] == []


def _refused(client: TestClient, case: _Case, fmt: str) -> None:
    response = _get(client, case, fmt)
    assert response.status_code == 409, (fmt, response.text)
    assert "not mean the target is safe" in response.json()["detail"]


@pytest.mark.parametrize("status", [Done.PENDING, Done.RUNNING])
def test_unfinished_assessments_are_refused(
    session: Session, client: TestClient, status: models.AssessmentStatus
) -> None:
    case = _Case(session, status)
    case.finding(component="X-Frame-Options")
    case.graph()
    for fmt in FORMATS:
        _refused(client, case, fmt)


@pytest.mark.parametrize("status", [Done.COMPLETED_WITH_ERRORS, Done.FAILED, Done.CANCELLED])
def test_partial_runs_refuse_formats_that_cannot_show_it(
    session: Session, client: TestClient, status: models.AssessmentStatus
) -> None:
    case = _Case(session, status)
    case.assessment.started_at = datetime.now(UTC)
    case.finding(component="X-Frame-Options")
    case.graph()
    _refused(client, case, "defectdojo")
    _refused(client, case, "bloodhound")
    assert (
        _export(client, case, "sarif")["runs"][0]["invocations"][0]["executionSuccessful"] is False
    )
    assert _export(client, case, "cyclonedx")["compositions"] == [{"aggregate": "incomplete"}]


def test_completed_with_a_failed_stage_or_no_edges_is_refused(
    session: Session, client: TestClient
) -> None:
    no_edges = _Case(session)
    no_edges.finding()
    _refused(client, no_edges, "bloodhound")

    failed = _Case(session)
    failed.finding(component="X-Frame-Options")
    failed.graph()
    failed.agent_run(models.AgentRunStatus.FAILED, error="synthetic")
    _refused(client, failed, "defectdojo")
    _refused(client, failed, "bloodhound")


def test_permission_audit_and_not_found(
    session: Session, client: TestClient, api_settings: Settings
) -> None:
    case = _Case(session)
    case.finding()
    session.commit()
    url = f"/api/v1/assessments/{case.assessment.id}/exports/sarif"

    assert TestClient(create_app(api_settings)).get(url).status_code == 401
    assert client.get(url).status_code == 200
    entry = session.scalar(
        select(models.AuditLogEntry).where(
            models.AuditLogEntry.action == "export.generate",
            models.AuditLogEntry.target_id == str(case.assessment.id),
        )
    )
    assert entry is not None and entry.details == {"format": "sarif"}
    missing = f"/api/v1/assessments/{uuid.uuid4()}/exports/sarif"
    assert client.get(missing).status_code == 404
    assert client.get(url.replace("sarif", "pdf")).status_code == 422
    # An export changes nothing.
    session.expire_all()
    assert {f.status for f in case.assessment.findings} == {Status.CONFIRMED}


def test_cli_export(
    session: Session,
    api_settings: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    case = _Case(session)
    case.finding()
    session.commit()
    user = create_user(api_settings, role=models.UserRole.VIEWER)
    monkeypatch.setenv("OFFENSIVEX_CLI_HOME", str(tmp_path))  # never the real session
    monkeypatch.setattr("sys.stdin", io.StringIO(TEST_PASSWORD + "\n"))

    def run(*args: str) -> int:
        return cli.main(
            ["--api-url", "http://testserver", *args],
            client_factory=lambda: TestClient(create_app(api_settings)),
        )

    assert run("login", "--username", user.username, "--password-stdin") == 0
    capsys.readouterr()
    command = ("report", "export", str(case.assessment.id), "--format", "sarif")
    assert run(*command) == 0
    out, err = capsys.readouterr()
    # The in-process API logs to stdout too; the document starts at the bare brace.
    assert json.loads(out[out.index("{" + chr(10)) :])["version"] == "2.1.0"
    assert len(err.strip().splitlines()) == 1 and "safe" in err

    path = tmp_path / "out.sarif"
    assert run(*command, "--output", str(path)) == 0
    out, err = capsys.readouterr()
    assert "$schema" not in out and len(err.strip().splitlines()) == 1
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == "2.1.0"

    capsys.readouterr()
    assert run(*command, "--output", str(tmp_path)) == cli.EXIT_FAILED  # a directory
    assert "error: Cannot write" in capsys.readouterr().err


def _sarif_by_finding(client: TestClient, case: _Case) -> dict[str, dict[str, Any]]:
    run = _export(client, case, "sarif")["runs"][0]
    return {r["properties"]["finding_id"]: r for r in run["results"]}


def test_reported_findings_recover_their_verdict(session: Session, client: TestClient) -> None:
    case = _Case(session)
    confirmed = case.cve_finding(Status.CONFIRMED, "CWE-89")
    rejected = case.cve_finding(Status.SUSPECTED, "CWE-78")
    suspected = case.finding(Status.SUSPECTED, component="X-Frame-Options")
    case.graph()
    rejected.status = Status.INVESTIGATING
    session.flush()
    rejected.status = Status.REJECTED  # after the graph: its edge is stale
    build_report(session, case.assessment, formats=["json"])
    _mark_reported(session, confirmed, rejected, suspected)
    build_report(session, case.assessment, formats=["json"])  # must not lose the verdicts
    assert {confirmed.status, rejected.status, suspected.status} == {Status.REPORTED}

    results = _sarif_by_finding(client, case)
    sure = results[str(confirmed.id)]
    assert (sure["kind"], sure["level"]) == ("fail", "error")
    assert sure["properties"]["status"] == "confirmed"
    assert "since reported" in sure["message"]["text"].lower()
    no = results[str(rejected.id)]
    assert no["message"]["text"].startswith("REJECTED") and no["suppressions"]
    assert results[str(suspected.id)]["message"]["text"].startswith("UNCONFIRMED (suspected)")

    dojo = _by_id(_export(client, case, "defectdojo"))
    assert dojo[str(confirmed.id)]["verified"] is True
    assert "since reported" in dojo[str(confirmed.id)]["description"].lower()
    assert dojo[str(rejected.id)]["false_p"] is True
    assert dojo[str(rejected.id)]["active"] is False
    assert dojo[str(suspected.id)]["verified"] is False

    edges = {
        e["properties"]["finding_id"]: e
        for e in _export(client, case, "bloodhound")["graph"]["edges"]
    }
    assert set(edges) == {str(confirmed.id), str(suspected.id)}
    assert edges[str(confirmed.id)]["kind"] == "OFX_VerifiedExploits"
    assert edges[str(confirmed.id)]["properties"]["finding_status"] == "confirmed"
    assert edges[str(suspected.id)]["kind"] == "OFX_PotentialExploits"


def _section(markdown: str, title: str) -> str:
    return markdown.split(f"## {title}\n")[1].split("\n## ")[0]


def _make_legacy(session: Session, report: models.Report) -> None:
    """A report written before provenance carried the finding statuses."""
    report.provenance = {k: v for k, v in report.provenance.items() if k != "finding_statuses"}
    session.flush()


def _mark_reported(session: Session, *findings: models.Finding) -> None:
    """The state a report generated before ADR-035 left behind."""
    for finding in findings:
        mark_finding_reported(session, finding.id)


def test_a_rejected_cve_finding_gets_no_remediation_later(session: Session) -> None:
    case = _Case(session)
    finding = case.cve_finding(Status.REJECTED, "CWE-78")
    build_report(session, case.assessment, formats=["json"])
    _mark_reported(session, finding)
    second = build_report(session, case.assessment, formats=["json"])

    assert second.content_json["remediation"] == []
    assert second.content_json["findings"][0]["status"] == "rejected"
    assert second.content_json["remediation_note"] is None


def test_a_legacy_unrecorded_verdict_is_not_worded_as_clean(session: Session) -> None:
    case = _Case(session)
    header = case.finding(Status.REPORTED, component="X-Frame-Options")
    cve = case.cve_finding(Status.REPORTED, "CWE-78")
    report = build_report(session, case.assessment)

    content = report.content_json
    assert content["confirmed_vulnerabilities"] == [] and content["remediation"] == []
    for key in ("confirmed_vulnerabilities_note", "remediation_note"):
        assert "Verdict not recorded for 2 reported finding(s)" in content[key]
    assert {f["id"] for f in content["findings"]} == {str(header.id), str(cve.id)}
    assert all("not recorded" in f["status_note"] for f in content["findings"])
    for title in ("Confirmed Vulnerabilities", "Remediation"):
        section = _section(report.content_markdown, title)
        assert "Verdict not recorded" in section and "None." not in section


def test_an_unrecoverable_reported_verdict_is_refused(session: Session, client: TestClient) -> None:
    case = _Case(session)
    finding = case.finding(Status.CONFIRMED, component="X-Frame-Options")
    case.graph()
    _make_legacy(session, build_report(session, case.assessment, formats=["markdown"]))
    _mark_reported(session, finding)
    build_report(session, case.assessment, formats=["json"])  # records only "reported"

    result = _sarif_by_finding(client, case)[str(finding.id)]
    assert result["message"]["text"].startswith("UNCONFIRMED (reported)")
    assert (result["kind"], result["level"]) == ("review", "none")
    _refused(client, case, "defectdojo")
    _refused(client, case, "bloodhound")


def test_bloodhound_nodes_carry_coverage_gaps(session: Session, client: TestClient) -> None:
    case = _Case(session)
    case.finding(component="X-Frame-Options")
    case.graph()
    case.tool_run(models.ToolExecutionStatus.DENIED)  # a listed gap, not a refusal

    nodes = _export(client, case, "bloodhound")["graph"]["nodes"]
    assert nodes
    for node in nodes:
        assert any("denied" in gap for gap in node["properties"]["coverage_gaps"])
    invocation = _export(client, case, "sarif")["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is True
    _export(client, case, "defectdojo")


@pytest.mark.parametrize(
    "status", [models.ToolExecutionStatus.KILLED, models.ToolExecutionStatus.TIMED_OUT]
)
def test_a_killed_or_timed_out_tool_is_not_a_clean_run(
    session: Session, client: TestClient, status: models.ToolExecutionStatus
) -> None:
    case = _Case(session)
    case.finding(component="X-Frame-Options")
    case.graph()
    case.tool_run(status)

    _refused(client, case, "defectdojo")
    _refused(client, case, "bloodhound")
    invocation = _export(client, case, "sarif")["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert _export(client, case, "cyclonedx")["compositions"] == [{"aggregate": "incomplete"}]


def test_cancelled_before_any_run_is_refused(session: Session, client: TestClient) -> None:
    source = _Case(session).assessment  # for an approved, authorized target
    assessment = assessments_service.create_assessment(session, target_id=source.target_id)
    assessments_service.cancel_assessment(session, assessment_id=assessment.id)
    assert assessment.started_at is not None  # set at creation, so it proves nothing
    session.commit()
    for fmt in FORMATS:
        response = client.get(f"/api/v1/assessments/{assessment.id}/exports/{fmt}")
        assert response.status_code == 409, (fmt, response.text)


def test_cyclonedx_intended_skips_and_unversioned_technology(
    session: Session, client: TestClient
) -> None:
    case = _Case(session)
    tree = case.asset("source:app", models.AssetType.CODE_ARTIFACT)
    inventory = {
        "packages": [],
        "total": 0,
        "truncated": False,
        "unusable": 0,
        "withheld": 0,
        "skipped": {"git": 3, "excluded": 1},
    }
    case.observe("syft_inventory", tree, inventory)
    case.observe(
        "http_probe",
        case.asset("http://localhost:1", models.AssetType.SERVICE),
        {
            "product": "synthetic-server",
            "version": None,
            "url": "http://localhost:1/",
            "distro_marker": False,
        },
    )
    bom = _export(client, case, "cyclonedx")
    assert bom["compositions"] == [{"aggregate": "unknown"}]
    (server,) = bom["components"]
    assert "version" not in server
    assert not any("unconfirmed" in p["value"] for p in server["properties"])

    case.observe("syft_inventory", tree, inventory | {"skipped": {"git": 3, "synthetic": 1}})
    assert _export(client, case, "cyclonedx")["compositions"] == [{"aggregate": "incomplete"}]
