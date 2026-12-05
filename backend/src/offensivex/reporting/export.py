"""Result exports: SARIF 2.1.0, CycloneDX 1.6, DefectDojo Generic Findings and
BloodHound OpenGraph. Each is a document returned to the caller; nothing is
sent anywhere, and building one changes no stored row.

Rules shared by all of them: nothing is invented (a value is written only when
it is stored), only a CONFIRMED finding may look verified, target-derived text
is untrusted, and a format that cannot show partial coverage is refused for a
partial run.

Before ADR-035, generating a report replaced a finding's status with REPORTED.
For rows left that way, the earlier one is read back from the stored reports;
where none recorded it, the finding is unverified, and DefectDojo and
BloodHound are refused.

No schema validation is done on any of these documents.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any, Literal
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex import __version__
from offensivex.attack_graph.engine import mitre_attack_for
from offensivex.core.errors import OffensiveXError
from offensivex.db import models
from offensivex.reporting.builder import (
    _CVE_REMEDIATION,
    _SINCE_REPORTED_NOTE,
    CVE_SOURCE,
    _advice_for,
    _escape_markdown,
    _indented_code_block,
    _pre_report_statuses,
    build_report_data,
    caveat_for,
)
from offensivex.services.code_run import _INTENDED_SKIPS
from offensivex.tools.adapters.syft_inventory import WITHHELD

ExportFormat = Literal["sarif", "cyclonedx", "defectdojo", "bloodhound"]

_NOT_SAFE = "This does not mean the target is safe."
_NO_RESULTS_NOTE = "The absence of results does not mean the target is safe."
_VERSION_CLAIM = "the version is the server's own unconfirmed claim"
_REPORTED_NOTE = (
    "A report was generated for this finding; whether it had been confirmed or rejected "
    "is no longer stored."
)
_INTERRUPTED = (
    models.ToolExecutionStatus.KILLED.value,
    models.ToolExecutionStatus.TIMED_OUT.value,
)

# CANCELLED counts only if an agent run had started (checked below).
_FINISHED = (
    models.AssessmentStatus.COMPLETED,
    models.AssessmentStatus.COMPLETED_WITH_ERRORS,
    models.AssessmentStatus.FAILED,
    models.AssessmentStatus.CANCELLED,
)
_NEEDS_CLEAN_RUN = ("defectdojo", "bloodhound")

# Every status is listed: an unknown one raises instead of being upgraded.
_STATUS_LABEL = {
    models.FindingStatus.DISCOVERED: "UNCONFIRMED (discovered)",
    models.FindingStatus.SUSPECTED: "UNCONFIRMED (suspected)",
    models.FindingStatus.INVESTIGATING: "UNCONFIRMED (investigating)",
    models.FindingStatus.REPORTED: "UNCONFIRMED (reported)",
    models.FindingStatus.REJECTED: "REJECTED",
    models.FindingStatus.CONFIRMED: "CONFIRMED",
}
_SARIF_LEVEL = {
    models.FindingSeverity.CRITICAL: "error",
    models.FindingSeverity.HIGH: "error",
    models.FindingSeverity.MEDIUM: "warning",
    models.FindingSeverity.LOW: "note",
    models.FindingSeverity.INFO: "note",
}
_DOJO_SEVERITY = {
    models.FindingSeverity.CRITICAL: "Critical",
    models.FindingSeverity.HIGH: "High",
    models.FindingSeverity.MEDIUM: "Medium",
    models.FindingSeverity.LOW: "Low",
    models.FindingSeverity.INFO: "Info",
}
# Asset types whose key is a URL, a host or host:port.
_ENDPOINT_ASSETS = (
    models.AssetType.HOST,
    models.AssetType.PORT,
    models.AssetType.SERVICE,
    models.AssetType.APPLICATION,
    models.AssetType.ENDPOINT,
)


class ExportRefusedError(OffensiveXError):
    status_code = 409
    title = "Export refused"


def build_export(
    session: Session, assessment: models.Assessment, fmt: ExportFormat
) -> dict[str, Any]:
    status = assessment.status
    # `started_at` of the assessment is set at creation; only the agent runs tell.
    never_ran = status is models.AssessmentStatus.CANCELLED and all(
        r.status in (models.AgentRunStatus.QUEUED, models.AgentRunStatus.CANCELLED)
        and r.started_at is None
        for r in assessment.stage_runs
    )
    if status not in _FINISHED or never_ran:
        raise ExportRefusedError(
            f"The assessment has not finished a run (status: {status.value}), so there is "
            f"nothing complete to export. {_NOT_SAFE}"
        )
    data = build_report_data(session, assessment)
    coverage = data["coverage"]
    clean = (
        status is models.AssessmentStatus.COMPLETED
        and not coverage["failed_stages"]
        and not any(e["status"] in _INTERRUPTED for e in coverage["unsuccessful_tool_executions"])
    )
    if fmt in _NEEDS_CLEAN_RUN and not clean:
        raise ExportRefusedError(
            f"The {fmt} format cannot show partial coverage, and this run did not complete "
            f"cleanly (status: {status.value}; a failed stage or a killed or timed-out tool "
            f"run also counts). Use sarif or cyclonedx. {_NOT_SAFE}"
        )
    findings = {
        str(f.id): f
        for f in session.scalars(
            select(models.Finding)
            .where(models.Finding.assessment_id == assessment.id)
            .order_by(models.Finding.first_seen, models.Finding.id)
        )
    }
    recorded = _pre_report_statuses(session, assessment)
    statuses = {
        key: recorded.get(key, f.status) if f.status is models.FindingStatus.REPORTED else f.status
        for key, f in findings.items()
    }
    if fmt == "defectdojo" and models.FindingStatus.REPORTED in statuses.values():
        raise ExportRefusedError(
            "A reported finding's earlier status is not stored (for example after a "
            "report from an earlier version), so a rejected finding could import as active. "
            f"Use sarif. {_NOT_SAFE}"
        )
    if fmt == "sarif":
        return _sarif(data, findings, statuses, clean)
    if fmt == "cyclonedx":
        return _cyclonedx(session, assessment, data, clean)
    if fmt == "defectdojo":
        return _defectdojo(data, findings, statuses)
    if fmt == "bloodhound":
        return _bloodhound(session, assessment, data, findings, statuses)
    raise ValueError(f"unknown export format: {fmt}")


def _present(values: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value is not None}


def _coverage_items(data: dict[str, Any]) -> list[str]:
    """What was not covered, one sentence each. Failed stages are separate."""
    coverage = data["coverage"]
    items = []
    if coverage["assessment_status"] != models.AssessmentStatus.COMPLETED.value:
        items.append(f"Assessment status: {coverage['assessment_status']}")
    items += [f"Not checked: {item}" for item in coverage["not_checked"]]
    for gap in coverage["crawl_gaps"]:
        skipped = ", ".join(f"{why} {n}" for why, n in sorted(gap["skipped"].items())) or "0"
        items.append(
            f"Crawl gap at {gap['url']}: skipped {skipped}; capped {gap['capped']}; "
            f"not fetched {gap['not_fetched']}; truncated {gap['truncated']}"
        )
    items += [
        f"Unsuccessful tool execution: {e['capability']}: {e['status']} x{e['count']}"
        for e in coverage["unsuccessful_tool_executions"]
    ]
    items += [f"Source or image scan: {note}" for note in coverage["code_scan"]]
    items += [f"Cloud scan: {note}" for note in coverage["cloud_scan"]]
    if omitted := sum(t["omitted"] for t in data["technologies"]):
        items.append(f"{omitted} version match(es) were omitted by the per-service finding cap")
    return [" ".join(item.split()) for item in items]


def _failed_stage_items(data: dict[str, Any]) -> list[str]:
    return [
        " ".join(f"Failed stage: {stage['agent']}: {stage['error']}".split())
        for stage in data["coverage"]["failed_stages"]
    ]


def _evidence_by_finding(data: dict[str, Any]) -> dict[str, list[dict[str, str]]]:
    grouped: dict[str, list[dict[str, str]]] = {}
    for item in data["evidence"]:
        grouped.setdefault(item["finding_id"], []).append(
            {key: item[key] for key in ("id", "kind", "excerpt")}
        )
    return grouped


# --- SARIF ---------------------------------------------------------------


def _sarif_message(text: str) -> dict[str, str]:
    """Braces are placeholders and `[text](target)` is a link in SARIF
    messages; untrusted text must form neither."""
    text = text.replace("{", "{{").replace("}", "}}").replace("](", "] (")
    return {"text": text}


def _sarif_result(
    finding: models.Finding, status: models.FindingStatus, evidence: list[dict[str, str]]
) -> dict[str, Any]:
    confirmed = status is models.FindingStatus.CONFIRMED
    message = finding.title
    if not confirmed:
        message = f"{_STATUS_LABEL[status]}: {message}"
    if status is models.FindingStatus.REPORTED:
        message += f". {_REPORTED_NOTE}"
    elif finding.status is models.FindingStatus.REPORTED:
        message += f". {_SINCE_REPORTED_NOTE}"
    caveat = caveat_for(finding.source)
    if caveat:
        message += f". {caveat}"
    scored = finding.risk_score is not None
    properties = _present(
        {
            "finding_id": str(finding.id),
            "status": status.value,
            "status_note": "discovered, not investigated"
            if status is models.FindingStatus.DISCOVERED
            else None,
            "severity": finding.severity.value,
            "confidence": finding.confidence,
            "affected_component": finding.affected_component,
            "cve": finding.cve,
            "cwe": finding.cwe,
            "cvss_score": finding.cvss_score,
            "cvss_vector": finding.cvss_vector,
            "risk_score": finding.risk_score,
            "risk_band": (finding.risk_breakdown or {}).get("risk_band") if scored else None,
            "risk_model_version": (finding.risk_model_version or "not recorded")
            if scored
            else None,
            "caveat": caveat,
            "evidence": evidence,
        }
    )
    suppressions = []
    if status is models.FindingStatus.REJECTED:
        suppressions.append(
            {
                "kind": "external",
                "status": "accepted",
                "justification": "Rejected in OffensiveX.",
            }
        )
    return {
        "ruleId": finding.source,
        "message": _sarif_message(message),
        "kind": "fail" if confirmed else "review",
        "level": _SARIF_LEVEL[finding.severity] if confirmed else "none",
        "locations": [{"logicalLocations": [{"fullyQualifiedName": finding.asset_identifier}]}],
        "properties": properties,
        "suppressions": suppressions,
    }


def _sarif(
    data: dict[str, Any],
    findings: dict[str, models.Finding],
    statuses: dict[str, models.FindingStatus],
    clean: bool,
) -> dict[str, Any]:
    evidence = _evidence_by_finding(data)
    notifications = [
        {"level": level, "message": _sarif_message(item)}
        for level, items in (
            ("error", _failed_stage_items(data)),
            ("warning", _coverage_items(data)),
            ("note", [_NO_RESULTS_NOTE]),
        )
        for item in items
    ]
    rules = [
        {"id": source, "shortDescription": _sarif_message(f"Results from {source}")}
        for source in sorted({f.source for f in findings.values()})
    ]
    run = {
        "tool": {"driver": {"name": "OffensiveX", "version": __version__, "rules": rules}},
        "results": [
            _sarif_result(f, statuses[key], evidence.get(key, [])) for key, f in findings.items()
        ],
        "invocations": [
            {"executionSuccessful": clean, "toolExecutionNotifications": notifications}
        ],
    }
    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
        "sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


# --- CycloneDX -----------------------------------------------------------


def _property(name: str, value: str) -> dict[str, str]:
    return {"name": f"offensivex:{name}", "value": value}


def _inventory_incomplete(session: Session, assessment: models.Assessment) -> bool:
    """A count that is missing is treated like one that is not zero."""
    inventories: Iterable[dict[str, Any]] = session.scalars(
        select(models.Observation.data)
        .join(models.Asset)
        .where(
            models.Asset.assessment_id == assessment.id,
            models.Observation.source == "syft_inventory",
        )
    )
    for data in inventories:
        counts = [data.get(key) for key in ("truncated", "unusable", "withheld")]
        skipped = data.get("skipped")
        if skipped is None or None in counts or any(counts):
            return True
        if any(n for reason, n in skipped.items() if reason not in _INTENDED_SKIPS):
            return True
    return False


def _components(data: dict[str, Any]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []

    def add(kind: str, name: str, version: str | None, properties: list[dict]) -> None:
        component = {"type": kind, "name": name, "bom-ref": f"component-{len(components)}"}
        if version and version != WITHHELD:
            component["version"] = version
        elif version == WITHHELD:
            properties.append(_property("version", WITHHELD))
        components.append(component | {"properties": properties})

    for inventory in data["package_inventory"]:
        for package in inventory["packages"]:
            properties = [_property("asset", inventory["asset"])]
            if package["type"]:
                properties.append(_property("package_type", package["type"]))
            add("library", package["name"], package["version"], properties)
    for technology in data["technologies"]:
        properties = [_property("asset", technology["asset"])]
        if technology["version"]:
            properties.append(_property("version_source", _VERSION_CLAIM))
        if technology["distro_marker"]:
            properties.append(_property("distribution_build", "true"))
        add("application", technology["product"], technology["version"], properties)
    return components


def _cyclonedx(
    session: Session, assessment: models.Assessment, data: dict[str, Any], clean: bool
) -> dict[str, Any]:
    """Software inventory only: findings are deliberately left out."""
    incomplete = not clean or _inventory_incomplete(session, assessment)
    properties = [
        _property("assessment_id", data["assessment_id"]),
        _property("assessment_status", data["coverage"]["assessment_status"]),
        _property(
            "vulnerabilities",
            "Not included: this is a software inventory only. It does not mean there are none.",
        ),
        _property("safety", _NO_RESULTS_NOTE),
    ]
    properties += [_property("failed_stage", item) for item in _failed_stage_items(data)]
    properties += [_property("coverage", item) for item in _coverage_items(data)]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": data["generated_at"],
            "tools": {"components": [{"type": "application", "name": "OffensiveX"}]},
            "properties": properties,
        },
        "components": _components(data),
        "compositions": [{"aggregate": "incomplete" if incomplete else "unknown"}],
    }


# --- DefectDojo ----------------------------------------------------------


def _escaped_line(text: str) -> str:
    return _escape_markdown(" ".join(text.split()))


def _dojo_finding(
    finding: models.Finding, status: models.FindingStatus, evidence: list[dict[str, str]]
) -> dict[str, Any]:
    rejected = status is models.FindingStatus.REJECTED
    confirmed = status is models.FindingStatus.CONFIRMED
    caveat = caveat_for(finding.source)

    # Blank lines between parts: an indented block needs one to be code.
    parts = [f"Status: {_STATUS_LABEL[status]}"]
    if finding.status is models.FindingStatus.REPORTED:
        parts.append(_SINCE_REPORTED_NOTE)
    if caveat:
        parts.append(caveat)
    parts.append(f"Asset: {_escaped_line(finding.asset_identifier)}")
    parts.append(f"Source: {_escaped_line(finding.source)}")
    if finding.risk_score is not None:
        model = finding.risk_model_version or "not recorded"
        parts.append(f"Risk score: {finding.risk_score} (risk model: {_escaped_line(model)})")
    for item in evidence:
        parts.append(f"Evidence ({_escaped_line(item['kind'])}):")
        parts.append(_indented_code_block(item["excerpt"]))
    if not evidence:
        parts.append("Evidence: none recorded.")

    advice = _advice_for(finding) if confirmed else None
    if finding.source == CVE_SOURCE and not rejected:
        advice = _CVE_REMEDIATION
    cwe = re.fullmatch(r"CWE-(\d+)", finding.cwe or "")
    v3 = (finding.cvss_vector or "").startswith("CVSS:3.")
    endpoint = finding.asset_identifier.partition("?")[0].partition("#")[0]
    has_endpoint = finding.asset.asset_type in _ENDPOINT_ASSETS and re.fullmatch(
        r"https?://\S+|[^\s/]+", endpoint
    )
    return _present(
        {
            "title": finding.title[:511],
            "severity": _DOJO_SEVERITY[finding.severity],
            "description": "\n\n".join(parts),
            "mitigation": advice,
            "date": finding.first_seen.date().isoformat(),
            "cwe": int(cwe.group(1)) if cwe else None,
            "cve": finding.cve[:50] if finding.cve else None,
            "cvssv3": finding.cvss_vector if v3 else None,
            "cvssv3_score": finding.cvss_score if v3 else None,
            "active": not rejected,
            "verified": confirmed,
            "false_p": rejected,
            "unique_id_from_tool": str(finding.id),
            "endpoints": [endpoint] if has_endpoint else None,
            "component_name": finding.affected_component,
        }
    )


def _defectdojo(
    data: dict[str, Any],
    findings: dict[str, models.Finding],
    statuses: dict[str, models.FindingStatus],
) -> dict[str, Any]:
    evidence = _evidence_by_finding(data)
    items = _coverage_items(data)
    coverage = (
        "\n".join(f"- {_escape_markdown(item)}" for item in items)
        if items
        else "- No gap is recorded; only what this scan looks for was assessed."
    )
    return {
        "type": "OffensiveX",
        "description": (
            f"OffensiveX assessment {data['assessment_id']}, status "
            f"{data['coverage']['assessment_status']}. The absence of a finding does not "
            f"mean the target is safe.\n\nCoverage:\n\n{coverage}"
        ),
        "findings": [
            _dojo_finding(f, statuses[key], evidence.get(key, [])) for key, f in findings.items()
        ],
    }


# --- BloodHound OpenGraph ------------------------------------------------


def _bloodhound(
    session: Session,
    assessment: models.Assessment,
    data: dict[str, Any],
    findings: dict[str, models.Finding],
    statuses: dict[str, models.FindingStatus],
) -> dict[str, Any]:
    gaps = _coverage_items(data)
    nodes = {
        node.id: {
            "id": str(node.id),
            "kinds": ["OFX_AccessState"],
            "properties": {
                "name": f"{asset} ({node.access_level})",
                "access_level": node.access_level,
                "asset": asset,
            }
            | ({"coverage_gaps": gaps} if gaps else {}),
        }
        for node, asset in session.execute(
            select(models.AttackNode, models.Asset.canonical_key)
            .join(models.Asset, models.AttackNode.asset_id == models.Asset.id)
            .where(models.AttackNode.assessment_id == assessment.id)
        )
    }
    edges: list[dict[str, Any]] = []
    used = set()
    for edge in session.scalars(
        select(models.AttackEdge)
        .where(models.AttackEdge.src_node_id.in_(nodes))
        .order_by(models.AttackEdge.created_at, models.AttackEdge.id)
    ):
        if edge.dst_node_id not in nodes:
            continue
        finding = status = None
        if edge.cause_type is models.AttackEdgeCauseType.FINDING:
            finding = findings.get(str(edge.cause_id))
        if finding is not None:
            status = statuses[str(finding.id)]
        # The graph may be older than the finding's status.
        if status is models.FindingStatus.REJECTED:
            continue
        if status is models.FindingStatus.REPORTED:
            raise ExportRefusedError(
                "The finding behind an edge was reported and its earlier status is not "
                f"stored, so it may have been rejected. Use sarif. {_NOT_SAFE}"
            )
        level = edge.evidence_level
        if level is models.EvidenceLevel.VERIFIED and status is not models.FindingStatus.CONFIRMED:
            level = models.EvidenceLevel.POTENTIAL
        relationship = "".join(w.capitalize() for w in edge.relationship_type.value.split("_"))
        properties = _present(
            {
                "evidence_level": level.value,
                "rule_id": edge.rule_id,
                "mitre_attack": mitre_attack_for(edge.rule_id) or None,
            }
        )
        if finding is not None and status is not None:
            properties |= _present(
                {
                    "finding_id": str(finding.id),
                    "finding_title": finding.title,
                    "finding_status": status.value,
                    "caveat": caveat_for(finding.source),
                }
            )
        edges.append(
            {
                "start": {"value": str(edge.src_node_id)},
                "end": {"value": str(edge.dst_node_id)},
                "kind": f"OFX_{level.value.capitalize()}{relationship}",
                "properties": properties,
            }
        )
        used |= {edge.src_node_id, edge.dst_node_id}
    if not edges:
        raise ExportRefusedError(
            f"There is no attack-graph edge to export. No path found. {_NOT_SAFE}"
        )
    return {
        "metadata": {"source_kind": "OffensiveX"},
        "graph": {
            "nodes": [node for key, node in nodes.items() if key in used],
            "edges": edges,
        },
    }
