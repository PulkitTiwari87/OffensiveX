"""The deterministic source-tree and image run (ADR-033,
docs/security/source-security.md).

No agent, no model and no network: Hadolint and Checkov for a source tree, Syft for
a tree or an image, every call through the Tool Registry. A Hadolint or Checkov hit
becomes a finding
that goes DISCOVERED -> SUSPECTED and stays there for an analyst; the Syft result
is an inventory, not a finding. Nothing from a file's contents is stored, except
the package names and versions Syft reads from manifests.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from offensivex.db import models
from offensivex.db.transitions import assert_valid_transition
from offensivex.observations.normalizer import (
    get_or_create_asset,
    get_or_create_finding,
    write_observation,
)
from offensivex.tools.adapters import checkov_scan, hadolint_scan, syft_inventory
from offensivex.tools.registry import ParsedResult, ScopeViolationError, ToolRegistry
from offensivex.tools.scope_guard import (
    IMAGE_PREFIX,
    IMAGE_RULE_TYPE,
    SOURCE_PREFIX,
    SOURCE_RULE_TYPE,
)
from offensivex.tools.source_snapshot import source_root_refusal

# Skips the owner of the scope asked for. Any other skip is a gap in coverage.
_INTENDED_SKIPS = ("excluded", "git")
_MAX_LISTED = 5


def code_registry(*, source_root: str | None, allow_image_scans: bool) -> ToolRegistry:
    registry = ToolRegistry(source_root=source_root, allow_image_scans=allow_image_scans)
    registry.register(hadolint_scan.HadolintAdapter(source_root))
    registry.register(checkov_scan.CheckovAdapter(source_root))
    registry.register(syft_inventory.SyftAdapter(source_root))
    return registry


def switched_off_reason(
    target_type: str,
    *,
    source_root: str | None,
    allow_image_scans: bool,
    approved_root: str | None,
) -> str | None:
    """Why an operator switch, or a source root other than the approved one,
    forbids an assessment of this target type (None: nothing does). Checked before
    creation and before a run; the registry checks again at every call."""
    if target_type == SOURCE_RULE_TYPE:
        return source_root_refusal(source_root, approved_root)
    if target_type == IMAGE_RULE_TYPE and not allow_image_scans:
        return "Image scanning is off: set OFFENSIVEX_ALLOW_IMAGE_SCANS=true to permit it."
    return None


def _scoped_target(assessment: models.Assessment) -> tuple[str, str]:
    """`(rule type, pattern)` of the single include rule for this target type."""
    kind = assessment.target.type
    includes = [
        rule.pattern
        for rule in assessment.authorization.scope_rules
        if rule.rule_type == kind and not rule.is_exclusion
    ]
    if len(includes) != 1:
        raise ScopeViolationError(f"The authorization does not name exactly one {kind}.")
    return kind, includes[0]


def _asset(session: Session, assessment: models.Assessment, key: str, kind: str) -> models.Asset:
    return get_or_create_asset(
        session,
        assessment_id=assessment.id,
        asset_type=models.AssetType.CODE_ARTIFACT,
        canonical_key=key[:500],
        attributes={"kind": kind},
    )


def _record_hits(
    session: Session,
    assessment: models.Assessment,
    result: ParsedResult,
    rules: dict[str, tuple[str, str, str]],
) -> None:
    for hit in result.data["hits"]:
        rule, path, line = hit["rule"], hit["path"], hit["line"]
        title, severity, description = rules[rule]
        asset = _asset(session, assessment, path, "source_file")
        write_observation(
            session,
            observation_type=models.ObservationType.VULNERABILITY_SIGNAL_DISCOVERED,
            source=result.capability,
            asset=asset,
            tool_execution_id=result.tool_execution_id,
            confidence=1.0,
            data=hit,
        )
        finding, created = get_or_create_finding(
            session,
            assessment_id=assessment.id,
            asset_id=asset.id,
            title=title,
            severity=models.FindingSeverity(severity),
            confidence=1.0,
            source=result.capability,
            affected_component=rule,
        )
        # One piece of evidence per hit, so repeated hits of a rule are all kept.
        session.add(
            models.Evidence(
                finding_id=finding.id,
                kind=models.EvidenceKind.SOURCE_LOCATION,
                tool_execution_id=result.tool_execution_id,
                excerpt=f"{path} line {line} rule {rule}: {description}",
            )
        )
        if created:
            finding.description = description
            assert_valid_transition(finding.status, models.FindingStatus.SUSPECTED)
            finding.status = models.FindingStatus.SUSPECTED
    session.flush()


def _listed(paths: list[str]) -> str:
    more = len(paths) - _MAX_LISTED
    return ", ".join(paths[:_MAX_LISTED]) + (f" and {more} more" if more > 0 else "")


def _lint_coverage(data: dict[str, Any]) -> tuple[list[str], list[str]]:
    """`(gaps, notes)` for one Hadolint result."""
    gaps: list[str] = []
    notes = [f"Hadolint checked {data['dockerfiles']} Dockerfile(s)."]
    if not data["dockerfiles"]:
        message = "no Dockerfile was checked; this is not a clean result"
        gaps.append(f"hadolint_scan: {message}")
        notes.append(f"Hadolint: {message}.")
    if data["unparsed"]:
        gaps.append(f"hadolint_scan: not checked, did not parse: {_listed(data['unparsed'])}")
    if data["documents"]:
        notes.append(
            "Named like a Dockerfile but not linted (a document by its extension): "
            f"{_listed(data['documents'])}."
        )
    for key, label in (
        ("unknown_paths", "report(s) naming no file of the copy were dropped"),
        ("unreportable_paths", "Dockerfile(s) with an unusable path were not checked"),
        ("over_file_cap", "Dockerfile(s) over the file cap were not checked"),
        ("hits_not_recorded", "hit(s) over the cap were not recorded"),
    ):
        if data[key]:
            gaps.append(f"hadolint_scan: {data[key]} {label}")
    if data["other_rules"]:
        counts = ", ".join(f"{code} x{n}" for code, n in data["other_rules"].items())
        notes.append(f"Other Hadolint rules, counted and not recorded: {counts}.")
    return gaps, notes


def _iac_coverage(data: dict[str, Any]) -> tuple[list[str], list[str]]:
    """`(gaps, notes)` for one Checkov result."""
    gaps: list[str] = []
    totals = data["totals"]
    if data["terraform_files"] or data["manifest_files"]:
        notes = [
            f"Checkov was given {data['terraform_files']} Terraform file(s) and "
            f"{data['manifest_files']} Kubernetes manifest(s). Findings only for "
            f"{len(checkov_scan.RULES)} chosen checks; it does not read hidden files or "
            "folders, .terraform, node_modules or .serverless, and downloads no module."
        ]
    else:
        notes = [
            "Checkov: no Terraform or Kubernetes file it can read was found; nothing is "
            "known about infrastructure configuration."
        ]
    for key, label in (
        ("unparsed", "did not parse"),
        (
            "not_evaluated",
            "holds a resource or document Checkov did not evaluate, or one that cannot be "
            "confirmed",
        ),
        ("skipped_folders", "hidden, or in a folder Checkov does not read"),
        ("unread_forms", "a file form Checkov does not read"),
        ("modules_not_checked", "uses a module that is remote or not in the tree"),
    ):
        if totals[key]:
            message = f"not checked, {label} ({totals[key]}): {_listed(data[key])}"
            gaps.append(f"checkov_scan: {message}")
            notes.append(f"Checkov: {message}.")
    if totals["skipped_by_file"]:
        # A skipped check never ran: no finding, and no sign that nothing is wrong.
        gaps.append(
            f"checkov_scan: {totals['skipped_by_file']} check(s) skipped by the file, not checked"
        )
        notes += [
            f"Checkov: {skip['path']} line {skip['line']} check {skip['rule']}: skipped by the "
            "file, not checked."
            for skip in data["skipped_by_file"]
        ]
        if unlisted := totals["skipped_by_file"] - len(data["skipped_by_file"]):
            notes.append(f"Checkov: {unlisted} more skipped check(s) are not listed.")
    if data["terraform_silent"]:
        message = "no Terraform was evaluated although Terraform files are present"
        gaps.append(f"checkov_scan: {message}")
        notes.append(f"Checkov: {message}.")
    for key, label in (
        ("unknown_paths", "result(s) naming no file of the copy were dropped"),
        ("unreportable_paths", "file(s) with an unusable path cannot be reported"),
        ("hits_not_recorded", "hit(s) over the cap were not recorded"),
    ):
        if data[key]:
            gaps.append(f"checkov_scan: {data[key]} {label}")
            notes.append(f"Checkov: {data[key]} {label}.")
    if data["other_checks"]:
        notes.append(
            f"Checkov: {data['other_checks']} other failed or skipped result(s), counted "
            "and not recorded."
        )
    return gaps, notes


def _record_inventory(
    session: Session,
    assessment: models.Assessment,
    result: ParsedResult,
    *,
    key: str,
    kind: str,
) -> tuple[list[str], list[str]]:
    """Stores the inventory and returns `(gaps, notes)` for it."""
    data = result.data
    write_observation(
        session,
        observation_type=models.ObservationType.TECHNOLOGY_DISCOVERED,
        source=result.capability,
        asset=_asset(session, assessment, key, kind),
        tool_execution_id=result.tool_execution_id,
        confidence=1.0,
        data={
            name: data[name]
            for name in ("packages", "total", "truncated", "unusable", "withheld", "skipped")
        },
    )
    gaps: list[str] = []
    notes = [
        f"Package inventory: {len(data['packages'])} of {data['total']} package(s) recorded. "
        "They were not checked for vulnerabilities: there is no vulnerability database. A "
        "manifest Syft cannot read is left out without an error."
    ]
    if data["truncated"]:
        notes.append("The package inventory was truncated.")
        gaps.append(f"{result.capability}: the package inventory was truncated")
    if data["unusable"]:
        message = f"{data['unusable']} unusable package entr(y/ies) dropped"
        notes.append(f"Syft: {message}.")
        gaps.append(f"{result.capability}: {message}")
    if data["withheld"]:
        notes.append(
            f"{data['withheld']} value(s) withheld: not a plain package name, version or type, "
            "so it may hold a URL or a credential."
        )
    if not data["packages"]:
        # An image always holds something; a tree may simply have no manifest.
        if kind == IMAGE_RULE_TYPE:
            notes.append("No package was recognised. This is not a clean result.")
            gaps.append(f"{result.capability}: no package was recognised in the image")
        else:
            notes.append(
                "Package coverage: none. No package was recognised, so nothing is known about "
                "this tree's dependencies. This is not a clean result."
            )
    return gaps, notes


def run_code_checks(
    session: Session,
    *,
    assessment: models.Assessment,
    agent_run: models.AgentRun,
    registry: ToolRegistry,
) -> tuple[list[str], list[str]]:
    """Run the checks of this target type. Returns `(gaps, notes)`: what could not
    be checked, and what the report's Coverage section says. A scope refusal
    propagates: no further call is made."""
    kind, pattern = _scoped_target(assessment)
    destination = (SOURCE_PREFIX if kind == SOURCE_RULE_TYPE else IMAGE_PREFIX) + pattern
    calls: list[tuple[str, dict[str, Any]]] = [
        (syft_inventory.CAPABILITY, {"destination": destination})
    ]
    if kind == SOURCE_RULE_TYPE:
        calls[:0] = [
            (hadolint_scan.CAPABILITY, {"path": pattern}),
            (checkov_scan.CAPABILITY, {"path": pattern}),
        ]

    gaps: list[str] = []
    notes: list[str] = []
    skipped: dict[str, int] = {}
    for capability, request in calls:
        try:
            result = registry.execute(
                session,
                capability=capability,
                request=request,
                assessment=assessment,
                agent_run_id=agent_run.id,
            )
        except ScopeViolationError:
            raise
        except Exception as exc:  # noqa: BLE001 - recorded as a gap, never as a pass
            gaps.append(f"{capability}: {getattr(exc, 'detail', type(exc).__name__)}")
            continue
        # Each call makes its own copy; keep the larger count of each reason.
        for reason, count in result.data["skipped"].items():
            skipped[reason] = max(count, skipped.get(reason, 0))
        if capability == hadolint_scan.CAPABILITY:
            _record_hits(session, assessment, result, hadolint_scan.RULES)
            new_gaps, new_notes = _lint_coverage(result.data)
        elif capability == checkov_scan.CAPABILITY:
            _record_hits(session, assessment, result, checkov_scan.RULES)
            new_gaps, new_notes = _iac_coverage(result.data)
        else:
            new_gaps, new_notes = _record_inventory(
                session, assessment, result, key=destination, kind=kind
            )
        gaps += new_gaps
        notes += new_notes

    if skipped:
        counts = ", ".join(f"{reason} {n}" for reason, n in sorted(skipped.items()))
        notes.append(f"Coverage was partial. Left out of the copy: {counts}.")
        if set(skipped) - set(_INTENDED_SKIPS):
            gaps.append(f"source copy: coverage was partial, left out: {counts}")
    return gaps, notes
