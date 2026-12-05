"""Version matching and the re-check
(docs/security/version-cve-matching.md sections 4.3-4.5).

A deterministic pipeline step: no LLM, and deliberately not a Tool Registry
capability, so no model can trigger it. Matching contacts nothing; the re-check
goes through `ToolRegistry.execute()` like any other request.

A version match is a lead, not a vulnerability. Findings stop at INVESTIGATING:
only an analyst override may confirm or reject one.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import groupby
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.db import models
from offensivex.db.transitions import assert_valid_transition
from offensivex.fingerprint.rules import Fingerprint, fingerprint
from offensivex.fingerprint.versions import in_range
from offensivex.observations.normalizer import get_or_create_finding, write_observation
from offensivex.tools.registry import ToolRegistry

SOURCE = "cve_version_match"
_CONFIDENCE = 0.5
_CONFIDENCE_DISTRO = 0.3  # distributions often fix flaws without changing the version
# Per service, across products. The most severe are kept and the rest are counted
# as `omitted` on the result observation.
MAX_FINDINGS_PER_SERVICE = 100
CONFLICTING = "conflicting versions announced"


@dataclass(frozen=True)
class Evaluation:
    """Each CVE with a range for the product lands in exactly one of these."""

    matched: list[models.CveRecord]
    unchecked: int  # no range matched, and at least one could not be evaluated
    cleared: int  # every range was evaluated and none matched


@dataclass
class ServiceRecheck:
    """One URL of a service to probe again, for the new findings first seen on it."""

    url: str
    findings: list[tuple[models.Finding, str, str]] = field(default_factory=list)


def severity_for(score: float) -> models.FindingSeverity:
    """CVSS v3.x qualitative bands."""
    if score >= 9.0:
        return models.FindingSeverity.CRITICAL
    if score >= 7.0:
        return models.FindingSeverity.HIGH
    if score >= 4.0:
        return models.FindingSeverity.MEDIUM
    return models.FindingSeverity.LOW if score > 0 else models.FindingSeverity.INFO


def _applies(version: str, item: models.CveProductRange) -> bool | None:
    # `unchecked_reason` is read before the bounds: it overrides them.
    if item.unchecked_reason is not None:
        return None
    return in_range(
        version,
        exact=item.exact,
        start_including=item.start_including,
        start_excluding=item.start_excluding,
        end_including=item.end_including,
        end_excluding=item.end_excluding,
    )


def evaluate(
    version: str, rows: Iterable[tuple[models.CveRecord, models.CveProductRange]]
) -> Evaluation:
    """`rows` must be ordered by CVE id."""
    matched: list[models.CveRecord] = []
    unchecked = cleared = 0
    for _, group in groupby(rows, key=lambda row: row[0].cve_id):
        pairs = list(group)
        results = [_applies(version, item) for _, item in pairs]
        if any(result is True for result in results):
            matched.append(pairs[0][0])
        elif any(result is None for result in results):
            unchecked += 1
        else:
            cleared += 1
    return Evaluation(matched, unchecked, cleared)


def fingerprint_observations(session: Session, assessment_id: UUID) -> list[models.Observation]:
    return list(
        session.scalars(
            select(models.Observation)
            .join(models.Asset)
            .where(
                models.Asset.assessment_id == assessment_id,
                models.Asset.asset_type == models.AssetType.SERVICE,
                models.Observation.type == models.ObservationType.TECHNOLOGY_DISCOVERED,
                models.Observation.source == "http_probe",
            )
            .order_by(models.Observation.created_at, models.Observation.data["url"].astext)
        )
    )


def match_assessment(session: Session, assessment: models.Assessment) -> list[ServiceRecheck]:
    """Write one result observation per fingerprint and a SUSPECTED finding per
    matched, scored CVE, up to `MAX_FINDINGS_PER_SERVICE`. A product announced
    with different versions on one service is not matched. Returns what the
    re-check should probe: at most one URL per service and product."""
    snapshot = session.scalar(select(models.CveSnapshot))
    grouped: dict[tuple[UUID, str, str | None], list[models.Observation]] = {}
    for seen in fingerprint_observations(session, assessment.id):
        key = (seen.asset_id, seen.data["product"], seen.data["version"])
        grouped.setdefault(key, []).append(seen)

    versions: dict[tuple[UUID, str], set[str]] = {}
    for asset_id, product, version in grouped:
        if version is not None:
            versions.setdefault((asset_id, product), set()).add(version)

    # Everything is evaluated first: the cap needs all of a service's matches.
    outcomes: dict[tuple[UUID, str, str | None], tuple[str, str | None, Evaluation]] = {}
    scored: dict[UUID, list[tuple[tuple[UUID, str, str | None], models.CveRecord]]] = {}
    for key in grouped:
        asset_id, product, version = key
        result, reason = "not_checked", None
        evaluation = Evaluation([], 0, 0)
        if version is not None and len(versions[asset_id, product]) > 1:
            reason = CONFLICTING
        elif snapshot is None:
            reason = "no CVE data"
        elif version is None:
            reason = "version unknown"
        else:
            rows = session.execute(
                select(models.CveRecord, models.CveProductRange)
                .join(
                    models.CveProductRange,
                    models.CveProductRange.cve_id == models.CveRecord.cve_id,
                )
                .where(
                    models.CveRecord.snapshot_id == snapshot.id,
                    models.CveProductRange.product == product,
                )
                .order_by(models.CveRecord.cve_id)
            )
            evaluation = evaluate(version, rows)
            # Fails closed: `no_match` only when everything was evaluated.
            if evaluation.matched:
                result = "matched"
            elif evaluation.unchecked:
                reason = "some CVE records could not be evaluated"
            elif not evaluation.cleared:
                reason = "no CVE records were evaluated"
            else:
                result = "no_match"
        outcomes[key] = (result, reason, evaluation)
        scored.setdefault(asset_id, []).extend(
            (key, record)
            for record in evaluation.matched
            # Without a score any severity would be invented.
            if record.cvss_score is not None and record.cvss_vector is not None
        )

    kept: dict[tuple[UUID, str, str | None], list[models.CveRecord]] = {}
    omitted: Counter[tuple[UUID, str, str | None]] = Counter()
    for found in scored.values():
        found.sort(key=lambda m: (-(m[1].cvss_score or 0.0), m[1].cve_id, m[0][1]))
        for key, record in found[:MAX_FINDINGS_PER_SERVICE]:
            kept.setdefault(key, []).append(record)
        omitted.update(key for key, _ in found[MAX_FINDINGS_PER_SERVICE:])

    services: dict[tuple[UUID, str], ServiceRecheck] = {}
    for key, observed in grouped.items():
        asset_id, product, version = key
        first = observed[0]
        distro = any(item.data["distro_marker"] for item in observed)
        result, reason, evaluation = outcomes[key]
        unscored = sum(
            record.cvss_score is None or record.cvss_vector is None for record in evaluation.matched
        )
        for record in kept.get(key, []):
            assert snapshot is not None and version is not None
            assert record.cvss_score is not None
            component = f"{record.cve_id} ({product} {version})"
            finding, created = get_or_create_finding(
                session,
                assessment_id=assessment.id,
                asset_id=asset_id,
                title=component,
                severity=severity_for(record.cvss_score),
                confidence=_CONFIDENCE_DISTRO if distro else _CONFIDENCE,
                source=SOURCE,
                affected_component=component,
            )
            if not created:
                continue
            finding.cve = record.cve_id
            finding.cwe = record.cwe
            finding.cvss_score = record.cvss_score
            finding.cvss_vector = record.cvss_vector
            finding.description = record.description  # verbatim, nothing appended
            finding.source_reference = snapshot.sha256
            session.add(
                models.Evidence(
                    finding_id=finding.id,
                    kind=models.EvidenceKind.HEADER,
                    tool_execution_id=first.tool_execution_id,
                    excerpt=(
                        f"{first.data['url']} announced {first.data['header']}: {first.data['raw']}"
                    ),
                )
            )
            assert_valid_transition(finding.status, models.FindingStatus.SUSPECTED)
            finding.status = models.FindingStatus.SUSPECTED
            url = first.data["url"]  # a URL that did announce this version
            service = services.setdefault((asset_id, url), ServiceRecheck(url))
            service.findings.append((finding, product, version))

        write_observation(
            session,
            observation_type=models.ObservationType.TECHNOLOGY_DISCOVERED,
            source=SOURCE,
            asset=first.asset,
            tool_execution_id=first.tool_execution_id,
            confidence=1.0,
            data={
                "url": first.data["url"],
                "product": product,
                "version": version,
                "distro_marker": distro,
                "result": result,
                "reason": reason,
                "matched": len(evaluation.matched),
                "unscored": unscored,
                "unchecked": evaluation.unchecked,
                "snapshot_sha256": None if snapshot is None else snapshot.sha256,
                **({"omitted": omitted[key]} if omitted[key] else {}),
            },
        )
    session.flush()
    return list(services.values())


def recheck_service(
    session: Session,
    assessment: models.Assessment,
    agent_run: models.AgentRun,
    registry: ToolRegistry,
    service: ServiceRecheck,
) -> None:
    """One probe. Findings whose product and version are still announced, and
    not alongside another version, gain evidence and move to INVESTIGATING; the
    rest stay SUSPECTED. A refusal or failure raises and moves nothing."""
    result = registry.execute(
        session,
        capability="http_probe",
        request={"url": service.url},
        assessment=assessment,
        agent_run_id=agent_run.id,
    )
    seen = fingerprint(result.data.get("header_values", {}))
    counts = Counter(item.product for item in seen if item.version is not None)
    announced: dict[tuple[str, str | None], Fingerprint] = {
        (item.product, item.version): item for item in seen if counts[item.product] == 1
    }
    for finding, product, version in service.findings:
        item = announced.get((product, version))
        if item is None:
            continue
        session.add(
            models.Evidence(
                finding_id=finding.id,
                kind=models.EvidenceKind.HEADER,
                tool_execution_id=result.tool_execution_id,
                excerpt=f"Re-check of {service.url} still announced {item.header}: {item.raw}",
            )
        )
        assert_valid_transition(finding.status, models.FindingStatus.INVESTIGATING)
        finding.status = models.FindingStatus.INVESTIGATING
    session.flush()
