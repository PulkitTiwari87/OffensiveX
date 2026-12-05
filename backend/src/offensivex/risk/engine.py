"""`risk_model_v2` (ADR-030): the Phase 13 `risk_model_v1` expression times an
exploitability factor from the imported CISA KEV list and FIRST EPSS scores.

Implements exactly the formula in docs/security/risk-analysis.md's
"`risk_model_v2`" section. Keep this module and that section in sync; if one
changes, the other must too, and `RISK_MODEL_VERSION` must bump.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from offensivex.db import models

RISK_MODEL_VERSION = "risk_model_v2"

_KEV_FACTOR = 1.5
_EPSS_WEIGHT = 0.5  # so no EPSS score can outweigh a KEV listing

_SEVERITY_WEIGHT: dict[models.FindingSeverity, float] = {
    models.FindingSeverity.INFO: 0.1,
    models.FindingSeverity.LOW: 0.3,
    models.FindingSeverity.MEDIUM: 0.5,
    models.FindingSeverity.HIGH: 0.75,
    models.FindingSeverity.CRITICAL: 1.0,
}

_IMPACT_WEIGHT: dict[models.ImpactLevel, float] = {
    models.ImpactLevel.LOW: 0.25,
    models.ImpactLevel.MEDIUM: 0.5,
    models.ImpactLevel.HIGH: 0.75,
    models.ImpactLevel.CRITICAL: 1.0,
}

_EVIDENCE_WEIGHT: dict[models.EvidenceLevel, float] = {
    models.EvidenceLevel.VERIFIED: 1.0,
    models.EvidenceLevel.OBSERVED: 0.9,
    models.EvidenceLevel.INFERRED: 0.6,
    models.EvidenceLevel.POTENTIAL: 0.3,
}

# Weakest-first, for picking the weakest edge caused by a finding (same
# ranking offensivex.attack_graph.engine uses for a path's weakest edge).
_EVIDENCE_RANK: dict[models.EvidenceLevel, int] = {
    models.EvidenceLevel.POTENTIAL: 0,
    models.EvidenceLevel.INFERRED: 1,
    models.EvidenceLevel.OBSERVED: 2,
    models.EvidenceLevel.VERIFIED: 3,
}


def _band(score: float) -> str:
    if score >= 7.5:
        return "critical"
    if score >= 5.0:
        return "high"
    if score >= 2.5:
        return "medium"
    return "low"


@dataclass(frozen=True)
class RiskResult:
    score: float
    breakdown: dict[str, Any]


def _lookup(
    session: Session, source: str, entry: Any, cve: str
) -> tuple[models.ExploitSnapshot | None, Any]:
    """`(imported snapshot, this CVE's entry)`, read in one statement so that a
    concurrent import cannot make a listed CVE look unlisted."""
    row = session.execute(
        select(models.ExploitSnapshot, entry)
        .outerjoin(
            entry,
            and_(entry.snapshot_id == models.ExploitSnapshot.id, entry.cve_id == cve),
        )
        .where(models.ExploitSnapshot.source == source)
    ).first()
    return (None, None) if row is None else (row[0], row[1])


def _snapshot_ref(snapshot: models.ExploitSnapshot | None) -> dict[str, Any] | None:
    if snapshot is None:
        return None
    ref: dict[str, Any] = {
        "sha256": snapshot.sha256,
        "imported_at": snapshot.imported_at.isoformat(),
    }
    if snapshot.source == "epss":
        ref["score_date"] = snapshot.score_date
        ref["model_version"] = snapshot.model_version
    return ref


def _exploitability(session: Session, cve: str | None) -> tuple[float, dict[str, Any], list[str]]:
    """`(exploit_factor, breakdown fields, unknowns)`. No data means 1.0 and a
    flag; `kev` is False only when a list was imported and does not name the CVE,
    which says nothing about whether it is exploited."""
    kev: bool | str = "unknown"
    epss: float | None = None
    kev_snapshot = epss_snapshot = None
    unknowns: list[str] = []
    if cve:
        kev_snapshot, listed = _lookup(session, "kev", models.KevEntry, cve)
        epss_snapshot, score = _lookup(session, "epss", models.EpssScore, cve)
        if kev_snapshot is None:
            unknowns.append("kev (no CISA KEV list imported)")
        else:
            kev = listed is not None
        if score is not None:
            epss = score.probability

    if kev is True:
        factor = _KEV_FACTOR
    elif epss is not None:
        factor = 1.0 + _EPSS_WEIGHT * epss
    else:
        factor = 1.0
        unknowns.append("exploit data (neutral: exploit_factor = 1.0)")

    fields = {
        "kev": kev,
        "epss": epss,
        "exploit_factor": factor,
        "kev_snapshot": _snapshot_ref(kev_snapshot),
        "epss_snapshot": _snapshot_ref(epss_snapshot),
    }
    return factor, fields, unknowns


def compute_risk(session: Session, finding: models.Finding) -> RiskResult:
    unknowns_defaulted: list[str] = []

    asset = finding.asset
    target = finding.assessment.target

    criticality = asset.criticality
    if criticality is None:
        criticality = target.default_criticality
        unknowns_defaulted.append("asset.criticality (defaulted to target.default_criticality)")

    exposure = asset.exposure
    if exposure is None:
        exposure = target.default_exposure
        unknowns_defaulted.append("asset.exposure (defaulted to target.default_exposure)")

    base = _SEVERITY_WEIGHT[finding.severity] * 10
    confidence_factor = finding.confidence
    criticality_factor = _IMPACT_WEIGHT[criticality]
    exposure_factor = _IMPACT_WEIGHT[exposure]

    edges = session.scalars(
        select(models.AttackEdge).where(models.AttackEdge.cause_id == finding.id)
    ).all()
    on_attack_graph = len(edges) > 0
    if on_attack_graph:
        weakest_edge = min(edges, key=lambda e: _EVIDENCE_RANK[e.evidence_level])
        evidence_multiplier = _EVIDENCE_WEIGHT[weakest_edge.evidence_level]
        weakest_evidence_level: str | None = weakest_edge.evidence_level.value
        graph_factor = 1.0 + 0.5 * evidence_multiplier
    else:
        weakest_evidence_level = None
        graph_factor = 1.0
        unknowns_defaulted.append("not yet on the attack graph (neutral: graph_factor = 1.0)")

    exploit_factor, exploit_fields, exploit_unknowns = _exploitability(session, finding.cve)
    unknowns_defaulted += exploit_unknowns

    raw_score = (
        base * confidence_factor * ((criticality_factor + exposure_factor) / 2) * graph_factor
    ) * exploit_factor
    score = round(max(0.0, min(10.0, raw_score)), 2)

    breakdown = {
        "model_version": RISK_MODEL_VERSION,
        "base_severity_score": base,
        "confidence_factor": confidence_factor,
        "asset_criticality": criticality.value,
        "criticality_factor": criticality_factor,
        "asset_exposure": exposure.value,
        "exposure_factor": exposure_factor,
        "on_attack_graph": on_attack_graph,
        "weakest_evidence_level": weakest_evidence_level,
        "graph_factor": graph_factor,
        **exploit_fields,
        "risk_band": _band(score),
        "unknowns_defaulted": unknowns_defaulted,
        "heuristic_not_validated": True,
    }
    return RiskResult(score=score, breakdown=breakdown)


def score_finding(session: Session, finding: models.Finding) -> models.Finding:
    result = compute_risk(session, finding)
    finding.risk_score = result.score
    finding.risk_breakdown = result.breakdown
    finding.risk_model_version = RISK_MODEL_VERSION
    session.flush()
    return finding


def score_assessment_findings(
    session: Session, assessment: models.Assessment
) -> list[models.Finding]:
    findings = session.scalars(
        select(models.Finding).where(models.Finding.assessment_id == assessment.id)
    ).all()
    return [score_finding(session, finding) for finding in findings]
