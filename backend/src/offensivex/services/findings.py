"""Finding read service — Phase 8, extended in Phase 9 with
`get_finding` (`GET /findings/{id}`, implementation-blueprint.md §7) and
in Phase 10 with `override_finding_status`
(`PATCH /findings/{id}/status`, the explicit analyst override path —
docs/data/findings.md: "the Validation Agent's checked outcome, or an
explicit, audited analyst override" are the only two ways a finding may
reach `CONFIRMED`/`REJECTED`).

Who may call the override, and the audit row for it, are enforced at the
API boundary (`api.findings`: `findings:override` + `audit.record`); this
function enforces only the finding state machine.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.attack_graph.engine import build_attack_graph, find_attack_paths
from offensivex.core.errors import NotFoundError, OffensiveXError
from offensivex.db import models
from offensivex.db.transitions import assert_valid_transition
from offensivex.risk.engine import score_assessment_findings
from offensivex.services.assessments import get_assessment


def list_findings(
    session: Session, *, assessment_id: UUID, status: models.FindingStatus | None = None
) -> list[models.Finding]:
    """`status` filters the Phase 11 "status filters finalized" API
    surface (implementation-blueprint.md §11's P11 row) — omitted, every
    status is returned."""
    get_assessment(session, assessment_id)  # 404s if the assessment doesn't exist
    query = select(models.Finding).where(models.Finding.assessment_id == assessment_id)
    if status is not None:
        query = query.where(models.Finding.status == status)
    return list(session.scalars(query.order_by(models.Finding.first_seen)))


def search_findings(
    session: Session,
    *,
    assessment_id: UUID | None = None,
    status: models.FindingStatus | None = None,
    severity: models.FindingSeverity | None = None,
    limit: int = 200,
) -> list[models.Finding]:
    """Findings across assessments, newest first; every filter is optional."""
    query = select(models.Finding)
    if assessment_id is not None:
        query = query.where(models.Finding.assessment_id == assessment_id)
    if status is not None:
        query = query.where(models.Finding.status == status)
    if severity is not None:
        query = query.where(models.Finding.severity == severity)
    return list(session.scalars(query.order_by(models.Finding.first_seen.desc()).limit(limit)))


def get_finding(session: Session, finding_id: UUID) -> models.Finding:
    finding = session.get(models.Finding, finding_id)
    if finding is None:
        raise NotFoundError(f"Finding {finding_id!r} does not exist.")
    return finding


class EvidenceRequiredError(OffensiveXError):
    status_code = 422
    title = "Evidence required"


def override_finding_status(
    session: Session, *, finding_id: UUID, new_status: models.FindingStatus
) -> models.Finding:
    """The explicit analyst override. Enforces the state machine
    (`offensivex.db.transitions`) and that nothing becomes CONFIRMED
    without at least one evidence item (docs/data/findings.md); see the
    module docstring for where permission and audit are enforced."""
    finding = get_finding(session, finding_id)
    assert_valid_transition(finding.status, new_status)
    if new_status is models.FindingStatus.CONFIRMED and not finding.evidence:
        raise EvidenceRequiredError(
            "A finding with no evidence cannot be confirmed. "
            "Run an investigation that records evidence first."
        )
    finding.status = new_status
    session.flush()
    _refresh_derived_results(session, finding.assessment_id)
    return finding


def _refresh_derived_results(session: Session, assessment_id: object) -> None:
    """A verdict changes which edges exist and what findings score, so the
    deterministic engines run again. A running assessment is left to the
    pipeline, which does this when it ends."""
    assessment = session.get(models.Assessment, assessment_id)
    if assessment is None or assessment.status is models.AssessmentStatus.RUNNING:
        return
    build_attack_graph(session, assessment)
    find_attack_paths(session, assessment)
    score_assessment_findings(session, assessment)


def mark_finding_reported(session: Session, finding_id: UUID) -> models.Finding:
    """The `{CONFIRMED,REJECTED,INVESTIGATING,SUSPECTED} -> REPORTED` edge.
    Generating a report no longer takes it (ADR-035), and nothing else in
    the application calls this. REPORTED stays a terminal status for rows
    written before that.
    """
    finding = get_finding(session, finding_id)
    assert_valid_transition(finding.status, models.FindingStatus.REPORTED)
    finding.status = models.FindingStatus.REPORTED
    session.flush()
    return finding
