"""Assessment pipeline — minimal stage sequencing (docs/agents/orchestrator.md).

Runs the agents for one RUNNING assessment, in order:

    Recon -> Vulnerability -> CVE match and re-check (deterministic, no LLM; only
             if a software version was fingerprinted)
          -> Investigation (one run per DISCOVERED supported scan finding)
          -> Validation (one run per such INVESTIGATING finding, only if the
             assessment opted in to validation)

then settles the assessment's status. This is deliberately the smallest thing
that lets the agents run end to end against a real LLM: sequential, in-process,
no queue, no retries, no prioritisation (those remain orchestrator work).

Failure semantics — nothing is hidden:

* Each stage commits when it finishes, so a failure later never discards
  earlier findings, and a failed agent's own `FAILED` AgentRun row (plus any
  denied/killed `ToolExecution` rows) is persisted as the audit trail.
* A failed Recon or Vulnerability stage ends the pipeline (`FAILED`).
* A failed per-finding Investigation/Validation is recorded and the pipeline
  moves on to the next finding (`COMPLETED_WITH_ERRORS`).
* A failed CVE match or re-check is recorded the same way
  (`COMPLETED_WITH_ERRORS`).
* Every stage's outcome is returned; errors are reported as the error class
  plus our own message, never swallowed.

Which tools exist, and what each agent may call, is decided by the registry
and the agent definitions — the LLM only chooses among them.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from offensivex.agents.investigation import (
    FINDING_CLASSES,
    Rechecks,
    run_investigation_agent,
)
from offensivex.agents.recon import run_recon_agent
from offensivex.agents.runtime import PUBLISH_PROGRESS
from offensivex.agents.validation import run_validation_agent
from offensivex.agents.vulnerability import run_vulnerability_agent
from offensivex.attack_graph.engine import build_attack_graph, find_attack_paths
from offensivex.core.config import get_settings
from offensivex.core.errors import OffensiveXError
from offensivex.core.logging import get_logger
from offensivex.db import models
from offensivex.db.session import session_scope
from offensivex.db.transitions import assert_valid_transition
from offensivex.llm.base import LLMProvider
from offensivex.risk.engine import score_assessment_findings
from offensivex.services.assessments import assert_runnable
from offensivex.services.cloud_run import cloud_registry, run_cloud_checks
from offensivex.services.code_run import code_registry, run_code_checks, switched_off_reason
from offensivex.services.targets import CLOUD_TARGET_TYPE, LOCAL_TARGET_TYPES
from offensivex.tools.adapters.cookie_flag_scan import CookieFlagScanAdapter
from offensivex.tools.adapters.cookie_flag_validation import CookieFlagValidationCheck
from offensivex.tools.adapters.cors_scan import CorsScanAdapter
from offensivex.tools.adapters.cors_validation import CorsValidationCheck
from offensivex.tools.adapters.dns_resolution import DnsResolutionAdapter
from offensivex.tools.adapters.http_probe import HttpProbeAdapter
from offensivex.tools.adapters.port_scan import PortScanAdapter
from offensivex.tools.adapters.security_header_scan import SecurityHeaderScanAdapter
from offensivex.tools.adapters.security_header_validation import SecurityHeaderValidationCheck
from offensivex.tools.adapters.tls_certificate_scan import TlsCertificateScanAdapter
from offensivex.tools.adapters.tls_certificate_validation import TlsCertificateValidationCheck
from offensivex.tools.adapters.tls_configuration_scan import TlsConfigurationScanAdapter
from offensivex.tools.adapters.tls_configuration_validation import TlsConfigurationValidationCheck
from offensivex.tools.adapters.web_crawl import WebCrawlAdapter
from offensivex.tools.adapters.zap_passive_scan import ZapPassiveScanAdapter
from offensivex.tools.adapters.zap_passive_validation import ZapPassiveValidationCheck
from offensivex.tools.artifact_store import ArtifactStore
from offensivex.tools.registry import ToolRegistry
from offensivex.vuln_match import matcher

log = get_logger(__name__)


class PipelineNotRunnableError(OffensiveXError):
    status_code = 422
    title = "Assessment cannot be run"


@dataclass(frozen=True)
class StageResult:
    agent: str
    agent_run_id: str
    succeeded: bool
    subject: str | None = None  # the finding id, for per-finding stages
    error: str | None = None


@dataclass
class PipelineResult:
    final_status: models.AssessmentStatus
    stages: list[StageResult] = field(default_factory=list)

    @property
    def failures(self) -> list[StageResult]:
        return [s for s in self.stages if not s.succeeded]


def build_default_registry(
    *, allow_private_targets: bool = False, artifacts: ArtifactStore | None = None
) -> ToolRegistry:
    registry = ToolRegistry(allow_private_targets=allow_private_targets, artifacts=artifacts)
    registry.register(DnsResolutionAdapter())
    registry.register(HttpProbeAdapter())
    registry.register(PortScanAdapter())
    registry.register(SecurityHeaderScanAdapter())
    registry.register(SecurityHeaderValidationCheck())
    registry.register(CookieFlagScanAdapter())
    registry.register(CookieFlagValidationCheck())
    registry.register(TlsCertificateScanAdapter())
    registry.register(TlsCertificateValidationCheck())
    registry.register(TlsConfigurationScanAdapter())
    registry.register(TlsConfigurationValidationCheck())
    registry.register(CorsScanAdapter())
    registry.register(CorsValidationCheck())
    registry.register(WebCrawlAdapter())
    registry.register(ZapPassiveScanAdapter())
    registry.register(ZapPassiveValidationCheck())
    return registry


def end_unrunnable(session: Session, assessment: models.Assessment, reason: str) -> None:
    """A source or image assessment that may no longer run ends as FAILED, with
    the reason on its queued run, instead of staying RUNNING (ADR-033). One that
    was already started is left alone (raises). Commits, because the caller
    raises next and that would roll this back."""
    assert_runnable(assessment)
    now = datetime.now(UTC)
    for run in assessment.stage_runs:
        assert_valid_transition(run.status, models.AgentRunStatus.RUNNING)
        run.status = models.AgentRunStatus.RUNNING
        assert_valid_transition(run.status, models.AgentRunStatus.FAILED)
        run.status = models.AgentRunStatus.FAILED
        run.started_at = run.finished_at = now
        run.output_ref = {"error": reason}
    assert_valid_transition(assessment.status, models.AssessmentStatus.FAILED)
    assessment.status = models.AssessmentStatus.FAILED
    assessment.finished_at = now
    session.commit()


class _RunCancelled(Exception):
    pass


def is_cancelled(session: Session, assessment: models.Assessment, *, lock: bool = False) -> bool:
    """The stored status now (an analyst cancels from another session). `lock`
    holds the row so a cancel cannot slip in before the final status is written."""
    session.refresh(assessment, attribute_names=["status"], with_for_update=lock or None)
    return assessment.status is models.AssessmentStatus.CANCELLED


def _describe(exc: Exception) -> str:
    # Our own errors carry a message written for humans; for anything else
    # the class name is the safe, non-leaky summary (details are in the logs).
    return (
        f"{type(exc).__name__}: {exc.detail}"
        if isinstance(exc, OffensiveXError)
        else (type(exc).__name__)
    )


def _run_deterministic(
    session: Session,
    assessment: models.Assessment,
    stage_name: str,
    checks: Callable[[models.AgentRun], tuple[list[str], list[str]]],
) -> PipelineResult:
    """A run with no agents and no model: AWS (ADR-028), source trees and images
    (ADR-033). It reuses the run queued at assessment creation so the audit trail
    stays the same shape. `checks` returns `(gaps, notes)`."""
    run = next((r for r in assessment.agent_runs if r.status is models.AgentRunStatus.QUEUED), None)
    if run is None:
        run = models.AgentRun(
            assessment_id=assessment.id,
            agent_type=models.AgentType.RECON,
            status=models.AgentRunStatus.QUEUED,
        )
        session.add(run)
        session.flush()
    assert_valid_transition(run.status, models.AgentRunStatus.RUNNING)
    run.status = models.AgentRunStatus.RUNNING
    run.started_at = datetime.now(UTC)
    result = PipelineResult(final_status=models.AssessmentStatus.RUNNING)
    failed = False
    gaps: list[str] = []
    notes: list[str] = []
    try:
        gaps, notes = checks(run)
    except Exception as exc:  # noqa: BLE001 - a refusal or crash ends the run, visibly
        log.warning("pipeline.checks_failed", stage=stage_name, error=type(exc).__name__)
        failed, gaps = True, [_describe(exc)]
    final_run = models.AgentRunStatus.FAILED if gaps else models.AgentRunStatus.SUCCEEDED
    assert_valid_transition(run.status, final_run)
    run.status = final_run
    run.finished_at = datetime.now(UTC)
    output: dict[str, object] = dict(run.output_ref or {})  # `checks` may have left notes
    if gaps:
        output["error"] = "; ".join(gaps)[:1000]
    if notes:
        output["notes"] = notes
    if output:
        run.output_ref = output
    result.stages.append(
        StageResult(stage_name, str(run.id), not gaps, None, "; ".join(gaps) or None)
    )
    session.commit()
    if is_cancelled(session, assessment, lock=True):
        session.commit()
        result.final_status = models.AssessmentStatus.CANCELLED
        return result
    if not failed:
        build_attack_graph(session, assessment)
        find_attack_paths(session, assessment)
        score_assessment_findings(session, assessment)

    if failed:
        final = models.AssessmentStatus.FAILED
    elif gaps:
        final = models.AssessmentStatus.COMPLETED_WITH_ERRORS
    else:
        final = models.AssessmentStatus.COMPLETED
    assert_valid_transition(assessment.status, final)
    assessment.status = final
    assessment.finished_at = datetime.now(UTC)
    session.commit()
    result.final_status = final
    return result


def _run_cve_match(
    session: Session,
    assessment: models.Assessment,
    registry: ToolRegistry,
    result: PipelineResult,
) -> None:
    """CVE matching and the re-check (docs/security/version-cve-matching.md
    sections 4.3-4.5). It records its own AgentRun, which is what puts the
    re-check in the activity feed. Takes no LLM. Never ends the pipeline."""
    if not matcher.fingerprint_observations(session, assessment.id):
        return
    run = models.AgentRun(
        assessment_id=assessment.id,
        agent_type=models.AgentType.VULNERABILITY,
        status=models.AgentRunStatus.QUEUED,
    )
    session.add(run)
    session.flush()
    assert_valid_transition(run.status, models.AgentRunStatus.RUNNING)
    run.status = models.AgentRunStatus.RUNNING
    run.attempts = 1
    run.started_at = datetime.now(UTC)
    session.commit()

    errors: list[str] = []
    services: list[matcher.ServiceRecheck] = []
    try:
        services = matcher.match_assessment(session, assessment)
        session.commit()
    except Exception as exc:  # noqa: BLE001 - recorded on the run, never hidden
        log.warning("pipeline.cve_match_failed", error=type(exc).__name__, exc_info=True)
        session.rollback()  # no half-written match
        errors.append(_describe(exc))
        services = []
    for service in services:
        try:
            matcher.recheck_service(session, assessment, run, registry, service)
        except Exception as exc:  # noqa: BLE001 - the other services are still checked
            log.warning("pipeline.cve_recheck_failed", error=type(exc).__name__, exc_info=True)
            # Otherwise keep what is flushed: the DENIED or KILLED ToolExecution
            # row is the audit trail.
            if isinstance(exc, SQLAlchemyError):
                session.rollback()
            errors.append(_describe(exc))
        session.commit()

    final = models.AgentRunStatus.FAILED if errors else models.AgentRunStatus.SUCCEEDED
    assert_valid_transition(run.status, final)
    run.status = final
    run.finished_at = datetime.now(UTC)
    error = "; ".join(errors)[:1000] or None
    if error:
        run.output_ref = {"error": error}
    result.stages.append(StageResult("cve_match", str(run.id), not errors, None, error))
    session.commit()


INTERRUPTED = "Interrupted: the API restarted while this assessment was running."


def fail_orphaned_runs(session: Session) -> int:
    """At API startup, end the runs this API started and a restart abandoned.
    The pipeline runs inside the API process (single worker), so none of them can
    still be executing. Runs started with `admin run-assessment` are a separate
    process and are left alone: their audit row has no request id."""
    started_by_api = select(models.AuditLogEntry.target_id).where(
        models.AuditLogEntry.action == "pipeline.run",
        models.AuditLogEntry.outcome == models.AuditOutcome.SUCCESS,
        models.AuditLogEntry.request_id.is_not(None),
    )
    ids = {str(target_id) for target_id in session.scalars(started_by_api)}
    running = session.scalars(
        select(models.Assessment).where(models.Assessment.status == models.AssessmentStatus.RUNNING)
    )
    orphans = [a for a in running if str(a.id) in ids]
    now = datetime.now(UTC)
    for assessment in orphans:
        for run in assessment.agent_runs:
            if run.status is models.AgentRunStatus.RUNNING:
                final = models.AgentRunStatus.FAILED
            elif run.status is models.AgentRunStatus.QUEUED:
                final = models.AgentRunStatus.CANCELLED
            else:
                continue
            assert_valid_transition(run.status, final)
            run.status = final
            run.finished_at = now
            run.output_ref = {"error": INTERRUPTED}
        assert_valid_transition(assessment.status, models.AssessmentStatus.FAILED)
        assessment.status = models.AssessmentStatus.FAILED
        assessment.finished_at = now
    return len(orphans)


def run_assessment_in_background(
    session_factory: sessionmaker[Session],
    *,
    assessment_id: UUID,
    llm_provider: LLMProvider | None,
    allow_private_targets: bool,
    cloud_enabled: bool = False,
    source_root: str | None = None,
    allow_image_scans: bool = False,
) -> None:
    """Entry point for a server-side run with its own session (the request that
    started it has already ended). Never raises: an unexpected crash marks the
    assessment FAILED instead of leaving it RUNNING forever."""
    try:
        with session_scope(session_factory) as session:
            assessment = session.get(models.Assessment, assessment_id)
            if assessment is None:
                return
            run_assessment(
                session,
                assessment=assessment,
                llm_provider=llm_provider,
                allow_private_targets=allow_private_targets,
                cloud_enabled=cloud_enabled,
                source_root=source_root,
                allow_image_scans=allow_image_scans,
            )
    except Exception as exc:
        log.error("pipeline.crashed", assessment_id=str(assessment_id), error=type(exc).__name__)
        with session_scope(session_factory) as session:
            assessment = session.get(models.Assessment, assessment_id)
            if assessment is not None and assessment.status is models.AssessmentStatus.RUNNING:
                assessment.status = models.AssessmentStatus.FAILED
                assessment.finished_at = datetime.now(UTC)


def run_assessment(
    session: Session,
    *,
    assessment: models.Assessment,
    llm_provider: LLMProvider | None,
    tool_registry: ToolRegistry | None = None,
    allow_private_targets: bool = False,
    cloud_enabled: bool = False,
    source_root: str | None = None,
    allow_image_scans: bool = False,
) -> PipelineResult:
    """`allow_private_targets` is the deployment switch
    (`OFFENSIVEX_ALLOW_PRIVATE_TARGETS`); it only configures the default registry
    and is ignored when a `tool_registry` is supplied."""
    if assessment.status is not models.AssessmentStatus.RUNNING:
        raise PipelineNotRunnableError(
            f"Assessment is {assessment.status.value!r}; only a running assessment can be run."
        )
    # The branches are on the stored target type, never on anything in a request.
    # Source trees and images return here: no agent, model or network below.
    if assessment.target.type in LOCAL_TARGET_TYPES:
        if reason := switched_off_reason(
            assessment.target.type,
            source_root=source_root,
            allow_image_scans=allow_image_scans,
            approved_root=assessment.authorization.source_root,
        ):
            end_unrunnable(session, assessment, reason)
            raise PipelineNotRunnableError(reason)
        code = tool_registry or code_registry(
            source_root=source_root, allow_image_scans=allow_image_scans
        )
        return _run_deterministic(
            session,
            assessment,
            "code_checks",
            lambda run: run_code_checks(
                session, assessment=assessment, agent_run=run, registry=code
            ),
        )
    if assessment.target.type == CLOUD_TARGET_TYPE:
        if not cloud_enabled:
            raise PipelineNotRunnableError(
                "Cloud assessments are off. Set OFFENSIVEX_CLOUD_ENABLED=true to run one."
            )
        cloud = tool_registry or cloud_registry()

        def cloud_checks(run: models.AgentRun) -> tuple[list[str], list[str]]:
            gaps: list[str] = []
            try:
                run_cloud_checks(
                    session, assessment=assessment, agent_run=run, registry=cloud, gaps=gaps
                )
            except Exception:
                # A stopped run keeps what it had: its error only says why it stopped.
                run.output_ref = {"notes": gaps}
                raise
            # Also as notes: the run's error is cut short, and Coverage must list every gap.
            return gaps, gaps

        return _run_deterministic(session, assessment, "cloud_checks", cloud_checks)
    if llm_provider is None:
        raise PipelineNotRunnableError("No LLM is configured, so agents cannot run.")
    artifact_dir = get_settings().artifact_dir
    registry = tool_registry or build_default_registry(
        allow_private_targets=allow_private_targets,
        artifacts=ArtifactStore(artifact_dir) if artifact_dir else None,
    )
    result = PipelineResult(final_status=models.AssessmentStatus.RUNNING)

    def new_run(agent_type: models.AgentType) -> models.AgentRun:
        if is_cancelled(session, assessment):
            raise _RunCancelled
        run = models.AgentRun(
            assessment_id=assessment.id,
            agent_type=agent_type,
            status=models.AgentRunStatus.QUEUED,
        )
        session.add(run)
        session.flush()
        return run

    def stage(
        agent: models.AgentType,
        run: models.AgentRun,
        action: Callable[[], object],
        subject: str | None = None,
    ) -> bool:
        try:
            action()
            outcome = StageResult(agent.value, str(run.id), True, subject)
        except Exception as exc:
            # The traceback goes to the server log only; the returned/printed
            # error stays a short, non-leaky summary (see _describe).
            log.warning(
                "pipeline.stage_failed", agent=agent.value, error=type(exc).__name__, exc_info=True
            )
            outcome = StageResult(agent.value, str(run.id), False, subject, _describe(exc))
            # Persist the reason so the API/CLI/dashboard can show why a stage failed.
            run.output_ref = {"error": outcome.error}
        result.stages.append(outcome)
        session.commit()  # persist this stage's rows, including a FAILED run
        return outcome.succeeded

    ok = False
    session.info[PUBLISH_PROGRESS] = True
    try:
        queued_recon = next(
            (
                r
                for r in assessment.agent_runs
                if r.agent_type is models.AgentType.RECON
                and r.status is models.AgentRunStatus.QUEUED
            ),
            None,
        )
        recon_run = queued_recon or new_run(models.AgentType.RECON)
        ok = stage(
            models.AgentType.RECON,
            recon_run,
            lambda: run_recon_agent(
                session,
                llm_provider=llm_provider,
                tool_registry=registry,
                assessment=assessment,
                agent_run=recon_run,
            ),
        )
        if ok:
            vuln_run = new_run(models.AgentType.VULNERABILITY)
            ok = stage(
                models.AgentType.VULNERABILITY,
                vuln_run,
                lambda: run_vulnerability_agent(
                    session,
                    llm_provider=llm_provider,
                    tool_registry=registry,
                    assessment=assessment,
                    agent_run=vuln_run,
                ),
            )

        if ok:
            if is_cancelled(session, assessment):
                raise _RunCancelled
            _run_cve_match(session, assessment, registry, result)
            # Only findings with a registered re-check go to the Investigation and
            # Validation agents (design section 4.6): a check for another class would
            # reject them.
            discovered = list(
                session.scalars(
                    select(models.Finding)
                    .where(
                        models.Finding.assessment_id == assessment.id,
                        models.Finding.source.in_(FINDING_CLASSES),
                        models.Finding.status == models.FindingStatus.DISCOVERED,
                    )
                    .order_by(models.Finding.first_seen)
                )
            )
            investigation_failed: set[object] = set()
            investigated: Rechecks = {}  # one heavy re-check per origin (or URL) and stage
            for finding in discovered:
                inv_run = new_run(models.AgentType.INVESTIGATION)
                if not stage(
                    models.AgentType.INVESTIGATION,
                    inv_run,
                    partial(
                        run_investigation_agent,
                        session,
                        llm_provider=llm_provider,
                        tool_registry=registry,
                        assessment=assessment,
                        agent_run=inv_run,
                        finding=finding,
                        rechecks=investigated,
                    ),
                    subject=str(finding.id),
                ):
                    investigation_failed.add(finding.id)

            if assessment.validation_enabled:
                investigating = list(
                    session.scalars(
                        select(models.Finding)
                        .where(
                            models.Finding.assessment_id == assessment.id,
                            models.Finding.source.in_(FINDING_CLASSES),
                            models.Finding.status == models.FindingStatus.INVESTIGATING,
                        )
                        .order_by(models.Finding.first_seen)
                    )
                )
                validated: Rechecks = {}
                for finding in investigating:
                    if finding.id in investigation_failed:
                        continue  # no evidence from a failed investigation to validate against
                    val_run = new_run(models.AgentType.VALIDATION)
                    stage(
                        models.AgentType.VALIDATION,
                        val_run,
                        partial(
                            run_validation_agent,
                            session,
                            llm_provider=llm_provider,
                            tool_registry=registry,
                            assessment=assessment,
                            agent_run=val_run,
                            finding=finding,
                            rechecks=validated,
                        ),
                        subject=str(finding.id),
                    )
    except _RunCancelled:
        ok = False
    finally:
        session.info.pop(PUBLISH_PROGRESS, None)

    if is_cancelled(session, assessment):
        # The analyst's decision stands: no further stages, no new status.
        session.commit()
        result.final_status = models.AssessmentStatus.CANCELLED
        return result

    if ok:
        # Deterministic post-processing (no LLM): attack graph, then risk scores,
        # computed from the findings' final statuses.
        try:
            build_attack_graph(session, assessment)
            find_attack_paths(session, assessment)
            score_assessment_findings(session, assessment)
            session.commit()
            result.stages.append(StageResult("attack_graph_risk", "", True))
        except Exception as exc:
            log.warning("pipeline.risk_failed", error=type(exc).__name__, exc_info=True)
            session.rollback()
            result.stages.append(StageResult("attack_graph_risk", "", False, None, _describe(exc)))

    if not ok:
        final = models.AssessmentStatus.FAILED
    elif result.failures:
        final = models.AssessmentStatus.COMPLETED_WITH_ERRORS
    else:
        final = models.AssessmentStatus.COMPLETED
    # Locked until the commit below, so a cancel cannot land between this check
    # and the write.
    if is_cancelled(session, assessment, lock=True):
        session.commit()
        result.final_status = models.AssessmentStatus.CANCELLED
        return result
    assert_valid_transition(assessment.status, final)
    assessment.status = final
    assessment.finished_at = datetime.now(UTC)
    session.commit()
    result.final_status = final
    return result
