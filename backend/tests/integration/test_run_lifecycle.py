"""Cancelling a run stops it, and a run an API restart abandoned is ended."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.db import models
from offensivex.services import audit, pipeline
from offensivex.services import findings as findings_service
from offensivex.services.assessments import cancel_assessment
from tests.integration.test_llm_agent_safety import (  # noqa: F401 - fixtures
    PipelineModel,
    db_engine,
    make_assessment,
    new_run,
    pytestmark,
    serve,
    session,
    settings,
)


class CancelsDuringRecon(PipelineModel):
    """Another session cancels the assessment while the first agent is working."""

    def __init__(self, base_url: str, engine: Any, assessment_id: uuid.UUID) -> None:
        super().__init__(base_url)
        self._engine = engine
        self._id = assessment_id
        self.calls = 0

    async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
        self.calls += 1
        if self.calls == 1:
            with Session(self._engine) as other:
                cancel_assessment(other, assessment_id=self._id)
                other.commit()
        return await super().generate_structured(prompt=prompt, schema=schema, **params)


def test_cancel_during_a_run_stops_tool_calls_and_later_stages(
    session: Session,  # noqa: F811
    db_engine,  # noqa: F811
    serve,  # noqa: F811
) -> None:
    url = f"http://localhost:{serve()}/"
    assessment = make_assessment(session, validation_enabled=True)
    session.commit()
    model = CancelsDuringRecon(url, db_engine, assessment.id)

    result = pipeline.run_assessment(
        session, assessment=assessment, llm_provider=model, allow_private_targets=True
    )

    assert result.final_status is models.AssessmentStatus.CANCELLED
    assert assessment.status is models.AssessmentStatus.CANCELLED
    assert [s.agent for s in result.stages] == ["recon"]
    executions = session.scalars(
        select(models.ToolExecution)
        .join(models.AgentRun, models.ToolExecution.agent_run_id == models.AgentRun.id)
        .where(models.AgentRun.assessment_id == assessment.id)
    ).all()
    assert executions, "the refused call is still on record"
    assert {e.status for e in executions} == {models.ToolExecutionStatus.DENIED}


def _started(session: Session, *, request_id: str | None) -> models.Assessment:  # noqa: F811
    assessment = make_assessment(session)
    run = new_run(session, assessment, models.AgentType.RECON)
    run.status = models.AgentRunStatus.RUNNING
    audit.record(
        session,
        action="pipeline.run",
        actor_username="someone",
        target_type="assessment",
        target_id=assessment.id,
        request_id=request_id,
    )
    return assessment


def test_a_run_the_api_abandoned_is_failed_and_others_are_left_alone(
    session: Session,  # noqa: F811
) -> None:
    orphan = _started(session, request_id="req-1")
    operator_cli = _started(session, request_id=None)  # `admin run-assessment`, own process
    never_started = make_assessment(session)

    assert pipeline.fail_orphaned_runs(session) >= 1
    session.flush()

    assert orphan.status is models.AssessmentStatus.FAILED
    assert orphan.finished_at is not None
    assert [r.status for r in orphan.agent_runs] == [models.AgentRunStatus.FAILED]
    assert orphan.agent_runs[0].output_ref == {"error": pipeline.INTERRUPTED}
    assert operator_cli.status is models.AssessmentStatus.RUNNING
    assert never_started.status is models.AssessmentStatus.RUNNING


def test_rejecting_a_finding_removes_its_attack_path_and_rescores(
    session: Session,  # noqa: F811
    serve,  # noqa: F811
) -> None:
    url = f"http://localhost:{serve()}/"
    assessment = make_assessment(session, validation_enabled=False)
    pipeline.run_assessment(
        session, assessment=assessment, llm_provider=PipelineModel(url), allow_private_targets=True
    )
    frame = session.scalars(
        select(models.Finding).where(
            models.Finding.assessment_id == assessment.id,
            models.Finding.affected_component == "X-Frame-Options",
        )
    ).one()

    def paths() -> int:
        return len(
            session.scalars(
                select(models.AttackPath).where(models.AttackPath.assessment_id == assessment.id)
            ).all()
        )

    before_score = frame.risk_score
    assert paths() == 1 and before_score is not None

    findings_service.override_finding_status(
        session, finding_id=frame.id, new_status=models.FindingStatus.REJECTED
    )

    assert paths() == 0
    assert frame.risk_score is not None and frame.risk_score < before_score


def test_a_started_stage_is_visible_to_other_sessions_before_it_ends(
    session: Session,  # noqa: F811
    db_engine,  # noqa: F811
    serve,  # noqa: F811
) -> None:
    url = f"http://localhost:{serve()}/"
    assessment = make_assessment(session)
    session.commit()
    seen: list[list[models.AgentRunStatus]] = []

    class Watched(PipelineModel):
        async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
            if not seen:
                with Session(db_engine) as other:
                    seen.append(
                        list(
                            other.scalars(
                                select(models.AgentRun.status).where(
                                    models.AgentRun.assessment_id == assessment.id
                                )
                            )
                        )
                    )
            return await super().generate_structured(prompt=prompt, schema=schema, **params)

    pipeline.run_assessment(
        session, assessment=assessment, llm_provider=Watched(url), allow_private_targets=True
    )

    assert seen == [[models.AgentRunStatus.RUNNING]]


def test_cancel_between_stages_schedules_nothing_more(
    session: Session,  # noqa: F811
    db_engine,  # noqa: F811
    serve,  # noqa: F811
) -> None:
    url = f"http://localhost:{serve()}/"
    assessment = make_assessment(session, validation_enabled=True)
    session.commit()

    class CancelsAsReconFinishes(PipelineModel):
        calls = 0

        async def generate_structured(self, *, prompt: str, schema: type, **params: Any) -> Any:
            self.calls += 1
            if self.calls == 3:  # Recon's "finish": no tool call follows it
                with Session(db_engine) as other:
                    cancel_assessment(other, assessment_id=assessment.id)
                    other.commit()
            return await super().generate_structured(prompt=prompt, schema=schema, **params)

    model = CancelsAsReconFinishes(url)
    result = pipeline.run_assessment(
        session, assessment=assessment, llm_provider=model, allow_private_targets=True
    )

    assert result.final_status is models.AssessmentStatus.CANCELLED
    assert model.calls == 3, "the model was not asked anything after the cancel"
    assert [r.agent_type for r in assessment.agent_runs] == [models.AgentType.RECON]
