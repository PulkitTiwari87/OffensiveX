"""The real Validation Agent — Phase 10.

docs/agents/validation-agent.md point 1: "Verify the assessment's
validation flag is set; if not, this agent is never invoked (enforced by
the orchestrator, not by the agent's own judgment)." No orchestrator
scheduling loop exists yet (no worker process — see
docs/roadmap/current-status.md), so `run_validation_agent` itself is the
closest thing to "the orchestrator" today and enforces the same gate
explicitly, fast, before doing anything else. The Tool Registry's
validation gate (Phase 3) enforces the identical rule independently, at
the capability level — defense in depth, not a single point of failure
for this specific safety property.

The model interprets the one registered check, but CONFIRMED/REJECTED must
agree with what that check observed (confirmed only if the condition
holds, rejected only if it does not); a contradicting or evidence-free
verdict fails the run rather than moving the finding.

This is the *only* path, besides an explicit analyst override
(`PATCH /findings/{id}/status`, docs/interfaces/api.md), that may ever
set `Finding.status` to `CONFIRMED` or `REJECTED` — see
docs/data/findings.md's corrected lifecycle and CLAUDE.md section 7.
"""

from __future__ import annotations

from functools import partial
from typing import Any, Literal

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.agents.definition import AgentDefinition
from offensivex.agents.investigation import (
    FINDING_CLASSES,
    Rechecks,
    check_request_refusal,
    finding_contexts,
    observe,
    recheck_key,
    require_supported_finding,
)
from offensivex.agents.runtime import AgentOutputContractError, AgentRunResult, AgentSession
from offensivex.core.errors import OffensiveXError
from offensivex.db import models
from offensivex.db.transitions import assert_valid_transition
from offensivex.llm.base import LLMProvider
from offensivex.tools.registry import ParsedResult, ToolRegistry


class ValidationNotEnabledError(OffensiveXError):
    status_code = 422
    title = "Validation not enabled"


class ValidationAgentOutput(BaseModel):
    outcome: Literal["confirmed", "rejected", "unresolved"]
    notes: str


VALIDATION_AGENT_DEFINITION = AgentDefinition(
    agent_type=models.AgentType.VALIDATION,
    allowed_capabilities=frozenset(c.validation_capability for c in FINDING_CLASSES.values()),
    system_prompt=(
        "You are the Validation Agent for an authorized security "
        "assessment (docs/agents/validation-agent.md). You have been "
        "given one INVESTIGATING finding: a claimed flaw, named in `check` "
        "(for example a header or cookie flag that is missing). Run the one "
        "registered non-destructive check for its class and interpret the "
        "result: confirmed (the check shows the flaw IS present — a missing "
        "protection is the flaw, so seeing it missing confirms the finding), "
        "rejected (the check shows the flaw is NOT present — the protection "
        "is there), or unresolved (the check errored or was inconclusive — "
        "never guess). `confirmed_when` and `rejected_when` in the "
        "assessment context say which is which for this finding. Do not "
        "judge whether the flaw matters, only whether it is present. You may run only the one "
        "registered check, named as `capability` in the assessment "
        "context; you do not improvise."
    ),
    output_schema=ValidationAgentOutput,
    max_turns=5,
    capability_requests={
        c.validation_capability: '{"url": "<the finding\'s endpoint URL, exactly as given>"}'
        for c in FINDING_CLASSES.values()
    },
)


def run_validation_agent(
    session: Session,
    *,
    llm_provider: LLMProvider,
    tool_registry: ToolRegistry,
    assessment: models.Assessment,
    agent_run: models.AgentRun,
    finding: models.Finding,
    rechecks: Rechecks | None = None,  # shared by one stage's runs
) -> AgentRunResult:
    if not assessment.validation_enabled:
        raise ValidationNotEnabledError(
            "The Validation Agent may not run: validation is not enabled for this assessment "
            "(docs/security/validation.md — opt-in per assessment)."
        )
    if finding.assessment_id != assessment.id:
        raise ValueError("finding does not belong to this assessment.")
    finding_class = require_supported_finding(finding)
    if finding.status is not models.FindingStatus.INVESTIGATING:
        raise ValueError(
            f"Validation requires an INVESTIGATING finding, got {finding.status.value!r} "
            "(docs/data/findings.md's state machine: CONFIRMED/REJECTED are reachable only "
            "from INVESTIGATING)."
        )

    asset = session.get(models.Asset, finding.asset_id)
    endpoint_url = asset.canonical_key if asset else None
    prior_evidence = list(
        session.scalars(
            select(models.Evidence.excerpt)
            .where(models.Evidence.finding_id == finding.id)
            .limit(10)
        )
    )
    # Did the condition hold, per check run (None: the check could not tell).
    observed: list[bool | None] = []
    request_guard = partial(
        check_request_refusal,
        expected=finding_class.validation_capability,
        endpoint_url=endpoint_url,
    )

    def validate_output(output: BaseModel) -> None:
        verdict: str = output.outcome  # type: ignore[attr-defined]
        if verdict == "unresolved":
            return  # never forces a status change, so it needs no corroboration
        if not observed:
            raise AgentOutputContractError(
                f"Validation reported {verdict!r} without running the validation check."
            )
        holds = observed[-1]
        if holds is None:
            raise AgentOutputContractError(
                f"Validation reported {verdict!r} but the check could not observe the "
                "condition; only 'unresolved' is possible."
            )
        if (verdict == "confirmed") != holds:
            raise AgentOutputContractError(
                f"Validation reported {verdict!r} but the check observed the condition "
                f"{'holds' if holds else 'does not hold'}; refusing to record a verdict "
                "the evidence contradicts."
            )

    def on_tool_result(capability: str, request: dict[str, Any], result: ParsedResult) -> None:
        holds, why_unknown = observe(
            finding_class, result.data, finding.affected_component, endpoint_url
        )
        observed.append(holds)
        if holds is None:
            seen = f"not checkable: {why_unknown}"
        elif holds:
            seen = f"confirmed {finding_class.held}"
        else:
            seen = f"found {finding_class.cleared}"
        session.add(
            models.Evidence(
                finding_id=finding.id,
                kind=models.EvidenceKind.VALIDATION_RESULT,
                tool_execution_id=result.tool_execution_id,
                excerpt=(
                    f"Validation check on {request.get('url')!r}: "
                    f"{finding.affected_component!r} {seen}."
                ),
                artifact_ref=result.artifact_ref,
            )
        )
        session.flush()

    trusted, untrusted = finding_contexts(
        finding, finding_class, finding_class.validation_capability
    )
    agent_session = AgentSession(
        session,
        definition=VALIDATION_AGENT_DEFINITION,
        llm_provider=llm_provider,
        tool_registry=tool_registry,
        assessment=assessment,
        agent_run=agent_run,
        on_tool_result=on_tool_result,
        task_context={
            **trusted,
            "status": finding.status.value,
            "confirmed_when": f"the check shows the flaw in `check` is {finding_class.held}",
            "rejected_when": f"the check shows the flaw in `check` is {finding_class.cleared}",
        },
        untrusted_context={
            **untrusted,
            "endpoint_url": endpoint_url,
            "prior_evidence": prior_evidence,
        },
        validate_output=validate_output,
        request_guard=request_guard,
        result_cache={} if rechecks is None else rechecks,
        cache_key=recheck_key,
    )
    result = agent_session.run()

    output: ValidationAgentOutput = result.output  # type: ignore[assignment]
    if output.outcome == "confirmed":
        assert_valid_transition(finding.status, models.FindingStatus.CONFIRMED)
        finding.status = models.FindingStatus.CONFIRMED
        session.flush()
    elif output.outcome == "rejected":
        assert_valid_transition(finding.status, models.FindingStatus.REJECTED)
        finding.status = models.FindingStatus.REJECTED
        session.flush()
    # "unresolved": "the finding stays at its prior status rather than
    # being forced to a conclusion either way" (docs/security/validation.md)
    # — no transition at all.

    return result
