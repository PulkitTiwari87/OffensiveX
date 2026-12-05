"""The real Investigation Agent — Phase 9.

docs/agents/investigation-agent.md: "Findings moved DISCOVERED -> SUSPECTED
-> INVESTIGATING" — both transitions belong to this agent (the mechanical
"correlated, awaiting investigation" step is trivial for the MVP's
one-observation-per-finding vulnerability class and happens immediately,
not as a separate phase). Investigation re-runs the same read-only
capability the Vulnerability Agent used, attaches the result as
`Evidence` (not another `Observation` — this is a re-check of an existing
finding, not a new discovery), and never promotes a finding past
`INVESTIGATING`: only the Validation Agent's outcome or an explicit
analyst override may set `CONFIRMED`/`REJECTED` (docs/data/findings.md,
the corrected lifecycle; CLAUDE.md section 7).

One `AgentRun` handles exactly one `Finding`, per
docs/agents/orchestrator.md point 4 ("one AgentRun is normally one
finding for Investigation/Validation").

The model drives the re-check and writes the notes, but the *conclusion* is
cross-checked against what the tool actually observed: it must have run the
check on this finding's own endpoint, and its `still_present` must agree
with the observation, or the run fails (visibly) instead of recording a
model-invented conclusion.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable
from dataclasses import dataclass
from functools import partial
from typing import Any
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from offensivex.agents.definition import AgentDefinition
from offensivex.agents.runtime import AgentOutputContractError, AgentRunResult, AgentSession
from offensivex.core.errors import OffensiveXError
from offensivex.core.urls import REDACTED
from offensivex.db import models
from offensivex.db.transitions import assert_valid_transition
from offensivex.llm.base import LLMProvider
from offensivex.tools.adapters.cors_scan import REFLECTS, REFLECTS_WITH_CREDENTIALS
from offensivex.tools.registry import ParsedResult, ToolRegistry, ToolRunError


@dataclass(frozen=True)
class FindingClass:
    """How the Investigation and Validation agents re-check one finding source."""

    scan_capability: str
    validation_capability: str
    # (scan result data, affected_component) -> does the condition still hold?
    # None: this response cannot tell, so it neither confirms nor rejects. A
    # non-2xx response can only ever show that a condition holds, never that it
    # does not, and the absence of a header is not shown by an error page at all.
    condition_holds: Callable[[dict[str, Any], str | None], bool | None]
    # The component (and so the title) contains text chosen by the target.
    untrusted_component: bool = False
    # Evidence wording for the three answers of `condition_holds`.
    held: str = "missing"
    cleared: str = "present"
    unknown: str = "the response cannot tell"


def _is_2xx(data: dict[str, Any]) -> bool:
    status = data.get("status_code")
    return status is not None and 200 <= status < 300


def _header_missing(data: dict[str, Any], component: str | None) -> bool | None:
    if not _is_2xx(data):
        return None
    return component in data.get("missing_headers", [])


def _cookie_flag_missing(data: dict[str, Any], component: str | None) -> bool | None:
    # A cookie that was not set this time proves nothing about its flags.
    if (component or "").rpartition(": ")[0] not in data.get("cookies", []):
        return None
    if component in data.get("missing_cookie_flags", []):
        return True
    return False if _is_2xx(data) else None


def _tls_condition(data: dict[str, Any], component: str | None) -> bool | None:
    if component in data.get("tls_conditions", []):
        return True
    # Verification stops at its first error: another failure may be hiding this one.
    return False if data.get("verified") else None


def _tls_configuration(data: dict[str, Any], component: str | None) -> bool | None:
    # A throttled server can make testssl miss what it saw before, so absence on
    # a re-run never clears or rejects: only an analyst may.
    return True if component in data.get("tls_config_conditions", []) else None


def _zap_condition(data: dict[str, Any], component: str | None) -> bool | None:
    # A re-check asks for one URL; a scan that did not fetch it raises. An error
    # page can carry the text by itself, and a 204, another content type or a cut
    # body skips a rule: an error confirms nothing and absence never rejects.
    pages = data.get("pages")
    if pages and component in pages[0]["conditions"] and pages[0]["status_code"] < 400:
        return True
    return None


def _cors_condition(data: dict[str, Any], component: str | None) -> bool | None:
    conditions = data.get("cors_conditions", [])
    # With credentials the origin is still reflected.
    if component in conditions or (
        component == REFLECTS and REFLECTS_WITH_CREDENTIALS in conditions
    ):
        return True
    # Duplicate headers decide nothing, and a redirect or error page often lacks
    # the headers the endpoint normally sends.
    if data.get("ambiguous") or not _is_2xx(data):
        return None
    return False


# The only finding classes these two agents handle. Any other source (CVE version
# matches in particular) is refused: no check here could decide it, and a check
# for another class would wrongly demote or reject it.
FINDING_CLASSES: dict[str, FindingClass] = {
    "security_header_scan": FindingClass(
        scan_capability="security_header_scan",
        validation_capability="security_header_validation_check",
        condition_holds=_header_missing,
        unknown="a non-2xx response",
    ),
    "cookie_flag_scan": FindingClass(
        scan_capability="cookie_flag_scan",
        validation_capability="cookie_flag_validation_check",
        condition_holds=_cookie_flag_missing,
        untrusted_component=True,
        unknown="the cookie was not seen, or the response was not 2xx",
    ),
    "tls_certificate_scan": FindingClass(
        scan_capability="tls_certificate_scan",
        validation_capability="tls_certificate_validation_check",
        condition_holds=_tls_condition,
        held="observed",
        cleared="not observed",
        unknown="another certificate verification failure hides it",
    ),
    "tls_configuration_scan": FindingClass(
        scan_capability="tls_configuration_scan",
        validation_capability="tls_configuration_validation_check",
        condition_holds=_tls_configuration,
        held="observed",
        unknown="not observed this time, which throttling can also cause",
    ),
    "zap_passive_scan": FindingClass(
        scan_capability="zap_passive_scan",
        validation_capability="zap_passive_validation_check",
        condition_holds=_zap_condition,
        held="observed",
        unknown="not observed on a page that answered below 400",
    ),
    "cors_scan": FindingClass(
        scan_capability="cors_scan",
        validation_capability="cors_validation_check",
        condition_holds=_cors_condition,
        held="observed",
        cleared="not observed",
        unknown="duplicate CORS headers or a non-2xx response",
    ),
}


class FindingClassNotSupportedError(OffensiveXError):
    status_code = 422
    title = "Finding class not supported"


def require_supported_finding(finding: models.Finding) -> FindingClass:
    """Call before any status change, LLM call or tool call."""
    finding_class = FINDING_CLASSES.get(finding.source)
    if finding_class is None:
        raise FindingClassNotSupportedError(
            f"This agent only handles {sorted(FINDING_CLASSES)} findings, not {finding.source!r} "
            "(docs/security/version-cve-matching.md section 4.6)."
        )
    return finding_class


def observe(
    finding_class: FindingClass,
    data: dict[str, Any],
    component: str | None,
    endpoint_url: str | None,
) -> tuple[bool | None, str]:
    """(does the condition hold, why not if it cannot be told)."""
    holds = finding_class.condition_holds(data, component)
    # A stored URL has its query and path-parameter values redacted, so what was
    # just requested is not the original request: it can show the condition, not
    # clear it.
    if holds is False and REDACTED in (endpoint_url or ""):
        return None, "the original URL values were redacted and cannot be sent again"
    return holds, finding_class.unknown


# Heavy scans: one answer serves every finding of a stage that asks for the same
# URL. For the TLS scan that URL is the origin (its `plan` drops the path).
_REUSED_RECHECKS = frozenset(
    capability
    for heavy in (FINDING_CLASSES[s] for s in ("tls_configuration_scan", "zap_passive_scan"))
    for capability in (heavy.scan_capability, heavy.validation_capability)
)

# (capability, URL) -> what the one run answered, or how it failed.
Rechecks = dict[Hashable, ParsedResult | ToolRunError]


def recheck_key(capability: str, request: dict[str, Any]) -> Hashable | None:
    return (capability, request["url"]) if capability in _REUSED_RECHECKS else None


def check_request_refusal(
    capability: str, request: dict[str, Any], *, expected: str, endpoint_url: str | None
) -> str | None:
    """The shared request guard: this finding's own check, on its own endpoint."""
    if capability != expected:
        return f"this finding's class is re-checked only with {expected!r}"
    if request.get("url") != endpoint_url or request.get("endpoints"):
        return f"check only this finding's own endpoint, {endpoint_url!r}"
    return None


def finding_contexts(
    finding: models.Finding, finding_class: FindingClass, capability: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(trusted, untrusted) prompt context naming the finding and the one check."""
    trusted: dict[str, Any] = {"finding_id": str(finding.id), "capability": capability}
    named = {"title": finding.title, "check": finding.affected_component}
    if finding_class.untrusted_component:
        return trusted, named
    return {**trusted, **named}, {}


def evidence_ref(evidence_id: UUID) -> str:
    """The short, citable form of an evidence row's ID (docs/data/evidence-model.md)."""
    return f"EV-{evidence_id.hex[:8]}"


class InvestigationAgentOutput(BaseModel):
    still_present: bool
    notes: str
    # Checked against the finding's own evidence rows before anything is recorded.
    cited_evidence_ids: list[str]


INVESTIGATION_AGENT_DEFINITION = AgentDefinition(
    agent_type=models.AgentType.INVESTIGATION,
    allowed_capabilities=frozenset(c.scan_capability for c in FINDING_CLASSES.values()),
    system_prompt=(
        "You are the Investigation Agent for an authorized security "
        "assessment (docs/agents/investigation-agent.md). You have been "
        "given one candidate finding. Re-check it with the read-only "
        "capability named in the assessment context and decide whether "
        "the condition is still present. "
        "You may never mark a finding CONFIRMED or REJECTED — that is "
        "the Validation Agent's job, not yours. Cite the evidence your "
        "conclusion is based on. Finish with still_present, notes and "
        "cited_evidence_ids. Each re-check result comes with an `evidence_id`: "
        "put the one from your last re-check in cited_evidence_ids, copied "
        "exactly. Cite only IDs you were shown for this finding."
    ),
    output_schema=InvestigationAgentOutput,
    max_turns=5,
    capability_requests={
        c.scan_capability: '{"url": "<the finding\'s endpoint URL, exactly as given>"}'
        for c in FINDING_CLASSES.values()
    },
)


def run_investigation_agent(
    session: Session,
    *,
    llm_provider: LLMProvider,
    tool_registry: ToolRegistry,
    assessment: models.Assessment,
    agent_run: models.AgentRun,
    finding: models.Finding,
    rechecks: Rechecks | None = None,  # shared by one stage's runs
) -> AgentRunResult:
    if finding.assessment_id != assessment.id:
        raise ValueError("finding does not belong to this assessment.")
    finding_class = require_supported_finding(finding)

    # The mechanical correlation step (DISCOVERED -> SUSPECTED) happens here, so
    # a failed run still leaves a reportable finding. SUSPECTED -> INVESTIGATING
    # waits for a re-check that observed the condition: INVESTIGATING allows an
    # analyst override, which must not be possible without one.
    if finding.status is models.FindingStatus.DISCOVERED:
        assert_valid_transition(finding.status, models.FindingStatus.SUSPECTED)
        finding.status = models.FindingStatus.SUSPECTED
    # Refuses any other starting status before the model or a tool is called.
    assert_valid_transition(finding.status, models.FindingStatus.INVESTIGATING)
    session.flush()

    asset = session.get(models.Asset, finding.asset_id)
    endpoint_url = asset.canonical_key if asset else None
    prior_evidence = [
        {"evidence_id": evidence_ref(row.id), "excerpt": row.excerpt}
        for row in session.execute(
            select(models.Evidence.id, models.Evidence.excerpt)
            .where(models.Evidence.finding_id == finding.id)
            .limit(10)
        )
    ]
    # What the tool actually saw, per check run (None: it could not tell).
    observed: list[bool | None] = []
    # The evidence row each of those checks wrote, in the same order.
    recorded: list[str] = []
    request_guard = partial(
        check_request_refusal,
        expected=finding_class.scan_capability,
        endpoint_url=endpoint_url,
    )

    def validate_output(output: BaseModel) -> None:
        if not observed:
            raise AgentOutputContractError(
                "Investigation finished without running the re-check, so there is no "
                "evidence to base a conclusion on."
            )
        claimed: bool = output.still_present  # type: ignore[attr-defined]
        if claimed != bool(observed[-1]):  # "could not tell" is not "still present"
            raise AgentOutputContractError(
                f"Investigation reported still_present={claimed} but the re-check observed "
                f"{observed[-1]}; refusing to record a conclusion the evidence contradicts."
            )
        # Grounding: only this finding's evidence may be cited, and the re-check
        # that decides the conclusion must be among it. An ID planted in a target's
        # response is not one of these, so citing it fails the run.
        cited = set(output.cited_evidence_ids)  # type: ignore[attr-defined]
        known = {item["evidence_id"] for item in prior_evidence} | set(recorded)
        if unknown := sorted(cited - known):
            raise AgentOutputContractError(
                f"Investigation cited evidence that is not this finding's: {unknown[:5]}"
            )
        if recorded[-1] not in cited:
            raise AgentOutputContractError(
                "Investigation did not cite the evidence of the re-check its conclusion rests on."
            )

    def on_tool_result(
        capability: str, request: dict[str, Any], result: ParsedResult
    ) -> dict[str, Any]:
        holds, why_unknown = observe(
            finding_class, result.data, finding.affected_component, endpoint_url
        )
        observed.append(holds)
        if holds is None:
            seen = f"not checkable: {why_unknown}"
        elif holds:
            seen = f"still {finding_class.held}"
        else:
            seen = f"now {finding_class.cleared}"
        evidence = models.Evidence(
            finding_id=finding.id,
            kind=models.EvidenceKind.REQUEST_RESPONSE,
            tool_execution_id=result.tool_execution_id,
            excerpt=(f"Re-checked {request.get('url')!r}: {finding.affected_component!r} {seen}."),
            artifact_ref=result.artifact_ref,
        )
        session.add(evidence)
        if holds and finding.status is models.FindingStatus.SUSPECTED:
            assert_valid_transition(finding.status, models.FindingStatus.INVESTIGATING)
            finding.status = models.FindingStatus.INVESTIGATING
        session.flush()
        recorded.append(evidence_ref(evidence.id))
        return {"evidence_id": recorded[-1]}

    trusted, untrusted = finding_contexts(finding, finding_class, finding_class.scan_capability)
    agent_session = AgentSession(
        session,
        definition=INVESTIGATION_AGENT_DEFINITION,
        llm_provider=llm_provider,
        tool_registry=tool_registry,
        assessment=assessment,
        agent_run=agent_run,
        on_tool_result=on_tool_result,
        task_context={**trusted, "source": finding.source, "status": finding.status.value},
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

    # "A finding the agent cannot meaningfully narrow down stays
    # SUSPECTED rather than being forced to a conclusion" — here, "no
    # longer reproducible" is exactly that case: inconclusive, not a
    # rejection (only Validation/an analyst may reject).
    output: InvestigationAgentOutput = result.output  # type: ignore[assignment]
    if not output.still_present and finding.status is models.FindingStatus.INVESTIGATING:
        assert_valid_transition(finding.status, models.FindingStatus.SUSPECTED)
        finding.status = models.FindingStatus.SUSPECTED
        session.flush()

    return result
