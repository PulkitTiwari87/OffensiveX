"""The deterministic cloud assessment run (ADR-028).

No agent and no model: the three checks are fixed. Each result becomes a
`cloud_resource` asset, an observation, a finding and evidence tied to the tool
execution that produced it. Findings move DISCOVERED -> SUSPECTED, the same
deterministic step Investigation takes; nothing here confirms anything.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from offensivex.db import models
from offensivex.db.transitions import assert_valid_transition
from offensivex.observations.normalizer import (
    get_or_create_asset,
    get_or_create_finding,
    write_observation,
)
from offensivex.tools.adapters.cloud_aws import CLOUD_CAPABILITIES, AwsCheckAdapter
from offensivex.tools.registry import ParsedResult, ScopeViolationError, ToolRegistry


def cloud_registry() -> ToolRegistry:
    registry = ToolRegistry()
    for capability in CLOUD_CAPABILITIES:
        registry.register(AwsCheckAdapter(capability))
    return registry


def _scoped_account_and_regions(assessment: models.Assessment) -> tuple[str, str]:
    rules = [r for r in assessment.authorization.scope_rules if r.rule_type == "aws_account"]
    includes = [r for r in rules if not r.is_exclusion]
    accounts = {r.pattern for r in includes}
    if len(accounts) != 1:
        raise ScopeViolationError("The authorization does not name exactly one AWS account.")
    regions = {region for r in includes for region in (r.regions or "").split(",") if region}
    # Excluded regions are left out of the request; the Scope Guard enforces it too.
    for rule in rules:
        if rule.is_exclusion and rule.regions:
            regions -= set(rule.regions.split(","))
    if not regions:
        raise ScopeViolationError("No AWS region is left in scope.")
    return accounts.pop(), ",".join(sorted(regions))


def _record(session: Session, assessment: models.Assessment, result: ParsedResult) -> None:
    def asset_for(resource: str) -> models.Asset:
        return get_or_create_asset(
            session,
            assessment_id=assessment.id,
            asset_type=models.AssetType.CLOUD_RESOURCE,
            canonical_key=resource,
            attributes={"provider": "aws"},
        )

    for resource in result.data["out_of_scope"]:
        asset_for(resource).scope_state = models.AssetScopeState.OUT_OF_SCOPE
    for resource in result.data["checked"]:
        asset_for(resource)
    for found in result.data["findings"]:
        asset = asset_for(found["resource"])
        write_observation(
            session,
            observation_type=models.ObservationType.VULNERABILITY_SIGNAL_DISCOVERED,
            source=result.capability,
            asset=asset,
            tool_execution_id=result.tool_execution_id,
            confidence=1.0,
            data=found,
        )
        finding, created = get_or_create_finding(
            session,
            assessment_id=assessment.id,
            asset_id=asset.id,
            title=found["title"],
            severity=models.FindingSeverity(found["severity"]),
            confidence=1.0,
            source=result.capability,
            affected_component=found["check"],
        )
        session.add(
            models.Evidence(
                finding_id=finding.id,
                kind=models.EvidenceKind.SCANNER_OUTPUT,
                tool_execution_id=result.tool_execution_id,
                excerpt=found["detail"],
            )
        )
        if created:
            assert_valid_transition(finding.status, models.FindingStatus.SUSPECTED)
            finding.status = models.FindingStatus.SUSPECTED
    session.flush()


def run_cloud_checks(
    session: Session,
    *,
    assessment: models.Assessment,
    agent_run: models.AgentRun,
    registry: ToolRegistry,
    gaps: list[str],
) -> None:
    """Run every check, adding to `gaps` what could not be checked (nothing added
    = everything was). A scope refusal, including the wrong account, propagates:
    no further call is made. `gaps` then holds what was collected so far and the
    checks that did not finish."""
    position = 0
    try:
        account, regions = _scoped_account_and_regions(assessment)
        for position, capability in enumerate(CLOUD_CAPABILITIES):  # noqa: B007 - read below
            try:
                result = registry.execute(
                    session,
                    capability=capability,
                    request={"account_id": account, "regions": regions},
                    assessment=assessment,
                    agent_run_id=agent_run.id,
                )
            except ScopeViolationError:
                raise
            except Exception as exc:  # noqa: BLE001 - recorded as a gap, never as a pass
                # No SDK, so no check can run: the run fails, with the install hint.
                if isinstance(exc.__cause__, ImportError):
                    raise
                gaps.append(f"{capability}: {getattr(exc, 'detail', type(exc).__name__)}")
                continue
            _record(session, assessment, result)
            gaps += [
                # The name comes from the account; keep it as short as an asset key.
                f"{capability}: {item['resource'][:500]} not checked ({item['reason']})"
                for item in result.data["not_checked"]
            ]
    except Exception:
        gaps += [
            f"{capability}: not checked, the run stopped before it finished"
            for capability in CLOUD_CAPABILITIES[position:]
        ]
        raise
