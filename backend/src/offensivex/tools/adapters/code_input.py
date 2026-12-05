"""Shared by the source-tree and image adapters (ADR-033).

Everything a tool prints is untrusted and may echo file contents, so the errors
here are fixed text: no output and no message from a tool is ever put in them.
"""

from __future__ import annotations

from offensivex.sandbox.container import SandboxResult
from offensivex.tools.registry import ExecutionPlan
from offensivex.tools.scope_guard import SOURCE_PREFIX, SOURCE_RULE_TYPE

# Third-party tool images run as nobody; the sandbox gives that user a /tmp.
TOOL_USER = "65534:65534"


class ToolOutputError(RuntimeError):
    """The tool did not produce a usable result. Never a clean one."""


def source_target(plan: ExecutionPlan) -> tuple[str, list[str], str | None]:
    """The scoped folder, what to leave out of the copy and the approved root. The
    last two come from what the registry just checked, never from the request."""
    if plan.network is None:
        raise ToolOutputError("No checked scope rules: run this through the Tool Registry.")
    excludes = [
        rule.pattern
        for rule in plan.network.rules
        if rule.is_exclusion and rule.rule_type == SOURCE_RULE_TYPE
    ]
    return plan.destinations[0].removeprefix(SOURCE_PREFIX), excludes, plan.approved_root


def usable_output(tool: str, result: SandboxResult, cap: int, statuses: tuple[int, ...]) -> bytes:
    if result.overflowed:
        raise ToolOutputError(f"{tool} produced more output than the {cap} byte cap.")
    if result.timed_out or result.killed:
        raise ToolOutputError(f"{tool} timed out.")
    if result.exit_status not in statuses:
        raise ToolOutputError(f"{tool} exited with status {result.exit_status}.")
    if len(result.stdout) >= cap:
        raise ToolOutputError(f"{tool} produced more output than the {cap} byte cap.")
    return result.stdout
