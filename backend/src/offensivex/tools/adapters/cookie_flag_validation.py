"""The registered non-destructive validation check for the missing-cookie-flag
finding class: one more GET, read the same attributes again.

It is the scan's own request under a second capability name, so that it carries
`requires_validation_mode=True` and the Tool Registry's validation gate applies
(see `security_header_validation`).
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from offensivex.tools.adapters.cookie_flag_scan import CookieFlagScanAdapter
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)


class CookieFlagValidationCheck:
    """`request = {"url": ...}`."""

    def __init__(self, scanner: CookieFlagScanAdapter | None = None) -> None:
        self._scanner = scanner or CookieFlagScanAdapter()
        self.meta = AdapterMeta(
            name="cookie_flag_validation_check",
            capability="cookie_flag_validation_check",
            intrusiveness=Intrusiveness.LOW,
            requires_validation_mode=True,
            status=IntegrationStatus.IMPLEMENTED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        return replace(self._scanner.plan(request), capability=self.meta.capability)

    def run(self, plan: ExecutionPlan) -> bytes:
        return self._scanner.run(plan)

    def retained(self, raw_artifact: bytes) -> bytes:
        return self._scanner.retained(raw_artifact)

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        return replace(self._scanner.parse(raw_artifact), capability=self.meta.capability)
